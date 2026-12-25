#!/usr/bin/env python3
"""Isolated guest pixel-diff verification for DejaVu SFNT cmap emoji stripping.

Runs entirely inside a temporary directory using FONTCONFIG_FILE isolation so
no persistent guest files (/etc/fonts, /usr/share/fonts) are modified. Compares
Baseline (unmodified DejaVu TTFs) against Patched (shadow DejaVu TTFs with
Emoji_Presentation=Yes cmap entries stripped + per-file <rejectfont>) across
Chromium and Firefox headless screenshots:

1. Text Preservation Suite (ASCII, digits, '#', '*', ©®™, arrows, box drawing,
   block elements, and English/Chinese mixed text across monospace, sans-serif,
   serif, DejaVu Sans, and DejaVu Sans Mono): asserts 0.0000% pixel difference.
2. Emoji Color Suite (☕, ⚡, 😀, 😄, 😂 across all 5 font stacks): measures
   chromatic pixels (max(R,G,B) - min(R,G,B) >= 35) per cell and asserts every
   emoji renders in color under Patched in both Chromium and Firefox.
"""

from __future__ import annotations

import argparse
from html import escape as html_escape
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from xml.sax.saxutils import escape as xml_escape
import zlib

CJK_FALLBACK_CONF = """<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <match target="pattern">
    <test name="lang" qual="first" compare="contains"><string>en</string></test>
    <test name="family"><string>sans-serif</string></test>
    <edit name="family" mode="append_last" binding="weak"><string>Noto Sans CJK SC</string></edit>
  </match>
  <match target="pattern">
    <test name="lang" qual="first" compare="contains"><string>en</string></test>
    <test name="family"><string>serif</string></test>
    <edit name="family" mode="append_last" binding="weak"><string>Noto Serif CJK SC</string></edit>
  </match>
  <match target="pattern">
    <test name="lang" qual="first" compare="contains"><string>en</string></test>
    <test name="family"><string>monospace</string></test>
    <edit name="family" mode="append_last" binding="weak"><string>Noto Sans Mono CJK SC</string></edit>
  </match>
</fontconfig>
"""

FONT_STACKS: list[tuple[str, str]] = [
    ("monospace", "monospace"),
    ("DejaVu Sans Mono", "'DejaVu Sans Mono', monospace"),
    ("sans-serif", "sans-serif"),
    ("DejaVu Sans", "'DejaVu Sans', sans-serif"),
    ("DejaVu Serif", "'DejaVu Serif', serif"),
]

TARGET_EMOJIS: list[tuple[str, str]] = [
    ("U+2615", "\u2615"),    # ☕
    ("U+26A1", "\u26a1"),    # ⚡
    ("U+1F600", "\U0001f600"),  # 😀
    ("U+1F604", "\U0001f604"),  # 😄
    ("U+1F602", "\U0001f602"),  # 😂
]


def load_stripper_module(explicit_path: Path | None = None):
    candidates: list[Path] = []
    if explicit_path is not None:
        candidates.append(explicit_path)
    repo_candidate = Path(__file__).resolve().parents[1] / "internal" / "cage" / "guest-fonts.py"
    candidates.append(repo_candidate)
    candidates.append(Path("/usr/local/libexec/dejavu-fonts"))

    for path in candidates:
        if path.is_file():
            loader = importlib.machinery.SourceFileLoader("guest_fonts_mod", str(path))
            spec = importlib.util.spec_from_loader("guest_fonts_mod", loader)
            assert spec and spec.loader
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise FileNotFoundError(f"Unable to locate guest-fonts.py in {[str(c) for c in candidates]}")


def _paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def decode_png_rgb(png_path: Path) -> tuple[int, int, bytes]:
    """Decode an 8-bit non-interlaced PNG into packed RGB bytes (width * height * 3)."""
    data = png_path.read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"{png_path} is not a PNG file")

    pos = 8
    width = height = bit_depth = color_type = interlace = -1
    idat_chunks: list[bytes] = []
    while pos + 8 <= len(data):
        length, ctype = struct.unpack_from(">I4s", data, pos)
        pos += 8
        chunk = data[pos : pos + length]
        pos += length + 4  # skip CRC
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, _, _, interlace = struct.unpack(">IIBBBBB", chunk)
        elif ctype == b"IDAT":
            idat_chunks.append(chunk)
        elif ctype == b"IEND":
            break

    if bit_depth != 8 or interlace != 0:
        raise ValueError(f"Unsupported PNG format bit_depth={bit_depth} interlace={interlace}")
    bpp_map = {0: 1, 2: 3, 4: 2, 6: 4}
    if color_type not in bpp_map:
        raise ValueError(f"Unsupported PNG color_type={color_type}")
    bpp = bpp_map[color_type]

    raw = zlib.decompress(b"".join(idat_chunks))
    stride = width * bpp
    expected_len = height * (1 + stride)
    if len(raw) < expected_len:
        raise ValueError(f"Truncated decompressed PNG stream: {len(raw)} < {expected_len}")

    prev = bytearray(stride)
    rgb_out = bytearray(width * height * 3)
    in_off = 0
    out_off = 0

    for _ in range(height):
        ftype = raw[in_off]
        cur = bytearray(raw[in_off + 1 : in_off + 1 + stride])
        in_off += 1 + stride

        if ftype == 1:
            for i in range(bpp, stride):
                cur[i] = (cur[i] + cur[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                cur[i] = (cur[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                left = cur[i - bpp] if i >= bpp else 0
                up = prev[i]
                up_left = prev[i - bpp] if i >= bpp else 0
                cur[i] = (cur[i] + _paeth_predictor(left, up, up_left)) & 0xFF
        elif ftype != 0:
            raise ValueError(f"Unknown PNG filter type {ftype}")

        if color_type == 2:
            rgb_out[out_off : out_off + width * 3] = cur
            out_off += width * 3
        elif color_type == 6:
            # Composite over opaque white (#FFFFFF) if alpha < 255.
            for px in range(0, stride, 4):
                r, g, b, a = cur[px], cur[px + 1], cur[px + 2], cur[px + 3]
                if a < 255:
                    inv = 255 - a
                    r = (r * a + 255 * inv) // 255
                    g = (g * a + 255 * inv) // 255
                    b = (b * a + 255 * inv) // 255
                rgb_out[out_off] = r
                rgb_out[out_off + 1] = g
                rgb_out[out_off + 2] = b
                out_off += 3
        else:
            step = bpp
            for px in range(0, stride, step):
                v = cur[px]
                rgb_out[out_off] = v
                rgb_out[out_off + 1] = v
                rgb_out[out_off + 2] = v
                out_off += 3

        prev = cur

    return width, height, bytes(rgb_out)


def compare_rgb_buffers(w1: int, h1: int, buf1: bytes, w2: int, h2: int, buf2: bytes) -> dict[str, object]:
    if (w1, h1) != (w2, h2):
        raise ValueError(f"Screenshot dimensions differ: {(w1, h1)} vs {(w2, h2)}")
    total_pixels = w1 * h1
    if buf1 == buf2:
        return {
            "width": w1,
            "height": h1,
            "total_pixels": total_pixels,
            "diff_pixels": 0,
            "diff_percent": 0.0,
            "max_channel_delta": 0,
        }

    diff_pixels = 0
    max_delta = 0
    for off in range(0, len(buf1), 3):
        dr = abs(buf1[off] - buf2[off])
        dg = abs(buf1[off + 1] - buf2[off + 1])
        db = abs(buf1[off + 2] - buf2[off + 2])
        if dr or dg or db:
            diff_pixels += 1
            m = max(dr, dg, db)
            if m > max_delta:
                max_delta = m
    return {
        "width": w1,
        "height": h1,
        "total_pixels": total_pixels,
        "diff_pixels": diff_pixels,
        "diff_percent": round(diff_pixels * 100.0 / total_pixels, 6),
        "max_channel_delta": max_delta,
    }


def count_region_pixels(
    width: int,
    height: int,
    rgb: bytes,
    x0: int,
    y0: int,
    w: int,
    h: int,
) -> tuple[int, int]:
    """Return (non_white_ink_pixels, chromatic_color_pixels) in box [x0..x0+w, y0..y0+h)."""
    x1 = min(width, max(0, x0 + w))
    y1 = min(height, max(0, y0 + h))
    x0 = max(0, x0)
    y0 = max(0, y0)
    ink = 0
    chromatic = 0
    for y in range(y0, y1):
        row_base = y * width * 3
        for x in range(x0, x1):
            off = row_base + x * 3
            r, g, b = rgb[off], rgb[off + 1], rgb[off + 2]
            if r < 245 or g < 245 or b < 245:
                ink += 1
            if max(r, g, b) - min(r, g, b) >= 35:
                chromatic += 1
    return ink, chromatic


def build_isolated_fontconfig(
    work_dir: Path,
    name: str,
    font_dirs: list[Path],
    extra_confs: list[Path],
) -> Path:
    conf_dir = work_dir / f"conf-{name}"
    cache_dir = work_dir / f"fc-cache-{name}"
    conf_dir.mkdir(parents=True, exist_ok=True)
    cache_dir.mkdir(parents=True, exist_ok=True)

    # Include standard Debian /etc/fonts/conf.d symlinks only (skipping any custom
    # non-symlink overrides so Baseline reflects clean stock Debian + CJK fallback).
    sys_conf_d = Path("/etc/fonts/conf.d")
    if sys_conf_d.is_dir():
        for entry in sorted(sys_conf_d.iterdir(), key=lambda p: p.name):
            if entry.name.endswith(".conf") and entry.is_symlink():
                target = entry.resolve()
                if target.is_file():
                    (conf_dir / entry.name).symlink_to(target)

    (conf_dir / "71-english-cjk-fallback.conf").write_text(CJK_FALLBACK_CONF, encoding="utf-8")
    for extra in extra_confs:
        shutil.copy2(extra, conf_dir / extra.name)

    dir_tags = "\n".join(f"  <dir>{xml_escape(str(d))}</dir>" for d in font_dirs)
    root_xml = f"""<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
{dir_tags}
  <include ignore_missing="yes">{xml_escape(str(conf_dir))}</include>
  <cachedir>{xml_escape(str(cache_dir))}</cachedir>
</fontconfig>
"""
    root_conf = work_dir / f"fonts-{name}.conf"
    root_conf.write_text(root_xml, encoding="utf-8")

    env = os.environ.copy()
    env["FONTCONFIG_FILE"] = str(root_conf)
    subprocess.run(["fc-cache", "-f"], env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return root_conf


def query_fc_matches(fc_file: Path) -> dict[str, dict[str, str]]:
    env = os.environ.copy()
    env["FONTCONFIG_FILE"] = str(fc_file)
    env["LC_ALL"] = "en_US.UTF-8"
    results: dict[str, dict[str, str]] = {}
    for query in ("sans-serif", "serif", "monospace", "DejaVu Sans", "DejaVu Serif", "DejaVu Sans Mono"):
        out = subprocess.check_output(
            ["fc-match", "--format=%{family[0]}|%{file}", query],
            env=env,
            text=True,
        ).strip()
        family, _, fpath = out.partition("|")
        results[query] = {"family": family, "file": fpath}
    return results


def build_text_html() -> str:
    blocks: list[str] = []
    for label, css_family in FONT_STACKS:
        blocks.append(
            f"""<div class="block" style="font-family: {html_escape(css_family, quote=True)};">
  <div class="line">[{html_escape(label)}] fn main() {{ let ok = (a[0] != 42 &amp;&amp; y &gt;= 1.5); }}</div>
  <div class="line">0123456789 # * © ® ™ +-*/=~|^ &lt;-&gt; [ASCII]</div>
  <div class="line">← ↑ → ↓ ↔ ↩ ↪ ▪ ▫ ▶ ◀ ✓ ✗ ⚠ ⚙ ┌──┬──┐ │01│AB│ ├──┼──┤ └──┴──┘ ░▒▓█</div>
  <div class="line">English 与简体中文混排渲染对照 2026（保留原有正文与代码字体度量）</div>
</div>"""
        )
    body = "\n".join(blocks)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 920px;
    height: 540px;
    overflow: hidden;
    background: #ffffff;
    color: #111111;
    caret-color: transparent;
    user-select: none;
  }}
  body {{ padding: 12px 16px; }}
  .block {{
    font-size: 14px;
    line-height: 20px;
    margin-bottom: 14px;
    white-space: nowrap;
  }}
</style>
</head>
<body>
{body}
</body>
</html>
"""


CELL_W = 88
CELL_H = 72
GRID_PAD_X = 20
GRID_PAD_Y = 20


def build_emoji_grid_html() -> str:
    rows: list[str] = []
    for r_idx, (_, css_family) in enumerate(FONT_STACKS):
        top = GRID_PAD_Y + r_idx * CELL_H
        for c_idx, (_, glyph) in enumerate(TARGET_EMOJIS):
            left = GRID_PAD_X + c_idx * CELL_W
            rows.append(
                f'<div class="cell" style="left:{left}px;top:{top}px;'
                f'font-family:{html_escape(css_family, quote=True)};">{glyph}</div>'
            )
    cells_html = "\n".join(rows)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  html, body {{
    width: 500px;
    height: 400px;
    overflow: hidden;
    background: #ffffff;
    color: #111111;
    caret-color: transparent;
    user-select: none;
    position: relative;
  }}
  .cell {{
    position: absolute;
    width: {CELL_W}px;
    height: {CELL_H}px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 38px;
    line-height: 1;
  }}
</style>
</head>
<body>
{cells_html}
</body>
</html>
"""


def take_browser_screenshot(
    browser: str,
    binary: str,
    fc_file: Path,
    html_path: Path,
    png_path: Path,
    width: int,
    height: int,
    scratch_root: Path,
) -> None:
    run_home = Path(tempfile.mkdtemp(prefix=f"home-{browser}-", dir=scratch_root))
    xdg_cache = run_home / ".cache"
    xdg_config = run_home / ".config"
    xdg_cache.mkdir(parents=True, exist_ok=True)
    xdg_config.mkdir(parents=True, exist_ok=True)

    env = os.environ.copy()
    env["HOME"] = str(run_home)
    env["XDG_CACHE_HOME"] = str(xdg_cache)
    env["XDG_CONFIG_HOME"] = str(xdg_config)
    env["FONTCONFIG_FILE"] = str(fc_file)
    env["LC_ALL"] = "en_US.UTF-8"
    env["LANG"] = "en_US.UTF-8"
    for var in ("DISPLAY", "WAYLAND_DISPLAY"):
        env.pop(var, None)

    url = html_path.resolve().as_uri()
    if browser == "chromium":
        cmd = [
            binary,
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--hide-scrollbars",
            "--force-device-scale-factor=1",
            f"--user-data-dir={run_home / 'profile'}",
            f"--window-size={width},{height}",
            f"--screenshot={png_path}",
            url,
        ]
    elif browser == "firefox":
        profile_dir = run_home / "ff-profile"
        profile_dir.mkdir(parents=True, exist_ok=True)
        (profile_dir / "user.js").write_text(
            'user_pref("layout.css.devPixelsPerPx", "1.0");\n'
            'user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);\n'
            'user_pref("datareporting.policy.dataSubmissionEnabled", false);\n',
            encoding="utf-8",
        )
        cmd = [
            binary,
            "--headless",
            "--no-remote",
            "--profile",
            str(profile_dir),
            f"--window-size={width},{height}",
            "--screenshot",
            str(png_path),
            url,
        ]
    else:
        raise ValueError(f"Unsupported browser {browser}")

    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60, check=False)
    if proc.returncode != 0 or not png_path.is_file():
        raise RuntimeError(
            f"{browser} screenshot failed (rc={proc.returncode}):\n{proc.stderr[-1200:]}"
        )


def find_browsers() -> dict[str, str]:
    found: dict[str, str] = {}
    for cand in ("chromium", "chromium-browser", "google-chrome"):
        path = shutil.which(cand)
        if path:
            found["chromium"] = path
            break
    for cand in ("firefox-esr", "firefox"):
        path = shutil.which(cand)
        if path:
            found["firefox"] = path
            break
    return found


def run_verification(keep_dir: Path | None, stripper_path: Path | None, json_only: bool) -> int:
    guest_fonts = load_stripper_module(stripper_path)
    browsers = find_browsers()
    if not browsers:
        raise RuntimeError("Neither Chromium nor Firefox found on PATH")

    source_dir = Path("/usr/share/fonts/truetype/dejavu")
    emoji_font = Path("/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf")
    if not source_dir.is_dir() or not emoji_font.is_file():
        raise RuntimeError("Requires Debian guest with fonts-dejavu-core and fonts-noto-color-emoji")

    temp_ctx = None
    if keep_dir is not None:
        keep_dir.mkdir(parents=True, exist_ok=True)
        work_dir = keep_dir
    else:
        temp_ctx = tempfile.TemporaryDirectory(prefix="dejavu-render-smoke-")
        work_dir = Path(temp_ctx.name)

    try:
        shadow_dir = work_dir / "shadow-dejavu"
        reject_conf = work_dir / "55-dejavu-color-emoji.conf"
        manifest_path = work_dir / "manifest.json"

        sync_result = guest_fonts.sync_dejavu_fonts(
            source_dir=source_dir,
            shadow_dir=shadow_dir,
            emoji_font=emoji_font,
            conf_path=reject_conf,
            manifest_path=manifest_path,
            run_fc_cache=False,
        )

        fc_baseline = build_isolated_fontconfig(
            work_dir,
            "baseline",
            font_dirs=[Path("/usr/share/fonts")],
            extra_confs=[],
        )
        fc_patched = build_isolated_fontconfig(
            work_dir,
            "patched",
            font_dirs=[Path("/usr/share/fonts"), shadow_dir],
            extra_confs=[reject_conf] if reject_conf.is_file() else [],
        )

        matches_base = query_fc_matches(fc_baseline)
        matches_patch = query_fc_matches(fc_patched)

        text_html = work_dir / "text-suite.html"
        emoji_html = work_dir / "emoji-suite.html"
        text_html.write_text(build_text_html(), encoding="utf-8")
        emoji_html.write_text(build_emoji_grid_html(), encoding="utf-8")

        report: dict[str, object] = {
            "shadow_sync": sync_result,
            "fontconfig_matches": {
                query: {
                    "baseline": matches_base[query],
                    "patched": matches_patch[query],
                    "family_preserved": matches_base[query]["family"] == matches_patch[query]["family"],
                }
                for query in matches_base
            },
            "browsers": {},
        }

        failures: list[str] = []
        for query, info in report["fontconfig_matches"].items():  # type: ignore[union-attr]
            if not info["family_preserved"]:
                failures.append(f"Fontconfig family changed for {query}: {info}")
            if str(shadow_dir) not in info["patched"]["file"]:
                failures.append(f"Fontconfig {query} did not resolve to shadow copy: {info}")

        for b_name, b_bin in browsers.items():
            ver_out = subprocess.check_output([b_bin, "--version"], text=True).strip()
            text_base_png = work_dir / f"{b_name}-text-baseline.png"
            text_patch_png = work_dir / f"{b_name}-text-patched.png"
            emoji_base_png = work_dir / f"{b_name}-emoji-baseline.png"
            emoji_patch_png = work_dir / f"{b_name}-emoji-patched.png"

            take_browser_screenshot(b_name, b_bin, fc_baseline, text_html, text_base_png, 920, 540, work_dir)
            take_browser_screenshot(b_name, b_bin, fc_patched, text_html, text_patch_png, 920, 540, work_dir)
            take_browser_screenshot(b_name, b_bin, fc_baseline, emoji_html, emoji_base_png, 500, 400, work_dir)
            take_browser_screenshot(b_name, b_bin, fc_patched, emoji_html, emoji_patch_png, 500, 400, work_dir)

            tw1, th1, tbuf1 = decode_png_rgb(text_base_png)
            tw2, th2, tbuf2 = decode_png_rgb(text_patch_png)
            text_diff = compare_rgb_buffers(tw1, th1, tbuf1, tw2, th2, tbuf2)
            if text_diff["diff_pixels"] != 0:
                failures.append(
                    f"{b_name}: non-emoji text had {text_diff['diff_pixels']} differing pixels"
                )

            ew1, eh1, ebuf1 = decode_png_rgb(emoji_base_png)
            ew2, eh2, ebuf2 = decode_png_rgb(emoji_patch_png)
            emoji_cells: dict[str, dict[str, dict[str, int]]] = {}
            for r_idx, (stack_label, _) in enumerate(FONT_STACKS):
                top = GRID_PAD_Y + r_idx * CELL_H
                row_res: dict[str, dict[str, int]] = {}
                for c_idx, (cp_label, glyph) in enumerate(TARGET_EMOJIS):
                    left = GRID_PAD_X + c_idx * CELL_W
                    b_ink, b_chr = count_region_pixels(ew1, eh1, ebuf1, left + 6, top + 6, CELL_W - 12, CELL_H - 12)
                    p_ink, p_chr = count_region_pixels(ew2, eh2, ebuf2, left + 6, top + 6, CELL_W - 12, CELL_H - 12)
                    key = f"{cp_label} {glyph}"
                    row_res[key] = {
                        "baseline_ink_px": b_ink,
                        "baseline_color_px": b_chr,
                        "patched_ink_px": p_ink,
                        "patched_color_px": p_chr,
                    }
                    if p_chr < 20:
                        failures.append(
                            f"{b_name} [{stack_label}] {key}: expected color emoji, got {p_chr} chromatic px"
                        )
                emoji_cells[stack_label] = row_res

            report["browsers"][b_name] = {  # type: ignore[index]
                "version": ver_out,
                "text_preservation": text_diff,
                "emoji_color_cells": emoji_cells,
            }

        report["ok"] = len(failures) == 0
        report["failures"] = failures

        if json_only:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print("=== DejaVu SFNT cmap Emoji Stripping Pixel-Diff Report ===")
            print(f"Shadow TTFs generated: {sync_result['updated']} (skipped: {sync_result['skipped']})")
            print("\n[1] Fontconfig Family Resolution:")
            for q, info in report["fontconfig_matches"].items():  # type: ignore[union-attr]
                print(
                    f"  {q:18s} -> family={info['patched']['family']!r} "
                    f"(preserved={info['family_preserved']}, shadow={Path(info['patched']['file']).name})"
                )
            for b_name, b_data in report["browsers"].items():  # type: ignore[union-attr]
                print(f"\n[2] Browser: {b_data['version']}")
                td = b_data["text_preservation"]
                print(
                    f"  Text/ASCII/Digits/BoxDrawing/CJK Diff: "
                    f"{td['diff_pixels']}/{td['total_pixels']} px "
                    f"({td['diff_percent']:.4f}%, max_channel_delta={td['max_channel_delta']})"
                )
                print("  Emoji Chromatic Pixels (Baseline -> Patched):")
                for stack_label, row_res in b_data["emoji_color_cells"].items():
                    cells_summary = ", ".join(
                        f"{ek}: {ev['baseline_color_px']}->{ev['patched_color_px']}px"
                        for ek, ev in row_res.items()
                    )
                    print(f"    {stack_label:18s} | {cells_summary}")
            print(f"\nOVERALL VERDICT: {'PASS' if report['ok'] else 'FAIL'}")
            if failures:
                for item in failures:
                    print(f"  - {item}", file=sys.stderr)

        return 0 if report["ok"] else 1
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep-artifacts", type=Path, default=None)
    parser.add_argument("--stripper", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    return run_verification(args.keep_artifacts, args.stripper, args.json)


if __name__ == "__main__":
    raise SystemExit(main())
