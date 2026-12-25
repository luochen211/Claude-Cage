#!/usr/bin/env python3
"""Unit tests for internal/cage/guest-fonts.py."""

from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT_PATH = Path(__file__).with_name("guest-fonts.py")
SPEC = importlib.util.spec_from_file_location("guest_fonts", SCRIPT_PATH)
assert SPEC and SPEC.loader
guest_fonts = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guest_fonts)


def build_raw_format4_with_mixed_segments(mapping: dict[int, int]) -> bytes:
    """Build a valid Format 4 subtable containing both idDelta and glyphIdArray segments."""
    # Split mapping deliberately: code points < 0x0100 via idDelta segments,
    # and code points >= 0x0100 grouped into contiguous runs using glyphIdArray
    # whenever non-adjacent glyph IDs appear.
    return guest_fonts.build_cmap_format4(mapping, language=0)


def build_format6_subtable(first_code: int, gids: list[int], language: int = 0) -> bytes:
    length = 10 + 2 * len(gids)
    header = struct.pack(">HHHHH", 6, length, language, first_code, len(gids))
    body = struct.pack(f">{len(gids)}H", *gids) if gids else b""
    return header + body


def build_format14_subtable(
    vs_cp: int,
    default_cps: list[int],
    nondefault_map: list[tuple[int, int]],
) -> bytes:
    def_blob = b""
    if default_cps:
        entries = [guest_fonts._pack_u24(cp) + b"\x00" for cp in sorted(default_cps)]
        def_blob = struct.pack(">I", len(entries)) + b"".join(entries)
    nondef_blob = b""
    if nondefault_map:
        entries = [
            guest_fonts._pack_u24(cp) + struct.pack(">H", gid)
            for cp, gid in sorted(nondefault_map)
        ]
        nondef_blob = struct.pack(">I", len(entries)) + b"".join(entries)

    cur = 10 + 11
    d_off = cur if def_blob else 0
    cur += len(def_blob)
    nd_off = cur if nondef_blob else 0
    cur += len(nondef_blob)
    header = struct.pack(">HII", 14, cur, 1)
    rec = guest_fonts._pack_u24(vs_cp) + struct.pack(">II", d_off, nd_off)
    return header + rec + def_blob + nondef_blob


def assemble_synthetic_ttf(
    unicode_mapping: dict[int, int],
    *,
    include_mac_format6: bool = True,
    include_format14: bool = False,
    unicode_only_format6: bool = False,
    extra_tag_payload: bytes = b"DejaVu-Metrics-Unchanged!",
) -> bytes:
    """Assemble a valid SFNT TrueType font with realistic table layout and checksums."""
    bmp_mapping = {cp: gid for cp, gid in unicode_mapping.items() if cp <= 0xFFFE}

    cmap_records: list[tuple[int, int, int]] = []
    subtables: list[bytes] = []

    if unicode_only_format6:
        max_cp = max(bmp_mapping) if bmp_mapping else 0
        min_cp = min(bmp_mapping) if bmp_mapping else 0
        gids = [bmp_mapping.get(cp, 0) for cp in range(min_cp, max_cp + 1)]
        sub6 = build_format6_subtable(min_cp, gids)
        num_recs = 2
        off6 = 4 + 8 * num_recs
        cmap_records = [(0, 3, off6), (3, 1, off6)]
        subtables = [sub6]
    else:
        fmt4 = build_raw_format4_with_mixed_segments(bmp_mapping)
        ordered = sorted(unicode_mapping.items())
        groups = [(cp, cp, gid) for cp, gid in ordered]
        fmt12 = guest_fonts.build_cmap_format12_from_groups(groups, language=0)
        mac_fmt6 = build_format6_subtable(0x20, [2, 3, 4, 5, 6], language=0)
        fmt14 = build_format14_subtable(
            0xFE0F,
            default_cps=[0x2615, 0x1F600],
            nondefault_map=[(0x2500, 12), (0x26A1, 99)],
        )

        rec_specs: list[tuple[int, int, str]] = [
            (0, 3, "fmt4"),
            (0, 4, "fmt12"),
        ]
        if include_format14:
            rec_specs.append((0, 5, "fmt14"))
        if include_mac_format6:
            rec_specs.append((1, 0, "mac6"))
        rec_specs.extend([(3, 1, "fmt4"), (3, 10, "fmt12")])

        blob_by_name = {"fmt4": fmt4, "fmt12": fmt12}
        if include_format14:
            blob_by_name["fmt14"] = fmt14
        if include_mac_format6:
            blob_by_name["mac6"] = mac_fmt6

        cur_off = 4 + 8 * len(rec_specs)
        offsets: dict[str, int] = {}
        for name in ("fmt4", "fmt12", "fmt14", "mac6"):
            if name in blob_by_name:
                offsets[name] = cur_off
                subtables.append(blob_by_name[name])
                cur_off += len(blob_by_name[name])

        cmap_records = [(pid, eid, offsets[kind]) for pid, eid, kind in rec_specs]

    cmap_bytes = (
        struct.pack(">HH", 0, len(cmap_records))
        + b"".join(struct.pack(">HHI", pid, eid, off) for pid, eid, off in cmap_records)
        + b"".join(subtables)
    )

    # 54-byte standard TrueType head table with checkSumAdjustment zeroed at +8..+12.
    head_bytes = bytearray(54)
    struct.pack_into(">II", head_bytes, 0, 0x00010000, 0x00020037)
    struct.pack_into(">IHH", head_bytes, 12, 0x5F0F3CF5, 0x001B, 2048)

    # Intentionally place physical table data in a different order than ASCII tag
    # order, and include lengths mod 4 in {0, 1, 2, 3} to exercise SFNT padding.
    physical_tables: list[tuple[bytes, bytes]] = [
        (b"head", bytes(head_bytes)),
        (b"hhea", b"\x00\x01\x00\x00" + b"\x07\x6d\xfe\x1d" + b"\x00" * 28),  # len % 4 == 0
        (b"maxp", struct.pack(">IH", 0x00010000, 512) + b"\x00" * 26),
        (b"OS/2", b"\x00\x04" + b"OS2-metrics-data-block-96bytes" + b"X" * 63),  # len % 4 == 1
        (b"hmtx", b"\x04\x00\x00\x00" * 32 + b"\x12\x34"),  # len % 4 == 2
        (b"cmap", cmap_bytes),
        (b"loca", b"\x00\x00\x00\x10\x00\x00\x00\x24"),
        (b"glyf", b"\x00\x01\x00\x00\x00\x00\x04\x00\x04\x00" + extra_tag_payload),  # len % 4 == 3
        (b"name", b"\x00\x00\x00\x01\x00\x12DejaVu Sans Test"),
        (b"post", struct.pack(">IiHH", 0x00020000, 0, 0, 0) + b"\x00" * 20),
        (b"GSUB", b"\x00\x01\x00\x00\x00\x0a\x00\x0c\x00\x0e\x00\x00\x00\x00"),
        (b"GPOS", b"\x00\x01\x00\x00\x00\x0a\x00\x0c\x00\x0e\x00\x00\x00\x00"),
        (b"FFTM", b"\x00\x00\x00\x01" + b"\xaa" * 24),
    ]

    num_tables = len(physical_tables)
    entry_sel = num_tables.bit_length() - 1
    search_rng = 16 * (1 << entry_sel)
    range_shf = 16 * num_tables - search_rng
    sfnt_hdr = struct.pack(">IHHHH", 0x00010000, num_tables, search_rng, entry_sel, range_shf)

    cur_file_off = 12 + 16 * num_tables
    meta_by_tag: dict[bytes, tuple[int, int, int]] = {}
    body_parts: list[bytes] = []
    head_file_off = -1
    for tag, raw in physical_tables:
        if tag == b"head":
            head_file_off = cur_file_off
        csum = guest_fonts.sfnt_checksum(raw)
        pad = (4 - (len(raw) & 3)) & 3
        padded = raw + b"\x00" * pad
        meta_by_tag[tag] = (csum, cur_file_off, len(raw))
        body_parts.append(padded)
        cur_file_off += len(padded)

    dir_parts = [sfnt_hdr]
    for tag in sorted(meta_by_tag.keys()):
        csum, off, length = meta_by_tag[tag]
        dir_parts.append(struct.pack(">4sIII", tag, csum, off, length))

    out = bytearray(b"".join(dir_parts) + b"".join(body_parts))
    adj = (guest_fonts.SFNT_CHECKSUM_MAGIC - guest_fonts.sfnt_checksum(out)) & 0xFFFFFFFF
    struct.pack_into(">I", out, head_file_off + 8, adj)
    return bytes(out)


class GuestFontsSFNTTests(unittest.TestCase):
    def test_emoji_presentation_codepoint_boundaries(self) -> None:
        cps = guest_fonts.EMOJI_PRESENTATION_CPS
        self.assertEqual(len(cps), 1212)

        # Must strip target Emoji_Presentation=Yes code points reported in #1967.
        for must_strip in (
            0x231A,  # ⌚
            0x25FD,  # ◽
            0x25FE,  # ◾
            0x2614,  # ☔
            0x2615,  # ☕
            0x26A1,  # ⚡
            0x2705,  # ✅
            0x274C,  # ❌
            0x1F600,  # 😀
            0x1F602,  # 😂
            0x1F604,  # 😄
        ):
            self.assertIn(must_strip, cps, f"U+{must_strip:04X} should be in EMOJI_PRESENTATION_CPS")

        # Must never strip ASCII, digits, '#', '*', ©®™, arrows, box drawing,
        # block elements, Arabic, CJK punctuation/ideographs, or text-default symbols.
        preserved_ranges = [
            range(0x0000, 0x0080),  # All ASCII (including 0-9, #, *)
            range(0x00A0, 0x0100),  # Latin-1 Supplement (including © U+00A9, ® U+00AE)
            range(0x0600, 0x0700),  # Arabic
            range(0x2000, 0x2070),  # General Punctuation (including !! U+203C, !? U+2049)
            range(0x2100, 0x2200),  # Letterlike Symbols (™ U+2122) + Arrows (U+2190..U+21FF)
            range(0x2500, 0x2580),  # Box Drawing
            range(0x2580, 0x25A0),  # Block Elements
            range(0x3000, 0x3040),  # CJK Symbols and Punctuation
            range(0x4E00, 0x4F00),  # CJK Unified Ideographs sample
            range(0xFF00, 0xFFF0),  # Halfwidth and Fullwidth Forms
        ]
        for r in preserved_ranges:
            overlap = [f"U+{cp:04X}" for cp in r if cp in cps]
            self.assertEqual(overlap, [], f"Unexpected emoji overlap in {r}: {overlap}")

        for text_symbol in (
            0x0023,  # #
            0x002A,  # *
            0x00A9,  # ©
            0x00AE,  # ®
            0x2122,  # ™
            0x25AA,  # ▪
            0x25AB,  # ▫
            0x25B6,  # ▶
            0x25C0,  # ◀
            0x25FB,  # ◻
            0x25FC,  # ◼
            0x2600,  # ☀
            0x260E,  # ☎
            0x2611,  # ☑
            0x263A,  # ☺
            0x2665,  # ♥
            0x2699,  # ⚙
            0x26A0,  # ⚠
            0x2713,  # ✓
            0x2714,  # ✔
            0x2716,  # ✖
            0x2744,  # ❄
            0x2764,  # ❤
            0x27A1,  # ➡
            0x2B05,  # ⬅
            0x2B06,  # ⬆
            0x2B07,  # ⬇
        ):
            self.assertNotIn(text_symbol, cps, f"Text-default U+{text_symbol:04X} must be preserved")

    def test_synthetic_full_sfnt_strip_preserves_metrics_and_checksums(self) -> None:
        mapping: dict[int, int] = {}
        # Contiguous ASCII step-1 delta run.
        for cp in range(0x20, 0x7F):
            mapping[cp] = cp - 0x1E
        # Contiguous non-linear glyph ID run (exercises Format 4 idRangeOffset + glyphIdArray).
        scrambled_gids = [310, 205, 412, 118, 299, 501, 144, 388]
        for idx, gid in enumerate(scrambled_gids):
            mapping[0x00A8 + idx] = gid
        # Arrows and box drawing (must be 100% preserved).
        for idx, cp in enumerate(range(0x2190, 0x21A0)):
            mapping[cp] = 150 + idx
        for idx, cp in enumerate(range(0x2500, 0x2580)):
            mapping[cp] = 200 + idx
        # CJK sample and trademark.
        mapping[0x2122] = 350
        mapping[0x4E2D] = 351
        mapping[0x6587] = 352
        # Overlapping Emoji_Presentation=Yes code points in BMP and SMP.
        emoji_targets = {
            0x2615: 401,   # ☕
            0x26A1: 402,   # ⚡
            0x1F600: 450,  # 😀
            0x1F602: 451,  # 😂
            0x1F604: 452,  # 😄
        }
        mapping.update(emoji_targets)
        # Non-emoji SMP symbol (e.g. mathematical bold capital A U+1D400, must remain in Format 12).
        mapping[0x1D400] = 499

        orig_ttf = assemble_synthetic_ttf(mapping, include_mac_format6=True, include_format14=True)
        self.assertEqual(guest_fonts.sfnt_checksum(orig_ttf), guest_fonts.SFNT_CHECKSUM_MAGIC)

        stripped_ttf, removed_count = guest_fonts.strip_ttf_cmap_codepoints(
            orig_ttf, guest_fonts.EMOJI_PRESENTATION_CPS
        )
        self.assertGreater(removed_count, 0)
        guest_fonts.verify_stripped_ttf(orig_ttf, stripped_ttf, guest_fonts.EMOJI_PRESENTATION_CPS)

        # Verify shared cmap subtable topology and untouched MacRoman Format 6 subtable.
        _, new_recs = guest_fonts.parse_sfnt_tables(stripped_ttf)
        cmap_off, cmap_len = next((o, l) for t, _, o, l in new_recs if t == b"cmap")
        cmap_bytes = stripped_ttf[cmap_off : cmap_off + cmap_len]
        _, num_crecs = struct.unpack_from(">HH", cmap_bytes, 0)
        crec_map = {
            (pid, eid): sub_off
            for pid, eid, sub_off in (
                struct.unpack_from(">HHI", cmap_bytes, 4 + 8 * i) for i in range(num_crecs)
            )
        }
        self.assertEqual(crec_map[(0, 3)], crec_map[(3, 1)])
        self.assertEqual(crec_map[(0, 4)], crec_map[(3, 10)])
        mac_fmt, mac_sub = guest_fonts._slice_cmap_subtable(cmap_bytes, crec_map[(1, 0)])
        self.assertEqual(mac_fmt, 6)
        _, mac_map = guest_fonts.parse_cmap_format6(mac_sub)
        self.assertEqual(mac_map, {0x20: 2, 0x21: 3, 0x22: 4, 0x23: 5, 0x24: 6})

        # Verify Format 4 header binary search invariants directly.
        _, fmt4_sub = guest_fonts._slice_cmap_subtable(cmap_bytes, crec_map[(3, 1)])
        _, _, _, seg_x2, s_range, e_sel, r_shift = struct.unpack_from(">HHHHHHH", fmt4_sub, 0)
        seg_cnt = seg_x2 // 2
        self.assertEqual(s_range, 2 * (1 << (seg_cnt.bit_length() - 1)))
        self.assertEqual(e_sel, seg_cnt.bit_length() - 1)
        self.assertEqual(r_shift, seg_x2 - s_range)

        # Verify exact code point retention and removal.
        remaining_cps = guest_fonts.read_ttf_unicode_codepoints(stripped_ttf)
        for removed_cp in emoji_targets:
            self.assertNotIn(removed_cp, remaining_cps)
        for kept_cp in mapping:
            if kept_cp not in emoji_targets:
                self.assertIn(kept_cp, remaining_cps)

        # Idempotence: stripping an already-stripped font returns identical bytes and 0 count.
        second_bytes, second_removed = guest_fonts.strip_ttf_cmap_codepoints(
            stripped_ttf, guest_fonts.EMOJI_PRESENTATION_CPS
        )
        self.assertEqual(second_removed, 0)
        self.assertEqual(second_bytes, stripped_ttf)

    def test_unicode_format6_subtable_converts_cleanly_to_format4(self) -> None:
        mapping = {0x2610: 10, 0x2611: 11, 0x2614: 14, 0x2615: 15, 0x2618: 18}
        orig_ttf = assemble_synthetic_ttf(mapping, unicode_only_format6=True)
        stripped_ttf, removed = guest_fonts.strip_ttf_cmap_codepoints(
            orig_ttf, guest_fonts.EMOJI_PRESENTATION_CPS
        )
        self.assertEqual(removed, 2)
        guest_fonts.verify_stripped_ttf(orig_ttf, stripped_ttf, guest_fonts.EMOJI_PRESENTATION_CPS)
        self.assertEqual(
            guest_fonts.read_ttf_unicode_codepoints(stripped_ttf),
            {0x2610, 0x2611, 0x2618},
        )

    def test_host_system_ttf_roundtrip_if_available(self) -> None:
        candidates: list[Path] = []
        for root in (
            Path("/usr/share/fonts/truetype/dejavu"),
            Path("/usr/share/fonts/truetype"),
            Path("/System/Library/Fonts/Supplemental"),
            Path("/System/Library/Fonts"),
        ):
            if root.is_dir():
                for path in sorted(root.rglob("*.ttf")):
                    if path.is_file() and path.stat().st_size < 2_000_000:
                        candidates.append(path)
                        if len(candidates) >= 8:
                            break
            if candidates:
                break

        tested = 0
        for candidate in candidates:
            raw = candidate.read_bytes()
            try:
                cps = guest_fonts.read_ttf_unicode_codepoints(raw)
            except ValueError:
                continue
            high_cps = sorted(cp for cp in cps if cp >= 0x2000)
            if len(high_cps) < 3:
                continue
            target_remove = frozenset(high_cps[:2])
            stripped, count = guest_fonts.strip_ttf_cmap_codepoints(raw, target_remove)
            self.assertGreaterEqual(count, 2)
            guest_fonts.verify_stripped_ttf(raw, stripped, target_remove)
            tested += 1

        if not candidates:
            self.skipTest("No host system .ttf files available")
        self.assertGreaterEqual(tested, 1)

    def test_sync_dejavu_fonts_caching_self_healing_and_fault_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            shadow_dir = root / "shadow"
            conf_path = root / "conf.d" / "55-dejavu-color-emoji.conf"
            manifest_path = root / "workbench" / "dejavu-color-emoji.json"
            emoji_path = root / "noto" / "NotoColorEmoji.ttf"
            for d in (src_dir, emoji_path.parent):
                d.mkdir(parents=True)

            # Color emoji font supports ☕, ⚡, 😀, 😂, 😄 (not ⌚ U+231A, testing intersection!).
            emoji_ttf = assemble_synthetic_ttf(
                {0x2615: 10, 0x26A1: 11, 0x1F600: 20, 0x1F602: 21, 0x1F604: 22},
                include_mac_format6=False,
            )
            emoji_path.write_bytes(emoji_ttf)

            # 1. DejaVuSans.ttf has ASCII + ☕ + 😀 + ⌚ (U+231A is NOT in emoji_ttf so must stay!).
            sans_ttf = assemble_synthetic_ttf(
                {0x41: 2, 0x2500: 3, 0x231A: 4, 0x2615: 5, 0x1F600: 6}
            )
            (src_dir / "DejaVuSans.ttf").write_bytes(sans_ttf)

            # 2. DejaVuSansMono.ttf has ASCII + ☕ + ⚡.
            mono_ttf = assemble_synthetic_ttf({0x41: 2, 0x2502: 3, 0x2615: 5, 0x26A1: 6})
            (src_dir / "DejaVuSansMono.ttf").write_bytes(mono_ttf)

            # 3. DejaVuSerif.ttf has no overlapping emoji -> must be skipped & NOT rejected.
            serif_ttf = assemble_synthetic_ttf({0x41: 2, 0x2500: 3})
            (src_dir / "DejaVuSerif.ttf").write_bytes(serif_ttf)

            # 4. DejaVuMathTeXGyre.ttf does not match target prefixes -> ignored.
            (src_dir / "DejaVuMathTeXGyre.ttf").write_bytes(sans_ttf)

            # 5. DejaVuSans-Corrupt.ttf is malformed -> isolated warning, original kept unrejected.
            (src_dir / "DejaVuSans-Corrupt.ttf").write_bytes(b"not-a-valid-sfnt-font")

            stderr_buf = io.StringIO()
            with mock.patch("sys.stderr", stderr_buf):
                res1 = guest_fonts.sync_dejavu_fonts(
                    source_dir=src_dir,
                    shadow_dir=shadow_dir,
                    emoji_font=emoji_path,
                    conf_path=conf_path,
                    manifest_path=manifest_path,
                    run_fc_cache=False,
                )
            self.assertFalse(res1["cached"])
            self.assertEqual(res1["updated"], 2)
            self.assertIn("keeping original DejaVuSans-Corrupt.ttf", stderr_buf.getvalue())

            # Only DejaVuSans.ttf and DejaVuSansMono.ttf have shadow copies and <rejectfont> entries.
            self.assertEqual(
                sorted(p.name for p in shadow_dir.iterdir()),
                ["DejaVuSans.ttf", "DejaVuSansMono.ttf"],
            )
            conf_text = conf_path.read_text(encoding="utf-8")
            self.assertIn(str(src_dir / "DejaVuSans.ttf"), conf_text)
            self.assertIn(str(src_dir / "DejaVuSansMono.ttf"), conf_text)
            self.assertNotIn("DejaVuSerif.ttf", conf_text)
            self.assertNotIn("DejaVuMathTeXGyre.ttf", conf_text)
            self.assertNotIn("DejaVuSans-Corrupt.ttf", conf_text)

            # Verify intersection protection: U+231A (not in emoji_ttf) stayed in DejaVuSans shadow!
            sans_shadow_cps = guest_fonts.read_ttf_unicode_codepoints(
                (shadow_dir / "DejaVuSans.ttf").read_bytes()
            )
            self.assertIn(0x231A, sans_shadow_cps)
            self.assertIn(0x2500, sans_shadow_cps)
            self.assertNotIn(0x2615, sans_shadow_cps)
            self.assertNotIn(0x1F600, sans_shadow_cps)

            # Second run hits content-hash cache with zero writes and zero fc-cache invocations.
            shadow_stat_before = (shadow_dir / "DejaVuSans.ttf").stat()
            conf_stat_before = conf_path.stat()
            with mock.patch.object(guest_fonts, "_refresh_fontconfig_cache") as fc_mock:
                res2 = guest_fonts.sync_dejavu_fonts(
                    source_dir=src_dir,
                    shadow_dir=shadow_dir,
                    emoji_font=emoji_path,
                    conf_path=conf_path,
                    manifest_path=manifest_path,
                    run_fc_cache=True,
                )
                fc_mock.assert_not_called()
            self.assertTrue(res2["cached"])
            self.assertEqual((shadow_dir / "DejaVuSans.ttf").stat().st_ino, shadow_stat_before.st_ino)
            self.assertEqual(conf_path.stat().st_ino, conf_stat_before.st_ino)

            # Self-healing: deleting a shadow TTF invalidates cache and restores it.
            (shadow_dir / "DejaVuSansMono.ttf").unlink()
            res3 = guest_fonts.sync_dejavu_fonts(
                source_dir=src_dir,
                shadow_dir=shadow_dir,
                emoji_font=emoji_path,
                conf_path=conf_path,
                manifest_path=manifest_path,
                run_fc_cache=False,
            )
            self.assertFalse(res3["cached"])
            self.assertTrue((shadow_dir / "DejaVuSansMono.ttf").is_file())

            # Removing the color emoji font cleanly removes <rejectfont> and stale shadows.
            emoji_path.unlink()
            res4 = guest_fonts.sync_dejavu_fonts(
                source_dir=src_dir,
                shadow_dir=shadow_dir,
                emoji_font=emoji_path,
                conf_path=conf_path,
                manifest_path=manifest_path,
                run_fc_cache=False,
            )
            self.assertFalse(res4["cached"])
            self.assertEqual(res4["updated"], 0)
            self.assertFalse(conf_path.exists())
            self.assertEqual(list(shadow_dir.glob("*.ttf")), [])

    def test_cli_entrypoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(SCRIPT_PATH),
                    "--source-dir",
                    str(root / "missing-src"),
                    "--shadow-dir",
                    str(root / "shadow"),
                    "--emoji-font",
                    str(root / "missing-emoji.ttf"),
                    "--conf-path",
                    str(root / "55.conf"),
                    "--manifest-path",
                    str(root / "manifest.json"),
                    "--no-fc-cache",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["shadows"], {})


if __name__ == "__main__":
    unittest.main()
