#!/usr/bin/env python3
"""Build shadow DejaVu TrueType fonts with default-emoji cmap entries stripped.

Blink/HarfBuzz resolves characters directly against the primary font's SFNT
cmap table before consulting Fontconfig fallback. DejaVu fonts carry monochrome
outline glyphs for a subset of Unicode Emoji_Presentation=Yes code points (such
as U+2615 HOT BEVERAGE, U+26A1 HIGH VOLTAGE SIGN, and U+1F600..U+1F643 faces),
which prevents browsers from falling back to Noto Color Emoji.

This module strips only Unicode Emoji_Presentation=Yes code points (intersected
with the installed color emoji font's repertoire when syncing on a guest) from
Unicode cmap subtables while keeping every other SFNT table (glyf, hmtx, head
metrics, hhea, OS/2, kern, GDEF, GSUB, GPOS, hinting tables) byte-for-byte
identical.
"""

from __future__ import annotations

import argparse
from bisect import bisect_left
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import sys
import tempfile
from xml.sax.saxutils import escape as xml_escape

# Official Unicode Emoji_Presentation=Yes ranges (Unicode 16.0 emoji-data.txt,
# 80 ranges / 1,212 code points). Excludes all ASCII, digits 0-9, '#', '*',
# copyright/registered/trademark signs, arrows (U+2190..U+21FF, U+27A1,
# U+2B05..U+2B07), box drawing (U+2500..U+257F), block elements
# (U+2580..U+259F), CJK punctuation/ideographs, Arabic, and text-default
# symbols (Emoji=Yes with Emoji_Presentation=No).
EMOJI_PRESENTATION_RANGES: tuple[tuple[int, int], ...] = (
    (0x231A, 0x231B),
    (0x23E9, 0x23EC),
    (0x23F0, 0x23F0),
    (0x23F3, 0x23F3),
    (0x25FD, 0x25FE),
    (0x2614, 0x2615),
    (0x2648, 0x2653),
    (0x267F, 0x267F),
    (0x2693, 0x2693),
    (0x26A1, 0x26A1),
    (0x26AA, 0x26AB),
    (0x26BD, 0x26BE),
    (0x26C4, 0x26C5),
    (0x26CE, 0x26CE),
    (0x26D4, 0x26D4),
    (0x26EA, 0x26EA),
    (0x26F2, 0x26F3),
    (0x26F5, 0x26F5),
    (0x26FA, 0x26FA),
    (0x26FD, 0x26FD),
    (0x2705, 0x2705),
    (0x270A, 0x270B),
    (0x2728, 0x2728),
    (0x274C, 0x274C),
    (0x274E, 0x274E),
    (0x2753, 0x2755),
    (0x2757, 0x2757),
    (0x2795, 0x2797),
    (0x27B0, 0x27B0),
    (0x27BF, 0x27BF),
    (0x2B1B, 0x2B1C),
    (0x2B50, 0x2B50),
    (0x2B55, 0x2B55),
    (0x1F004, 0x1F004),
    (0x1F0CF, 0x1F0CF),
    (0x1F18E, 0x1F18E),
    (0x1F191, 0x1F19A),
    (0x1F1E6, 0x1F1FF),
    (0x1F201, 0x1F201),
    (0x1F21A, 0x1F21A),
    (0x1F22F, 0x1F22F),
    (0x1F232, 0x1F236),
    (0x1F238, 0x1F23A),
    (0x1F250, 0x1F251),
    (0x1F300, 0x1F320),
    (0x1F32D, 0x1F335),
    (0x1F337, 0x1F37C),
    (0x1F37E, 0x1F393),
    (0x1F3A0, 0x1F3CA),
    (0x1F3CF, 0x1F3D3),
    (0x1F3E0, 0x1F3F0),
    (0x1F3F4, 0x1F3F4),
    (0x1F3F8, 0x1F43E),
    (0x1F440, 0x1F440),
    (0x1F442, 0x1F4FC),
    (0x1F4FF, 0x1F53D),
    (0x1F54B, 0x1F54E),
    (0x1F550, 0x1F567),
    (0x1F57A, 0x1F57A),
    (0x1F595, 0x1F596),
    (0x1F5A4, 0x1F5A4),
    (0x1F5FB, 0x1F64F),
    (0x1F680, 0x1F6C5),
    (0x1F6CC, 0x1F6CC),
    (0x1F6D0, 0x1F6D2),
    (0x1F6D5, 0x1F6D7),
    (0x1F6DC, 0x1F6DF),
    (0x1F6EB, 0x1F6EC),
    (0x1F6F4, 0x1F6FC),
    (0x1F7E0, 0x1F7EB),
    (0x1F7F0, 0x1F7F0),
    (0x1F90C, 0x1F93A),
    (0x1F93C, 0x1F945),
    (0x1F947, 0x1F9FF),
    (0x1FA70, 0x1FA7C),
    (0x1FA80, 0x1FA89),
    (0x1FA8F, 0x1FAC6),
    (0x1FACE, 0x1FADC),
    (0x1FADF, 0x1FAE9),
    (0x1FAF0, 0x1FAF8),
)

EMOJI_PRESENTATION_CPS: frozenset[int] = frozenset(
    cp for start, end in EMOJI_PRESENTATION_RANGES for cp in range(start, end + 1)
)

SFNT_CHECKSUM_MAGIC = 0xB1B0AFBA
SUPPORTED_SFNT_VERSIONS = (0x00010000, 0x74727565, 0x4F54544F)
DEJAVU_PREFIXES = ("DejaVuSans", "DejaVuSerif", "DejaVuSansMono")

DEFAULT_SOURCE_DIR = Path("/usr/share/fonts/truetype/dejavu")
DEFAULT_SHADOW_DIR = Path("/usr/local/share/fonts/truetype/dejavu")
DEFAULT_EMOJI_FONT = Path("/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf")
DEFAULT_CONF_PATH = Path("/etc/fonts/conf.d/55-dejavu-color-emoji.conf")
DEFAULT_MANIFEST_PATH = Path("/etc/workbench/dejavu-color-emoji.json")

MANIFEST_SCHEMA = 1
RULESET_DIGEST = hashlib.sha256(
    json.dumps({"v": 1, "ranges": EMOJI_PRESENTATION_RANGES}, separators=(",", ":")).encode("utf-8")
).hexdigest()


def sfnt_checksum(data: bytes | bytearray | memoryview) -> int:
    raw = bytes(data)
    rem = len(raw) & 3
    if rem:
        raw += b"\x00" * (4 - rem)
    if not raw:
        return 0
    return sum(struct.unpack(f">{len(raw) // 4}I", raw)) & 0xFFFFFFFF


def _cps_to_sorted_ranges(cps: set[int] | frozenset[int]) -> list[tuple[int, int]]:
    if not cps:
        return []
    ordered = sorted(cps)
    ranges: list[tuple[int, int]] = []
    start = prev = ordered[0]
    for cp in ordered[1:]:
        if cp == prev + 1:
            prev = cp
        else:
            ranges.append((start, prev))
            start = prev = cp
    ranges.append((start, prev))
    return ranges


def is_unicode_cmap_record(platform_id: int, encoding_id: int) -> bool:
    return platform_id == 0 or (platform_id == 3 and encoding_id in (1, 10))


def parse_sfnt_tables(data: bytes) -> tuple[bytes, list[tuple[bytes, int, int, int]]]:
    if len(data) < 12:
        raise ValueError("SFNT file shorter than 12-byte offset table")
    sfnt_version, num_tables, _, _, _ = struct.unpack_from(">IHHHH", data, 0)
    if sfnt_version not in SUPPORTED_SFNT_VERSIONS:
        raise ValueError(f"Unsupported SFNT version: 0x{sfnt_version:08X}")
    dir_end = 12 + 16 * num_tables
    if num_tables == 0 or dir_end > len(data):
        raise ValueError("Invalid SFNT table count or truncated table directory")

    records: list[tuple[bytes, int, int, int]] = []
    seen_tags: set[bytes] = set()
    spans: list[tuple[int, int]] = []
    for i in range(num_tables):
        tag, csum, off, length = struct.unpack_from(">4sIII", data, 12 + 16 * i)
        if tag in seen_tags:
            raise ValueError(f"Duplicate SFNT table tag: {tag!r}")
        seen_tags.add(tag)
        if off < dir_end or off + length > len(data):
            raise ValueError(f"Out-of-bounds SFNT table {tag!r}: offset={off} length={length}")
        records.append((tag, csum, off, length))
        if length > 0:
            spans.append((off, off + length))

    spans.sort()
    for i in range(1, len(spans)):
        if spans[i][0] < spans[i - 1][1]:
            raise ValueError("Overlapping SFNT table data ranges")

    tag_map = {tag: (off, length) for tag, _, off, length in records}
    if b"cmap" not in tag_map or b"head" not in tag_map:
        raise ValueError("SFNT font missing required cmap or head table")
    if tag_map[b"head"][1] < 12:
        raise ValueError("SFNT head table shorter than 12 bytes")

    return data[:12], records


def _slice_cmap_subtable(cmap_bytes: bytes, sub_off: int) -> tuple[int, bytes]:
    if sub_off < 4 or sub_off + 2 > len(cmap_bytes):
        raise ValueError(f"Invalid cmap subtable offset: {sub_off}")
    fmt = struct.unpack_from(">H", cmap_bytes, sub_off)[0]
    if fmt in (0, 2, 4, 6):
        if sub_off + 6 > len(cmap_bytes):
            raise ValueError(f"Truncated cmap format {fmt} header")
        sub_len = struct.unpack_from(">H", cmap_bytes, sub_off + 2)[0]
        min_len = 6
    elif fmt in (8, 10, 12, 13):
        if sub_off + 12 > len(cmap_bytes):
            raise ValueError(f"Truncated cmap format {fmt} header")
        sub_len = struct.unpack_from(">I", cmap_bytes, sub_off + 4)[0]
        min_len = 12
    elif fmt == 14:
        if sub_off + 10 > len(cmap_bytes):
            raise ValueError("Truncated cmap format 14 header")
        sub_len = struct.unpack_from(">I", cmap_bytes, sub_off + 2)[0]
        min_len = 10
    else:
        raise ValueError(f"Unsupported cmap subtable format: {fmt}")

    if sub_len < min_len or sub_off + sub_len > len(cmap_bytes):
        raise ValueError(f"Out-of-bounds cmap format {fmt} length: {sub_len}")
    return fmt, cmap_bytes[sub_off : sub_off + sub_len]


def parse_cmap_format4(sub_bytes: bytes) -> tuple[int, dict[int, int]]:
    if len(sub_bytes) < 16:
        raise ValueError("Truncated cmap format 4 subtable")
    fmt, length, language, seg_count_x2, _, _, _ = struct.unpack_from(">HHHHHHH", sub_bytes, 0)
    if fmt != 4 or length != len(sub_bytes):
        raise ValueError("Mismatched cmap format 4 header")
    if seg_count_x2 < 2 or (seg_count_x2 & 1):
        raise ValueError(f"Invalid cmap format 4 segCountX2: {seg_count_x2}")
    seg_count = seg_count_x2 // 2
    glyph_array_off = 16 + 8 * seg_count
    if glyph_array_off > len(sub_bytes) or ((len(sub_bytes) - glyph_array_off) & 1):
        raise ValueError("Truncated or unaligned cmap format 4 arrays")

    arr_fmt = f">{seg_count}H"
    end_codes = struct.unpack_from(arr_fmt, sub_bytes, 14)
    reserved_pad = struct.unpack_from(">H", sub_bytes, 14 + 2 * seg_count)[0]
    if reserved_pad != 0:
        raise ValueError(f"Non-zero cmap format 4 reservedPad: {reserved_pad}")
    start_codes = struct.unpack_from(arr_fmt, sub_bytes, 16 + 2 * seg_count)
    id_deltas = struct.unpack_from(arr_fmt, sub_bytes, 16 + 4 * seg_count)
    id_range_offsets = struct.unpack_from(arr_fmt, sub_bytes, 16 + 6 * seg_count)

    if end_codes[-1] != 0xFFFF or start_codes[-1] > 0xFFFF:
        raise ValueError("Missing 0xFFFF sentinel in cmap format 4")

    mapping: dict[int, int] = {}
    prev_end = -1
    for i in range(seg_count):
        start = start_codes[i]
        end = end_codes[i]
        if start > end or start <= prev_end:
            raise ValueError(f"Non-monotonic cmap format 4 segment {i}: {start}..{end}")
        prev_end = end
        delta = id_deltas[i]
        iro = id_range_offsets[i]
        iro_pos = 16 + 6 * seg_count + 2 * i
        limit = min(end, 0xFFFE)
        if iro == 0:
            for cp in range(start, limit + 1):
                gid = (cp + delta) & 0xFFFF
                if gid != 0:
                    mapping[cp] = gid
        else:
            if iro & 1:
                raise ValueError(f"Odd idRangeOffset in cmap format 4 segment {i}: {iro}")
            for cp in range(start, limit + 1):
                g_pos = iro_pos + iro + 2 * (cp - start)
                if g_pos < glyph_array_off or g_pos + 2 > len(sub_bytes):
                    raise ValueError(f"Out-of-bounds glyphIdArray lookup in cmap format 4 segment {i}")
                raw_gid = struct.unpack_from(">H", sub_bytes, g_pos)[0]
                if raw_gid != 0:
                    gid = (raw_gid + delta) & 0xFFFF
                    if gid != 0:
                        mapping[cp] = gid
    return language, mapping


def _partition_contiguous_run(run_start: int, gids: list[int]) -> list[tuple[int, int, int, list[int] | None]]:
    n = len(gids)
    step_runs: list[tuple[int, int]] = []
    a = 0
    for k in range(1, n):
        if gids[k] != ((gids[k - 1] + 1) & 0xFFFF):
            step_runs.append((a, k - 1))
            a = k
    step_runs.append((a, n - 1))

    if len(step_runs) == 1:
        return [(run_start, run_start + n - 1, (gids[0] - run_start) & 0xFFFF, None)]

    segments: list[tuple[int, int, int, list[int] | None]] = []
    pending_start: int | None = None
    pending_end = -1

    def flush_pending() -> None:
        nonlocal pending_start
        if pending_start is None:
            return
        s_cp = run_start + pending_start
        e_cp = run_start + pending_end
        if pending_start == pending_end:
            segments.append((s_cp, e_cp, (gids[pending_start] - s_cp) & 0xFFFF, None))
        else:
            segments.append((s_cp, e_cp, 0, gids[pending_start : pending_end + 1]))
        pending_start = None

    for u, v in step_runs:
        run_len = v - u + 1
        at_edge = u == 0 or v == n - 1
        use_delta = (at_edge and run_len >= 4) or (not at_edge and run_len >= 8)
        if use_delta:
            flush_pending()
            s_cp = run_start + u
            e_cp = run_start + v
            segments.append((s_cp, e_cp, (gids[u] - s_cp) & 0xFFFF, None))
        else:
            if pending_start is None:
                pending_start = u
            pending_end = v
    flush_pending()
    return segments


def build_cmap_format4(mapping: dict[int, int], language: int = 0) -> bytes:
    items = sorted((cp, gid) for cp, gid in mapping.items() if 0 <= cp <= 0xFFFE and 0 < gid <= 0xFFFF)
    segments: list[tuple[int, int, int, list[int] | None]] = []

    if items:
        run_start = prev_cp = items[0][0]
        run_gids = [items[0][1]]
        for cp, gid in items[1:]:
            if cp == prev_cp + 1:
                run_gids.append(gid)
                prev_cp = cp
            else:
                segments.extend(_partition_contiguous_run(run_start, run_gids))
                run_start = prev_cp = cp
                run_gids = [gid]
        segments.extend(_partition_contiguous_run(run_start, run_gids))

    # OpenType mandatory closing sentinel segment: 0xFFFF..0xFFFF -> glyph 0.
    segments.append((0xFFFF, 0xFFFF, 1, None))

    seg_count = len(segments)
    seg_count_x2 = seg_count * 2
    entry_selector = seg_count.bit_length() - 1
    search_range = 2 * (1 << entry_selector)
    range_shift = seg_count_x2 - search_range

    end_codes: list[int] = []
    start_codes: list[int] = []
    id_deltas: list[int] = []
    id_range_offsets: list[int] = []
    glyph_ids: list[int] = []

    for idx, (s_cp, e_cp, delta, g_slice) in enumerate(segments):
        start_codes.append(s_cp)
        end_codes.append(e_cp)
        id_deltas.append(delta & 0xFFFF)
        if g_slice is None:
            id_range_offsets.append(0)
        else:
            iro = 2 * (seg_count - idx + len(glyph_ids))
            if iro > 0xFFFF:
                raise ValueError("cmap format 4 idRangeOffset overflow")
            id_range_offsets.append(iro)
            glyph_ids.extend(g_slice)

    total_len = 16 + 8 * seg_count + 2 * len(glyph_ids)
    if total_len > 0xFFFF:
        raise ValueError(f"cmap format 4 subtable length overflow: {total_len}")

    header = struct.pack(
        ">HHHHHHH",
        4,
        total_len,
        language & 0xFFFF,
        seg_count_x2,
        search_range,
        entry_selector,
        range_shift,
    )
    arr_fmt = f">{seg_count}H"
    return (
        header
        + struct.pack(arr_fmt, *end_codes)
        + b"\x00\x00"
        + struct.pack(arr_fmt, *start_codes)
        + struct.pack(arr_fmt, *id_deltas)
        + struct.pack(arr_fmt, *id_range_offsets)
        + (struct.pack(f">{len(glyph_ids)}H", *glyph_ids) if glyph_ids else b"")
    )


def parse_cmap_format6(sub_bytes: bytes) -> tuple[int, dict[int, int]]:
    if len(sub_bytes) < 10:
        raise ValueError("Truncated cmap format 6 subtable")
    fmt, length, language, first_code, entry_count = struct.unpack_from(">HHHHH", sub_bytes, 0)
    if fmt != 6 or length != len(sub_bytes) or 10 + 2 * entry_count != length:
        raise ValueError("Mismatched cmap format 6 header")
    if first_code + entry_count > 0x10000:
        raise ValueError("Out-of-BMP cmap format 6 range")
    gids = struct.unpack_from(f">{entry_count}H", sub_bytes, 10) if entry_count else ()
    mapping = {
        first_code + idx: gid
        for idx, gid in enumerate(gids)
        if gid != 0 and (first_code + idx) <= 0xFFFE
    }
    return language, mapping


def parse_cmap_format12_groups(sub_bytes: bytes) -> tuple[int, list[tuple[int, int, int]]]:
    if len(sub_bytes) < 16:
        raise ValueError("Truncated cmap format 12 subtable")
    fmt, reserved, length, language, num_groups = struct.unpack_from(">HHIII", sub_bytes, 0)
    if fmt != 12 or reserved != 0 or length != len(sub_bytes) or 16 + 12 * num_groups != length:
        raise ValueError("Mismatched cmap format 12 header")
    groups: list[tuple[int, int, int]] = []
    prev_end = -1
    for i in range(num_groups):
        start, end, start_gid = struct.unpack_from(">III", sub_bytes, 16 + 12 * i)
        if start > end or end > 0x10FFFF or start <= prev_end:
            raise ValueError(f"Invalid cmap format 12 group {i}: {start}..{end}")
        prev_end = end
        groups.append((start, end, start_gid))
    return language, groups


def parse_cmap_format12(sub_bytes: bytes) -> tuple[int, dict[int, int]]:
    language, groups = parse_cmap_format12_groups(sub_bytes)
    mapping: dict[int, int] = {}
    for start, end, start_gid in groups:
        for cp in range(start, end + 1):
            gid = start_gid + (cp - start)
            if gid != 0:
                mapping[cp] = gid
    return language, mapping


def build_cmap_format12_from_groups(groups: list[tuple[int, int, int]], language: int = 0) -> bytes:
    merged: list[tuple[int, int, int]] = []
    for start, end, start_gid in groups:
        if merged:
            p_start, p_end, p_gid = merged[-1]
            if p_end + 1 == start and p_gid + (p_end - p_start + 1) == start_gid:
                merged[-1] = (p_start, end, p_gid)
                continue
        merged.append((start, end, start_gid))

    total_len = 16 + 12 * len(merged)
    parts = [struct.pack(">HHIII", 12, 0, total_len, language & 0xFFFFFFFF, len(merged))]
    for start, end, start_gid in merged:
        parts.append(struct.pack(">III", start, end, start_gid))
    return b"".join(parts)


def _strip_format12_subtable(
    sub_bytes: bytes,
    remove_ranges: list[tuple[int, int]],
    remove_ends: list[int],
) -> tuple[bytes, int]:
    language, groups = parse_cmap_format12_groups(sub_bytes)
    if not remove_ranges or not groups:
        return sub_bytes, 0

    kept: list[tuple[int, int, int]] = []
    removed_count = 0
    num_rem = len(remove_ranges)

    for start, end, start_gid in groups:
        idx = bisect_left(remove_ends, start)
        cur = start
        while idx < num_rem:
            r_start, r_end = remove_ranges[idx]
            if r_start > end:
                break
            if r_start > cur:
                kept.append((cur, r_start - 1, start_gid + (cur - start)))
            ov_start = max(cur, r_start)
            ov_end = min(end, r_end)
            if ov_start <= ov_end:
                removed_count += ov_end - ov_start + 1
            cur = ov_end + 1
            if cur > end:
                break
            idx += 1
        if cur <= end:
            kept.append((cur, end, start_gid + (cur - start)))

    if removed_count == 0:
        return sub_bytes, 0
    return build_cmap_format12_from_groups(kept, language), removed_count


def _unpack_u24(buf: bytes, offset: int) -> int:
    return (buf[offset] << 16) | (buf[offset + 1] << 8) | buf[offset + 2]


def _pack_u24(val: int) -> bytes:
    return bytes(((val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF))


def _strip_format14_subtable(sub_bytes: bytes, remove_cps: set[int] | frozenset[int]) -> tuple[bytes, int]:
    if len(sub_bytes) < 10:
        raise ValueError("Truncated cmap format 14 subtable")
    fmt, length, num_recs = struct.unpack_from(">HII", sub_bytes, 0)
    if fmt != 14 or length != len(sub_bytes) or 10 + 11 * num_recs > length:
        raise ValueError("Mismatched cmap format 14 header")

    removed = 0
    vs_entries: list[tuple[int, bytes, bytes]] = []
    for i in range(num_recs):
        rec_off = 10 + 11 * i
        vs_cp = _unpack_u24(sub_bytes, rec_off)
        def_off, nondef_off = struct.unpack_from(">II", sub_bytes, rec_off + 3)

        def_blob = b""
        if def_off != 0:
            if def_off + 4 > length:
                raise ValueError("Truncated format 14 DefaultUVS table")
            num_ranges = struct.unpack_from(">I", sub_bytes, def_off)[0]
            if def_off + 4 + 4 * num_ranges > length:
                raise ValueError("Out-of-bounds format 14 DefaultUVS ranges")
            kept_cps: list[int] = []
            for j in range(num_ranges):
                r_off = def_off + 4 + 4 * j
                start_val = _unpack_u24(sub_bytes, r_off)
                add_cnt = sub_bytes[r_off + 3]
                for cp in range(start_val, start_val + add_cnt + 1):
                    if cp in remove_cps:
                        removed += 1
                    else:
                        kept_cps.append(cp)
            if kept_cps:
                uvs_ranges: list[bytes] = []
                r_start = r_prev = kept_cps[0]
                for cp in kept_cps[1:]:
                    if cp == r_prev + 1 and (r_prev - r_start) < 255:
                        r_prev = cp
                    else:
                        uvs_ranges.append(_pack_u24(r_start) + bytes((r_prev - r_start,)))
                        r_start = r_prev = cp
                uvs_ranges.append(_pack_u24(r_start) + bytes((r_prev - r_start,)))
                def_blob = struct.pack(">I", len(uvs_ranges)) + b"".join(uvs_ranges)

        nondef_blob = b""
        if nondef_off != 0:
            if nondef_off + 4 > length:
                raise ValueError("Truncated format 14 NonDefaultUVS table")
            num_maps = struct.unpack_from(">I", sub_bytes, nondef_off)[0]
            if nondef_off + 4 + 5 * num_maps > length:
                raise ValueError("Out-of-bounds format 14 NonDefaultUVS mappings")
            kept_maps: list[bytes] = []
            for j in range(num_maps):
                m_off = nondef_off + 4 + 5 * j
                u_val = _unpack_u24(sub_bytes, m_off)
                if u_val in remove_cps:
                    removed += 1
                else:
                    kept_maps.append(sub_bytes[m_off : m_off + 5])
            if kept_maps:
                nondef_blob = struct.pack(">I", len(kept_maps)) + b"".join(kept_maps)

        if def_blob or nondef_blob:
            vs_entries.append((vs_cp, def_blob, nondef_blob))

    if removed == 0:
        return sub_bytes, 0

    cur_off = 10 + 11 * len(vs_entries)
    rec_chunks: list[bytes] = []
    table_chunks: list[bytes] = []
    for vs_cp, def_blob, nondef_blob in vs_entries:
        d_off = 0
        if def_blob:
            d_off = cur_off
            table_chunks.append(def_blob)
            cur_off += len(def_blob)
        nd_off = 0
        if nondef_blob:
            nd_off = cur_off
            table_chunks.append(nondef_blob)
            cur_off += len(nondef_blob)
        rec_chunks.append(_pack_u24(vs_cp) + struct.pack(">II", d_off, nd_off))

    header = struct.pack(">HII", 14, cur_off, len(vs_entries))
    return header + b"".join(rec_chunks) + b"".join(table_chunks), removed


def read_ttf_unicode_codepoints(ttf_bytes: bytes) -> set[int]:
    _, records = parse_sfnt_tables(ttf_bytes)
    cmap_entry = next((off, length) for tag, _, off, length in records if tag == b"cmap")
    cmap_bytes = ttf_bytes[cmap_entry[0] : cmap_entry[0] + cmap_entry[1]]
    if len(cmap_bytes) < 4:
        raise ValueError("Truncated cmap table")
    version, num_records = struct.unpack_from(">HH", cmap_bytes, 0)
    if version != 0 or num_records == 0 or 4 + 8 * num_records > len(cmap_bytes):
        raise ValueError("Invalid cmap table header")

    cps: set[int] = set()
    seen_offsets: set[int] = set()
    for i in range(num_records):
        pid, eid, sub_off = struct.unpack_from(">HHI", cmap_bytes, 4 + 8 * i)
        if not is_unicode_cmap_record(pid, eid) or sub_off in seen_offsets:
            continue
        seen_offsets.add(sub_off)
        fmt, sub_bytes = _slice_cmap_subtable(cmap_bytes, sub_off)
        if fmt == 12:
            _, groups = parse_cmap_format12_groups(sub_bytes)
            for start, end, start_gid in groups:
                if start_gid != 0 or end > start:
                    for cp in range(start, end + 1):
                        if start_gid + (cp - start) != 0:
                            cps.add(cp)
        elif fmt == 4:
            _, mapping = parse_cmap_format4(sub_bytes)
            cps.update(mapping.keys())
        elif fmt == 6:
            _, mapping = parse_cmap_format6(sub_bytes)
            cps.update(mapping.keys())
    return cps


def strip_ttf_cmap_codepoints(
    ttf_bytes: bytes,
    remove_cps: set[int] | frozenset[int] = EMOJI_PRESENTATION_CPS,
) -> tuple[bytes, int]:
    """Return (new_ttf_bytes, removed_subtable_entries_count).

    If no Unicode cmap subtable contains any code point in remove_cps, returns
    (ttf_bytes, 0) without altering a single byte.
    """
    if not remove_cps:
        return ttf_bytes, 0

    sfnt_header, records = parse_sfnt_tables(ttf_bytes)
    cmap_off, cmap_len = next((off, length) for tag, _, off, length in records if tag == b"cmap")
    cmap_bytes = ttf_bytes[cmap_off : cmap_off + cmap_len]

    if len(cmap_bytes) < 4:
        raise ValueError("Truncated cmap header")
    cmap_ver, num_cmap_recs = struct.unpack_from(">HH", cmap_bytes, 0)
    if cmap_ver != 0 or num_cmap_recs == 0 or 4 + 8 * num_cmap_recs > len(cmap_bytes):
        raise ValueError("Invalid cmap header")

    remove_ranges = _cps_to_sorted_ranges(remove_cps)
    remove_ends = [end for _, end in remove_ranges]

    cmap_records: list[tuple[int, int, tuple[int, bool]]] = []
    unique_keys: list[tuple[int, bool]] = []
    seen_keys: set[tuple[int, bool]] = set()
    for i in range(num_cmap_recs):
        pid, eid, sub_off = struct.unpack_from(">HHI", cmap_bytes, 4 + 8 * i)
        key = (sub_off, is_unicode_cmap_record(pid, eid))
        cmap_records.append((pid, eid, key))
        if key not in seen_keys:
            seen_keys.add(key)
            unique_keys.append(key)

    unique_keys.sort(key=lambda item: (item[0], 0 if item[1] else 1))

    rebuilt_subtables: dict[tuple[int, bool], bytes] = {}
    total_removed = 0
    for sub_off, is_uni in unique_keys:
        fmt, sub_bytes = _slice_cmap_subtable(cmap_bytes, sub_off)
        if not is_uni:
            rebuilt_subtables[(sub_off, is_uni)] = sub_bytes
            continue
        if fmt == 4:
            language, mapping = parse_cmap_format4(sub_bytes)
            hits = [cp for cp in mapping if cp in remove_cps]
            if not hits:
                rebuilt_subtables[(sub_off, is_uni)] = sub_bytes
            else:
                for cp in hits:
                    del mapping[cp]
                rebuilt_subtables[(sub_off, is_uni)] = build_cmap_format4(mapping, language)
                total_removed += len(hits)
        elif fmt == 12:
            new_sub, count = _strip_format12_subtable(sub_bytes, remove_ranges, remove_ends)
            rebuilt_subtables[(sub_off, is_uni)] = new_sub
            total_removed += count
        elif fmt == 6:
            language, mapping = parse_cmap_format6(sub_bytes)
            hits = [cp for cp in mapping if cp in remove_cps]
            if not hits:
                rebuilt_subtables[(sub_off, is_uni)] = sub_bytes
            else:
                for cp in hits:
                    del mapping[cp]
                rebuilt_subtables[(sub_off, is_uni)] = build_cmap_format4(mapping, language)
                total_removed += len(hits)
        elif fmt == 14:
            new_sub, count = _strip_format14_subtable(sub_bytes, remove_cps)
            rebuilt_subtables[(sub_off, is_uni)] = new_sub
            total_removed += count
        elif fmt == 0:
            # Format 0 covers bytes 0..255 only; verify no requested code point hits it.
            if any(cp < 256 for cp in remove_cps):
                raise ValueError("Cannot strip code points < 256 from cmap format 0")
            rebuilt_subtables[(sub_off, is_uni)] = sub_bytes
        else:
            raise ValueError(f"Unsupported Unicode cmap subtable format: {fmt}")

    if total_removed == 0:
        return ttf_bytes, 0

    cur_cmap_off = 4 + 8 * num_cmap_recs
    new_sub_offsets: dict[tuple[int, bool], int] = {}
    subtable_blobs: list[bytes] = []
    for key in unique_keys:
        blob = rebuilt_subtables[key]
        new_sub_offsets[key] = cur_cmap_off
        subtable_blobs.append(blob)
        cur_cmap_off += len(blob)

    cmap_header = [struct.pack(">HH", 0, num_cmap_recs)]
    for pid, eid, key in cmap_records:
        cmap_header.append(struct.pack(">HHI", pid, eid, new_sub_offsets[key]))
    new_cmap_bytes = b"".join(cmap_header) + b"".join(subtable_blobs)

    # Preserve original physical table ordering by offset while keeping the
    # Table Directory sorted in its original tag order.
    physical_order = sorted(range(len(records)), key=lambda idx: (records[idx][2], idx))
    dir_size = 12 + 16 * len(records)
    cur_file_off = dir_size

    new_table_meta: dict[bytes, tuple[int, int, int]] = {}
    body_chunks: list[bytes] = []
    new_head_offset = -1

    for idx in physical_order:
        tag, _, orig_off, orig_len = records[idx]
        if tag == b"cmap":
            raw = new_cmap_bytes
        elif tag == b"head":
            head_buf = bytearray(ttf_bytes[orig_off : orig_off + orig_len])
            head_buf[8:12] = b"\x00\x00\x00\x00"
            raw = bytes(head_buf)
            new_head_offset = cur_file_off
        else:
            raw = ttf_bytes[orig_off : orig_off + orig_len]

        csum = sfnt_checksum(raw)
        pad_len = (4 - (len(raw) & 3)) & 3
        padded = raw + (b"\x00" * pad_len)
        new_table_meta[tag] = (csum, cur_file_off, len(raw))
        body_chunks.append(padded)
        cur_file_off += len(padded)

    dir_chunks = [sfnt_header]
    for tag, _, _, _ in records:
        csum, off, length = new_table_meta[tag]
        dir_chunks.append(struct.pack(">4sIII", tag, csum, off, length))

    out = bytearray(b"".join(dir_chunks) + b"".join(body_chunks))
    adjustment = (SFNT_CHECKSUM_MAGIC - sfnt_checksum(out)) & 0xFFFFFFFF
    struct.pack_into(">I", out, new_head_offset + 8, adjustment)
    return bytes(out), total_removed


def _extract_unicode_cmap_mappings(ttf_bytes: bytes) -> dict[tuple[int, int], dict[int, int]]:
    _, records = parse_sfnt_tables(ttf_bytes)
    cmap_off, cmap_len = next((off, length) for tag, _, off, length in records if tag == b"cmap")
    cmap_bytes = ttf_bytes[cmap_off : cmap_off + cmap_len]
    _, num_recs = struct.unpack_from(">HH", cmap_bytes, 0)
    result: dict[tuple[int, int], dict[int, int]] = {}
    for i in range(num_recs):
        pid, eid, sub_off = struct.unpack_from(">HHI", cmap_bytes, 4 + 8 * i)
        if not is_unicode_cmap_record(pid, eid):
            continue
        fmt, sub_bytes = _slice_cmap_subtable(cmap_bytes, sub_off)
        if fmt == 4:
            _, mapping = parse_cmap_format4(sub_bytes)
        elif fmt == 12:
            _, mapping = parse_cmap_format12(sub_bytes)
        elif fmt == 6:
            _, mapping = parse_cmap_format6(sub_bytes)
        else:
            continue
        result[(pid, eid)] = mapping
    return result


def verify_stripped_ttf(
    orig_bytes: bytes,
    new_bytes: bytes,
    remove_cps: set[int] | frozenset[int],
) -> None:
    """Raise ValueError if new_bytes violates SFNT invariants or alters non-cmap data."""
    if sfnt_checksum(new_bytes) != SFNT_CHECKSUM_MAGIC:
        raise ValueError("Whole-font SFNT checksum does not match 0xB1B0AFBA")

    orig_hdr, orig_recs = parse_sfnt_tables(orig_bytes)
    new_hdr, new_recs = parse_sfnt_tables(new_bytes)
    if orig_hdr != new_hdr:
        raise ValueError("SFNT offset table header changed")
    if [r[0] for r in orig_recs] != [r[0] for r in new_recs]:
        raise ValueError("SFNT table directory tag order changed")

    orig_map = {tag: (csum, off, length) for tag, csum, off, length in orig_recs}
    for tag, csum, off, length in new_recs:
        if off & 3:
            raise ValueError(f"Table {tag!r} offset {off} is not 4-byte aligned")
        pad_len = (4 - (length & 3)) & 3
        if pad_len and new_bytes[off + length : off + length + pad_len] != b"\x00" * pad_len:
            raise ValueError(f"Non-zero alignment padding after table {tag!r}")
        raw = new_bytes[off : off + length]
        check_raw = raw[:8] + b"\x00\x00\x00\x00" + raw[12:] if tag == b"head" else raw
        if sfnt_checksum(check_raw) != csum:
            raise ValueError(f"Invalid table checksum in directory for {tag!r}")

        _, o_off, o_len = orig_map[tag]
        o_raw = orig_bytes[o_off : o_off + o_len]
        if tag == b"head":
            if len(raw) != len(o_raw) or raw[:8] != o_raw[:8] or raw[12:] != o_raw[12:]:
                raise ValueError("head table changed outside checkSumAdjustment")
        elif tag != b"cmap":
            if raw != o_raw:
                raise ValueError(f"Non-cmap table {tag!r} was modified")

    orig_cmaps = _extract_unicode_cmap_mappings(orig_bytes)
    new_cmaps = _extract_unicode_cmap_mappings(new_bytes)
    if orig_cmaps.keys() != new_cmaps.keys():
        raise ValueError("Unicode cmap encoding records changed")
    for key, orig_mapping in orig_cmaps.items():
        expected = {cp: gid for cp, gid in orig_mapping.items() if cp not in remove_cps}
        if new_cmaps[key] != expected:
            raise ValueError(f"Unicode cmap mapping mismatch for record {key}")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(262144)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _fsync_directory(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write_bytes(path: Path, payload: bytes, mode: int = 0o644) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix="." + path.name + "-", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        if not hasattr(os, "fchmod"):
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
        _fsync_directory(path.parent)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _remove_file_if_exists(path: Path) -> bool:
    try:
        path.unlink()
    except FileNotFoundError:
        return False
    _fsync_directory(path.parent)
    return True


def _matching_dejavu_sources(source_dir: Path) -> list[Path]:
    if not source_dir.is_dir() or source_dir.is_symlink():
        return []
    matched: list[Path] = []
    for entry in sorted(source_dir.iterdir(), key=lambda p: p.name):
        name = entry.name
        if (
            not entry.is_symlink()
            and entry.is_file()
            and name.endswith(".ttf")
            and name.startswith(DEJAVU_PREFIXES)
        ):
            matched.append(entry)
    return matched


def build_rejectfont_conf(rejected_source_paths: list[Path]) -> bytes:
    lines = [
        '<?xml version="1.0"?>',
        '<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">',
        "<fontconfig>",
        "  <selectfont>",
        "    <rejectfont>",
    ]
    for src in sorted(rejected_source_paths, key=lambda p: str(p)):
        lines.append(f"      <glob>{xml_escape(str(src))}</glob>")
    lines.extend(
        [
            "    </rejectfont>",
            "  </selectfont>",
            "</fontconfig>",
            "",
        ]
    )
    return "\n".join(lines).encode("utf-8")


def _cache_is_valid(
    manifest_path: Path,
    shadow_dir: Path,
    conf_path: Path,
    emoji_sha: str,
    source_shas: dict[str, str],
) -> bool:
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return False
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(manifest, dict):
        return False
    if (
        manifest.get("schema") != MANIFEST_SCHEMA
        or manifest.get("ruleset_sha256") != RULESET_DIGEST
        or manifest.get("emoji_font_sha256") != emoji_sha
        or manifest.get("sources") != source_shas
    ):
        return False

    expected_shadows = manifest.get("shadows")
    if not isinstance(expected_shadows, dict):
        return False

    if not expected_shadows:
        if conf_path.exists():
            return False
        if shadow_dir.is_dir():
            existing_ttfs = [p.name for p in shadow_dir.iterdir() if p.name.endswith(".ttf")]
            if existing_ttfs:
                return False
        return True

    if not shadow_dir.is_dir() or shadow_dir.is_symlink():
        return False
    actual_ttfs = sorted(p.name for p in shadow_dir.iterdir() if p.is_file() and p.name.endswith(".ttf"))
    if actual_ttfs != sorted(expected_shadows.keys()):
        return False
    for name, want_sha in expected_shadows.items():
        fpath = shadow_dir / name
        if fpath.is_symlink() or not isinstance(want_sha, str) or _sha256_file(fpath) != want_sha:
            return False

    want_conf_sha = manifest.get("conf_sha256")
    if (
        not isinstance(want_conf_sha, str)
        or not conf_path.is_file()
        or conf_path.is_symlink()
        or _sha256_file(conf_path) != want_conf_sha
    ):
        return False
    return True


def _refresh_fontconfig_cache(paths: list[Path], run_fc_cache: bool) -> None:
    if not run_fc_cache:
        return
    fc_cache = shutil.which("fc-cache")
    if not fc_cache:
        return
    existing = [str(p) for p in paths if p.is_dir()]
    cmd = [fc_cache, "-f", *existing] if existing else [fc_cache, "-f"]
    subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def sync_dejavu_fonts(
    source_dir: Path = DEFAULT_SOURCE_DIR,
    shadow_dir: Path = DEFAULT_SHADOW_DIR,
    emoji_font: Path = DEFAULT_EMOJI_FONT,
    conf_path: Path = DEFAULT_CONF_PATH,
    manifest_path: Path = DEFAULT_MANIFEST_PATH,
    *,
    run_fc_cache: bool = True,
) -> dict[str, object]:
    """Idempotently synchronize stripped shadow DejaVu fonts and Fontconfig rules."""
    sources = _matching_dejavu_sources(source_dir)
    emoji_present = emoji_font.is_file() and not emoji_font.is_symlink()

    source_shas = {src.name: _sha256_file(src) for src in sources} if emoji_present else {}
    emoji_sha = _sha256_file(emoji_font) if emoji_present else ""

    if _cache_is_valid(manifest_path, shadow_dir, conf_path, emoji_sha, source_shas):
        return {"cached": True, "updated": 0, "skipped": 0}

    remove_cps: frozenset[int] = frozenset()
    if sources and emoji_present:
        try:
            noto_cps = read_ttf_unicode_codepoints(emoji_font.read_bytes())
            remove_cps = frozenset(EMOJI_PRESENTATION_CPS & noto_cps)
        except Exception as exc:
            print(f"dejavu-fonts: unable to read {emoji_font}: {exc}", file=sys.stderr)
            remove_cps = frozenset()

    shadow_shas: dict[str, str] = {}
    rejected_sources: list[Path] = []
    changed_fs = False
    skipped = 0

    # Step 1: Write all valid stripped shadow TTFs before rejecting any source font.
    if remove_cps:
        for src in sources:
            try:
                orig_bytes = src.read_bytes()
                stripped_bytes, removed_count = strip_ttf_cmap_codepoints(orig_bytes, remove_cps)
                if removed_count == 0:
                    skipped += 1
                    continue
                verify_stripped_ttf(orig_bytes, stripped_bytes, remove_cps)
                new_sha = hashlib.sha256(stripped_bytes).hexdigest()
                dst = shadow_dir / src.name
                if not dst.is_file() or dst.is_symlink() or _sha256_file(dst) != new_sha:
                    _atomic_write_bytes(dst, stripped_bytes, mode=0o644)
                    changed_fs = True
                shadow_shas[src.name] = new_sha
                rejected_sources.append(src)
            except Exception as exc:
                skipped += 1
                print(f"dejavu-fonts: keeping original {src.name} ({exc})", file=sys.stderr)

    # Step 2: Publish or remove the per-file <rejectfont> Fontconfig rule.
    conf_sha = ""
    if rejected_sources:
        conf_bytes = build_rejectfont_conf(rejected_sources)
        conf_sha = hashlib.sha256(conf_bytes).hexdigest()
        if not conf_path.is_file() or conf_path.is_symlink() or _sha256_file(conf_path) != conf_sha:
            _atomic_write_bytes(conf_path, conf_bytes, mode=0o644)
            changed_fs = True
    else:
        if _remove_file_if_exists(conf_path):
            changed_fs = True

    # Step 3: Remove stale shadow TTFs now that conf_path no longer rejects their originals.
    if shadow_dir.is_dir() and not shadow_dir.is_symlink():
        for entry in list(shadow_dir.iterdir()):
            if entry.name.endswith(".ttf") and entry.name not in shadow_shas:
                if _remove_file_if_exists(entry):
                    changed_fs = True

    # Step 4: Refresh Fontconfig directory caches only when files changed.
    if changed_fs:
        _refresh_fontconfig_cache([shadow_dir, source_dir], run_fc_cache=run_fc_cache)

    # Step 5: Commit manifest last so interrupted runs always replay cleanly.
    manifest_payload = (
        json.dumps(
            {
                "schema": MANIFEST_SCHEMA,
                "ruleset_sha256": RULESET_DIGEST,
                "emoji_font_sha256": emoji_sha,
                "sources": source_shas,
                "shadows": shadow_shas,
                "conf_sha256": conf_sha,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    _atomic_write_bytes(manifest_path, manifest_payload, mode=0o644)

    return {
        "cached": False,
        "updated": len(shadow_shas),
        "skipped": skipped,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Synchronize shadow DejaVu fonts with Emoji_Presentation cmap entries stripped."
    )
    parser.add_argument("--source-dir", type=Path, default=DEFAULT_SOURCE_DIR)
    parser.add_argument("--shadow-dir", type=Path, default=DEFAULT_SHADOW_DIR)
    parser.add_argument("--emoji-font", type=Path, default=DEFAULT_EMOJI_FONT)
    parser.add_argument("--conf-path", type=Path, default=DEFAULT_CONF_PATH)
    parser.add_argument("--manifest-path", type=Path, default=DEFAULT_MANIFEST_PATH)
    parser.add_argument("--no-fc-cache", action="store_true")
    args = parser.parse_args(argv)

    sync_dejavu_fonts(
        source_dir=args.source_dir,
        shadow_dir=args.shadow_dir,
        emoji_font=args.emoji_font,
        conf_path=args.conf_path,
        manifest_path=args.manifest_path,
        run_fc_cache=not args.no_fc_cache,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
