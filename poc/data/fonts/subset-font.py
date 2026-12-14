#!/usr/bin/env python3
"""Build the embedded PDF subset of Noto Sans JP (AK310, OFL 1.1).

Reproducible steps (also recorded in SOURCE.json):
  1. Download the variable font and OFL text from google/fonts upstream.
  2. Pin weight 400 with fontTools.varLib.instancer (Regular).
  3. Subset to the coverage set computed below with fontTools.subset.
  4. Emit cidmap.json (Unicode -> subset GID + advance, descriptor metrics)
     consumed by poc/src/web-report.mts at PDF-build time.

Coverage = union of:
  - every non-ASCII character appearing in poc/src/**/*.mjs and *.mts
    (report templates and model data tables; comments included as a
    harmless superset),
  - fixed ranges: Latin-1 supplement, Latin Extended-A, general
    punctuation, currency, letterlike symbols, CJK punctuation,
    hiragana, katakana (+ extension), halfwidth kana, fullwidth forms,
  - every cmap codepoint encodable with Python's iso2022_jp codec
    (JIS X 0201/0208/0212), intersected with the font cmap.

Usage:
  poc/.venv/bin/python poc/data/fonts/subset-font.py \
      --full /path/to/NotoSansJP-var.ttf --out-dir poc/data/fonts
"""
import argparse
import json
import os
import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

FIXED_RANGES = [
    (0x00A0, 0x00FF),  # Latin-1 supplement
    (0x0100, 0x017F),  # Latin Extended-A
    (0x2000, 0x206F),  # General punctuation
    (0x2070, 0x209C),  # Superscripts/subscripts (common subset)
    (0x20A0, 0x20BF),  # Currency symbols
    (0x2100, 0x214F),  # Letterlike symbols
    (0x2190, 0x2199),  # Arrows (common subset)
    (0x2200, 0x22FF),  # Mathematical operators (common subset)
    (0x3000, 0x303F),  # CJK symbols and punctuation
    (0x3040, 0x309F),  # Hiragana
    (0x30A0, 0x30FF),  # Katakana
    (0x31F0, 0x31FF),  # Katakana phonetic extensions
    (0xFF00, 0xFF60),  # Fullwidth forms
    (0xFF61, 0xFF9F),  # Halfwidth kana
    (0xFFE0, 0xFFE6),  # Fullwidth symbol variants
]


def src_characters(src_root):
    chars = set()
    for dirpath, _dirs, files in os.walk(src_root):
        for name in files:
            if name.endswith((".mjs", ".mts")):
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8", errors="ignore") as handle:
                    for ch in handle.read():
                        if ord(ch) >= 0x80:
                            chars.add(ord(ch))
    return chars


def jis_codepoints(cmap):
    out = set()
    for cp in cmap:
        try:
            chr(cp).encode("iso2022_jp")
        except (UnicodeEncodeError, ValueError):
            continue
        out.add(cp)
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--full", required=True, help="Upstream variable font TTF")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--src-root", default=None,
                        help="poc/src tree to scan (default: ../../src relative to script)")
    args = parser.parse_args()

    script_dir = os.path.dirname(os.path.abspath(__file__))
    src_root = args.src_root or os.path.normpath(os.path.join(script_dir, "..", "..", "src"))

    font = TTFont(args.full)
    instancer.instantiateVariableFont(font, {"wght": 400}, inplace=True)
    for tag in ("fvar", "gvar", "avar"):
        if tag in font:
            del font[tag]
    # The variable font's default-instance names survive instancing; pin
    # the Regular names so the embedded program identifies correctly.
    fixed_names = {
        1: "Noto Sans JP",
        2: "Regular",
        4: "Noto Sans JP Regular",
        6: "NotoSansJP-Regular",
        16: "Noto Sans JP",
        17: "Regular",
    }
    for record in font["name"].names:
        if record.nameID in fixed_names:
            font["name"].setName(
                fixed_names[record.nameID], record.nameID,
                record.platformID, record.platEncID, record.langID,
            )
    font["name"].names = [r for r in font["name"].names if r.nameID != 25]
    font["OS/2"].usWeightClass = 400

    cmap = font.getBestCmap()
    coverage = set()
    coverage |= {cp for cp in src_characters(src_root) if cp in cmap}
    n_src = len(coverage)
    for lo, hi in FIXED_RANGES:
        coverage |= {cp for cp in range(lo, hi + 1) if cp in cmap}
    n_fixed = len(coverage)
    coverage |= {cp for cp in jis_codepoints(cmap) if cp in cmap}
    coverage.discard(0xFFFF)
    print(f"coverage: total={len(coverage)} after_src={n_src} after_ranges={n_fixed} full_bytes={os.path.getsize(args.full)}")

    options = subset.Options(
        flavor=None,
        hinting=True,
        name_IDs="*",
        notdef_outline=True,
        retain_gids=False,
    )
    # PDF viewers do not shape text with OpenType layout; dropping these
    # tables also drops their glyph closure (measured -327 glyphs).
    options.layout_features = []
    options.drop_tables = ["GSUB", "GPOS", "GDEF", "BASE", "JSTF", "math", "STAT"]
    sub = subset.Subsetter(options=options)
    sub.populate(unicodes=sorted(coverage))
    sub.subset(font)

    subset_path = os.path.join(args.out_dir, "NotoSansJP-Regular-subset.ttf")
    font.save(subset_path)

    check = TTFont(subset_path)
    order = check.getGlyphOrder()
    sub_cmap = check.getBestCmap()
    upem = check["head"].unitsPerEm
    hmtx = check["hmtx"]
    glyphs = {}
    width_hist = {}
    for cp, glyph_name in sorted(sub_cmap.items()):
        gid = order.index(glyph_name)
        advance = hmtx[glyph_name][0] * 1000 // upem
        glyphs[str(cp)] = {"gid": gid, "width": advance}
        width_hist[advance] = width_hist.get(advance, 0) + 1

    os2 = check["OS/2"]
    metrics = {
        "fontBBox": [
            check["head"].xMin, check["head"].yMin,
            check["head"].xMax, check["head"].yMax,
        ],
        "ascent": check["hhea"].ascent * 1000 // upem,
        "descent": check["hhea"].descent * 1000 // upem,
        "capHeight": getattr(os2, "sCapHeight", 700) * 1000 // upem,
        "stemV": 80,
        "upem": upem,
    }
    payload = {
        "font": "NotoSansJP-Regular-subset.ttf",
        "encoding": "CID = Unicode codepoint (Identity-H); CIDToGIDMap built at runtime",
        "metrics": metrics,
        "glyphs": glyphs,
    }
    map_path = os.path.join(args.out_dir, "cidmap.json")
    with open(map_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
        handle.write("\n")

    print(f"subset glyphs (cmap)={len(sub_cmap)} numGlyphs={len(order)}")
    print(f"subset bytes={os.path.getsize(subset_path)} cidmap bytes={os.path.getsize(map_path)}")
    print(f"width histogram (top): {sorted(width_hist.items(), key=lambda kv: -kv[1])[:8]}")
    nonzero_width = {str(k): v for k, v in sorted(width_hist.items()) if k != 1000}
    print(f"non-1000 widths: {nonzero_width}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
