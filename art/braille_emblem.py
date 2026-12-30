#!/usr/bin/env python3
"""The HISS emblem, rendered in Braille (option A).

Why a dot canvas instead of placing characters: a Braille cell is 2x4 dots, and a dot
is about half a character wide and a quarter tall -- i.e. SQUARE in a normal monospace
terminal. That is why Braille art reads as photographic. Drawing geometry directly in
dot space means a circle is genuinely round and everything shares one resolution.

Architecture:
    Canvas (cols x rows cells  ==  cols*2 x rows*4 dots)
      border / stars / earth drawn in dot space
      the sourced hydra blitted as PIXELS, so it merges into the same canvas
      captions blitted from a 5x7 dot font, rotated to follow the arc
      every cell encoded to a Braille codepoint once

Draw order matters: the earth goes down FIRST so the hydra sits in front of it, which
is what "a hydra wrapped around the earth" actually needs.

Caveat: renders only on a UTF-8 terminal. A legacy cp437 console cannot represent
Braille at all -- hence the ASCII emblem stays as the fallback.
"""
from __future__ import annotations

import argparse
import math
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
BLANK = "\u2800"

#: Braille dot bit for (row 0..3, col 0..1) inside a cell.
DOT_BITS = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))

#: 5x7 dot font. Kept to what the captions need.
FONT: dict[str, list[str]] = {
    " ": ["     "] * 7,
    "-": ["     ", "     ", "     ", "#####", "     ", "     ", "     "],
    ".": ["     ", "     ", "     ", "     ", "     ", " ##  ", " ##  "],
    "A": [" ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"],
    "B": ["#### ", "#   #", "#   #", "#### ", "#   #", "#   #", "#### "],
    "C": [" ####", "#    ", "#    ", "#    ", "#    ", "#    ", " ####"],
    "D": ["#### ", "#   #", "#   #", "#   #", "#   #", "#   #", "#### "],
    "E": ["#####", "#    ", "#    ", "#####", "#    ", "#    ", "#####"],
    "F": ["#####", "#    ", "#    ", "#####", "#    ", "#    ", "#    "],
    "G": [" ####", "#    ", "#    ", "#  ##", "#   #", "#   #", " ####"],
    "H": ["#   #", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"],
    "I": ["#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "#####"],
    "J": ["    #", "    #", "    #", "    #", "#   #", "#   #", " ### "],
    "K": ["#   #", "#  # ", "# #  ", "##   ", "# #  ", "#  # ", "#   #"],
    "L": ["#    ", "#    ", "#    ", "#    ", "#    ", "#    ", "#####"],
    "M": ["#   #", "## ##", "# # #", "#   #", "#   #", "#   #", "#   #"],
    "N": ["#   #", "##  #", "# # #", "#  ##", "#   #", "#   #", "#   #"],
    "O": [" ### ", "#   #", "#   #", "#   #", "#   #", "#   #", " ### "],
    "P": ["#### ", "#   #", "#   #", "#### ", "#    ", "#    ", "#    "],
    "Q": [" ### ", "#   #", "#   #", "#   #", "# # #", "#  # ", " ## #"],
    "R": ["#### ", "#   #", "#   #", "#### ", "# #  ", "#  # ", "#   #"],
    "S": [" ####", "#    ", "#    ", " ### ", "    #", "    #", "#### "],
    "T": ["#####", "  #  ", "  #  ", "  #  ", "  #  ", "  #  ", "  #  "],
    "U": ["#   #", "#   #", "#   #", "#   #", "#   #", "#   #", " ### "],
    "V": ["#   #", "#   #", "#   #", "#   #", "#   #", " # # ", "  #  "],
    "W": ["#   #", "#   #", "#   #", "#   #", "# # #", "## ##", "#   #"],
    "X": ["#   #", "#   #", " # # ", "  #  ", " # # ", "#   #", "#   #"],
    "Y": ["#   #", "#   #", " # # ", "  #  ", "  #  ", "  #  ", "  #  "],
    "Z": ["#####", "    #", "   # ", "  #  ", " #   ", "#    ", "#####"],
}
GLYPH_W, GLYPH_H = 5, 7

# GEOMETRY NOTE -- arc captions have one hard constraint:
#   a caption of n glyphs at radius R subtends (advance * n / R) radians.
# Tangent rotation keeps each glyph's along-arc footprint at GLYPH_W (5) inside the
# 7-dot advance, so glyphs NEVER overlap. But the end letters of a long caption sit at
# a large angle -- 24 characters at R=79 spans 122 deg, so the outermost letters are
# rotated ~61 deg and the letterforms read ragged. There is no arrangement that makes
# them both upright and non-overlapping: keeping them upright inflates the footprint to
# 5cos(dt)+7sin(dt) ~ 8.4 dots against a 7-dot advance and they merge.
# The only real fixes are a SHORTER caption or a LARGER canvas.


class Canvas:
    def __init__(self, cols: int, rows: int):
        self.cols, self.rows = cols, rows
        self.w, self.h = cols * 2, rows * 4
        self.px = [[False] * self.w for _ in range(self.h)]

    # ---- primitives (dot space) ----

    def plot(self, x: float, y: float, on: bool = True) -> None:
        xi, yi = int(round(x)), int(round(y))
        if 0 <= yi < self.h and 0 <= xi < self.w:
            self.px[yi][xi] = on

    def ellipse(self, cx, cy, rx, ry, band=1.0) -> None:
        steps = max(int(8 * max(rx, ry, 1)), 720)
        for i in range(steps):
            t = 2 * math.pi * i / steps
            for d in range(max(1, int(band))):
                self.plot(cx + rx * math.cos(t), cy + ry * math.sin(t) + d)

    def thick_ellipse_ring(self, cx, cy, rx, ry, thickness=1.2) -> None:
        """Ellipse ring of constant thickness.

        Do NOT use ellipse(band=) for this: its +d offset is applied on the Y axis,
        which is radial at 12 and 6 o'clock but purely tangential at 3 and 9 -- so the
        stroke thickens top and bottom and stays a hairline on the left and right.
        Offsetting along the local normal keeps the thickness even all the way round.
        """
        steps = max(int(8 * max(rx, ry, 1)), 2000)
        for i in range(steps):
            t = 2 * math.pi * i / steps
            x, y = rx * math.cos(t), ry * math.sin(t)
            nx, ny = x / (rx * rx), y / (ry * ry)          # outward normal
            n = math.hypot(nx, ny) or 1.0
            self.disc(cx + x, cy + y, thickness * abs(nx) / n + 0.6,
                      thickness * abs(ny) / n + 0.6)

    def thick_ring(self, cx, cy, R, thickness=1.6) -> None:
        """Smooth ring of constant thickness.

        The |d-1| <= band distance test samples unevenly and breaks into stipple at
        this resolution. Walking the circumference and stamping a disc at every step
        gives an even stroke instead.
        """
        steps = max(int(4 * math.pi * R), 2000)
        for i in range(steps):
            t = 2 * math.pi * i / steps
            self.disc(cx + R * math.cos(t), cy + R * math.sin(t), thickness, thickness)

    def disc(self, cx, cy, rx, ry) -> None:
        for y in range(max(0, int(cy - ry)), min(self.h, int(cy + ry) + 1)):
            for x in range(max(0, int(cx - rx)), min(self.w, int(cx + rx) + 1)):
                if ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2 <= 1.0:
                    self.px[y][x] = True

    def blit_braille(self, art: str, ox_cells=0, oy_cells=0) -> None:
        """Merge external Braille art as PIXELS so it shares one resolution."""
        for dr, line in enumerate(art.splitlines()):
            for dc, ch in enumerate(line):
                cp = ord(ch)
                if not (0x2800 <= cp <= 0x28FF):
                    continue
                mask = cp - 0x2800
                if not mask:
                    continue
                for r in range(4):
                    for c in range(2):
                        if mask & DOT_BITS[r][c]:
                            self.plot((ox_cells + dc) * 2 + c, (oy_cells + dr) * 4 + r)

    # ---- text ----

    def glyph(self, ch: str, gx: float, gy: float, angle: float, scale: int = 1) -> None:
        """Stamp one glyph centred at (gx, gy), rotated `angle` radians.

        Rotation is what lets a caption follow the arc. A glyph is rotated about its
        own centre so the baseline stays tangent to the circle.
        """
        rows = FONT.get(ch.upper(), FONT[" "])
        ox, oy = (GLYPH_W - 1) / 2, (GLYPH_H - 1) / 2
        ca, sa = math.cos(angle), math.sin(angle)
        for ry, row in enumerate(rows):
            for rx, c in enumerate(row):
                if c == " ":
                    continue
                dx, dy = rx - ox, ry - oy
                self.plot(gx + (dx * ca - dy * sa) * scale,
                          gy + (dx * sa + dy * ca) * scale)

    def text_arc(self, text: str, cx, cy, R, top=True, scale=1, gap=2) -> None:
        """Caption following the circle. Top glyphs point outward, bottom glyphs point
        inward, which is what keeps the lower caption readable rather than upside down.
        """
        n = len(text)
        if not n:
            return
        advance = (GLYPH_W + gap) * scale
        span = (advance * n) / R
        for i, ch in enumerate(text):
            t = -span / 2 + (i + 0.5) * advance / R
            # Tangent-aligned rotation. This is what guarantees no overlap: a glyph
            # rotated to sit on the tangent keeps its width (5) along the arc, which
            # fits inside the 7-dot advance. Tilting it off-tangent to "keep letters
            # upright" looks better per-glyph but inflates the footprint to
            # 5cos(dt)+7sin(dt) -- 8.4 dots at the arc ends -- and the letters merge.
            if top:
                gx, gy, ang = cx + R * math.sin(t), cy - R * math.cos(t), t
            else:
                gx, gy, ang = cx + R * math.sin(t), cy + R * math.cos(t), -t
            self.glyph(ch, gx, gy, ang, scale)

    def text_flat(self, text: str, cx, y, scale=1, gap=2) -> None:
        advance = (GLYPH_W + gap) * scale
        x = cx - advance * len(text) / 2 + advance / 2
        for ch in text:
            self.glyph(ch, x, y, 0.0, scale)
            x += advance

    def to_text(self) -> str:
        out = []
        for r in range(self.rows):
            line = []
            for c in range(self.cols):
                mask = 0
                for dr in range(4):
                    for dc in range(2):
                        if self.px[r * 4 + dr][c * 2 + dc]:
                            mask |= DOT_BITS[dr][dc]
                line.append(chr(0x2800 + mask))
            out.append("".join(line).rstrip(BLANK))
        return "\n".join(out)


def load_hydra() -> str:
    f = HERE / "hydra_source.txt"
    if not f.exists():
        return ""
    lines = f.read_text(encoding="utf-8").splitlines()
    # drop any credit/comment header so only art is blitted
    return "\n".join(l for l in lines if not l.lstrip().startswith("#"))


def build(cols=100, rows=50, top="EXTRA FINES NIHIL", top_inner="INTRA FINES TANTUM",
          bottom="NO COUNTRY TOO SOVEREIGN", bottom_inner="") -> str:
    cv = Canvas(cols, rows)
    cx, cy = (cv.w - 1) / 2, (cv.h - 1) / 2
    R = min(cv.w, cv.h) / 2 - 2

    cv.thick_ring(cx, cy, R, 1.5)                        # outer border
    cv.thick_ring(cx, cy, R - 7, 0.7)                    # inner stitch

    for i in range(13):                                  # star ring, upper arc
        phi = math.radians(-62 + 124 * i / 12)
        cv.disc(cx + (R - 10) * math.sin(phi), cy - (R - 10) * math.cos(phi), 2.4, 2.4)

    # --- earth FIRST: the hydra then sits in front of it ---
    gr = R * 0.62
    cv.thick_ellipse_ring(cx, cy, gr, gr, 0.8)           # globe outline, even stroke
    cv.thick_ellipse_ring(cx, cy, gr * 0.55, gr, 0.7)    # meridian
    for k in (-0.5, 0.5):                                # parallels (2 dots thick)
        yy = cy + gr * k
        half = gr * math.sqrt(max(0.0, 1 - k * k))
        for i in range(int(half) * 2 + 1):
            cv.plot(cx - half + i, yy)
            cv.plot(cx - half + i, yy + 1)

    art = load_hydra()
    if art:
        w_cells = max(len(l) for l in art.splitlines())
        h_cells = len(art.splitlines())
        cv.blit_braille(art, int(cx / 2 - w_cells / 2), int(cy / 4 - h_cells / 2))

    # --- captions ---
    # 17-24 glyphs is too many dots for a readable arc at scale 2: advance*count/R
    # exceeds a right angle and the letters wrap down the sides. Scale 1 fits.
    # All three captions ride arcs now -- a flat banner clipped the long tagline.
    cv.text_arc(top, cx, cy, R - 21, top=True, scale=1)
    if top_inner:
        cv.text_arc(top_inner, cx, cy, R - 31, top=True, scale=1)
    cv.text_arc(bottom, cx, cy, R - 21, top=False, scale=1)
    if bottom_inner:
        cv.text_arc(bottom_inner, cx, cy, R - 29, top=False, scale=1)

    return cv.to_text()


def main() -> int:
    ap = argparse.ArgumentParser(description="Render the HISS emblem in Braille.")
    ap.add_argument("--cols", type=int, default=100)
    ap.add_argument("--rows", type=int, default=50)
    ap.add_argument("--top", default="EXTRA FINES NIHIL", help="outer top arc")
    ap.add_argument("--top-inner", default="INTRA FINES TANTUM",
                    help="second, inner top arc; pass '' to disable")
    ap.add_argument("--bottom", default="NO COUNTRY TOO SOVEREIGN", help="bottom arc")
    ap.add_argument("--bottom-inner", default="",
                    help="second, inner bottom arc; use to split a long tagline")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    art = build(args.cols, args.rows, args.top, args.top_inner, args.bottom, args.bottom_inner)
    print(art)
    print(f"\n[{args.cols} cols x {args.rows} rows  ==  {args.cols*2} x {args.rows*4} dots]")
    if args.out:
        pathlib.Path(args.out).write_text(art + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())