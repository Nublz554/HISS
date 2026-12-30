#!/usr/bin/env python3
"""Render the HISS emblem as ASCII art.

Design sources (merged, per t1's patch references):
  * crescent moon + question mark   -- "Don't Ask / NOYFB", black field, light thread
  * circular border with a star ring, globe centrepiece, bottom-arc Latin
  * top-and-bottom double banner text

Everything is parameterised so the size, star count and both Latin arcs can be
changed without redrawing: this is a generator, not a one-off sketch.

Geometry note: a monospace cell is roughly twice as tall as it is wide, so a shape
that LOOKS circular needs rx = 2 * ry in character cells. Getting that wrong is why
hand-drawn ASCII circles look like eggs.
"""
from __future__ import annotations

import argparse
import math

BLACK_FIELD = " "          # the patch's black field -> empty on a dark terminal
THREAD = "#"               # silver/grey embroidery thread
STITCH = "."               # finer stitching
STAR = "*"
ACCENT = "="


def grid_new(w: int, h: int) -> list[list[str]]:
    return [[BLACK_FIELD] * w for _ in range(h)]


def put(g: list[list[str]], x: float, y: float, ch: str) -> None:
    xi, yi = int(round(x)), int(round(y))
    if 0 <= yi < len(g) and 0 <= xi < len(g[0]):
        g[yi][xi] = ch


def ring(g, cx, cy, rx, ry, ch, band=0.06) -> None:
    """Ellipse outline. d==1 is the edge; |d-1| <= band is the stroke."""
    for y in range(len(g)):
        for x in range(len(g[0])):
            d = ((x - cx) / rx) ** 2 + ((y - cy) / ry) ** 2
            if abs(d - 1.0) <= band:
                put(g, x, y, ch)


def arc_cells(cx, cy, rx, ry, top=True, a0=-88, a1=88):
    """Walk an arc and return the ordered list of distinct cells it passes through.

    Spreading n characters evenly over an ANGLE is the trap: on a squashed ellipse
    equal angle is not equal distance, so letters bunch at the top and fan out down
    the sides until the word is unreadable. Walking the arc cell by cell and taking a
    centred slice keeps letters adjacent.
    """
    cells, last = [], None
    steps = 12000
    for s in range(steps + 1):
        phi = math.radians(a0 + (a1 - a0) * s / steps)
        x = int(round(cx + rx * math.sin(phi)))
        y = int(round(cy - ry * math.cos(phi) if top else cy + ry * math.cos(phi)))
        cell = (x, y)
        if cell != last:
            cells.append(cell)
            last = cell
    return cells


def arc_text(g, text, cx, cy, rx, ry, top=True) -> int:
    """Place `text` centred along an arc, one character per cell. Returns chars placed."""
    if not text:
        return 0
    cells = arc_cells(cx, cy, rx, ry, top=top)
    cells = [c for c in cells if 0 <= c[1] < len(g) and 0 <= c[0] < len(g[0])]
    if not cells:
        return 0
    n = min(len(text), len(cells))
    start = (len(cells) - n) // 2
    placed = 0
    for (x, y), ch in zip(cells[start:start + n], text[:n]):
        g[y][x] = ch
        placed += 1
    return placed


def star_ring(g, cx, cy, rx, ry, count, top_only=True) -> None:
    """Evenly spaced stars inset from the border, matching the 13-star ring."""
    for i in range(count):
        if top_only:
            phi = -math.radians(70) + math.radians(140) * (i / max(count - 1, 1))
            x = cx + rx * math.sin(phi)
            y = cy - ry * math.cos(phi)
        else:
            phi = 2 * math.pi * i / count
            x = cx + rx * math.sin(phi)
            y = cy - ry * math.cos(phi)
        put(g, x, y, STAR)


def globe(g, cx, cy, rx, ry) -> None:
    """Globe: outline, equator, and two meridians (patch 3's centrepiece)."""
    ring(g, cx, cy, rx, ry, THREAD)
    # equator
    for x in range(int(cx - rx) + 1, int(cx + rx)):
        put(g, x, cy, ACCENT)
    # meridians -- vertical ellipses share ry, so they read as longitude lines
    for y in range(int(cy - ry) + 1, int(cy + ry)):
        t = (y - cy) / ry
        if abs(t) >= 1:
            continue
        for k in (0.45,):
            for sgn in (-1, 1):
                put(g, cx + sgn * rx * k * math.sqrt(max(0.0, 1 - t * t)), y, STITCH)
    # two parallels
    for k in (-0.5, 0.5):
        yy = cy + ry * k
        half = rx * math.sqrt(max(0.0, 1 - k * k))
        for x in range(int(cx - half) + 1, int(cx + half)):
            put(g, x, yy, STITCH)


#: A monospace cell is about twice as tall as it is wide. Anything drawn with a raw
#: `hypot` comes out stretched vertically -- that is what flattened the crescent into a
#: bar on the first pass. Symbols are sphinx sprites instead: predictable, tweakable.
ASPECT = 2.0

CRESCENT_SPRITE = [
    "  #####",
    " ###   ",
    "###    ",
    "###    ",
    "###    ",
    "###    ",
    "###    ",
    " ###   ",
    "  #####",
]

#: A hydra head: wider than the neck, with two eyes. The head being clearly BROADER
#: than the neck is what keeps the silhouette from reading badly.
HEAD_SPRITE = [
    "  ##  ",
    " #### ",
    "##oo##",
    " #### ",
]

QUESTION_SPRITE = [
    " ##### ",
    "##   ##",
    "##   ##",
    "     ##",
    "    ## ",
    "   ##  ",
    "   ##  ",
    "       ",
    "   ##  ",
]


def sprite(g, rows, cx, cy) -> None:
    """Stamp a sprite centred on (cx, cy). Legible and adjustable, unlike trig."""
    h = len(rows)
    w = max(len(r) for r in rows)
    x0 = int(round(cx - w / 2))
    y0 = int(round(cy - h / 2))
    for dy, line in enumerate(rows):
        for dx, ch in enumerate(line):
            if ch != " ":
                # use the sprite's OWN character -- forcing THREAD here wipes out any
                # internal detail (the hydra eyes vanished this way)
                put(g, x0 + dx, y0 + dy, ch)


def crescent(g, cx, cy, _r=None) -> None:
    sprite(g, CRESCENT_SPRITE, cx, cy)


def question_mark(g, cx, cy, _r=None) -> None:
    sprite(g, QUESTION_SPRITE, cx, cy)


def hydra(g, cx, cy, rx, ry) -> None:
    """A hydra coiled round the earth.

    The military reading t1 gave: multi-headed, standing for information ops and
    wide-dome / satellite communication. The body is an ellipse just outside the
    globe, three necks rise from it, and a tail tapers off the lower right.
    """
    ring(g, cx, cy, rx * 1.22, ry * 1.25, THREAD, band=0.075)      # the coil
    # (start offset, length, bend) -- deliberately unequal, and each neck curves.
    # Straight, equal, uniformly-thick necks topped with blobs do not read as snakes.
    for dxf, length, bend in ((-0.74, 7, -1.0), (0.02, 8, 0.30), (0.76, 6, 1.0)):
        x0, y0 = cx + dxf * rx * 0.80, cy - ry * 0.68
        tip = (x0, y0)
        for i in range(length):
            t = i / max(length - 1, 1)
            x = x0 + bend * (t * t) * length * 0.80
            y = y0 - i
            tip = (x, y)
            put(g, x, y, THREAD)
        sprite(g, HEAD_SPRITE, tip[0] + bend * 1.2, tip[1] - 1)


def banner(g, text, cx, y) -> None:
    """A horizontal ribbon: the caption convention from patch 4, where the phrases
    sit on straight banners rather than arcs. Long text cannot follow an arc."""
    if not text:
        return
    n = len(text)
    x0 = int(round(cx - n / 2))
    for dx in range(-4, n + 4):
        put(g, x0 + dx, y - 1, "-")
        put(g, x0 + dx, y + 1, "-")
    for i, ch in enumerate(text):
        put(g, x0 + i, y, ch)


def render(width=80, top_text="EXTRA FINES NIHIL",
           bottom_text="INTRA FINES TANTUM",
           banner_text="NO COUNTRY TOO SOVEREIGN", stars=13) -> str:
    h = width // 2 + 1                 # rx = 2*ry  ->  a true circle
    g = grid_new(width, h)
    cx, cy = (width - 1) / 2, (h - 1) / 2
    rx, ry = (width - 1) / 2 - 0.5, (h - 1) / 2 - 0.5

    ring(g, cx, cy, rx, ry, THREAD, band=0.045)          # outer border
    ring(g, cx, cy, rx - 1.6, ry - 0.8, STITCH, band=0.05)  # inner stitch line

    star_ring(g, cx, cy, rx - 1.8, ry - 1.0, stars)       # 13-star ring, upper arc

    arc_text(g, top_text, cx, cy, rx - 4.6, ry - 2.4, top=True)
    arc_text(g, bottom_text, cx, cy, rx - 4.6, ry - 2.4, top=False)

    # centrepiece: earth with a hydra coiled round it
    gx, gy = cx, cy - 1.5
    rxg, ryg = rx * 0.30, ry * 0.30
    globe(g, gx, gy, rxg, ryg)
    hydra(g, gx, gy, rxg, ryg)

    # the moon orbits -- offset up and to one side, not level with the earth
    crescent(g, gx - rxg * 1.85, gy - ryg * 0.95)
    # the question mark sits clear of the coil's right shoulder; the old tapering
    # tail ran straight through this space and is what made the area a mess.
    question_mark(g, gx + rxg * 2.30, gy + ryg * 1.5)

    banner(g, banner_text, cx, cy + ry * 0.60)            # patch 4's straight banner

    return "\n".join("".join(row).rstrip() for row in g)


def main() -> int:
    ap = argparse.ArgumentParser(description="Render the HISS ASCII emblem.")
    ap.add_argument("--width", type=int, default=62,
                    help="character columns; height is derived so the patch is truly round")
    ap.add_argument("--top", default="EXTRA FINES NIHIL", help="top caption arc")
    ap.add_argument("--bottom", default="INTRA FINES TANTUM", help="bottom caption arc")
    ap.add_argument("--stars", type=int, default=13, help="stars in the upper ring")
    ap.add_argument("--banner", default="NO COUNTRY TOO SOVEREIGN",
                    help="straight banner caption (long text cannot follow an arc)")
    ap.add_argument("--out", default="", help="also write to this path")
    args = ap.parse_args()

    art = render(args.width, args.top, args.bottom, args.banner, args.stars)
    print(art)
    print(f"\n[{args.width} cols x {art.count(chr(10)) + 1} rows]")
    if args.out:
        from pathlib import Path

        Path(args.out).write_text(art + "\n", encoding="utf-8")
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())