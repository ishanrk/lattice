"""Render the first compact ML-KEM-1024 row witness as a standalone SVG."""
import csv
import sys

from check_corpus import check_equal, group_maxima, sample_ntt
from probes import ROOT, seed, transpose


def render():
    with (ROOT / "vectors/transpose.csv").open(newline="") as data:
        r = next(row for row in csv.DictReader(data)
                 if row["k"] == "4" and row["compact"] == "1" and row["row_A"] != row["row_AT"])
    rho = seed(4, int(r["counter"]))
    a = [(sample_ntt(rho + bytes([i % 4, i // 4]))[1] + 55) // 56 for i in range(16)]
    at = [a[transpose(i, 4)] for i in range(16)]
    svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="1080" height="388" viewBox="0 0 1080 388">',
           '<title>Four-way SHAKE calls for ML-KEM-1024 counter ' + r["counter"] + '</title>',
           '<desc>Two fourth blocks share a row. After transpose they are in separate rows. '
           'Tiling keeps them in different batches in either order.</desc>',
           '<rect width="1080" height="388" fill="#0e1a2c" rx="12"/>',
           '<g font-family="DejaVu Sans, sans-serif" text-anchor="middle">']

    def label(x, y, text, fill="#f2f6ff", size=20, weight=400):
        svg.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
                   f'fill="{fill}">{text}</text>')

    def box(x, y, w, h, color, stroke="none"):
        svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="7" '
                   f'fill="{color}" stroke="{stroke}" stroke-width="2"/>')

    panels = [("A by row", a, "row_A"), ("Transpose by row", at, "row_AT"),
              ("Either order by tile", a, "tile")]
    for panel, (name, depths, field) in enumerate(panels):
        x = 180 + panel * 360
        if panel:
            box(x-181, 24, 2, 293, "#253951")
        label(x, 39, name, size=22, weight=700)
        tiled = field == "tile"
        costs = group_maxima(depths, 4, tiled)
        check_equal(name, sum(costs), int(r[field]))
        if tiled:
            check_equal(name + " transposed", sum(group_maxima(at, 4, True)), sum(costs))
        for i, cost in enumerate(costs):
            left, top = (i % 2 * 96, i // 2 * 96) if tiled else (0, i * 48)
            w, h = (92, 92) if tiled else (188, 44)
            box(x - 94 + left, 61 + top, w, h, "#162941",
                "#fac275" if cost == 4 else "#4d6a88")
        for i, depth in enumerate(depths):
            cx, cy = x - 72 + (i % 4) * 48, 83 + (i // 4) * 48
            if depth == 4:
                box(cx-17, cy-17, 34, 34, "#fac275")
            label(cx, cy+7, depth, "#0e1a2c" if depth == 4 else "#bbd0e6", 21, 700)
        label(x, 286, " + ".join(map(str, costs)), "#bbd0e6", 20)
        label(x, 318, f"{sum(costs)} calls", "#79e4d0", 24, 700)
    label(540, 365, "Each cell counts SHAKE128 blocks. Each outlined batch costs its largest entry.",
          "#bbd0e6", 18)
    return "\n".join(svg + ["</g>", "</svg>", ""])


if __name__ == "__main__":
    sys.stdout.write(render())
