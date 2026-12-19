"""Generate the guilloche paper tile and the shield mark as SVG (pure math, no deps)."""
import math
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "web" / "assets"
OUT.mkdir(parents=True, exist_ok=True)


def hypo(R, r, d, cx, cy, scale=1.0, steps=1400, turns=None):
    turns = turns or r // math.gcd(R, r)
    pts = []
    for i in range(steps + 1):
        t = 2 * math.pi * turns * i / steps
        x = (R - r) * math.cos(t) + d * math.cos((R - r) / r * t)
        y = (R - r) * math.sin(t) - d * math.sin((R - r) / r * t)
        pts.append((cx + x * scale, cy + y * scale))
    return "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in pts) + "Z"


def tile():
    paths = []
    for k, (R, r, d) in enumerate([(96, 36, 52), (96, 33, 44), (80, 21, 40)]):
        paths.append(f'<path d="{hypo(R, r, d, 180, 180, 1.55 - 0.2 * k)}" />')
    # corner quarter rosettes so the tile repeats seamlessly
    for cx, cy in [(0, 0), (360, 0), (0, 360), (360, 360)]:
        paths.append(f'<path d="{hypo(60, 18, 30, cx, cy, 1.0)}" />')
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="360" height="360" viewBox="0 0 360 360"><g fill="none" stroke="#c4d1c9" stroke-width="0.5">{''.join(paths)}</g></svg>'''
    (OUT / "guilloche-tile.svg").write_text(svg)


def mark():
    ros = hypo(60, 22, 34, 50, 50, 0.52, steps=900)
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100" role="img" aria-label="AgentShield">
<defs><clipPath id="s"><path d="M50 6 L86 18 V48 C86 70 70 86 50 94 C30 86 14 70 14 48 V18 Z"/></clipPath></defs>
<path d="M50 6 L86 18 V48 C86 70 70 86 50 94 C30 86 14 70 14 48 V18 Z" fill="#1b2a4a"/>
<g clip-path="url(#s)"><path d="{ros}" fill="none" stroke="#9fb0a8" stroke-width="0.8"/></g>
<path d="M33 50 L45 62 L68 38" fill="none" stroke="#f4f7f3" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>
</svg>'''
    (OUT / "mark.svg").write_text(svg)
    (OUT / "favicon.svg").write_text(svg)


tile()
mark()
print("ok")
