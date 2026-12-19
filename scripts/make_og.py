"""Composite the transparent hero render onto the paper colour as a 1200x630 social image."""
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
hero = Image.open(ROOT / "web/assets/render/hero.png").convert("RGBA").resize((640, 640), Image.LANCZOS)
bg = Image.new("RGBA", (1200, 630), (0xE6, 0xEC, 0xE6, 255))
bg.alpha_composite(hero, ((1200 - 640) // 2, -5))
bg.convert("RGB").save(ROOT / "web/assets/render/og.png", optimize=True)
print("wrote web/assets/render/og.png")
