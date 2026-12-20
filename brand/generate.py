#!/usr/bin/env python3
"""Regenerate Hyperpass brand PNGs from the keyhole mark geometry.
Requires: cairosvg, Pillow. Run from repo root:
  PYTHONPATH="$HOME/.local/lib/python3.12/site-packages" python3 brand/generate.py
"""
import io, os, shutil
import cairosvg
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BRAND = os.path.join(ROOT, "brand")
OBSIDIAN, CHARCOAL, WHITE, SLATE, EMERALD = "#0E1013", "#181B20", "#FFFFFF", "#8E95A2", "#10B981"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
REG = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

def mark_group(fill):
    return (f'<mask id="m" maskUnits="userSpaceOnUse" x="0" y="0" width="72" height="100">'
            f'<rect width="72" height="100" fill="#fff"/>'
            f'<rect x="19" y="20" width="34" height="13" rx="6.5" fill="#000"/>'
            f'<path d="M32.5 100 V66 a3.5 3.5 0 0 1 7 0 V100 Z" fill="#000"/></mask>'
            f'<g fill="{fill}" mask="url(#m)"><circle cx="36" cy="30" r="27"/>'
            f'<path d="M24 42 H48 L58 96 a4 4 0 0 1-4 4 H18 a4 4 0 0 1-4-4 Z"/></g>'
            f'<circle cx="28" cy="26.5" r="3" fill="{fill}"/>'
            f'<circle cx="44" cy="26.5" r="3" fill="{fill}"/>')

def mark_image(fill, h):
    """Pillow-rendered mark, height h px, transparent bg, visor/slot erased."""
    ss = 4
    W, H = int(72 * h / 100) * ss, h * ss
    img = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    u = W / 72.0
    d.ellipse([9*u, 3*u, 63*u, 57*u], fill=fill)
    d.polygon([(24*u, 42*u), (48*u, 42*u), (58*u, 96*u), (54*u, 100*u),
               (18*u, 100*u), (14*u, 96*u)], fill=fill)
    hole = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    hd = ImageDraw.Draw(hole)
    hd.rounded_rectangle([19*u, 20*u, 53*u, 33*u], 6.5*u, fill=(0, 0, 0, 255))
    hd.rounded_rectangle([32.5*u, 62.5*u, 39.5*u, 100*u], 3.5*u, fill=(0, 0, 0, 255))
    img.paste((0, 0, 0, 0), (0, 0), hole)
    d = ImageDraw.Draw(img)
    for cx in (28, 44):
        d.ellipse([(cx-3)*u, 23.5*u, (cx+3)*u, 29.5*u], fill=fill)
    return img.resize((int(72 * h / 100), h), Image.LANCZOS)

def svg_doc(viewbox, body):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{viewbox}">{body}</svg>\n'

def placed_mark(fill, x, y, h):
    s = h / 100.0
    return f'<g transform="translate({x} {y}) scale({s})">{mark_group(fill)}</g>'

def write(name, text):
    with open(os.path.join(BRAND, name), "w") as f:
        f.write(text)

def png(svg, name, w, h, root=False):
    data = cairosvg.svg2png(bytestring=svg.encode(), output_width=w, output_height=h)
    path = os.path.join(ROOT if root else BRAND, name)
    with open(path, "wb") as f:
        f.write(data)
    return Image.open(io.BytesIO(data)).convert("RGBA")

# Marks (transparent)
for name, fill in [("mark-black", OBSIDIAN), ("mark-white", WHITE)]:
    s = svg_doc("0 0 72 100", mark_group(fill))
    write(name + ".svg", s)
    mark_image(fill, 1000).save(os.path.join(BRAND, name + ".png"))

# App icons: rounded square, mark ~70% height
for name, bg, fill in [("app-icon-dark", OBSIDIAN, WHITE), ("app-icon-light", WHITE, OBSIDIAN)]:
    s = svg_doc("0 0 512 512",
                f'<rect width="512" height="512" rx="112" fill="{bg}"/>'
                + placed_mark(fill, 512/2 - 0.72*358/2, (512-358)/2, 358))
    write(name + ".svg", s)
    img = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
    ImageDraw.Draw(img).rounded_rectangle([0, 0, 511, 511], 112, fill=bg)
    m = mark_image(fill, 358); img.alpha_composite(m, ((512-m.width)//2, (512-358)//2))
    img.save(os.path.join(BRAND, name + "-512.png"))

# Circle avatars
for name, bg, fill in [("avatar-dark", OBSIDIAN, WHITE), ("avatar-light", WHITE, OBSIDIAN)]:
    s = svg_doc("0 0 512 512",
                f'<circle cx="256" cy="256" r="256" fill="{bg}"/>'
                + placed_mark(fill, 512/2 - 0.72*340/2, (512-340)/2, 340))
    write(name + ".svg", s)
    img = Image.new("RGBA", (512, 512), (0, 0, 0, 0))
    ImageDraw.Draw(img).ellipse([0, 0, 511, 511], fill=bg)
    m = mark_image(fill, 340); img.alpha_composite(m, ((512-m.width)//2, (512-340)//2))
    img.save(os.path.join(BRAND, name + "-512.png"))

# Favicons
fav = svg_doc("0 0 72 100", f'<rect width="72" height="100" rx="16" fill="{OBSIDIAN}"/>'
              + placed_mark(WHITE, 10, 14, 72))
for size in (16, 32):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    ImageDraw.Draw(img).rounded_rectangle([0, 0, size-1, size-1], size//4, fill=OBSIDIAN)
    m = mark_image(WHITE, int(size*0.72)); img.alpha_composite(m, ((size-m.width)//2, (size-m.height)//2))
    img.save(os.path.join(BRAND, f"favicon-{size}.png"))
ico = Image.open(os.path.join(BRAND, "favicon-32.png"))
ico.save(os.path.join(BRAND, "favicon.ico"), sizes=[(16, 16), (32, 32)])
shutil.copy(os.path.join(BRAND, "favicon.ico"), os.path.join(ROOT, "favicon.ico"))

# Horizontal lockups 1600x480
for name, bg, fill in [("lockup-dark", OBSIDIAN, WHITE), ("lockup-light", WHITE, OBSIDIAN)]:
    s = svg_doc("0 0 1600 480",
                f'<rect width="1600" height="480" rx="48" fill="{bg}"/>'
                + placed_mark(fill, 180, 110, 260)
                + f'<text x="430" y="300" font-family="Inter, Geist, system-ui, sans-serif" '
                  f'font-size="150" font-weight="700" letter-spacing="-3" fill="{fill}">Hyperpass</text>')
    write(name + ".svg", s)
    # PNG text via Pillow for deterministic rendering
    img = Image.new("RGBA", (1600, 480), bg)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, 1599, 479], 48, fill=bg)
    img.alpha_composite(mark_image(fill, 260), (180, 110))
    d.text((430, 158), "Hyperpass", font=ImageFont.truetype(BOLD, 150), fill=fill)
    img.convert("RGB").save(os.path.join(BRAND, name + ".png"))

# OG card 1200x630, exact copy
og = Image.new("RGB", (1200, 630), OBSIDIAN)
d = ImageDraw.Draw(og)
d.rounded_rectangle([24, 24, 1175, 605], 36, fill=CHARCOAL, outline="#2A2E36", width=2)
mark = mark_image(WHITE, 350)
og.paste(mark, (110, 140), mark)
d.text((430, 150), "Hyperpass", font=ImageFont.truetype(BOLD, 96), fill=WHITE)
d.text((434, 278), "Sign in with your passkey.", font=ImageFont.truetype(REG, 44), fill=WHITE)
d.text((434, 344), "One ID for every Hypersnap app.", font=ImageFont.truetype(REG, 40), fill=SLATE)
d.rectangle([434, 432, 514, 438], fill=EMERALD)
og.save(os.path.join(ROOT, "og.png"))
shutil.copy(os.path.join(ROOT, "og.png"), os.path.join(BRAND, "og.png"))
print("brand assets regenerated")
