# Usage: python scripts/icons/gen.py static/fwoosh_mark.webp . <store-assets-out-dir>
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from render import tile, bare, background, place_mark, rounded_mask, MARK
from PIL import Image, ImageDraw
R = sys.argv[2]; I = R + "/src-tauri/icons"; ST = sys.argv[3]
os.makedirs(ST, exist_ok=True)
def rs(im, s): return im.resize((s, s), Image.LANCZOS)

full = tile(2048)                       # full-bleed rounded tile (Windows/Linux/favicon)
mac = tile(2048, inset=0.098)           # macOS Big Sur grid
square = tile(2048, radius=0)           # iOS: square, OS masks it
small = tile(512, frac=0.72)            # small sizes: bigger mark for legibility

BARE = bare(1024, frac=0.98)
def pick(s): return rs(BARE if s <= 44 else (small if s <= 64 else full), s)

for s, n in [(32,"32x32.png"),(64,"64x64.png"),(128,"128x128.png"),(256,"128x128@2x.png"),(512,"icon.png")]:
    pick(s).save(f"{I}/{n}")
rs(full,1024).save(f"{I}/fwoosh-app-icon.png")
for s in [30,44,71,89,107,142,150,284,310]:
    pick(s).save(f"{I}/Square{s}x{s}Logo.png")
pick(50).save(f"{I}/StoreLogo.png")

ico_sizes = [16,24,32,48,64,256]
base = rs(full, 256)
base.save(f"{I}/icon.ico", sizes=[(s,s) for s in ico_sizes],
          append_images=[pick(s) for s in ico_sizes if s != 256])
rs(mac,1024).save(f"{I}/icon.icns")

# tray: bare arrows, legible on light and dark taskbars
bare(64, frac=0.98).save(f"{I}/tray.png")

# iOS: opaque squares
sq = square.convert("RGB")
import re, glob
for f in glob.glob(f"{I}/ios/*.png"):
    s = Image.open(f).size[0]
    rs(sq, s).save(f)

# Android
for d, s in [("mdpi",48),("hdpi",49),("xhdpi",96),("xxhdpi",144),("xxxhdpi",192)]:
    p = f"{I}/android/mipmap-{d}"
    rs(full, s).save(f"{p}/ic_launcher.png")
    t = rs(tile(1024, radius=0.5), s); t.save(f"{p}/ic_launcher_round.png")
    fs = Image.open(f"{p}/ic_launcher_foreground.png").size[0]
    fg = Image.new("RGBA", (fs*4, fs*4), (0,0,0,0)); place_mark(fg, 0.56, shadow=False)
    rs(fg, fs).save(f"{p}/ic_launcher_foreground.png")

# favicon (app webview)
rs(full,256).save(R + "/static/favicon.png")

# Store listing assets
rs(square,2160).convert("RGB").save(f"{ST}/box-art-1x1-2160.png")
rs(square,1080).convert("RGB").save(f"{ST}/box-art-1x1-1080.png")
rs(full,300).save(f"{ST}/app-tile-icon-300.png")
# 2:3 poster: aurora bg + mark + wordmark
W, H = 1440, 2160
bgsq = background(H); poster = bgsq.crop(((H-W)//2, 0, (H-W)//2+W, H))
mk = MARK.resize((900, int(900*MARK.size[1]/MARK.size[0])), Image.LANCZOS)
poster.alpha_composite(mk, ((W-900)//2, 640))
wm = Image.open(R + "/static/fwoosh_wordmark.webp").convert("RGBA")
ww = 760; wm = wm.resize((ww, int(ww*wm.size[1]/wm.size[0])), Image.LANCZOS)
poster.alpha_composite(wm, ((W-ww)//2, 640+mk.size[1]+150))
poster.convert("RGB").save(f"{ST}/poster-2x3-1440x2160.png")

# MSIX assets with resource qualifiers (resolved through resources.pri, built
# by makepri in scripts/build-windows-msix.ps1). Without the altform-unplated
# targetsize variants, Windows draws the taskbar icon on an accent-color plate.
M = I + "/msix"
os.makedirs(M, exist_ok=True)
for f in os.listdir(M):
    if f.endswith(".png"): os.remove(f"{M}/{f}")
scales = {"100": 1, "125": 1.25, "150": 1.5, "200": 2, "400": 4}
for name, base in [("Square44x44Logo", 44), ("Square150x150Logo", 150), ("StoreLogo", 50)]:
    for q, k in scales.items():
        pick(int(round(base * k))).save(f"{M}/{name}.scale-{q}.png") if base != 44 else \
            rs(small, int(round(base * k))).save(f"{M}/{name}.scale-{q}.png")
for s in [16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256]:
    rs(small if s <= 64 else full, s).save(f"{M}/Square44x44Logo.targetsize-{s}.png")
    for alt in ["altform-unplated", "altform-lightunplated"]:
        rs(BARE, s).save(f"{M}/Square44x44Logo.targetsize-{s}_{alt}.png")
