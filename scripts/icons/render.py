import sys, numpy as np
from PIL import Image, ImageFilter, ImageDraw
MARK = Image.open(sys.argv[1]).convert("RGBA")

def radial(S, cx, cy, rx, ry, rgb, a, stop):
    y, x = np.mgrid[0:S, 0:S].astype(np.float32) + 0.5
    d = np.sqrt(((x - cx*S)/(rx*S))**2 + ((y - cy*S)/(ry*S))**2)
    t = np.clip(1 - d/stop, 0, 1)
    t = t*t*(3-2*t)
    return rgb, (t*a)[..., None]

def background(S, full=True):
    img = np.zeros((S, S, 3), np.float32) + np.array([7, 11, 16], np.float32)
    for args in [(0.80,-0.10,0.95,0.75,(45,212,191),0.42,0.75),
                 (1.05,0.40,0.6,0.55,(190,255,40),0.10,0.7),
                 (0.20,1.08,1.0,0.75,(99,88,246),0.62,0.8),
                 (1.02,0.90,0.6,0.55,(56,189,248),0.26,0.7)]:
        rgb, a = radial(S, *args)
        img = img*(1-a) + np.array(rgb, np.float32)*a
    # top sheen
    y = (np.arange(S, dtype=np.float32)+0.5)/S
    sheen = np.clip(1 - y/0.35, 0, 1)[:, None, None]*0.07
    img = img*(1-sheen) + 255*sheen
    return Image.fromarray(np.clip(img, 0, 255).astype(np.uint8), "RGB").convert("RGBA")

def rounded_mask(S, box, r, ss=4):
    m = Image.new("L", (S*ss, S*ss), 0)
    ImageDraw.Draw(m).rounded_rectangle([v*ss for v in box], r*ss, fill=255)
    return m.resize((S, S), Image.LANCZOS)

def place_mark(canvas, frac, cy_off=0.0, shadow=True):
    S = canvas.size[0]
    w = int(round(S*frac)); h = int(round(w*MARK.size[1]/MARK.size[0]))
    m = MARK.resize((w, h), Image.LANCZOS)
    x = (S-w)//2; y = (S-h)//2 + int(cy_off*S)
    if shadow:
        sh = Image.new("RGBA", m.size, (0,0,0,0))
        sh.putalpha(m.getchannel("A").point(lambda v: int(v*0.55)))
        pad = int(S*0.06)
        big = Image.new("RGBA", (w+2*pad, h+2*pad), (0,0,0,0)); big.paste(sh, (pad,pad))
        big = big.filter(ImageFilter.GaussianBlur(S*0.018))
        canvas.alpha_composite(big, (x-pad, y-pad+int(S*0.012)))
    canvas.alpha_composite(m, (x, y))
    return canvas

def tile(S, inset=0.0, radius=0.225, frac=0.62):
    """Glass tile. inset = transparent margin fraction per side (macOS ~0.1)."""
    t = int(round(S*(1-2*inset)))
    bg = background(t)
    bg = place_mark(bg, frac)
    # glass edge: thin light ring
    edge = Image.new("RGBA", (t, t), (0,0,0,0))
    ss = 4
    e = Image.new("L", (t*ss, t*ss), 0)
    lw = max(1, t*0.006)
    ImageDraw.Draw(e).rounded_rectangle([0,0,t*ss-1,t*ss-1], radius*t*ss, outline=255, width=int(lw*ss))
    e = e.resize((t,t), Image.LANCZOS).point(lambda v: int(v*0.16))
    edge.putalpha(e); edge = Image.composite(Image.new("RGBA",(t,t),(255,255,255,0)), edge, Image.new("L",(t,t),0))
    white = Image.new("RGBA",(t,t),(255,255,255,255)); white.putalpha(e)
    bg.alpha_composite(white)
    mask = rounded_mask(t, [0,0,t,t], radius*t) if radius > 0 else Image.new("L",(t,t),255)
    bg.putalpha(mask)
    out = Image.new("RGBA", (S, S), (0,0,0,0))
    off = (S-t)//2
    if inset > 0:  # soft drop shadow under the tile (macOS style)
        sh = Image.new("RGBA", (S,S), (0,0,0,0))
        a = Image.new("L", (S,S), 0); a.paste(mask.point(lambda v:int(v*0.35)), (off, off+int(S*0.012)))
        sh.putalpha(a.filter(ImageFilter.GaussianBlur(S*0.012)))
        out.alpha_composite(sh)
    out.alpha_composite(bg, (off, off))
    return out

def bare(S, frac=0.94):
    c = Image.new("RGBA", (S,S), (0,0,0,0))
    return place_mark(c, frac, shadow=False)

if __name__ == "__main__":
    out = sys.argv[2]
    tile(1024, inset=0.0).save(out+"/tile_full.png")
    tile(1024, inset=0.098, radius=0.225).save(out+"/tile_mac.png")
    bare(256).save(out+"/bare.png")
