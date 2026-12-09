"""Render the plastered wall of the Spackle site, and the parts that sit on it.

Every picture is made here from a seeded random height map, lit from the top
left as a photograph would be, so the site uses no stock imagery and loads
nothing from other sites. The output is committed under docs/assets/wall/;
run this again only to change the look, then read the diff of every file.

    python tools/sitewall/render.py                  # everything
    python tools/sitewall/render.py hero knife       # some parts

Needs Python 3.10 or later with numpy, scipy and Pillow. A full run takes a
few minutes. The seed is fixed, so a run with the same library versions
writes the same images.

Parts:
  hero    wall-hero.webp (2x) and wall-hero-1x.webp: the cracked wall behind
          the top of the home page, 2400 by 760 CSS pixels, centred.
          hero-patch-fix.webp, hero-patch-low.webp: the patches the page lays
          over two of its cracks, in the boxes PATCH_BOXES gives.
  tile    wall-tile.webp: a seamless 640 by 640 tile for the rest of the page.
  cards   card-wet.webp, card-setting.webp, card-dry.webp: compound scraped
          into a card, wet pink to dry white, for the confidence labels and
          the install command.
  knife   knife.webp (the tool that lays a patch) and knife-button.webp (the
          copy button).
  logo    logo.png and favicon.png.
  brand   ../social-preview.jpg (the card a shared link shows) and
          ../wordmark.webp (the README header), composed from the wall, its
          Fix patch, the logo and text in Georgia and Segoe UI (or DejaVu).
          Run it after hero and logo.
  sites   crack-a.webp, patch-a.webp, crack-b.webp, patch-b.webp: cracks
          further down the page and the patches that cover them as the page
          scrolls. A crack image is a multiply layer: white leaves the wall
          as it is.
"""
import os
import sys
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter
from scipy import ndimage as ndi

OUT = Path(__file__).resolve().parents[2] / "docs" / "assets" / "wall"
rng = np.random.default_rng(11)
S = 2  # render scale: pictures are made at twice their CSS size

# The hero is 2400 CSS pixels wide and centred, so its x = 1200 is the centre
# of the viewport. Page x 0 at a 1440 pixel viewport is hero x 480.
HERO_W, HERO_H, X0 = 2400, 760, 480
# Patch overlays: (name, left, top, width, height) in hero CSS pixels. The
# page places each at left: calc(50% + (left - 1200)px); top: <top>px.
PATCH_BOXES = {
    "hero-patch-fix": (X0 + 950 - 232, 530 - 110, 464, 220),
    "hero-patch-low": (X0 + 742 - 78, 534, 156, 226),
}


def noise(shape, sigma, wrap=False):
    n = rng.standard_normal(shape).astype(np.float32)
    n = ndi.gaussian_filter(n, sigma, mode="wrap" if wrap else "reflect")
    n -= n.mean()
    return n / (n.std() + 1e-6)


def sigmoid(x):
    return 1 / (1 + np.exp(np.clip(-x, -60, 60)))


def sstep(x):
    x = np.clip(x, 0, 1)
    return x * x * (3 - 2 * x)


def plaster(shape, wrap=False):
    """Height of a plastered wall: sand grain, lumps, broad unevenness, air pits."""
    h = np.zeros(shape, np.float32)
    h += 0.10 * noise(shape, 0.6 * S, wrap)
    h += 0.22 * noise(shape, 1.5 * S, wrap)
    h += 0.40 * noise(shape, 5 * S, wrap)
    h += 0.55 * noise(shape, 22 * S, wrap)
    h += 0.9 * noise(shape, 90 * S, wrap)
    p1 = np.clip(noise(shape, 1.3 * S, wrap) - 3.3, 0, None)
    p2 = np.clip(noise(shape, 2.6 * S, wrap) - 3.6, 0, None)
    h -= 6.0 * p1 + 4.0 * p2
    return h


def trowel(shape, count, amp, wrap=False):
    """Arc-shaped knife strokes: a soft plateau with a ridge where the blade lifted."""
    hgt, wid = shape
    yy, xx = np.mgrid[0:hgt, 0:wid].astype(np.float32)
    h = np.zeros(shape, np.float32)
    for _ in range(count):
        r = rng.uniform(120, 420) * S
        if wrap:
            r = min(r, 0.42 * min(hgt, wid))  # a rim crossing the tile edge would show a seam
        cx = rng.uniform(-0.1, 1.1) * wid
        cy = rng.uniform(-0.1, 1.1) * hgt
        dx, dy = xx - cx, yy - cy
        if wrap:
            dx = (dx + wid / 2) % wid - wid / 2
            dy = (dy + hgt / 2) % hgt - hgt / 2
        d = np.sqrt(dx * dx + dy * dy)
        ang = np.arctan2(dy, dx)
        a0 = rng.uniform(-np.pi, np.pi)
        span = rng.uniform(0.5, 1.4)
        da = np.angle(np.exp(1j * (ang - a0)))
        sector = np.clip(1 - np.abs(da) / span, 0, 1) ** 0.6
        inside = sigmoid((r - d) / (1.2 * S))
        fade = np.clip((r - d) / (r * 0.7), 0, 1)
        h += rng.choice([-1, 1]) * amp * inside * (1 - fade) * sector
    return h


def crack_paths(start, heading, length, step=1.5, wander=0.12, branch_p=0.012, width=1.6, depth=0):
    """A random-walk crack with branches: a list of (points, widths), the main path last."""
    out = []
    pts, ws = [np.array(start, np.float32)], [width]
    ang = heading
    n = int(length / step)
    wv = ndi.gaussian_filter1d(rng.standard_normal(n + 1), 6)
    wv = np.clip(np.exp(0.5 * wv / (wv.std() + 1e-6)), 0.55, 1.6)
    for i in range(n):
        ang += rng.normal(0, wander) + (heading - ang) * 0.04
        if rng.random() < 0.05:
            ang += rng.choice([-1, 1]) * rng.uniform(0.25, 0.6)
        d = np.array([np.cos(ang), np.sin(ang)])
        jitter = rng.normal(0, 0.45) * np.array([-d[1], d[0]])
        p = pts[-1] + step * S * d + jitter * S
        pts.append(p)
        taper = 1 - (i * step) / length
        ws.append(max(0.3, width * (0.35 + 0.65 * taper) * wv[i]))
        if depth < 2 and rng.random() < branch_p:
            out += crack_paths(p, ang + rng.choice([-1, 1]) * rng.uniform(0.5, 1.2),
                               length * rng.uniform(0.12, 0.35), step, wander * 1.2,
                               branch_p * 0.6, ws[-1] * 0.45, depth + 1)
    out.append((np.array(pts), np.array(ws)))
    return out


def carve(h, albedo, paths, keep=None):
    """Cut cracks into the height map: a groove with broken lips and a dark inside."""
    hgt, wid = h.shape
    img = Image.new("F", (wid, hgt), 0.0)
    dr = ImageDraw.Draw(img)
    for pts, ws in paths:
        for a, b, w in zip(pts[:-1], pts[1:], ws[1:]):
            dr.line([tuple(a), tuple(b)], fill=float(w * S), width=1)
    wmap = np.array(img, np.float32)
    core = wmap > 0
    if not core.any():
        return
    dist, idx = ndi.distance_transform_edt(~core, return_indices=True)
    w = ndi.gaussian_filter(np.maximum(wmap[idx[0], idx[1]], 0.5), 2 * S)
    groove = np.exp(-(dist / w) ** 2)
    chip = np.clip(noise(h.shape, 1.4 * S), 0, None)
    lip = np.exp(-(dist / (w * 3.2)) ** 2) * chip
    cut = groove * 6.0 * np.sqrt(w) + lip * 0.9
    shade = np.exp(-(dist / (w * 0.9)) ** 2) * 0.5 + np.exp(-(dist / (w * 5)) ** 2) * 0.06
    if keep is not None:
        cut *= keep
        shade *= keep
    h -= cut
    albedo *= (1 - shade)[..., None]


def blob(shape, cx, cy, rx, ry, rough=0.22, sigma=18):
    """A roughened ellipse as a signed field: positive inside, zero at the edge."""
    hgt, wid = shape
    yy, xx = np.mgrid[0:hgt, 0:wid].astype(np.float32)
    r = np.sqrt(((xx - cx) / rx) ** 2 + ((yy - cy) / ry) ** 2)
    return 1 - r + rough * noise(shape, sigma * S) + 0.02 * noise(shape, 4 * S)


def light(h, albedo, strength=0.9, az=-2.3, el=0.5, wrap=False):
    """Matte plaster under a low light from the top left."""
    if wrap:
        gx = (np.roll(h, -1, 1) - np.roll(h, 1, 1)) / 2
        gy = (np.roll(h, -1, 0) - np.roll(h, 1, 0)) / 2
    else:
        gy, gx = np.gradient(h)
    k = strength / S
    nx, ny = -gx * k, -gy * k
    n = np.sqrt(nx * nx + ny * ny + 1)
    L = np.array([np.cos(az) * np.cos(el), np.sin(az) * np.cos(el), np.sin(el)])
    diffuse = np.clip((nx * L[0] + ny * L[1] + L[2]) / n, 0, None) / L[2]
    shade = 0.42 + 0.58 * diffuse
    cav = np.clip(ndi.gaussian_filter(h, 3 * S, mode="wrap" if wrap else "reflect") - h, 0, None)
    shade *= np.exp(-0.06 * cav)
    return np.clip(albedo * shade[..., None], 0, 1)


def base_albedo(shape, wrap=False):
    a = np.ones(shape + (3,), np.float32) * np.array([0.905, 0.878, 0.835], np.float32)
    a *= (1 + 0.025 * noise(shape, 120 * S, wrap))[..., None]
    a += (0.02 * np.clip(noise(shape, 40 * S, wrap), 0, None))[..., None]
    a *= (1 - 0.035 * np.clip(noise(shape, 0.8 * S, wrap) - 1.6, 0, None))[..., None]
    return a


def patch_layer(h, albedo, m, tint, ridges=True):
    """Spackle over the wall where m > 0: thick inside, feathered thin at the rim."""
    inside = sigmoid(m / 0.03)
    halo = sigmoid((m + 0.14) / 0.06)
    smooth = ndi.gaussian_filter(h, 5 * S)
    hp = smooth * 0.3 + 0.10 * noise(h.shape, 0.7 * S) + 0.22 * noise(h.shape, 3 * S)
    hp += 1.8 * np.clip(m / 0.22, 0, 1) ** 0.7
    if ridges:
        hp += trowel(h.shape, 9, 2.4) * np.clip(m / 0.1, 0, 1)
    hs = h * (1 - halo * 0.6) + smooth * halo * 0.6
    h[:] = hs * (1 - inside) + hp * inside
    tint = np.array(tint, np.float32)
    skim = (halo * (1 - inside))[..., None]
    albedo[:] = albedo * (1 - skim * 0.35) + tint * skim * 0.35
    cover = (inside * np.clip(0.3 + m / 0.15, 0, 1))[..., None]
    albedo[:] = albedo * (1 - cover) + tint * (1 + 0.012 * noise(h.shape, 30 * S))[..., None] * cover
    return inside


def to_image(rgb, alpha=None):
    arr = (np.clip(rgb, 0, 1) * 255 + 0.5).astype(np.uint8)
    if alpha is None:
        return Image.fromarray(arr)
    a = (np.clip(alpha, 0, 1) * 255 + 0.5).astype(np.uint8)
    return Image.fromarray(np.dstack([arr, a]))


def save(im, name, quality=82):
    path = OUT / name
    if name.endswith(".webp"):
        im.save(path, quality=quality, method=6)
    elif name.endswith(".jpg"):
        im.save(path, quality=quality, optimize=True, progressive=True)
    else:
        im.save(path, optimize=True)
    print(f"{name:24} {im.width}x{im.height}  {path.stat().st_size // 1024} KiB")


def render_hero():
    W, H = HERO_W * S, HERO_H * S
    h = plaster((H, W)) + trowel((H, W), 70, 1.6)
    alb = base_albedo((H, W))
    # an old, long-dried repair low on the left
    patch_layer(h, alb, blob((H, W), (X0 + 120) * S, 640 * S, 160 * S, 60 * S, rough=0.3),
                [0.915, 0.893, 0.852], ridges=False)
    # the main crack runs down beside the four steps and ends under the Fix patch
    fix = blob((H, W), (X0 + 950) * S, 530 * S, 140 * S, 66 * S, rough=0.12, sigma=34)
    low = blob((H, W), (X0 + 742) * S, 680 * S, 46 * S, 88 * S, rough=0.12, sigma=20)
    keep = 1 - sigmoid((fix + 0.06) / 0.03)
    paths = crack_paths(((X0 + 905) * S, 96 * S), np.pi / 2 + 0.05, 440, width=1.9, branch_p=0.014)
    paths += crack_paths(((X0 + 1480) * S, 0), np.pi * 0.62, 300, width=1.0, branch_p=0.012)
    # drawn but not carved: it crossed the headline at some widths, and drawing
    # it keeps the random sequence, so every other crack stays where it was
    crack_paths(((X0 - 300) * S, 150 * S), -0.05, 200, width=0.7, branch_p=0.01)
    paths += crack_paths(((X0 + 760) * S, 760 * S), -np.pi / 2 - 0.3, 150, width=1.0)
    paths += crack_paths(((X0 + 1900) * S, 300 * S), np.pi * 0.85, 300, width=1.2, branch_p=0.015)
    paths += crack_paths(((X0 - 300) * S, 0), np.pi / 2 + 0.4, 420, width=1.1, branch_p=0.012)
    carve(h, alb, paths, keep)
    yy, xx = np.ogrid[0:H, 0:W]
    for x, y, filled in [(X0 + 1035, 160, False), (X0 + 1240, 470, True), (X0 + 60, 690, False)]:
        d = np.sqrt((xx - x * S) ** 2 + (yy - y * S) ** 2) / S
        if filled:
            patch_layer(h, alb, 1 - d / (7 + 2 * noise((H, W), 3 * S)), [0.97, 0.958, 0.93], ridges=False)
        else:
            hole = np.exp(-(d / 2.2) ** 2)
            h -= 14 * hole
            h += 1.5 * np.exp(-((d - 3.5) / 1.5) ** 2) * np.clip(noise((H, W), 1 * S), 0, None)
            alb *= (1 - 0.7 * hole)[..., None]
    yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
    fall = (1.03 - 0.07 * np.sqrt(((xx / W) - 0.2) ** 2 + (yy / H) ** 2))[..., None]
    im = to_image(light(h, alb) * fall)
    save(im, "wall-hero.webp", quality=78)
    save(im.resize((HERO_W, HERO_H), Image.LANCZOS), "wall-hero-1x.webp", quality=82)
    # the patches ship as overlays, cut from the same wall with the patch applied
    for name, m in (("hero-patch-fix", fix), ("hero-patch-low", low)):
        hp, ap = h.copy(), alb.copy()
        patch_layer(hp, ap, m, [0.958, 0.947, 0.925])
        rgb = light(hp, ap) * fall
        cover = sigmoid((m + 0.26) / 0.05)
        left, top, w, hh = PATCH_BOXES[name]
        box = (slice(top * S, (top + hh) * S), slice(left * S, (left + w) * S))
        a = cover[box]
        a[:2, :] = a[-2:, :] = a[:, :2] = a[:, -2:] = 0  # nothing may reach the box edge
        save(to_image(rgb[box], a), name + ".webp", quality=85)


def render_tile():
    T = 640 * S
    h = plaster((T, T), wrap=True) + trowel((T, T), 22, 1.6, wrap=True)
    save(to_image(light(h, base_albedo((T, T), wrap=True), wrap=True)), "wall-tile.webp")


def render_cards():
    for name, tint in (("wet", [0.93, 0.70, 0.67]), ("setting", [0.95, 0.84, 0.80]), ("dry", [0.975, 0.966, 0.945])):
        w, hh, pad, rad = 420 * S, 170 * S, 18 * S, 14 * S
        hm = plaster((hh, w)) * 0.3
        al = np.ones((hh, w, 3), np.float32) * np.array(tint, np.float32)
        yy, xx = np.mgrid[0:hh, 0:w].astype(np.float32)
        qx = np.abs(xx - w / 2) - (w / 2 - pad - rad)
        qy = np.abs(yy - hh / 2) - (hh / 2 - pad - rad)
        sd = np.sqrt(np.clip(qx, 0, None) ** 2 + np.clip(qy, 0, None) ** 2) + np.minimum(np.maximum(qx, qy), 0) - rad
        m = (-sd / pad + 0.22 * noise((hh, w), 16 * S) + 0.035 * noise((hh, w), 2 * S)) * 0.4
        patch_layer(hm, al, m, tint)
        save(to_image(light(hm, al), sigmoid(m / 0.012)), f"card-{name}.webp", quality=85)


def shade_metal(h, albedo, metal, shine=40, az=-2.3, el=0.65):
    gy, gx = np.gradient(h)
    n = np.sqrt(gx * gx + gy * gy + 1)
    nx, ny, nz = -gx / n, -gy / n, 1 / n
    L = np.array([np.cos(az) * np.cos(el), np.sin(az) * np.cos(el), np.sin(el)])
    Hv = (L + [0, 0, 1]) / np.linalg.norm(L + [0, 0, 1])
    ndl = np.clip(nx * L[0] + ny * L[1] + nz * L[2], 0, None)
    spec = np.clip(nx * Hv[0] + ny * Hv[1] + nz * Hv[2], 0, None) ** shine
    m = metal[..., None]
    col = albedo * (0.38 + 0.75 * ndl)[..., None] * (1 - 0.25 * m)
    col += (albedo * m + 0.9 * (1 - m)) * (spec * (0.35 + 0.65 * metal))[..., None]
    return np.clip(col, 0, 1)


def knife(W, H, blade_w, tip_h, heel_h, handle_h, ferrule_w):
    """A putty knife seen from above, blade to the left: steel blade, ferrule, orange handle."""
    yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
    cy = H / 2
    half = (tip_h + (heel_h - tip_h) * np.clip(xx / blade_w, 0, 1)) / 2
    corner = 0.12 * tip_h
    cdist = np.sqrt(np.clip(corner - xx, 0, None) ** 2 + np.clip(np.abs(yy - cy) - (half - corner), 0, None) ** 2)
    blade = (xx >= 1) & (xx <= blade_w) & (np.abs(yy - cy) <= half) & (cdist <= corner)
    brushed = ndi.gaussian_filter(rng.standard_normal((H, W)).astype(np.float32), (0.35, 18))
    brushed /= brushed.std() + 1e-6
    scratches = np.clip(ndi.gaussian_filter((rng.random((H, W)) > 0.9985).astype(np.float32), (0.3, 30)) * 40, 0, 1)
    hb = 2.0 * sstep(xx / (0.09 * blade_w)) + 0.035 * brushed - 0.25 * scratches
    v = (yy - cy) / half.clip(1)
    env = 0.74 + 0.2 * np.exp(-(v + 0.35) ** 2 * 2.2) - 0.1 * np.exp(-(v - 0.6) ** 2 * 6) + 0.025 * brushed
    steel = np.dstack([env * 0.93, env * 0.95, env * 0.98])
    smear = sstep((0.13 * blade_w + 0.03 * blade_w * noise((H, W), 0.15 * tip_h) - xx) / (0.04 * blade_w))
    x_f0, x_f1 = blade_w, blade_w + ferrule_w
    fr = heel_h * 0.56
    ferrule = (xx >= x_f0) & (xx <= x_f1) & (np.abs(yy - cy) <= fr)
    hf = 4 + 3.5 * np.sqrt(np.clip(1 - ((yy - cy) / fr) ** 2, 0, 1))
    for ry in (cy - fr * 0.45, cy + fr * 0.45):
        d = np.sqrt((xx - (x_f0 + x_f1) / 2) ** 2 + (yy - ry) ** 2)
        hf += 2.2 * np.sqrt(np.clip(1 - (d / (0.16 * fr)) ** 2, 0, 1))
    hr = handle_h / 2
    hw = hr * (1 - 0.12 * (xx - x_f1) / (W - 2 - x_f1))
    ux = np.clip(xx - (W - 2 - hr), 0, None)
    handle = (xx >= x_f1) & (np.abs(yy - cy) <= hw) & (np.sqrt(ux ** 2 + (np.abs(yy - cy) * (ux > 0)) ** 2) <= hw)
    handle &= np.sqrt((xx - (W - 2 - 1.25 * hr)) ** 2 + (yy - cy) ** 2) >= 0.32 * hr  # hang hole
    hh = 4 + 9 * np.sqrt(np.clip(1 - ((yy - cy) / hw.clip(1)) ** 2, 0, 1)) * np.sqrt(np.clip(1 - (ux / hr) ** 2, 0, 1))
    h = np.where(blade, hb, 0) + np.where(ferrule, hf, 0) + np.where(handle, hh + 0.04 * noise((H, W), 1.5), 0)
    h = ndi.gaussian_filter(h, 0.7)
    alb = np.zeros((H, W, 3), np.float32)
    alb[blade] = (steel * (1 - smear[..., None]) + np.array([0.95, 0.94, 0.91]) * smear[..., None])[blade]
    alb[ferrule] = [0.70, 0.66, 0.58]
    alb[handle] = (np.array([0.78, 0.30, 0.10]) * (1 + 0.03 * noise((H, W), 8))[..., None])[handle]
    metal = np.where(blade, 1.0 - smear, 0) + np.where(ferrule, 0.8, 0)
    col = shade_metal(h, alb, metal.astype(np.float32))
    return col, ndi.gaussian_filter((blade | ferrule | handle).astype(np.float32), 0.6)


def render_knife():
    R = 4  # made at 4x, saved at 2x
    for name, size, kw in (
        ("knife-button", (132, 44), dict(blade_w=78, tip_h=40, heel_h=22, handle_h=17, ferrule_w=9)),
        ("knife", (220, 70), dict(blade_w=120, tip_h=66, heel_h=34, handle_h=26, ferrule_w=14)),
    ):
        col, a = knife(size[0] * R, size[1] * R, **{k: v * R for k, v in kw.items()})
        save(to_image(col, a).resize((size[0] * 2, size[1] * 2), Image.LANCZOS), name + ".webp", quality=90)


def render_logo():
    """The logo's zigzag crack in a plaster chip, with a putty knife across it."""
    global S
    S, N = 4, 176  # a 44-unit box at 4x
    h = plaster((N, N)) * 0.9
    alb = base_albedo((N, N))
    pts = np.array([(10, 6), (17, 16), (13, 23), (22, 31), (19, 38)], np.float32) * (N / 44)
    dense = [p + (q - p) * k / 24 + rng.normal(0, 0.9, 2) for p, q in zip(pts[:-1], pts[1:]) for k in range(24)]
    dense.append(pts[-1])
    carve(h, alb, [(np.array(dense), np.array([0.55] * (len(dense) - 1) + [0.35]))])
    lit = light(h, alb, strength=1.1)
    yy, xx = np.mgrid[0:N, 0:N].astype(np.float32)
    r = 7 * N / 44
    qx = np.abs(xx - N / 2) - (N / 2 - r - 2)
    qy = np.abs(yy - N / 2) - (N / 2 - r - 2)
    sd = np.sqrt(np.clip(qx, 0, None) ** 2 + np.clip(qy, 0, None) ** 2) + np.minimum(np.maximum(qx, qy), 0) - r
    sd += 0.5 * noise((N, N), 5)
    lit *= (1 - 0.18 * np.exp(-((sd + 3) / 3) ** 2))[..., None]
    base = to_image(lit, np.clip(0.5 - sd, 0, 1))
    u = N / 44
    kc, ka = knife(int(36 * u), int(14 * u), blade_w=int(17 * u), tip_h=int(13.5 * u),
                   heel_h=int(8 * u), handle_h=int(6.5 * u), ferrule_w=int(2.6 * u))
    kim = to_image(kc, ka).rotate(18, resample=Image.BICUBIC, expand=True)
    shadow = Image.new("RGBA", kim.size, (0, 0, 0, 0))
    shadow.putalpha(kim.getchannel("A").point(lambda v: int(v * 0.45)))
    shadow = shadow.filter(ImageFilter.GaussianBlur(3))
    at = (int(24.5 * u - kim.width / 2), int(23.5 * u - kim.height / 2))
    base.alpha_composite(shadow, (at[0] + 3, at[1] + 4))
    base.alpha_composite(kim, at)
    save(base.resize((88, 88), Image.LANCZOS), "logo.png")
    save(base.resize((64, 64), Image.LANCZOS), "favicon.png")
    S = 2


def render_sites():
    for name, size, start, heading, length in (
        ("a", (560, 200), (24, 110), -0.04, 500),
        ("b", (260, 380), (130, 14), np.pi / 2 + 0.05, 340),
    ):
        W, H = size[0] * S, size[1] * S
        h = plaster((H, W))
        alb = base_albedo((H, W))
        flat = light(h, alb)
        for _ in range(60):  # draw again until the crack stays inside its canvas
            paths = crack_paths((start[0] * S, start[1] * S), heading, length, wander=0.08, width=1.5, branch_p=0.007)
            p = np.concatenate([q for q, _ in paths])
            if p[:, 0].min() > 12 * S and p[:, 0].max() < W - 12 * S and p[:, 1].min() > 12 * S and p[:, 1].max() < H - 12 * S:
                break
        carve(h, alb, paths)
        cracked = light(h, alb)
        ratio = np.clip(cracked.mean(-1) / np.clip(flat.mean(-1), 1e-3, None), 0, 1)
        save(Image.fromarray((ratio * 255 + 0.5).astype(np.uint8)), f"crack-{name}.webp", quality=85)
        # the patch follows the crack, the way compound is knifed along one
        img = Image.new("L", (W, H), 0)
        main = paths[-1][0]
        smooth = np.stack([ndi.gaussian_filter1d(main[:, 0], 25), ndi.gaussian_filter1d(main[:, 1], 25)], 1)
        ImageDraw.Draw(img).line([tuple(q) for q in smooth], fill=255, width=1)
        dist = ndi.distance_transform_edt(np.array(img) == 0)
        m = 0.5 * (1 - dist / (30 * S) + 0.3 * noise((H, W), 26 * S) + 0.05 * noise((H, W), 3 * S))
        patch_layer(h, alb, m, [0.945, 0.93, 0.9])
        save(to_image(light(h, alb), sigmoid((m + 0.16) / 0.05)), f"patch-{name}.webp", quality=85)


def font(names, size):
    """The first of the named font files found in the system font folders."""
    from PIL import ImageFont
    dirs = [Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts", Path("/usr/share/fonts"),
            Path("/Library/Fonts"), Path("/System/Library/Fonts")]
    for d in dirs:
        for n in names:
            for p in [d / n, *d.rglob(n)] if d.is_dir() else []:
                if p.is_file():
                    return ImageFont.truetype(str(p), size)
    sys.exit(f"none of the fonts {', '.join(names)} was found; install one of them to render the brand pictures")


SERIF = ["georgiab.ttf", "Georgia Bold.ttf", "DejaVuSerif-Bold.ttf"]
SANS_BOLD = ["segoeuib.ttf", "Arial Bold.ttf", "DejaVuSans-Bold.ttf"]
SANS = ["segoeui.ttf", "Arial.ttf", "DejaVuSans.ttf"]


def wall_with_patch():
    """The 1x hero wall with the Fix patch laid on, as the site shows it after the knife sweep."""
    wall = Image.open(OUT / "wall-hero-1x.webp").convert("RGBA")
    patch = Image.open(OUT / "hero-patch-fix.webp").convert("RGBA")
    left, top, w, h = PATCH_BOXES["hero-patch-fix"]
    wall.alpha_composite(patch.resize((w, h), Image.LANCZOS), (left, top))
    return wall


def render_brand():
    """social-preview.jpg (the card a shared link shows) and wordmark.webp (the README header),
    composed from the committed wall, its Fix patch, the logo and real text. Run after hero and logo."""
    ink, muted_ink, knife_orange = (31, 24, 19), (74, 64, 55), (196, 80, 27)
    logo = Image.open(OUT / "logo.png").convert("RGBA")

    # Social card: the wall around the main crack and its patch, the pitch on the left.
    wall = wall_with_patch()
    card = wall.crop((450, 70, 450 + 1280, 70 + 640))
    shade = Image.new("RGBA", card.size, (0, 0, 0, 0))
    ImageDraw.Draw(shade).rectangle((0, 0, 760, 640), fill=(236, 230, 220, 70))
    card.alpha_composite(shade.filter(ImageFilter.GaussianBlur(40)))
    d = ImageDraw.Draw(card)
    card.alpha_composite(logo.resize((96, 96), Image.LANCZOS), (72, 64))
    d.text((186, 78), "spackle", font=font(SANS_BOLD, 64), fill=ink)
    head = font(SERIF, 66)
    for i, line in enumerate(["Finds the cracks.", "Proves they are real.", "Patches them."]):
        d.text((72, 214 + i * 82), line, font=head, fill=knife_orange if i == 2 else ink)
    d.text((74, 486), "Agentic security and debugging for code, running apps", font=font(SANS, 30), fill=muted_ink)
    d.text((74, 526), "and infrastructure you own. Open source, Apache-2.0.", font=font(SANS, 30), fill=muted_ink)
    save(card.convert("RGB"), "../social-preview.jpg", quality=88)

    # Wordmark: a plaster chip with the logo, the name and the four verbs, centred.
    W, H = 1040, 264  # 2x of the 520 by 132 the README shows
    mark = Image.open(OUT / "wall-tile.webp").convert("RGBA").crop((0, 0, W, H))
    d = ImageDraw.Draw(mark)
    name, size = font(SANS_BOLD, 96), 104
    nw = d.textlength("spackle", font=name)
    x0 = int((W - (size + 22 + nw)) / 2)
    mark.alpha_composite(logo.resize((size, size), Image.LANCZOS), (x0, 30))
    d.text((x0 + size + 22, 28), "spackle", font=name, fill=ink)
    verbs = font(SERIF, 30)
    words = ["Find it.", "Prove it.", "Explain it.", "Fix it."]
    gap = d.textlength("   ", font=verbs)
    total = sum(d.textlength(v, font=verbs) for v in words) + gap * (len(words) - 1)
    x = (W - total) / 2
    for i, v in enumerate(words):
        d.text((x, 176), v, font=verbs, fill=knife_orange if i == 3 else muted_ink)
        x += d.textlength(v, font=verbs) + gap
    radius = Image.new("L", mark.size, 0)
    ImageDraw.Draw(radius).rounded_rectangle((0, 0, W - 1, H - 1), radius=28, fill=255)
    mark.putalpha(radius)
    save(mark, "../wordmark.webp", quality=88)


PARTS = {"hero": render_hero, "tile": render_tile, "cards": render_cards,
         "knife": render_knife, "logo": render_logo, "sites": render_sites, "brand": render_brand}


def main(args):
    unknown = [a for a in args if a not in PARTS]
    if unknown:
        sys.exit(f"unknown part {', '.join(unknown)}; choose from {', '.join(PARTS)}")
    OUT.mkdir(parents=True, exist_ok=True)
    for name, fn in PARTS.items():
        if not args or name in args:
            fn()


if __name__ == "__main__":
    main(sys.argv[1:])
