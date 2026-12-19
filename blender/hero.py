"""AgentShield hero scene: an ink-blue shield engraved with a guilloche rosette, inside a
slowly turning banknote-style seal. Renders headless with Cycles on CPU.

    blender -b -P blender/hero.py -- --still web/assets/render/hero.png --size 1200
    blender -b -P blender/hero.py -- --frames /tmp/frames/ --size 640 --count 96
    blender -b -P blender/hero.py -- --og web/assets/render/og.png

Everything is generated from math in this file: no downloaded models or textures.
"""
import argparse
import math
import sys

import bpy
from mathutils import Vector

argv = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else []
ap = argparse.ArgumentParser()
ap.add_argument("--still")
ap.add_argument("--frames")
ap.add_argument("--og")
ap.add_argument("--size", type=int, default=1200)
ap.add_argument("--count", type=int, default=96)
ap.add_argument("--samples", type=int, default=64)
ap.add_argument("--step", type=int, default=1)
args = ap.parse_args(argv)

INK = (0.0116, 0.0232, 0.0648, 1)          # #1B2A4A in linear
MINT = (0.346, 0.429, 0.392, 1)             # #9FB0A8
PAPER = (0.791, 0.838, 0.791, 1)            # #E6ECE6
GREEN = (0.0284, 0.159, 0.111, 1)           # #2F6F5E
RED = (0.578, 0.0307, 0.0242, 1)            # #C8312B

# ------------------------------------------------------------------ reset
bpy.ops.wm.read_factory_settings(use_empty=True)
scene = bpy.context.scene
scene.render.engine = "CYCLES"
scene.cycles.device = "CPU"
scene.cycles.samples = args.samples
scene.cycles.use_denoising = False        # this Blender build has no OpenImageDenoise
scene.cycles.max_bounces = 6
scene.render.film_transparent = True
scene.view_settings.view_transform = "Standard"
scene.view_settings.look = "None"


def material(name, color, metallic=0.0, rough=0.4, coat=0.0, emission=None):
    m = bpy.data.materials.new(name)
    m.use_nodes = True
    b = m.node_tree.nodes["Principled BSDF"]
    b.inputs["Base Color"].default_value = color
    b.inputs["Metallic"].default_value = metallic
    b.inputs["Roughness"].default_value = rough
    if "Coat Weight" in b.inputs:
        b.inputs["Coat Weight"].default_value = coat
    if emission:
        b.inputs["Emission Color"].default_value = emission
        b.inputs["Emission Strength"].default_value = 1.5
    return m


M_INK = material("ink", INK, metallic=0.35, rough=0.28, coat=0.6)
M_ENGRAVE = material("engrave", MINT, metallic=1.0, rough=0.22)
M_SEAL = material("seal", GREEN, metallic=0.85, rough=0.3)
M_SEAL2 = material("seal2", INK, metallic=0.6, rough=0.35)
M_CHECK = material("check", PAPER, metallic=0.2, rough=0.35, coat=0.3)
M_BACK = material("back", (0.9, 0.93, 0.9, 1), rough=0.9)


# ------------------------------------------------------------------ geometry helpers
def curve_from_points(name, pts, bevel, mat, closed=True, res=0):
    cu = bpy.data.curves.new(name, "CURVE")
    cu.dimensions = "3D"
    cu.bevel_depth = bevel
    cu.bevel_resolution = 2
    sp = cu.splines.new("POLY")
    sp.points.add(len(pts) - 1)
    for p, (x, y, z) in zip(sp.points, pts):
        p.co = (x, y, z, 1)
    sp.use_cyclic_u = closed
    ob = bpy.data.objects.new(name, cu)
    ob.data.materials.append(mat)
    bpy.context.collection.objects.link(ob)
    return ob


def trochoid(R, r, d, scale, z=0.0, steps=1800, epi=False):
    turns = r // math.gcd(R, r)
    out = []
    for i in range(steps):
        t = 2 * math.pi * turns * i / steps
        if epi:
            x = (R + r) * math.cos(t) - d * math.cos((R + r) / r * t)
            y = (R + r) * math.sin(t) - d * math.sin((R + r) / r * t)
        else:
            x = (R - r) * math.cos(t) + d * math.cos((R - r) / r * t)
            y = (R - r) * math.sin(t) - d * math.sin((R - r) / r * t)
        out.append((x * scale, y * scale, z))
    return out


def shield_outline(w=0.92, h=1.62, n=160):
    """Heater shield: slightly arched top, straight sides, then a curve into the point."""
    top = h * 0.45
    knee = top - h * 0.36
    bottom = top - h
    pts = []
    for i in range(41):
        x = -w + 2 * w * i / 40
        pts.append((x, top + 0.05 * (1 - (x / w) ** 2), 0))
    for i in range(1, 11):
        pts.append((w, top - (top - knee) * i / 10, 0))
    for i in range(1, n // 2):
        t = i / (n // 2)
        pts.append((w * math.cos(t * math.pi / 2) ** 0.8, knee - (knee - bottom) * t ** 1.15, 0))
    pts.append((0, bottom, 0))
    right = pts[41:]
    for x, y, z in reversed(right[:-1]):
        pts.append((-x, y, z))
    for i in range(9, 0, -1):
        pass
    return pts


def shield_mesh(name, pts, depth, mat):
    import bmesh
    me = bpy.data.meshes.new(name)
    bm = bmesh.new()
    verts = [bm.verts.new((x, y, -depth)) for x, y, _ in pts]
    face = bm.faces.new(verts)
    bmesh.ops.recalc_face_normals(bm, faces=[face])
    if face.normal.z < 0:
        face.normal_flip()
    ext = bmesh.ops.extrude_face_region(bm, geom=[face])
    top = [v for v in ext["geom"] if isinstance(v, bmesh.types.BMVert)]
    bmesh.ops.translate(bm, verts=top, vec=(0, 0, 2 * depth))
    bm.to_mesh(me)
    bm.free()
    ob = bpy.data.objects.new(name, me)
    bpy.context.collection.objects.link(ob)
    mod = ob.modifiers.new("bevel", "BEVEL")
    mod.width = 0.05
    mod.segments = 5
    mod.limit_method = "ANGLE"
    me.materials.append(mat)
    for poly in me.polygons:
        poly.use_smooth = True
    ob.data.use_auto_smooth = True
    return ob


# ------------------------------------------------------------------ build
root = bpy.data.objects.new("rig", None)
bpy.context.collection.objects.link(root)

shield = shield_mesh("shield", shield_outline(), 0.12, M_INK)
shield.parent = root

# engraved rosettes on the face, sized to stay inside the outline
for k, (R, r, d, s) in enumerate([(84, 7, 5, 0.0058), (84, 6, 4, 0.0049), (60, 5, 3, 0.0046)]):
    ob = curve_from_points(f"rosette{k}", trochoid(R, r, d, s, z=0.125 + 0.004 * k, epi=True), 0.0035, M_ENGRAVE)
    ob.location = (0, 0.12, 0)
    ob.parent = root

# check mark in raised paper-coloured enamel
check = [(-0.28, 0.12, 0.15), (-0.07, -0.1, 0.15), (0.3, 0.33, 0.15)]
ck = curve_from_points("check", check, 0.055, M_CHECK, closed=False)
ck.data.bevel_resolution = 6
ck.parent = root

# seal ring: epitrochoid bands around the shield
seal = bpy.data.objects.new("seal", None)
bpy.context.collection.objects.link(seal)
for k, (R, r, d, s, mat, bev) in enumerate([
    (96, 6, 8, 0.0148, M_SEAL, 0.007), (96, 4, 7, 0.0156, M_SEAL2, 0.005), (108, 9, 4, 0.0150, M_ENGRAVE, 0.004),
]):
    ob = curve_from_points(f"seal{k}", trochoid(R, r, d, s, z=-0.18 - 0.02 * k, steps=2600, epi=True), bev, mat)
    ob.parent = seal

# No floor: a shadow catcher darkens the whole transparent frame, which shows as a grey square on the page.
floor = None

# ------------------------------------------------------------------ light and camera
def area(name, loc, energy, size, color=(1, 1, 1)):
    l = bpy.data.lights.new(name, "AREA")
    l.energy = energy
    l.size = size
    l.color = color
    ob = bpy.data.objects.new(name, l)
    ob.location = loc
    bpy.context.collection.objects.link(ob)
    d = Vector((0, 0, 0)) - Vector(loc)
    ob.rotation_euler = d.to_track_quat("-Z", "Y").to_euler()


area("key", (2.6, 2.4, 4.2), 520, 3.0, (1.0, 0.98, 0.95))
area("fill", (-3.2, -1.0, 3.0), 180, 4.0, (0.85, 0.92, 1.0))
area("rim", (0.0, 3.5, -0.4), 260, 2.0, (0.8, 1.0, 0.92))

world = bpy.data.worlds.new("w")
world.use_nodes = True
world.node_tree.nodes["Background"].inputs["Color"].default_value = (0.78, 0.82, 0.8, 1)
world.node_tree.nodes["Background"].inputs["Strength"].default_value = 0.55
scene.world = world

cam_data = bpy.data.cameras.new("cam")
cam_data.lens = 70
cam = bpy.data.objects.new("cam", cam_data)
cam.location = (0.0, -1.0, 6.6)
bpy.context.collection.objects.link(cam)
cam.rotation_euler = (math.atan2(1.0, 6.6), 0.0, 0.0)
scene.camera = cam


def pose(f, count):
    """Frame f of a seamless loop."""
    t = f / count
    root.rotation_euler = (math.radians(8) * math.sin(2 * math.pi * t), math.radians(16) * math.sin(2 * math.pi * t + 0.6), 0)
    seal.rotation_euler = (0, 0, -2 * math.pi * t / 6)   # the seal turns one sixth per loop: its 6-fold symmetry makes it seamless


def render_to(path, size, w=None):
    scene.render.resolution_x = w or size
    scene.render.resolution_y = size
    scene.render.resolution_percentage = 100
    scene.render.image_settings.file_format = "PNG"
    scene.render.image_settings.color_mode = "RGBA"
    scene.render.filepath = path
    bpy.ops.render.render(write_still=True)


if args.still:
    pose(args.count * 0.18, args.count)
    render_to(args.still, args.size)
if args.og:
    # The social image is the transparent still composited onto the paper colour (see scripts/make_og.py).
    pass
if args.frames:
    import os
    for f in range(0, args.count, args.step):
        out = f"{args.frames}/f{f:04d}.png"
        if os.path.exists(out):
            continue
        pose(f, args.count)
        render_to(out, args.size)
