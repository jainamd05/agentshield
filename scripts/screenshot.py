"""Screenshot pages of the running control room with WebKitGTK (no Chrome download needed).

    xvfb-run -a /usr/bin/python3.12 scripts/screenshot.py http://127.0.0.1:8765 out_dir route1 route2 ...
Each route is a hash path such as "#/lab". Writes <out_dir>/<name>.png at 1440 px wide, full page.
"""
import sys
import gi

gi.require_version("Gtk", "3.0")
gi.require_version("WebKit2", "4.1")
from gi.repository import GLib, Gtk, WebKit2  # noqa: E402

base, out, routes = sys.argv[1], sys.argv[2], sys.argv[3:]
WIDTH = int(GLib.getenv("SHOT_WIDTH") or 1440)
WAIT = int(GLib.getenv("SHOT_WAIT_MS") or 3500)
ZOOM = float(GLib.getenv("SHOT_ZOOM") or 1)      # 2 renders a 600 px wide layout at double resolution when SHOT_WIDTH=1200
JS = GLib.getenv("SHOT_JS") or ""                # optional script to run (clicks etc.) before the snapshot
JS_WAIT = int(GLib.getenv("SHOT_JS_WAIT_MS") or 1500)

win = Gtk.OffscreenWindow()
win.set_default_size(WIDTH, 900)
view = WebKit2.WebView()
settings = view.get_settings()
settings.set_enable_developer_extras(True)
settings.set_enable_webgl(True)
settings.set_enable_media(True)
view.set_zoom_level(ZOOM)
win.add(view)
win.show_all()
queue = list(routes)


def name_of(route: str) -> str:
    r = route.replace("#/", "").split("?")[0].strip("/") or "overview"
    return r.replace("/", "-") + (GLib.getenv("SHOT_SUFFIX") or "")


def next_page():
    if not queue:
        Gtk.main_quit()
        return False
    route = queue[0]
    # a query string forces a full load (a hash-only change never reports FINISHED)
    view.load_uri(f"{base}/?shot={len(queue)}{route}")
    return False


def snap():
    route = queue.pop(0)

    def done(v, res):
        try:
            surf = v.get_snapshot_finish(res)
            surf.write_to_png(f"{out}/{name_of(route)}.png")
            print("saved", name_of(route))
        except Exception as exc:  # keep going
            print("failed", route, exc)
        GLib.idle_add(next_page)

    view.get_snapshot(WebKit2.SnapshotRegion.FULL_DOCUMENT, WebKit2.SnapshotOptions.NONE, None, done)
    return False


def run_js_then_snap():
    view.evaluate_javascript(JS, -1, None, None, None, None, None)
    GLib.timeout_add(JS_WAIT, snap)
    return False


def on_load(v, ev):
    if ev == WebKit2.LoadEvent.FINISHED:
        GLib.timeout_add(WAIT, run_js_then_snap if JS else snap)


view.connect("load-changed", on_load)
GLib.idle_add(next_page)
GLib.timeout_add(180000, Gtk.main_quit)
Gtk.main()
