#!/usr/bin/python3
# SPDX-License-Identifier: MPL-2.0
"""A stand-in for the OpenBook browser. It is NOT a browser.

It exists only so that tests/desktop-integration/verify_installed_deb.py can be exercised
before a real build exists. It shows what the verifier observes of a browser, and nothing more:

  * a GTK window whose X11 class is the remoting name "openbook" (WM_CLASS "Navigator",
    "openbook", as Firefox sets it), so the window manager can group it under openbook.desktop;
  * one process per profile: a second invocation hands its arguments to the running one over a
    unix socket and exits, the way Gecko remoting does for `openbook <url>`;
  * a profile directory under $HOME (~/.openbook-standin) that removing the package must leave alone;
  * one HTTP GET for every URL it is given, so a local server can see that a "tab" was opened.

It reads and writes nothing outside $HOME/.openbook-standin and contacts only the URLs it is given.
"""
import json
import os
import socket
import sys
import threading
import time
import urllib.request

HOME = os.environ.get("HOME", "/")
PROFILE = os.path.join(HOME, ".openbook-standin")
SOCK = os.path.join(PROFILE, "instance.sock")
EVENTS = os.path.join(PROFILE, "events.jsonl")
URL_PREFIXES = ("http://", "https://", "file://")


def event(kind, **kw):
    rec = {"kind": kind, "pid": os.getpid(), "t": round(time.time(), 3)}
    rec.update(kw)
    with open(EVENTS, "a") as fh:
        fh.write(json.dumps(rec) + "\n")


def hand_over(args):
    """Give args to the running instance. True when one took them."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect(SOCK)
    except OSError:
        s.close()
        return False
    try:
        s.sendall((json.dumps(args) + "\n").encode())
        return s.makefile().readline().strip() == "ok"
    except OSError:
        return False
    finally:
        s.close()


def fetch(url):
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=10) as resp:
            body = resp.read(65536)
            event("fetched", url=url, status=resp.status, bytes=len(body))
    except Exception as exc:  # noqa: BLE001 - the stand-in only reports
        event("fetch-failed", url=url, error=repr(exc))


def run(args):
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, GLib, Gtk

    GLib.set_prgname("openbook")
    Gdk.set_program_class("openbook")
    try:
        os.unlink(SOCK)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(SOCK)
    srv.listen(8)

    win = Gtk.Window(title="OpenBook (stand-in, not a browser) - Welcome")
    win.set_wmclass("Navigator", "openbook")
    win.set_icon_name("openbook")
    win.set_default_size(720, 360)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10, margin=16)
    heading = Gtk.Label()
    heading.set_markup("<big><b>Welcome to OpenBook (stand-in)</b></big>")
    status = Gtk.Label(label="Status: BLOCKED until you choose (stand-in text, not the real UI)")
    button = Gtk.Button(label="Start Browsing")
    notebook = Gtk.Notebook()

    def start_browsing(_btn):
        event("start-browsing")
        status.set_text("Status: READY (stand-in)")

    button.connect("clicked", start_browsing)
    for w in (heading, status, button, notebook):
        box.pack_start(w, False, False, 0)
    win.add(box)
    win.connect("destroy", Gtk.main_quit)
    win.show_all()

    def open_urls(urls):
        for u in urls:
            if not u.startswith(URL_PREFIXES):
                continue
            notebook.append_page(Gtk.Label(label=u), Gtk.Label(label=u[:28]))
            notebook.show_all()
            event("tab", url=u, tabs=notebook.get_n_pages())
            threading.Thread(target=fetch, args=(u,), daemon=True).start()
        return False

    def serve():
        while True:
            conn, _ = srv.accept()
            try:
                got = json.loads(conn.makefile().readline())
                GLib.idle_add(open_urls, got)
                conn.sendall(b"ok\n")
            except Exception as exc:  # noqa: BLE001
                event("remote-error", error=repr(exc))
            finally:
                conn.close()

    threading.Thread(target=serve, daemon=True).start()
    event("start", args=args)
    GLib.idle_add(open_urls, args)
    Gtk.main()
    event("exit")
    try:
        os.unlink(SOCK)
    except OSError:
        pass
    return 0


def main(argv):
    if "--version" in argv[1:]:
        print("OpenBook stand-in 162.0 (not a browser)")
        return 0
    os.makedirs(PROFILE, exist_ok=True)
    if hand_over(argv[1:]):
        return 0
    return run(argv[1:])


if __name__ == "__main__":
    sys.exit(main(sys.argv))
