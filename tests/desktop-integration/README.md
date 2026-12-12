# Desktop integration (Linux x64 preview)

Two things live here, and they prove different things:

| What | Needs | Proves |
|---|---|---|
| `test_desktop_and_launcher.py` (a gate; see `tests/README.md`) | nothing graphical | the desktop entry's keys, `StartupWMClass`, and that the launcher passes arguments verbatim and refuses root |
| the **release walkthrough** below | a fresh graphical VM and the exact release `.deb` | that a first-time user can install, find, launch, pin, use and remove OpenBook with the mouse |

Nothing here is evidence for a desktop until the walkthrough has been run on it. As of this
revision it has not been run on any desktop, so `docs/INSTALL.md` names Ubuntu 24.04 LTS
(noble) with stock GNOME as the *target* and claims nothing else.

## Release walkthrough (manual, graphical)

Run it on a **fresh** graphical VM (snapshot before you start) of the one desktop being
claimed: Ubuntu 24.04 LTS, amd64, stock GNOME. Use the exact `.deb` that will be released,
and take its SHA-256 from the release's signed `SHA256SUMS`, not from the VM.

If any step needs a terminal, it is a FAIL and the candidate is BLOCKED. Do not "fix up" the VM
between steps. A step that was not run is `NOT_RUN`, never `PASS`.

| # | Step | PASS when |
|---|---|---|
| 1 | Download | the `.deb` is saved through the browser or file manager and its SHA-256 equals the release's |
| 2 | Install | double-clicking the file opens the graphical installer; **Install** completes after at most a password dialog, with no manual dependency install and no terminal |
| 3 | Application menu | searching the application overview for `OpenBook` shows **one** entry, with the OpenBook icon (not a generic one) |
| 4 | Launch | clicking the entry opens a browser window; the process runs as the signed-in user (not root) |
| 5 | First run | on a fresh profile the window is usable, explains the network choice, and the user makes the choice with the mouse; the UI tells blocked from ready |
| 6 | Dock | the running window is grouped under the OpenBook icon (no second, generic icon); **Add to Favorites** pins it; after closing, clicking the pinned icon launches it again |
| 7 | Browser chooser | OpenBook is listed as a browser in the desktop's Default Applications settings, and installing did **not** change the existing default |
| 8 | External link | with OpenBook chosen as the default browser, clicking an `http(s)` link in another application opens it as a tab of the *running* OpenBook (no second instance) |
| 9 | Uninstall | removing it from the graphical software application succeeds; searching for `OpenBook` finds nothing; the user's profile directory is still there |

Record, for the evidence file: desktop and version (for example GNOME Shell 46.x), OS release
and point version, display server (Wayland or X11), installer and version, the `.deb` SHA-256,
the date, who ran it, and PASS / FAIL / NOT_RUN for each row with a screenshot or log path.
