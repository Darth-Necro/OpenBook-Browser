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

## Installed-package verifier (headless, clean Ubuntu 24.04 container)

`verify_installed_deb.py` installs the exact `.deb` the way a person would (`apt-get install /path/openbook.deb`)
into containers made from the digest-pinned Ubuntu 24.04 image (the pin in `tests/leak/capture/harness.py` and
`build/docker/`), and writes a JSON report plus a log per step. It is what to run against the real release `.deb`
before the graphical walkthrough above; it does not replace that walkthrough.

```bash
# needs: Docker (daemon reachable, the pinned image already pulled), dpkg-deb, the Ubuntu archive reachable from containers
python3 tests/desktop-integration/verify_installed_deb.py --deb /path/to/openbook-<version>-linux-x64.deb --out evidence/desktop-verify
python3 tests/desktop-integration/verify_installed_deb.py --self-test    # builds a stand-in .deb; proves the mechanics only
python3 -I tests/desktop-integration/verify_installed_deb.py --unit      # offline parser checks, no Docker
```

Containers are limited to 2 CPUs at a low CPU weight and 3 GB (`--cpus`, `--cpu-shares`, `--memory`), so it can run
beside a build. Downloaded `.deb`s are cached in a host directory (`--apt-cache`). Containers are removed afterwards
(`--keep` leaves them). Exit 0: no step failed (read the report, NOT_RUN steps remain); 1: a step failed; 77: could not
run (the report names the missing prerequisite).

| Step | What it shows | Evidence |
|---|---|---|
| `deb_identity` | SHA-256, control fields, exactly the members control/postinst/postrm/prerm, one menu entry, `deb_binding` policy, and no maintainer script that names `update-alternatives`, `x-www-browser`, `xdg-settings`, `xdg-mime`, `mimeapps`, `gsettings`, `dconf`, `gtk-launch`, `xdg-open` or the browser binary | package |
| `apt_dependency_resolution` | in a **clean** container only `apt-get install`: every package apt pulled in with its archive component, the Depends-only set (GDebi-style) versus the default, sizes | package |
| `payload_library_closure` | every `DT_NEEDED` of every shipped ELF resolves from the payload or an installed package, glibc and libstdc++ symbol versions fit; for the real browser also `ldd` | package |
| `closure_removal` | `apt-get remove` with no cache helpers installed leaves no file behind | package |
| `session_environment`, `session_install` | desktop baseline (desktop-file-utils, shared-mime-info, xdg-utils) plus a test harness, a user who chose another browser, a user who chose nothing, then the `.deb` | environment |
| `default_browser_unchanged_by_install` | an **explicit** choice survives the install: for a user who chose another browser, `xdg-settings`, `xdg-mime`, `gio mime` and `~/.config/mimeapps.list` are identical before and after; the `x-www-browser` / `gnome-www-browser` alternatives, the system mimeapps files and root's mimeapps are untouched; OpenBook is listed as a registered handler beside the existing browser. For a user who chose nothing, answers that move to `openbook.desktop` are recorded in `warnings`, not failed (see below) | package |
| `desktop_entry`, `icons`, `menu_and_mime_cache` | `desktop-file-validate`, exactly one entry, every hicolor size valid, the icon cache and `mimeinfo.cache` list OpenBook | package |
| `installed_permissions` | CLAUDE.md invariant 6 on the **installed** tree: `build/scripts/verify_release_permissions.py --root /usr/lib/openbook --full` (the checker `package.sh` runs on the staged tree) run inside the container, `openbook.cfg` / `policies.json` / `defaults/pref/*.js` / `omni.ja` cannot be written or appended to by the unprivileged user, and every other path the package owns (launcher, `.desktop`, icons) is root-owned, not group/other-writable and not setuid | package |
| `x_session` | Xvfb + openbox + a D-Bus session bus, as an unprivileged user (NOT GNOME, NOT KDE) | environment |
| `launch_as_root_refused` | the installed launcher refuses root | stand-in / real browser |
| `first_launch` | `/usr/bin/openbook` as an unprivileged user with a fresh HOME; the window's `WM_CLASS`, `_NET_WM_PID`, `_GTK_APPLICATION_ID` against `StartupWMClass` | stand-in / real browser |
| `first_run_screenshot` | an X screenshot of the first-run window before any key or click is sent (`screenshots/first-run.png`), taken once a window title names the Welcome page (real browser) and retaken until it has content and stops changing; with `--first-run-keys` and/or `--first-run-click`, the input goes to the activated window and a second screenshot follows (`first-run-after-choice.png`, the window titles, and whether the screen changed). A person must read them | stand-in / real browser |
| `choose_openbook_with_user_tools` | `xdg-settings set default-web-browser openbook.desktop` in the throwaway profile | package |
| `link_xdg_open`, `link_gtk_launch` | a link opened by `xdg-open` / `gtk-launch openbook` is taken by the **running** process (no second main process, same window set) and the local web server sees the request | stand-in / real browser |
| `relaunch_from_desktop_entry` | after closing, `gtk-launch openbook` (what a dock icon runs) starts it again in the same profile | stand-in / real browser |
| `uninstall` | `apt-get remove`: the `.desktop`, icons, `mimeinfo.cache` lines and icon-cache entry are gone, the profile stays, `dpkg --audit` is clean, purge too | package |

About the default browser. With no entry in `~/.config/mimeapps.list`, `xdg-mime`, `xdg-settings` and `gio` answer with the
first handler registered in `mimeinfo.cache` (alphabetical), so installing *any* browser package that registers
`x-scheme-handler/http(s)` can change that implicit answer; registering is also what puts OpenBook in the chooser. The verifier
therefore fails only on an explicit selection that changed, and lists every implicit shift under `warnings` in the report. It also
emulates the stock Ubuntu 24.04 GNOME system list (the real `/usr/share/applications/gnome-mimeapps.list` of the published
`gnome-session-common` package, the session variable `XDG_CURRENT_DESKTOP=ubuntu:GNOME`, a fixture browser that list ranks) and
records that the default does not move, and that without the list it would have; that is an emulation of the list file, not a
GNOME run.

Always `NOT_RUN`, whatever else happens, because they need a real graphical session: `graphical_installer`,
`app_menu_search`, `dock_pinning`, `browser_chooser_gui`, `first_run_choice_by_mouse`. Do those with the walkthrough.

`report.json` carries the `.deb` SHA-256, the container's OS release (`Ubuntu 24.04.x LTS`), the display server and window
manager, the image digest, every package apt pulled in, `payload_kind` (`stand-in`, `real-browser` or `unrecognized`), `warnings`
(for example the implicit default-browser shifts above) and `headless_evidence_complete_on_real_browser` (true only for a real
browser payload where every headless step passed and only the five GUI steps are NOT_RUN). `release_walkthrough_complete` is
always false: the graphical walkthrough is a separate record on a real desktop. A stand-in run ends in
`STAND_IN_MECHANICS_ONLY` and is never release evidence; `overall` is `FAIL`, `NOT_RUN (prerequisite missing)`,
`STAND_IN_MECHANICS_ONLY`, `HEADLESS_CHECKS_PASS_GUI_STEPS_NOT_RUN` or `INCOMPLETE`, never a bare PASS.

With the real browser, remember:

- A fresh profile blocks every request until the first-run choice is made (fail closed), so the local server sees the link's
  request only after that choice. Before it, the verifier looks for what it can see without a click: the single running process
  is unchanged (a short-lived second client that hands the URL over and exits is waited for), the window title changed or a new
  window opened, and it saves `screenshots/link-xdg-open.png` / `link-gtk-launch.png`. If it sees none of those it reports the
  step `NOT_RUN` (not PASS, not FAIL) and says so. To make the choice by keyboard automation, pass `--first-run-keys 'Tab Return'`
  (xdotool key names, sent to the activated first window after the first screenshot): on the welcome page of
  `extensions/proxy-manager/welcome.html` the first button is "Start Browsing", so Tab then Return should press it; the report
  says whether the screen changed, and the link steps that follow can then see the request at the local server. That is keyboard
  automation, not a person with a mouse, so `first_run_choice_by_mouse` stays NOT_RUN. If the keys land elsewhere (the report's
  warning says when the screen did not change), read the button's position off `first-run.png` and rerun with
  `--first-run-click X,Y` (pixels inside the window; the click comes first, then any keys). `--self-test` sends the same keys to the
  stand-in. Screenshots are retaken until the window has content and stops changing (`--screenshot-timeout`, default 60 s)
  because a real browser paints late.
- Where the profile went is found by comparing directory listings of HOME before and after the first launch (the top-most
  new directories, wherever they are), not by assuming a new top-level entry; the uninstall step checks those directories
  survive `apt-get remove` and `purge`. Just before the removal it saves a listing of everything the first run left in HOME
  (`shared/<container>/profile-listing.txt`: type, size, time, path) and the small configuration files (`prefs.js`, `user.js`,
  `extensions.json`, `handlers.json`, `times.json`, `compatibility.ini`, copied to `shared/<container>/profile/`), so the
  evidence outlives the container.
- Docker's default seccomp/AppArmor profiles can stop the content sandbox from starting. If the browser does not start,
  rerun with `--docker-arg=--security-opt=seccomp=unconfined` and/or `--browser-env MOZ_DISABLE_CONTENT_SANDBOX=1`; both
  are written into the report as deviations. A sandbox that cannot start is a finding, not something to hide.
- The container shares the host kernel and the verifier installs the package's maintainer scripts as root in it: run it on a
  disposable machine, not on a workstation.
