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

`--unit` runs the parsers and the verdict logic on synthetic inputs and on `fixtures/first-run-profile/` (the toolbar and
sidebar files that a real Firefox 162.0 first run of the old preview package saved; its `README.txt` says what is real and what
is synthesized: a session store is never committed).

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
| `first_run_screenshot` | an X screenshot of the first-run window before any key or click is sent (`screenshots/first-run.png`), taken once a window title names the Welcome page (real browser) and retaken until it has content and stops changing. A person must read it | stand-in / real browser |
| `first_run_toolbar_and_sidebar` | real browser only (the stand-in is not Firefox: NOT_RUN). Reads the **saved profile** of the running browser (found through its `lock` symlink) while the first-run page is up. `prefs.js`: `browser.uiCustomization.state` must list the widget `proxy-manager_openbook_browser-browser-action` in the `nav-bar` placement; FAIL if it is in `unified-extensions-area` (the Extensions panel, where a first-time user does not see it) or any other area; NOT_RUN if the layout is not saved. The session store `sessionstore-backups/recovery.jsonlz4` (Firefox's mozLz40 format, decoded by the verifier itself): `windows[].sidebar.panelOpen` must not be true; FAIL when any sidebar panel, the AI assistant's included, is open at first start. What is **not** proven is said in the step: Firefox rewrites the session store on tab and window events about every 15 s, so the sidebar is as it was at the last write (`first-run.png` is the second witness); if the session cannot be read or does not carry a sidebar state the step still asserts the toolbar and says, in `detail` and in `warnings`, that the sidebar was not asserted. The copied files and the decoded session are kept in `shared/<container>/first-run-profile/`; `--profile-timeout` (60 s) is how long it waits for both to be saved | real browser |
| `choose_openbook_with_user_tools` | `xdg-settings set default-web-browser openbook.desktop` in the throwaway profile; done before the first-run choice so that the links that follow go to OpenBook | package |
| `link_blocked_before_choice` | real browser only. **Before any first-run choice** two links are sent with `xdg-open` to web servers inside the container: one on loopback (`http://127.0.0.1:8765/before-choice-loopback`) and one on the container's own private address (`http://<container IP>:8766/before-choice`, see the bullet below). The running instance must take each link (one main process, the window title changes or a new window opens) and the server must log **no request from the browser**. For each link a direct request from inside the container to the same server is the control: if it fails the step is NOT_RUN, because a missing request would prove nothing; so is a link the instance shows no sign of having taken, or an address that could not be set up. FAIL on any request from the browser (the fail-closed start is not in force), a second main process, a vanished window or a failed opener; PASS needs both links blocked. After each link the verifier closes the tab it opened (ctrl+w) so the first-run page is in front again, and records whether it came back. Screenshots: `link-before-choice-loopback.png`, `link-before-choice.png` | real browser |
| `first_run_choice_by_automation` | needs `--first-run-keys` and/or `--first-run-click`, else NOT_RUN. Sends the input to the activated first-run window (`first-run-before-input.png`, `first-run-after-choice.png`, the window titles, whether the screen changed). On the real browser it then opens `http://<container IP>:8766/after-choice`: PASS only if that address, refused before the choice, now reaches the server (so the choice lifted the block); FAIL if the Welcome page closed itself, which it does only after a confirmed choice (`welcome.ts`), and the address is still refused; NOT_RUN if the page is still showing (the input did not press the button) or the block was not shown to be in force before the choice. For the stand-in the stand-in's own record of its Start Browsing press decides. This is keyboard or click automation, not a person with a mouse: `first_run_choice_by_mouse` stays NOT_RUN | stand-in / real browser |
| `link_xdg_open`, `link_gtk_launch` | a link to `http://127.0.0.1:8765/...` opened by `xdg-open` / `gtk-launch openbook` is taken by the **running** process (no second main process, a changed window title or a new window; for the stand-in also the request at the local server). After the first-run choice (`--first-run-keys`) the real browser's request reaches the local server too. Screenshots: `link-xdg-open.png`, `link-gtk-launch.png` | stand-in / real browser |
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

- **Two layers block before the choice.** AutoConfig makes a dead SOCKS proxy the default (`config/autoconfig/openbook.cfg`:
  `network.proxy.type` 1, SOCKS `127.0.0.1:9`), and Firefox never applies a proxy to loopback addresses
  (`network.proxy.allow_hijacking_localhost` stays false, `netwerk/base/nsProtocolProxyService.cpp`; ADR-0058 lists it as a limit
  of that layer). The proxy-manager extension adds a blocking `webRequest` listener that cancels every request, loopback
  included, until a choice is made (`extensions/proxy-manager/src/failclosed.ts`, `background.ts`). So
  `link_blocked_before_choice` sends **both** a loopback link (which tests the extension's layer) and a link to the container's
  private address (a destination neither layer exempts), and fails if either reaches its server. `first_run_choice_by_automation`
  then shows that the choice lifts the block for the private address; `link_xdg_open` / `link_gtk_launch` show it for loopback.
  The private address is the container's own **RFC 1918** one, such as Docker's `172.17.0.x`, because OpenBook locks HTTPS-Only
  mode on and Firefox upgrades every `http://` address except loopback and the private ranges
  (`nsHTTPSOnlyUtils::LoopbackOrLocalException`), so the plain-HTTP test server could not load from a public-range address even
  with the block lifted. With no such address (for example `--network none`) the private-address half is NOT_RUN, and so is the
  step.
- The first-run choice comes **after** everything that looks at the browser as a first-time user finds it (`first_run_screenshot`,
  `first_run_toolbar_and_sidebar`, `link_blocked_before_choice`). To make the choice by keyboard automation pass
  `--first-run-keys 'Tab Return'` (xdotool key names, sent to the activated first window): on the welcome page of
  `extensions/proxy-manager/welcome.html` the first button is "Start Browsing", so Tab then Return should press it, and
  `first_run_choice_by_automation` shows whether the block lifted. If the keys land elsewhere (the report's warning says when the
  screen did not change), read the button's position off `first-run.png` and rerun with `--first-run-click X,Y` (pixels inside
  the window; the click comes first, then any keys). `--self-test` sends the same keys to the stand-in. Screenshots are retaken
  until the window has content and stops changing (`--screenshot-timeout`, default 60 s) because a real browser paints late.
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
