# OpenBook click-to-install / click-to-launch (Linux x64 preview)

Status: **implemented, with runtime acceptance partly BLOCKED.** A real
OpenBook build has been produced, packaged and observed, so several rows below
that were once "needs a build" are now narrower: what remains is graphical
acceptance on a desktop session. That build was made from the previous upstream
pin, and the runtime observations in the rows below are from it unless a row says
it was repeated on the 162.0 candidate. The pin is now Firefox 162.0.1 (ADR-0070).
One local candidate of the pin before it (162.0 candidate, 2026-12-12)
has been built, packaged, installed from its `.deb` in a container and driven (a
disposable-key build that cannot be promoted; record:
`release/evidence/2026-12-12-linux-x64-local-candidate/`). No build of the current
pin exists, accepted or otherwise, and no graphical session has been used.
The user contract is: download → graphical install → click the OpenBook icon →
browse, with no terminal, no dev tools, and one explicit first-run connection
choice. This document records what is implemented and unit/gate-tested here, and
what requires a real build host / clean VM / signing keys (marked BLOCKED with
exact commands). It does not claim any graphical clean-machine run happened.

**Supported desktop.** One, and not yet verified: Ubuntu 24.04 LTS (noble), amd64, stock
GNOME (`docs/INSTALL.md`, "Supported desktop"). Nothing here supports a claim for any other
desktop, for Debian, for Windows or for macOS.

## Implemented + tested in this repo (no GUI needed)

| Piece | Where | Evidence |
|---|---|---|
| FHS `.deb` recipe (payload → `/usr/lib/openbook/`, `/usr/bin/openbook`, desktop entry, icon), §11 perms on the install root, `dpkg-deb --root-owner-group` | `build/scripts/package.sh` (deb branch) | `tests/install-upgrade/test_deb_build.py` (249 checks as an ordinary user; real dpkg-deb under fakeroot; privileged files root-owned; `Depends` derived from the payload; control scripts; icon set) |
| `Depends` derived from the staged payload's own ELF files (every `DT_NEEDED` mapped to a reviewed Ubuntu/Debian package with a `t64` alternative; `libc6`/`libstdc++6` floors from the symbol versions actually used; an unreviewed library fails the build) | `build/scripts/deb_depends.py`, `package.sh` (deb branch) | `test_deb_build.py`; run over the payload of Mozilla's own `.deb` of the previous pin (162.0, the candidate's upstream) it reproduces Mozilla's `Depends` plus the `t64` alternatives. Not yet run over an OpenBook build |
| Maintainer scripts: `postinst` and `postrm` only refresh the desktop-entry database and the hicolor icon cache; they never set or register a default browser, never touch a home directory, never launch anything; `prerm` is a no-op | `package.sh` (deb branch); `postrm` added to the allowlist in `build/scripts/deb_binding.py` | `test_deb_build.py` (scripts run against recording stubs), `tests/release/test_deb_control_scripts.py` |
| Desktop entry: `Terminal=false`, launches installed binary, `StartupWMClass=openbook`, http/https/html handlers only (no mailto), New/Private-Window actions | `packaging/linux/openbook.desktop.in` | `tests/desktop-integration/test_desktop_and_launcher.py` |
| `/usr/bin/openbook` launcher: verbatim arg passing (`exec "$@"`, no eval/shell interpolation), refuses root, fails closed if binary missing, exports `MOZ_APP_LAUNCHER=/usr/bin/openbook` so Firefox's "make default" finds `openbook.desktop` as its own entry (unverified in a built browser) | `packaging/linux/openbook-launcher.sh` | same test — spaces/Unicode/query-strings/local-HTML/injection args pass through with no side effects |
| Deterministic icon pipeline (hicolor PNG 16, 22, 24, 32, 48, 64, 128, 256, 512 + scalable SVG; ICO/icns where tools exist). A release `.deb` build **fails closed** without a rasterizer (`librsvg2-bin`, inkscape or ImageMagick) and verifies every size; `--dev` may ship the SVG alone and says so | `build/scripts/generate-icons.sh`, `build/scripts/verify_icons.py`, `package.sh` | `test_deb_build.py` (rasterizer removed from `PATH`; a rasterizer that writes bad images is refused; the built `.deb` carries every size and exactly one menu entry) |
| Installed-package verifier: `apt-get install ./openbook.deb` in a clean Ubuntu 24.04 container, every pulled-in package recorded, `desktop-file-validate`, one menu entry, hicolor sizes, `mimeinfo.cache`, an explicit default browser left untouched, launch as an unprivileged user under Xvfb with a bare window manager (NOT GNOME or KDE), `WM_CLASS` against `StartupWMClass`, link hand-off by `xdg-open` and `gtk-launch`, relaunch, uninstall. Graphical installer, app-menu search, dock pinning, chooser and mouse-driven first run are reported NOT_RUN | `tests/desktop-integration/verify_installed_deb.py` (run by hand, needs Docker) | `--unit` (offline checks, run by `tests/release/test_installed_deb_verifier.py`); last full run on the `.deb` of a local 162.0 candidate (23 PASS, 0 FAIL, 5 NOT_RUN; a disposable-key build that cannot be promoted, so mechanics only and not release evidence; report in `release/evidence/2026-12-12-linux-x64-local-candidate/deb-verifier/`). **Not yet run on a release `.deb`.** |
| Versioned connection mode + safe first-run/migration logic | `extensions/proxy-manager/src/statestore.ts`, `enforcement.ts`, `background.ts` | `extensions/proxy-manager/nodetests/*` (22 checks) |
| Scope exclusion of vault/VPN from the artifact + policies | `release/scope-manifest.json`, `package-components.sh`, `policies.json` | `tests/release/test_scope_manifest.py` |

## First-run connection choice (CTL-3 / proposal §4)

The logic is implemented: `parseStoredState` distinguishes a **fresh** profile
(fail-closed, `connectionChoice: "unset"`, mode `unconfigured`) from a **corrupt**
existing one (fail-closed, mode `config-error` — never reset to direct), and
`background.ts` exposes a `chooseNormal` message that records the explicit
normal/direct choice (`killSwitch:false`, `connectionChoice:"normal"`).
`connectionMode()` derives `unconfigured / normal / proxy-connecting /
proxy-active / proxy-blocked / config-error`.

**IMPLEMENTED (code + tests):** the first-launch welcome surface
`extensions/proxy-manager/welcome.html` + `src/welcome.ts` invokes the REAL
`chooseNormal` background command for **Start Browsing** and opens proxy config
for **Configure Proxy** (`nodetests/welcome.nodetest.ts`); `background.ts` opens
it on first install (`onInstalled`, reason `install`). Required copy (verbatim,
present in welcome.html):

- Under Start Browsing: *"Normal browsing is not a VPN and does not hide your IP
  address."*

**NOT YET IMPLEMENTED / BLOCKED:** the proxy-failure recovery UI (Retry / Edit
Proxy Settings / explicitly-confirmed Switch to Normal Browsing) as a rendered
surface, and the automatic on-first-launch DISPLAY of welcome.html in a *built*
browser (needs a real build + GUI). The backend state transitions those buttons
drive are implemented and tested (statestore/enforcement); the visual surfaces
and their in-browser behavior are a BLOCKED acceptance item — do not read this
section as "the screens are done".

Ordinary browsing must not be gated on account/AI/vault/default-browser; prompts
are skippable; later launches skip onboarding. A returning proxy user stays
blocked on failure and is never silently moved to direct.

## Local home / new-tab + user shortcuts (CTL-4 / proposal §6-7)

**IMPLEMENTED (code + tests).** The home page is a **shipped first-party
extension page**, not a Firefox front-end fork patch — there is no such patch,
and the top-level frontend directory that once held a stand-alone copy has been
deleted.
The page ships inside the proxy-manager XPI:

| Piece | File |
|---|---|
| The page itself | `extensions/proxy-manager/home.html`, `extensions/proxy-manager/home.css` |
| Renderer (grid, add/open/rename/reorder/remove) | `extensions/proxy-manager/src/home.ts` |
| Shortcut sanitizer + CRUD | `extensions/proxy-manager/src/shortcuts.ts` |
| Persistence (conflict-aware compare-and-set) | `extensions/proxy-manager/src/shortcutstore.ts` |

It is registered as **both** the new-tab and the home surface through
`chrome_url_overrides` in `extensions/proxy-manager/manifest.json`, and the XPI
installs in Firefox's application add-on scope (see `docs/INSTALL.md`). Tests:
`extensions/proxy-manager/nodetests/home.nodetest.ts` and
`extensions/proxy-manager/nodetests/shortcuts.nodetest.ts`.

**STILL BLOCKED:** only *rendering in a built browser* — that the grid paints
correctly, and that shortcuts survive a restart and an upgrade on a real
profile. The logic is tested; the pixels are not.

The rules the module enforces:

- User tiles accept a title + an **HTTP(S) URL only**. Reject `javascript:`,
  `data:`, `file:`, `chrome:`, `about:`, `blob:`, and any non-http(s) scheme.
  Shortcut names are rendered as **text** by the UI, never as executable markup.
- New-tab open must NOT contact pinned sites, a third-party favicon service, an
  ad/analytics/wallpaper endpoint, or mine history. Use locally cached or
  generated fallback icons. Search sends a query only on explicit submission
  under the configured engine policy.
- Shortcuts persist locally and survive restart + update. `policies.json`
  keeps `SponsoredTopSites` and `SponsoredPocket` false — do not re-enable
  sponsored content to populate a grid. (`DisablePocket` was retired upstream in
  Firefox 156 and has been removed from the policy set.)

## Default browser + external links (proposal §7/§9)

Installing the package never selects a default browser: `postinst`/`postrm` call no
`update-alternatives`, `xdg-settings`, `xdg-mime` or `gsettings`, write nothing under any home
directory and never start the browser (tested against recording stubs in `test_deb_build.py`).
OpenBook also does **not** register `x-www-browser` or `gnome-www-browser` alternatives, unlike
Mozilla's own `.deb`, which registers both at priority 100: in automatic mode that would make
it the system's `x-www-browser` default (used by `sensible-browser`, and by `xdg-open` outside
a full desktop session) without the user choosing. The desktop entry declares
only HTTP/HTTPS/HTML (`MimeType`), which is what puts OpenBook in the desktop's browser chooser;
the user picks it there. No silent takeover, no repeated nagging, no association re-grab on
update. Repeated icon clicks and external links must use Gecko remoting/profile-lock (single
instance, correct profile): the launcher runs the real binary once with the URL as its argument
and Gecko hands it to the running instance (D-Bus remoting needs a session bus; observation in
a built browser is BLOCKED).

## Acceptance matrix (proposal §12 / §10) — status

| Acceptance | Status | Note |
|---|---|---|
| Install via graphical controls, no dev tools | BLOCKED | needs a graphical Ubuntu 24.04 GNOME VM + the release `.deb`. The dependency half (every library the payload needs resolves from the distro archive via `apt`) is a separate, headless check on a release `.deb` |
| App appears with correct icon in the menu | BLOCKED | the icon set is generated and verified at build time (fail-closed) and exactly one `.desktop` is asserted in the built `.deb`; the GNOME application search itself is NOT_RUN |
| Icon launch opens the browser, no terminal, ordinary user | design tested (Terminal=false, launcher refuses root) | full launch BLOCKED (needs build) |
| First-run Normal choice works without optional setup | logic tested | UI BLOCKED (needs build) |
| Reopen skips onboarding, retains mode | logic tested (persist + migrate) | UI BLOCKED |
| Toolbar/URL/bookmarks/downloads act on the real browser | native Firefox | BLOCKED (needs a desktop session) |
| Home/new-tab surface | shipped extension page (`extensions/proxy-manager/home.html`), registered via `chrome_url_overrides` | rendering BLOCKED |
| Shortcuts survive restart/update; no 3rd-party favicon fetch | tested (sanitizer, no-fetch trip-wire, conflict-aware persistence) | on-profile persistence BLOCKED |
| External HTTP(S)/HTML open in OpenBook after user opts in | design (MimeType; no default is set by the package) | BLOCKED (needs a built browser) |
| Repeated activation / concurrent links don't corrupt/mislaunch | Gecko remoting | BLOCKED |
| Icons correct across scale/reboot | BLOCKED | every hicolor size is present and a valid square PNG (build-time check); how the shell renders them across scale/reboot needs a VM |
| Second OS user gets an independent profile; shared files protected | §11 perms tested on install root | multi-user BLOCKED |
| Existing Firefox untouched | design (own MOZ_APP_NAME/ID/profile) | BLOCKED to verify |
| Protected proxy stays blocked on failure/corrupt; never silent direct | tested (statestore) | packet-level BLOCKED |
| Local home/settings work offline; graphical recovery | home page tested offline (no-network-on-open trip-wire); graphical recovery design | rendering BLOCKED |
| Signed N→N+1 preserves profile/shortcuts/settings; invalid rejected | design (docs/UPDATE-CHANNEL.md) | BLOCKED |
| Uninstall removes owned artifacts, keeps personal profile | design (`postrm` refreshes the menu and icon caches; profile outside install tree) | BLOCKED (needs a release `.deb` and a graphical remove) |
| No misleading vault/VPN/hardware/agent buttons ship | done (scope excludes them from artifact + policy) | gate-tested |

## Maintainer checklist — BLOCKED here (exact commands / inputs / expected output)

1. **Build** on a linux-x64 build host: `OPENBOOK_UPSTREAM_GPG_KEYRING=<keyring>
   build/scripts/fetch-verify-upstream.sh --dest <dir>` (verifies Firefox
   162.0.1 against key `14F26682D0916CDD81E37B6D61B7B526D98F0353`) →
   `build/scripts/apply-patches.sh --source <dir>/firefox-162.0.1` →
   `build/scripts/build.sh --source <dir>/firefox-162.0.1 --target linux-x64`.
   Expected: a `dist/bin` tree with the OpenBook `openbook` binary + hardening.
2. **Icons**: `build/scripts/generate-icons.sh --out <dir> --linux` on a host
   with `librsvg2-bin`. Expected: full hicolor PNG set + scalable SVG.
3. **Package**: `build/scripts/package.sh --source <built-src> --target
   linux-x64 --format deb`. Expected: root-owned `.deb` + provenance manifest;
   §11 verification passes on the install root.
4. **Sign + publish** (maintainer hardware): `build/scripts/sign.sh`; push to the
   signed APT repo (docs/UPDATE-CHANNEL.md).
5. **Clean-VM acceptance**: on a fresh supported desktop VM, install via the
   graphical installer, launch from the menu as an ordinary user, and run the
   acceptance matrix above. Capture: OS, package `content_sha256`, screenshots,
   and the egress capture (release/egress-policy.json observer). Record in
   `release/evidence-manifest.json`.
6. **Upgrade**: follow docs/UPDATE-CHANNEL.md steps 3-6.

Windows (NSIS) and macOS (`.pkg`, notarized) repeat this contract independently
before either is advertised; do not block the Linux preview on them.
