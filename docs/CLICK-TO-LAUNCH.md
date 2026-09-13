# OpenBook click-to-install / click-to-launch (Linux x64 preview)

Status: **design + implemented verifiable slices + BLOCKED acceptance checklist.**
The user contract is: download → graphical install → click the OpenBook icon →
browse, with no terminal, no dev tools, and one explicit first-run connection
choice. This document records what is implemented and unit/gate-tested here, and
what requires a real build host / clean VM / signing keys (marked BLOCKED with
exact commands). It does not claim any graphical clean-machine run happened.

## Implemented + tested in this repo (no GUI needed)

| Piece | Where | Evidence |
|---|---|---|
| FHS `.deb` recipe (payload → `/usr/lib/openbook/`, `/usr/bin/openbook`, desktop entry, icon), §11 perms on the install root, `dpkg-deb --root-owner-group` | `build/scripts/package.sh` (deb branch) | `tests/install-upgrade/test_deb_build.py` (12 checks, real dpkg-deb under fakeroot; privileged files root-owned) |
| Desktop entry: `Terminal=false`, launches installed binary, `StartupWMClass=openbook`, http/https/html handlers only (no mailto), New/Private-Window actions | `packaging/linux/openbook.desktop.in` | `tests/desktop-integration/test_desktop_and_launcher.py` |
| `/usr/bin/openbook` launcher: verbatim arg passing (`exec "$@"`, no eval/shell interpolation), refuses root, fails closed if binary missing | `packaging/linux/openbook-launcher.sh` | same test — spaces/Unicode/query-strings/local-HTML/injection args pass through with no side effects |
| Deterministic icon pipeline (hicolor PNG sizes + scalable SVG; ICO/icns where tools exist; fails closed if no rasterizer) | `build/scripts/generate-icons.sh` | rasterization BLOCKED here (no rsvg/inkscape/convert); SVG always shipped |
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

**IMPLEMENTED (code + tests):** the security-critical shortcut logic —
`frontend/home/shortcuts.ts` (sanitizer + create/open/edit/reorder/delete),
tested by `frontend/home/nodetests/shortcuts.nodetest.ts`. **NOT YET
IMPLEMENTED / BLOCKED:** the local new-tab/home *page* itself (a Firefox
front-end fork patch that renders the grid and consumes this module) and its
in-browser behavior. The rules the module enforces:

- User tiles accept a title + an **HTTP(S) URL only**. Reject `javascript:`,
  `data:`, `file:`, `chrome:`, `about:`, `blob:`, and any non-http(s) scheme.
  Shortcut names are rendered as **text** by the UI, never as executable markup.
- New-tab open must NOT contact pinned sites, a third-party favicon service, an
  ad/analytics/wallpaper endpoint, or mine history. Use locally cached or
  generated fallback icons. Search sends a query only on explicit submission
  under the configured engine policy.
- Shortcuts persist locally and survive restart + update. `policies.json`
  keeps `SponsoredTopSites/Pocket/SponsoredPocket = false` — do not re-enable
  sponsored content to populate a grid.

## Default browser + external links (proposal §7/§9)

`Make OpenBook My Default Browser` uses the OS-supported flow and registers only
HTTP/HTTPS/HTML (the desktop entry's `MimeType`). No silent takeover, no repeated
nagging, no association re-grab on update. Repeated icon clicks and external
links must use Gecko remoting/profile-lock (single instance, correct profile).

## Acceptance matrix (proposal §12 / §10) — status

| Acceptance | Status | Note |
|---|---|---|
| Install via graphical controls, no dev tools | BLOCKED | needs clean VM + `.deb` from a real build |
| App appears with correct icon in the menu | BLOCKED | icon rasterization + installed desktop DB |
| Icon launch opens the browser, no terminal, ordinary user | design tested (Terminal=false, launcher refuses root) | full launch BLOCKED (needs build) |
| First-run Normal choice works without optional setup | logic tested | UI BLOCKED (needs build) |
| Reopen skips onboarding, retains mode | logic tested (persist + migrate) | UI BLOCKED |
| Toolbar/URL/bookmarks/downloads/home/new-tab act on the real browser | native Firefox + fork patch | BLOCKED (needs build) |
| Shortcuts survive restart/update; no 3rd-party favicon fetch | design (sanitizer + no-fetch rule) | fork patch BLOCKED |
| External HTTP(S)/HTML open in OpenBook after user opts in | design (MimeType) | BLOCKED |
| Repeated activation / concurrent links don't corrupt/mislaunch | Gecko remoting | BLOCKED |
| Icons correct across scale/reboot | BLOCKED | rasterizer + VM |
| Second OS user gets an independent profile; shared files protected | §11 perms tested on install root | multi-user BLOCKED |
| Existing Firefox untouched | design (own MOZ_APP_NAME/ID/profile) | BLOCKED to verify |
| Protected proxy stays blocked on failure/corrupt; never silent direct | tested (statestore) | packet-level BLOCKED |
| Local home/settings work offline; graphical recovery | design | BLOCKED |
| Signed N→N+1 preserves profile/shortcuts/settings; invalid rejected | design (docs/UPDATE-CHANNEL.md) | BLOCKED |
| Uninstall removes owned artifacts, keeps personal profile | design (prerm; profile outside install tree) | BLOCKED |
| No misleading vault/VPN/hardware/agent buttons ship | done (scope excludes them from artifact + policy) | gate-tested |

## Maintainer checklist — BLOCKED here (exact commands / inputs / expected output)

1. **Build** on a linux-x64 build host: `OPENBOOK_UPSTREAM_GPG_KEYRING=<keyring>
   build/scripts/fetch-verify-upstream.sh --dest <dir>` (verifies Firefox
   155.0.1 against key `14F26682D0916CDD81E37B6D61B7B526D98F0353`) →
   `build/scripts/apply-patches.sh --source <dir>/firefox-155.0.1` →
   `build/scripts/build.sh --source <dir>/firefox-155.0.1 --target linux-x64`.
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
