# Installing OpenBook (Linux x64 preview)

> **Preview software.** This is a developer preview based on Firefox 162.0.1. It
> ships hardened Firefox, a fail-closed proxy, and an opt-in (off-by-default) AI
> assistant. It does **not** include profile encryption, hardware lockout,
> cryptographic erasure, or a VPN — see the README "Preview scope". Normal
> browsing is **not a VPN** and does not hide your IP address.
>
> **Safe Browsing is unavailable** in this preview: Firefox only enables
> malware/phishing protection when the build carries a Google API key, and
> OpenBook ships none, so the browser turns it off itself.

## Supported desktop

| Desktop | Status in this preview |
|---|---|
| Ubuntu 24.04 LTS (noble), amd64, stock GNOME | **Target. Not yet verified.** No graphical-installer walkthrough of a release `.deb` has been recorded on any desktop, so no desktop is claimed as working yet. |
| Everything else: Debian, other Ubuntu releases and flavours, other desktops (KDE Plasma, Xfce, ...), other distributions, Windows, macOS | **Not supported.** The package may install on some of them; nothing about it has been checked there. |

"Verified" will mean that a person ran the walkthrough in
`tests/desktop-integration/README.md` on a fresh graphical VM with the exact release
`.deb`, and recorded the desktop and OS version, the package SHA-256 and a PASS or FAIL for
every step. Until that record exists, read the instructions below as the intended behavior,
not as a tested one. Windows, macOS and unverified Linux desktops stay outside this
release's claims.

## What you can install today

**Nothing is published yet.** As of this revision the project has no tagged
release, no downloadable `.deb`, no public APT repository endpoint, and no
published release-signing key or fingerprint. (Checked against the repository's
releases and tags; see `docs/UPDATE-CHANNEL.md`, "Publication inputs still
required".) This preview targets **Linux x86-64 only**; there is no Windows or
macOS build.

The routes, and whether you can use them today:

| Route | Usable today? | Notes |
|---|---|---|
| Build it yourself from source | **Yes** (developers) | `docs/BUILD.md`. Produces the same `.deb` the maintainer would publish. It needs a build host and a long Firefox build; it is not an end-user path. |
| A single `.deb` from the releases page | **No** — none published | Becomes available when the maintainer publishes a release (below). |
| The signed APT repository | **No** — no endpoint or key published | Becomes available when the maintainer supplies the inputs listed in `docs/UPDATE-CHANNEL.md`. |

Do **not** follow instructions from anywhere else claiming an OpenBook APT
address or key fingerprint. The only authoritative source will be this
repository's `docs/UPDATE-CHANNEL.md`, cross-checked against a second channel
the maintainer controls (see below).

### Route 1 — a single `.deb` (once one is published)

1. Download the OpenBook `.deb` and `SHA256SUMS` / `SHA256SUMS.asc` from the
   releases page, and verify them as described in the README, "Releases".
2. On the supported desktop, double-click the downloaded `.deb`. It opens in the
   graphical package installer (Ubuntu 24.04: App Center); click **Install**. You may
   be asked for your password once — that authorizes installation only. The installer
   fetches OpenBook's library dependencies from Ubuntu's own software sources, so the
   computer must be online; you never install a dependency by hand.
3. Open the Applications overview, type `OpenBook`, and click **OpenBook Browser**.
   There is exactly one entry. It starts OpenBook as you (it refuses to run as root).
4. To keep it in the dock, right-click its running icon and choose **Add to
   Favorites**; afterwards click the dock icon to start it again.

Steps 2-4 are the intended behavior and have **not** been verified in a graphical
session yet (see "Supported desktop"). What *has* been checked without a graphical
installer is the package itself: its dependencies are derived from the files it ships
and its desktop entry validates (`docs/CLICK-TO-LAUNCH.md`).

There is no automatic update for this route; install the newer `.deb` the same
way.

### Route 2 — the signed APT repository (once published; gets updates)

Enrollment is a one-time terminal step, so this route is **outside** the
graphical-install claim above; afterwards installing, updating and
removing go through your Software application. The complete, exact commands
are in `docs/UPDATE-CHANNEL.md`, "Client enrollment". They use a
**repository-scoped keyring** (`Signed-By:`), never `apt-key` or `trusted=yes`,
and they begin by comparing the key's fingerprint with the value the
maintainer published. **If you cannot confirm the fingerprint from two
independent places, stop.**

## Where OpenBook puts things

Everything lives under one installation directory (`/usr/lib/openbook/`), with a
launcher at `/usr/bin/openbook` and a desktop entry so the icon works.

OpenBook's two built-in extensions — the fail-closed **proxy manager** (which
also provides the home and new-tab page) and the off-by-default **AI assistant**
— are **not** installed into your profile. They ship inside the installation
directory, in Firefox's *application* add-on scope at
`browser/extensions/<addon-id>.xpi`. Two consequences worth knowing:

- They are part of the application, so they cannot be removed by accident and a
  second user account on the same machine gets the same ones.
- Their files are root-owned and not writable by you, which is deliberate: a
  user-writable privileged extension would be a local privilege-escalation hole.

Add-ons **you** install from addons.mozilla.org are unaffected and still require
Mozilla's signature as usual.

## First launch

OpenBook opens a welcome surface with one primary **Start Browsing** button
(normal browsing with OpenBook's privacy settings) and a secondary **Configure
Proxy**. Clicking Start Browsing records your choice; later launches open the
browser directly. No account, AI key, or proxy subscription is required.

Until you choose, OpenBook blocks every page load (it fails closed on purpose), so a page
that will not load in a brand-new profile means the choice has not been made yet. A link
opened from another application before the choice shows as a blank tab with its address in
the address bar and no explanation on the page; the welcome tab is where the choice is made.
If you close the welcome tab first, the **OpenBook Proxy** toolbar button's popup shows a
status line (for example "Blocked (fail-closed)") and a **Use normal browsing (no proxy)**
button that makes the same choice as Start Browsing.

What has been seen in a built browser: the welcome tab with both buttons, the **OpenBook
Proxy** button on the toolbar, and the block itself (a link sent from another application
before the choice reached neither a loopback nor a private-address server, and after the
choice reached both). That was a 162.0 candidate installed from its `.deb` in an Ubuntu
24.04 container with a bare window manager, not a GNOME session, and the choice was made
with keystrokes sent by the test, not with a mouse. The popup's status line was read from the
running browser by the proxy acceptance gate: "Blocked until you choose — OpenBook stays
offline until you start normal browsing or set up a proxy" on a fresh profile, "Blocked
(fail-closed)" after the proxy was lost. The **Use normal browsing (no proxy)** button is read
from the extension's source and has not been seen. The candidate was built with a disposable
signing key and cannot be promoted; the record is
`release/evidence/2026-12-12-linux-x64-local-candidate/`.

## Default browser

Installing OpenBook does not change your default browser. The package does not write your
desktop's default-browser setting or your `mimeapps.list`, and it does not register itself
as the system `x-www-browser` alternative (`tests/install-upgrade/test_deb_build.py` checks
the maintainer scripts for exactly this). OpenBook is meant to appear in your desktop's
browser chooser (GNOME: Settings, Default Applications), because its desktop entry declares
the http, https and HTML handlers; that has not been observed in a graphical session yet.
Pick it there if you want links in other applications to open in OpenBook; until you do,
a default you have chosen keeps handling them. Command-line helpers such as `sensible-browser`
keep using whatever they used before.

One caveat, the same for every browser package: if you have never chosen a default browser
and nothing on your system ranks a browser you have installed, the desktop answers "which
browser?" with the first one registered, which can then be OpenBook. Ubuntu's own default
list (`gnome-mimeapps.list`, from `gnome-session-common`) ranks Firefox and GNOME Web first
for web links, so a desktop that has either keeps it. Both points were checked in a clean
Ubuntu 24.04 container with `xdg-settings`, `xdg-mime` and `gio` by
`tests/desktop-integration/verify_installed_deb.py` (the Ubuntu list is emulated from its
file, not a GNOME session). The last full run was against the `.deb` of a local
162.0 candidate (previous pin) made with a disposable signing key, which cannot be promoted: not on a real
desktop, and not on a release `.deb`.

## Updating

If you enrolled in the APT repository (route 2, once it exists), updates arrive
through your system's normal software updater, signature-checked. If you
installed a standalone `.deb` (route 1), there is no automatic update — download
and install the newer `.deb` the same way. To stop receiving updates from the
repository, follow "Removing the repository" in `docs/UPDATE-CHANNEL.md`.

Updates preserve your profile, bookmarks, shortcuts and connection choice. See
`docs/UPDATE-CHANNEL.md`.

## Uninstall

On the supported desktop, open the software application (Ubuntu 24.04: App Center), find
**OpenBook Browser** among the installed applications and choose **Uninstall**. Removing
the package takes its application-menu entry and icons with it. Your personal profile
(outside the installation directory) is not deleted, and your existing Firefox installation
and profiles are never touched. Like the install steps, the graphical removal has not been
verified yet.

## Building from source (developers only)

Developers building OpenBook use command-line tools; see `docs/BUILD.md`. End
users never need this.
