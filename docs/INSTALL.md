# Installing OpenBook (Linux x64 preview)

> **Preview software.** This is a developer preview based on Firefox 162.0. It
> ships hardened Firefox, a fail-closed proxy, and an opt-in (off-by-default) AI
> assistant. It does **not** include profile encryption, hardware lockout,
> cryptographic erasure, or a VPN — see the README "Preview scope". Normal
> browsing is **not a VPN** and does not hide your IP address.
>
> **Safe Browsing is unavailable** in this preview: Firefox only enables
> malware/phishing protection when the build carries a Google API key, and
> OpenBook ships none, so the browser turns it off itself.

## What you can install

This preview supports **Linux x86-64 only**. There is no Windows or macOS build.
Two delivery routes, both graphical after the first step:

### Route 1 — a single `.deb` (no terminal at all)

1. Download the OpenBook `.deb` from the releases page.
2. Open it in your desktop's graphical installer (double-click, or "Open with
   Software Install") and click **Install**. You may be asked for your password
   once — that authorizes installation only, not browsing.
3. Find **OpenBook Browser** in your Applications menu (search "OpenBook") and
   click it. Optionally pin it to your dock or taskbar the normal way.

You do **not** need programming tools, shell scripts, or a terminal.

### Route 2 — the signed APT repository (recommended, gets updates)

Enrolling in the repository is a one-time setup step that does use a terminal;
everything afterwards — installing, updating, removing — happens through your
desktop's normal Software application. The enrollment commands and the release
key fingerprint are in `docs/UPDATE-CHANNEL.md`. Once enrolled, OpenBook appears
in your Software app like any other application, and updates arrive with your
system's other updates.

Why it is worth the one-time step: APT verifies the repository's signature on
every update, so you are trusting a key rather than a download link.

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

## Updating

If you enrolled in the APT repository (route 2), updates arrive through your
system's normal software updater, signature-checked. If you installed the
standalone `.deb` (route 1), there is no automatic update — download and install
the newer `.deb` the same way.

Updates preserve your profile, bookmarks, shortcuts and connection choice. See
`docs/UPDATE-CHANNEL.md`.

## Uninstall

Remove OpenBook through your desktop's normal application manager. Your personal
profile (outside the installation directory) is not deleted, and your existing
Firefox installation and profiles are never touched.

## Building from source (developers only)

Developers building OpenBook use command-line tools; see `docs/BUILD.md`. End
users never need this.
