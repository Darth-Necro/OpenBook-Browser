# Installing OpenBook (Linux x64 preview)

> **Preview software.** This is a developer preview. It ships hardened Firefox,
> a fail-closed proxy, and an opt-in (off-by-default) AI assistant. It does **not**
> include profile encryption, hardware lockout, cryptographic erasure, or a VPN —
> see the README "Preview scope". Normal browsing is **not a VPN** and does not
> hide your IP address.

## Install (graphical, no terminal)

1. Download the OpenBook `.deb` for your platform from the releases page.
2. Open it in your desktop's graphical installer (double-click, or "Open with
   Software Install") and click **Install**. You may be asked for your password
   once — that authorizes installation only, not browsing.
3. Find **OpenBook Browser** in your Applications menu (search "OpenBook") and
   click it. Optionally pin it to your dock/taskbar using your desktop's normal
   pinning.

You do **not** need to install any programming tools, run shell scripts, or
launch anything from a terminal.

## First launch

OpenBook opens a welcome surface with one primary **Start Browsing** button
(normal browsing with OpenBook's privacy settings) and a secondary **Configure
Proxy**. Clicking Start Browsing records your choice; later launches open the
browser directly. No account, AI key, or proxy subscription is required.

## Updating

Updates arrive through your system's normal software updater (the signed OpenBook
package repository). Updates preserve your profile, bookmarks, shortcuts, and
connection choice. See `docs/UPDATE-CHANNEL.md`.

## Uninstall

Remove OpenBook through your desktop's normal application manager. Your personal
profile (outside the installation directory) is not deleted, and your existing
Firefox installation and profiles are never touched.

## Building from source (developers only)

Developers building OpenBook use command-line tools; see `docs/BUILD.md`. End
users never need this.
