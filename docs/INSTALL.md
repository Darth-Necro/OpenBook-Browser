# Installing OpenBook (Linux x64 preview)

> **Preview software.** This is a developer preview built on Firefox 156.0. It
> ships hardened Firefox, a fail-closed proxy, and an opt-in (off-by-default) AI
> assistant. It does **not** include profile encryption, hardware lockout,
> cryptographic erasure, or a VPN — see the README "Preview scope". Normal
> browsing is **not a VPN** and does not hide your IP address.
>
> **Safe Browsing is unavailable** in this preview: Firefox only enables
> malware/phishing protection when the build carries a Google API key, and
> OpenBook ships none, so the browser turns it off itself.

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
2. Open the `.deb` in your desktop's graphical installer and click **Install**.
   You may be asked for your password once — that authorizes installation only.
3. Find **OpenBook Browser** in your Applications menu.

There is no automatic update for this route; install the newer `.deb` the same
way.

### Route 2 — the signed APT repository (once published; gets updates)

Enrollment is a one-time terminal step; afterwards installing, updating and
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

## Updating

If you enrolled in the APT repository (route 2, once it exists), updates arrive
through your system's normal software updater, signature-checked. If you
installed a standalone `.deb` (route 1), there is no automatic update — download
and install the newer `.deb` the same way. To stop receiving updates from the
repository, follow "Removing the repository" in `docs/UPDATE-CHANNEL.md`.

Updates preserve your profile, bookmarks, shortcuts and connection choice. See
`docs/UPDATE-CHANNEL.md`.

## Uninstall

Remove OpenBook through your desktop's normal application manager. Your personal
profile (outside the installation directory) is not deleted, and your existing
Firefox installation and profiles are never touched.

## Building from source (developers only)

Developers building OpenBook use command-line tools; see `docs/BUILD.md`. End
users never need this.
