# OpenBook authenticated update channel (R4-11)

Status: **design + maintainer checklist.** The in-app Mozilla updater is disabled
(`app.update.background.*` off, `DisableAppUpdate: true`) because it would poll
`aus5.mozilla.org` (unsolicited egress) and could serve stock Firefox. This
document defines the fork's own authenticated update route. A demonstrated
N→N+1 upgrade is a **BLOCKED** release gate (needs two signed builds + signing
keys); nothing here claims it has been executed.

## Chosen route: signed system package channel (Linux first)

OpenBook updates flow through the **same signed package mechanism the user
installed from**, not a second privileged writer inside the browser:

- **Linux (preview target):** an APT repository whose `Release` file is signed
  with the OpenBook release key (detached `Release.gpg` + `InRelease`). The
  user's normal `apt`/GUI updater fetches and verifies signatures; no
  OpenBook-specific privileged updater runs. This reuses the OS trust path and
  keeps "no terminal after install" (the desktop's Software updater applies it).
- **Windows / macOS (later phases):** one authenticated installer/updater each —
  an Authenticode-signed NSIS updater and a signed+notarized `.pkg`. Out of scope
  for the Linux preview; do not advertise until their own gates pass.

## Identity bound at every step

The candidate is identified by the **content SHA-256** recorded in its
`*.manifest.json` (see `build/scripts/package_manifest.py`), plus version,
target, upstream version, and source revision. Signing and update publication
bind to that hash, never to a mutable filename. Reject an update whose:

- signature does not verify against the pinned OpenBook release key,
- product/target/version identity does not match the installed product, or
- content hash does not match the signed manifest.

## Release identity, recovery, and advisory ownership

- **Version scheme:** `<firefox-version>-<openbook-build>` (`VERSION`, ADR-0017).
  N→N+1 is either an upstream bump (rebase the patch series) or an OpenBook build
  bump; both re-run every gate in `docs/RELEASE-CHECKLIST.md`.
- **Interrupted update / recovery:** dpkg does NOT guarantee unconditional
  atomic rollback. It documents recoverable intermediate states —
  `half-installed` and `half-configured` — that an interrupted run can leave
  behind, resolved by `dpkg --configure -a` / re-running the package manager, or
  in the worst case reinstalling the package. The maintainer procedure must
  therefore TEST interruption at representative points (during unpack; during
  postinst) and document the observed recovered state for each, rather than
  assume every interruption restores the previous working browser. The profile
  lives OUTSIDE the install tree and is never deleted or recreated to make
  startup "succeed"; profile, shortcuts, connection choice, and hardening must
  survive. This recovery matrix is a BLOCKED acceptance item (needs a VM).
- **Upstream advisory ownership:** `ci/mfsa-track.sh` tracks Mozilla Foundation
  Security Advisories for the pinned version; a security-relevant MFSA triggers a
  rebase + build bump. The maintainer named in `docs/SECURITY.md` owns this.

## Metadata freshness and atomic publication (OBT4-09 / OBT4-10)

The APT publisher (`build/scripts/make-apt-repo.sh`) enforces two properties a
signed-metadata channel needs beyond a valid signature.

### Bounded freshness — Valid-Until (OBT4-10)

A signature alone does not prove freshness: without a bound, a correctly-signed
but stale index (e.g. a 2020-dated `Release` replayed by a network attacker or a
stuck mirror) is accepted by apt indefinitely, because apt's default
`Acquire::Max-ValidTime` is *unlimited*. The `Release` therefore carries a
`Valid-Until` in addition to `Date`:

- **`Valid-Until` is anchored to PUBLICATION time, not build time.** `Date`
  reflects the reproducible-build `SOURCE_DATE_EPOCH`; `Valid-Until` is
  `publication-time + window`. Publication time defaults to "now" and is
  overridable only for testing (`OPENBOOK_APT_PUBLISH_EPOCH`). The two are
  deliberately distinct so a reproducible build does not pin freshness to a past
  epoch.
- **Window is configurable and bounded:** `--valid-seconds N` or
  `OPENBOOK_APT_VALID_SECONDS` (default **7 days = 604800 s**). It must be a
  positive integer; `0`/unset is rejected. Never disable it.

**Client expectations (enroll alongside the key under `/etc/apt/keyrings`):**

- Leave `Acquire::Check-Valid-Until "true"` (apt default). Do **not** set
  `Check-Valid-Until "false"`, `[trusted=yes]`, or `--allow-insecure-repositories`
  to work around an expired index — that reintroduces the very hole this closes.
- **Max-age / refresh cadence:** the maintainer republishes (re-signs) at least
  once per window so a healthy client always sees a `Valid-Until` in the future.
  Practically: with the 7-day default, refresh on a cadence comfortably shorter
  than 7 days (e.g. every 1–2 days, and on every security release). A client that
  has not refreshed within the window will see apt **fail visibly** ("Release
  file … is not valid yet / expired") rather than silently trust stale metadata.
- **Recommended client override:** callers may additionally cap trust with
  `Acquire::Max-ValidTime "604800";` (seconds) to bound acceptance even if a
  future `Release` were mis-issued with an over-long window.

### Key rotation

- The signing key is the OpenBook release key held on maintainer hardware (never
  in CI). Rotation publishes the **new** public key to clients (added under
  `/etc/apt/keyrings`) *before* the first `Release` signed by it, with an overlap
  period where both keys are trusted, then removes the old key. Because
  `Valid-Until` bounds each signed `Release`, a revoked/rotated-out key's last
  metadata naturally ages out rather than remaining trusted forever. A key
  compromise is handled by an out-of-band advisory + immediate re-sign under a
  fresh key and shortening/expiring the compromised window.

### Offline / long-disconnected clients — recovery

- A client offline longer than the freshness window will (correctly) refuse the
  cached stale `Release` on its next `apt-get update`. Recovery is simply to
  reach the repository and fetch current signed metadata; **no verification is
  disabled** to recover. If the repository is unreachable, apt keeps using the
  last still-valid metadata until it too expires, then fails closed. Package
  bytes for indexes a client already holds remain fetchable: the publisher
  **retains prior pool objects** across republishes (see below).

### Atomic, fail-preserving publication (OBT4-09)

Publication never destroys the live repository before a validated replacement
exists:

- The complete candidate snapshot (`dists/` + `pool/` + signed
  `InRelease`/`Release.gpg`) is built and validated in `"$OUT/.snapshots/"`, on
  the **same filesystem** as the live tree, without touching what is currently
  served.
- **Signing must succeed before promotion.** No key, a signing failure, or an
  incomplete candidate ⇒ exit nonzero and publish nothing; the previously
  published repo is left byte-for-byte intact.
- Promotion flips a **single** `"$OUT/current"` symlink with one atomic same-fs
  `rename(2)` (`mv -T`). The client-facing `"$OUT/dists"` and `"$OUT/pool"` are
  stable symlinks *through* `current/`, so a client never observes a
  half-updated tree (the previous two-`mv` scheme could leave `dists` present but
  `pool` absent). A rename is atomic only within one filesystem, which is why the
  snapshot is staged under `$OUT`.
- **Pool retention:** objects from the prior snapshot are hard-linked forward, so
  a client still holding an earlier valid, signed index can still fetch its
  `.deb`s. The current and immediately-previous snapshots are kept; older ones
  are pruned.
- Any interrupted/failed swap leaves the prior `current` symlink and its snapshot
  untouched. Returning a failure code *after* destroying prior output is not
  acceptable and no longer happens.

### Package selection by control metadata, not filename (OBT5-06)

The Packages index is built by **selecting on parsed `.deb` control fields**
(`Package`/`Version`/`Architecture` via `dpkg-deb -f`), **not** by the `.deb`
filename. The packager (`build/scripts/package.sh`) emits a non-Debian-standard
name — `openbook-<version>-linux-x64.deb` (e.g. `openbook-155.0.1-1-linux-x64.deb`)
— and `dpkg-scanpackages --arch amd64` filters by filename (`*_amd64.deb` /
`*_all.deb`), so it silently dropped every such artifact ("Wrote 0 entries",
which then failed the candidate as incomplete). Producer naming and consumer
selection now agree on the **control metadata as the source of truth**: each
pool `.deb` whose control `Architecture` is the target arch or `all` (and which
carries a `Package` + `Version`) is kept and indexed *without* the `--arch`
filename filter; arch-mismatched or control-less files are pruned from the
candidate. The hash chain is unchanged — the Release still lists a SHA256 over
the resulting (non-empty) Packages.

### Serving-account readable/traversable publication (OBT5-07)

The candidate is staged in a `mktemp -d` directory (mode `0700`). Promoting it
verbatim left the published snapshot `0700`, so a **distinct serving/web-server
account** (not the publishing user) could not traverse into it to read
`InRelease`. Before promotion the whole publication tree is normalized to the
serving invariant: **directories `o+rx` / `g+rx`, files `o+r` / `g+r`**, and the
`$OUT` and `$OUT/.snapshots` parents are made traversable. No private key
material is ever placed in the public tree — signing keys stay in `GNUPGHOME`
and are never copied into the snapshot — so opening read is safe. Clients and
mirrors serve from a normal-permission tree; the maintainer still restricts
write to the publishing user.

### Concurrency-safe publication via an interprocess lock (OBT5-08)

The **entire** publish+retention transaction (build candidate → sign → validate
→ promote `current` → prune) is serialized with `flock` on
`$OUT/.publish.lock` (fd 9, held for the whole run). Without it, two publishers
could interleave catastrophically: A builds a signed snapshot and pauses before
its `current` swap; B publishes and, during retention, prunes A's not-yet-
referenced snapshot; A resumes and swaps `current` to its now-deleted snapshot —
both return success while `current` dangles and public `InRelease` is gone. The
lock makes that impossible: a second invocation **blocks** until the first
completes (default) or, with `OPENBOOK_APT_LOCK_WAIT=<seconds>` set, **fails
safely** with a nonzero exit (7) rather than proceeding. Retention additionally
never removes an in-progress `.candidate.*` staging dir or a snapshot that
`current` (or the just-published/previous snapshot) references, so old pool
objects an older valid index still needs survive. After the swap the client
path is checked to actually resolve (see below) before success is acknowledged.

### Legacy real-directory layout migration (OBT5-09)

Trees created by the earlier layout can have `dists/` and `pool/` as **real
directories**. A bare `ln -sfn current/dists "$OUT/dists"` against a real
directory does **not** replace it — it creates a link *inside* it
(`$OUT/dists/dists`) and the real directory keeps serving **old** metadata while
publication falsely reports success. The publisher now detects a real
(non-symlink) directory at the client path and **atomically replaces** it with
the intended symlink (build the symlink beside it, move the real dir aside, then
`mv -T` the symlink over the path; on any failure the original is restored and
the run is BLOCKED without altering the live tree). After promotion the
publisher **verifies the client-facing path resolves to THIS candidate's signed
`InRelease`** before acknowledging success, so a failed or partial migration
fails the publish instead of leaving clients on stale metadata.

## Maintainer checklist — BLOCKED here (requires infra)

Each step lists the exact command / input / expected output. None were executed
in this environment (no signing keys, no build host, no second build).

1. **Build N and N+1** on the pinned build host:
   `build/scripts/build.sh --source <src> --target linux-x64` for each; package
   with `package.sh --format deb`. Expected: two `.deb`s + `*.manifest.json` with
   distinct `content_sha256`.
2. **Sign** on maintainer hardware (keys never in CI):
   `build/scripts/sign.sh` over the artifacts + the APT `Release` file.
   Expected: `Release.gpg`/`InRelease` verifying against the pinned key.
3. **Publish N**, install on a clean VM (see docs/CLICK-TO-LAUNCH.md), create a
   profile, choose Normal browsing, add a shortcut, configure a proxy.
4. **Publish N+1**, run the graphical updater. Expected: upgrade applies;
   profile + shortcuts + connection choice + policy enforcement + app identity
   all preserved.
5. **Negative gates:** offer an update signed by a wrong key → rejected; a
   wrong-product/version package → rejected; interrupt mid-upgrade (kill during
   unpack) → recover to a working N (no profile loss). Record each verdict.
6. **Record evidence:** update `release/evidence-manifest.json` gate
   `signed-n-to-n1-update` with the exact candidate hashes, test OS, and outputs.
   Promote only the exact tested candidate hash.
