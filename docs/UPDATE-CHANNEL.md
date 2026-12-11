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

## Publication inputs still required (owner action)

**Status as of 2026-12-10: none of these exist**, so the end-user enrollment
below is a verified *procedure*, not yet a working *route*. Checked: the
repository has no tags and no GitHub releases, and a search of the tree finds no
APT URL, no public release key and no maintainer-verified fingerprint
(`docs/INSTALL.md` previously said they were in this file; they were not). The
maintainer (Carlos) must supply, and the project must not invent:

1. **Repository base URL** (HTTPS), serving `dists/` and `pool/` from the
   `make-apt-repo.sh` output, and the **suite** name (the consumer suite
   `make-apt-repo.sh --approval` publishes to; `dev` is never user-facing).
2. **The public release key** as an ASCII-armored file at a stable location
   (in this repository and/or on the repository host).
3. **The full 40-hex fingerprint** of that key, **verified by the maintainer
   against the hardware-held key** (e.g. `gpg --show-keys --with-fingerprint`
   on the signing machine), published here **and** on at least one channel
   independent of the repository host (project website over HTTPS, signed git
   tag, or `.well-known/security.txt` once a real contact exists).
4. **A published release** (`.deb` + `SHA256SUMS` + `SHA256SUMS.asc`) that has
   passed `build/scripts/promote.sh`, so there is something to install.
5. Confirmation of supported client baselines (this procedure was rehearsed
   on Ubuntu 24.04 with apt 2.8.4; add the distributions you intend to support).

Until 1–4 are filled in, do not advertise the repository to users. When they
are, replace each `<…>` placeholder below with the real value (nothing else in
the procedure changes) and re-run the rehearsal against the real endpoint on a
disposable VM.

## Client enrollment

`tests/install-upgrade/apt-enrollment-rehearsal.sh` executes exactly this
sequence on a disposable Debian/Ubuntu system against a **throwaway key and
placeholder package** (14 checks passed on Ubuntu 24.04.5, apt 2.8.4; it is evidence for the
*mechanics* only, not for any real OpenBook endpoint). Placeholders:
`<APT_URL>`, `<SUITE>`, `<KEY_URL>`, `<FINGERPRINT>` (see above).

1. **Download the key and verify its fingerprint before trusting it.**

   ```bash
   curl -fsSLO <KEY_URL>        # saves openbook-release.asc
   gpg --show-keys --with-fingerprint openbook-release.asc
   ```

   The 40-hex fingerprint printed must equal `<FINGERPRINT>` exactly, and
   `<FINGERPRINT>` must match the independent second channel. Any difference:
   stop and report it (`docs/SECURITY.md`).

   The file must also contain **exactly one** key. `Signed-By` trusts every key in
   the keyring, so a file that carries a second, unverified key would be trusted
   as fully as the one you checked:

   ```bash
   gpg --show-keys --with-colons openbook-release.asc | grep -c '^pub:'   # must print 1
   ```

2. **Install it as a repository-scoped keyring** (not `apt-key`, not
   `trusted.gpg.d`):

   ```bash
   sudo install -d -m 0755 /etc/apt/keyrings
   gpg --dearmor < openbook-release.asc | sudo tee /etc/apt/keyrings/openbook.gpg >/dev/null
   sudo chmod 0644 /etc/apt/keyrings/openbook.gpg
   ```

3. **Add the source**, bound to that keyring. Leave `Check-Valid-Until` at its
   default; never use `[trusted=yes]`.

   ```bash
   sudo tee /etc/apt/sources.list.d/openbook.sources >/dev/null <<'SRC'
   Types: deb
   URIs: <APT_URL>
   Suites: <SUITE>
   Components: main
   Architectures: amd64
   Signed-By: /etc/apt/keyrings/openbook.gpg
   SRC
   sudo apt-get update
   ```

4. **Pin the package to this origin** so a package of the same name from
   another configured repository can never supply `openbook` (apt otherwise
   installs the highest version offered by any source at equal priority):

   ```bash
   sudo tee /etc/apt/preferences.d/openbook >/dev/null <<'PIN'
   Package: openbook
   Pin: origin "<APT_HOST>"
   Pin-Priority: 900
   PIN
   ```

   `<APT_HOST>` is the host part of `<APT_URL>`. Remove this file when you remove
   the repository.

5. **Install and verify package origin.**

   ```bash
   sudo apt-get install openbook
   apt-cache policy openbook      # the candidate and installed version must list <APT_URL>
   ```

6. **Update.** `sudo apt-get update && sudo apt-get install --only-upgrade openbook`
   (or your Software application). A repository whose metadata is older than its
   `Valid-Until` window makes `apt-get update` fail visibly; do not work around it.

### Removing the repository

```bash
sudo rm /etc/apt/sources.list.d/openbook.sources /etc/apt/keyrings/openbook.gpg /etc/apt/preferences.d/openbook
sudo apt-get update
sudo apt-get remove openbook      # optional; your profile is not touched
```

The rehearsal also confirms that after removal `apt-cache policy openbook` no
longer lists the repository, and that `apt-get update` fails visibly when the
keyring does not match the repository's signer.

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
- **Signing must succeed before promotion, with the key the operator named.**
  No key, a signing failure, or an incomplete candidate ⇒ exit nonzero and
  publish nothing; the previously published repo is left byte-for-byte intact.
  `OPENBOOK_APT_SIGN_KEY` is *enforced*, not merely preferred: gpg's
  `--default-key` is a preference — when the named key is absent gpg prints
  `all values passed to '--default-key' ignored`, signs with **whatever** secret
  key it can find and exits 0, so a real signing failure looked like a
  successful publish and a repo could go out under an unintended key. The
  publisher therefore (1) resolves `OPENBOOK_APT_SIGN_KEY` to **exactly one**
  secret key and its full fingerprints (no match, or an ambiguous pattern, ⇒
  exit 5), (2) signs with the **mandatory** `--local-user`, and (3) re-verifies
  the `InRelease` and `Release.gpg` it just produced with `--status-fd` records
  pinned by `build/scripts/pin-signer.sh` to those fingerprints. gpg's
  human-readable output is never parsed (UIDs are attacker-controlled text).
- Promotion flips a **single** `"$OUT/current"` symlink with one atomic same-fs
  `rename(2)` (`mv -T`). The client-facing `"$OUT/dists"` and `"$OUT/pool"` are
  stable symlinks *through* `current/`, so a client never observes a
  half-updated tree (the previous two-`mv` scheme could leave `dists` present but
  `pool` absent). A rename is atomic only within one filesystem, which is why the
  snapshot is staged under `$OUT`.
- **Pool retention:** objects from the live and previous snapshots are hard-linked
  forward, so a client still holding an earlier valid, signed index can still
  fetch its `.deb`s. The current and immediately-previous snapshots are kept
  (`current` / `.previous`); older ones are pruned, and their pool objects
  survive because every candidate inherits the live pool. See *Newest-only index
  semantics* below.
- Any interrupted/failed swap leaves the prior `current` symlink and its snapshot
  untouched. Returning a failure code *after* destroying prior output is not
  acceptable and no longer happens.

### Package selection by control metadata, not filename (OBT5-06)

The Packages index is built by **selecting on parsed `.deb` control fields**
(`Package`/`Version`/`Architecture` via `dpkg-deb -f`), **not** by the `.deb`
filename. The packager (`build/scripts/package.sh`) emits a non-Debian-standard
name — `openbook-<version>-linux-x64.deb` (e.g. `openbook-162.0-1-linux-x64.deb`)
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

**Testing this for real (OB6-16).** Asserting the modes of the published tree is
not enough if the *fixture's own ancestor* is unreadable: the earlier gate put
the public repository inside the `tempfile.TemporaryDirectory()` (mode `0700`)
that also held the gpg homes, so the distinct-account traversal could never
succeed on any ancestor and the assertion silently proved nothing.
`tests/install-upgrade/test_apt_repo.py` now creates the public repositories in a
**dedicated `0755` directory** while keeping the gpg homes in the `0700` private
tree (the key material is never loosened). Run as root — e.g. inside the pinned
build container — the gate performs a **real traversal as uid 65534 (`nobody`)**
and reads the published `InRelease`; run unprivileged it asserts the on-disk
modes of every directory from the public root down to `InRelease`. Neither path
is a skip, and a missing world-traversable base under root is a FAILURE.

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

### Newest-only index semantics, version immutability, rollback (OB6-05)

The publisher retains every pool object it has ever published but **counts and
indexes them by Debian's ordinary rules**. Previously it counted *every* `.deb`
in the candidate pool and then ran `dpkg-scanpackages` **without
`--multiversion`**, which emits one stanza per `(Package, Architecture)`; two
validated packages (`162.0-1` and `162.0-2`) therefore produced one index entry
and publication stopped with `Packages index has 1 entries for 2 validated
.deb(s)` (exit 5) — a self-inflicted outage on the completely ordinary
N→N+1 case.

- **Newest-only index.** The Packages index carries **exactly one stanza per
  `(Package, Architecture)`**, naming the **newest** `Version` among the `.deb`s
  in `--pool` (ordered with `dpkg --compare-versions`, never by filename or
  string compare). The index is built over a scratch tree holding only the
  selected objects, then *validated back*: one stanza per selection, the
  expected version, a `Filename` that exists in the candidate pool, and a
  `SHA256` that matches those bytes on disk. Anything else publishes nothing.
- **Older objects are retained, never deleted.** Every candidate inherits the
  live (and previous) snapshot's whole `pool/` by hard link, so the pool is the
  union of everything published here. An object that is no longer indexed is
  still **fetchable at its original path and hash**, which is what a client
  still holding an earlier valid, signed `Packages` needs. Retention is never
  implemented by pruning objects a valid index still references.
- **Versions are immutable.** Re-publishing an already-live
  `(Package, Version, Architecture)` with **different bytes** is refused with
  **exit 9** and the live object is never replaced — whether the collision is
  spotted by filename or by control metadata under a different filename. Fix a
  bad build by bumping the version, never by re-cutting one.
- **`--rollback`** flips `$OUT/current` back to `$OUT/.previous` — the
  immediately-previous *validated* snapshot — with one atomic same-fs rename and
  **re-signs and re-publishes nothing**; the previous `InRelease`/`Release`/
  `Packages` are served as the original bytes. It refuses when there is no
  previous snapshot, when the target is incomplete or its `Release` hashes no
  longer match on disk, or when the target's `Valid-Until` has **passed** (apt
  clients would reject it — republish the older pool with a fresh signature
  instead). Before the flip, the pool objects of the snapshot being rolled back
  *from* are hard-linked into the target's pool, so a client that already fetched
  the newer, still-valid index can still download its `.deb`. A second
  `--rollback` returns forward, again without republishing bytes.
  **`--rollback` does not downgrade anyone.** It changes what the repository
  serves from now on; a client that has already installed the newer version keeps
  it, because apt never downgrades on its own. Withdrawing a bad release means
  rolling the index back AND publishing a fixed higher version (versions are
  immutable and the index is newest-only); a client that must go back can
  install the older version explicitly (`apt-get install openbook=<version>`)
  while the pool still holds it.

### Channel policy: approval-gated consumer channel (OB6-13, APT side)

Unapproved bytes must not be able to reach the suite ordinary users track. The
publisher refuses to run at all unless exactly one channel is selected.

- **`--approval FILE` — required for the consumer channel.** `FILE` is the
  shared `<candidate>.approval.json` (`approval_kind`
  `openbook-candidate-approval`, `schema_version` 1) plus its detached
  ASCII-armored `FILE.asc`. Verification order, all before any candidate is
  built: the signature is checked with `gpgv --status-fd` against an **isolated**
  keyring (`--approval-keyring` / `OPENBOOK_APPROVAL_KEYRING`, never the
  publisher's own `GNUPGHOME`) and the signer is pinned by
  `build/scripts/pin-signer.sh` to `--approval-signer` /
  `OPENBOOK_APPROVAL_SIGNERS` (full 40-hex fingerprints only). Then
  `approval.signing_identity` must itself be in that allowlist **and** be the key
  that actually made the signature; `classification` must be `release`; every
  entry of `mandatory_gates` must be `PASS` with a recognised `kind` and a
  `candidate_sha256` equal to this candidate's; the approval must **cover every
  gate the publisher's own checkout requires** — `release/mandatory-gates.json`
  cross-checked against the scope manifest's pre-ship gates by
  `build/scripts/promotion_policy.py` — each with an evidence kind that gate
  allows, so an approval issued under an older, shorter gate list is refused; every `.deb` in `--pool` must
  hash to `candidate.sha256` (or be byte-identical to an object already live in
  this repo) with a control `Version` equal to `candidate.version`; and the
  stanza the finished index names must **be** the approved candidate, so an
  approval for an older candidate cannot silently re-publish a newer live object
  or downgrade to an older one. Any failure ⇒ **exit 8**, nothing published.
  Because only status records are parsed, a **decoy key whose UID contains the
  approved fingerprint as text** is refused even when it is in the keyring.
- **`--dev-channel`** publishes **only** to a suite named `dev`, writes a
  `DEV-UNPROMOTABLE` marker into the snapshot, and refuses any consumer suite.
  A repo serving a `DEV-UNPROMOTABLE` snapshot can never be promoted with
  `--approval`, and `--approval` cannot target suite `dev`.
- `--approval` and `--dev-channel` are **mutually exclusive** (exit 2), and with
  **neither** the publisher refuses (exit 8). One `--out` serves one suite.

**Exit codes:** `0` published; `2` usage; `3` pool; `4` missing tool; `5`
candidate/signing/rollback-target invalid; `6` swap failed; `7` lock held; `8`
channel policy or approval refused; `9` version immutability violated. On every
nonzero exit the previously published repo is left byte-for-byte intact.

## Maintainer checklist — BLOCKED here (requires infra)

Each step lists the exact command / input / expected output. A real
OpenBook build has been produced once (from the previous upstream pin), so a
build host is demonstrably workable; no build of the current pin (Firefox 162.0)
exists yet. The upgrade steps below are still unexecuted because they need
**signing keys** and **two** builds of the current line to upgrade between.

1. **Build N and N+1** on the pinned build host:
   `build/scripts/build.sh --source <src> --target linux-x64` for each; package
   with `package.sh --format deb`. Expected: two `.deb`s + `*.manifest.json` with
   distinct `content_sha256`.
2. **Sign** on maintainer hardware (keys never in CI):
   `build/scripts/sign.sh` over the artifacts + the APT `Release` file.
   Expected: `Release.gpg`/`InRelease` verifying against the pinned key.
3. **Publish N** to the consumer suite — the approval is mandatory:
   `OPENBOOK_APT_SIGN_KEY=<fpr> build/scripts/make-apt-repo.sh --pool <debs>
   --out <repo> --approval <candidate>.approval.json --approval-keyring
   <isolated.gpg> --approval-signer <40-hex>`. (Unapproved builds go to
   `--dev-channel`, suite `dev`, which can never be promoted.) Then install on a
   clean VM (see docs/CLICK-TO-LAUNCH.md), create a profile, choose Normal
   browsing, add a shortcut, configure a proxy.
4. **Stage N+1, test the upgrade, and only then publish it.** N+1 cannot go to
   the consumer suite first: the publisher needs its approval, the approval
   needs `signed-update-n-to-n1` to be PASS, and that gate is this very test.
   So publish N+1 to a **separate** repository with `--dev-channel` (same APT
   signing key, suite `dev`, never promotable), with `--pool` holding **both** N
   and N+1, and run:

   ```sh
   build/scripts/signed_update_evidence.py run \
     --predecessor <N>.deb --repo-predecessor <consumer repo> --suite-predecessor stable \
     --candidate <N+1>.deb --repo-candidate <staging repo>    --suite-candidate dev \
     --keyring <channel public key> \
     --predecessor-approval <N>.approval.json --approval-keyring <isolated.gpg> \
     --approval-signer <40-hex> --out <N+1>.signed-update.json
   ```

   It installs N from the signed consumer index into an **isolated** dpkg root
   with the real `apt-get`/`dpkg`, then checks that an unsigned copy of the
   staging repository is rejected, that a package whose bytes differ from the
   signed index is refused, that the signed upgrade to exactly this candidate's
   SHA-256 is accepted, and that the channel offering N cannot downgrade it. It
   verifies N's signed approval first: without one it refuses to run unless
   `--rehearsal` is given, and a rehearsal can never satisfy the gate. Pass the
   output to `candidate-acceptance.sh --signed-update-evidence`; nobody edits
   JSON by hand. After promotion, publish N+1 to the consumer suite the same way
   as N and run the graphical updater on the VM. Expected: upgrade applies; profile + shortcuts
   + connection choice + policy enforcement + app identity all preserved. If
   N+1 must be withdrawn, `make-apt-repo.sh --out <repo> --rollback` makes the
   repository serve N again without re-signing anything; clients that already
   installed N+1 are NOT downgraded (see `--rollback` above), so also verify the
   fixed-forward path.
5. **Negative gates:** offer an update signed by a wrong key → rejected; a
   wrong-product/version package → rejected; interrupt mid-upgrade (kill during
   unpack) → recover to a working N (no profile loss). Record each verdict.
6. **Record evidence:** the gate's record is written by
   `candidate-acceptance.sh --signed-update-evidence <N+1>.signed-update.json`,
   which validates the document against the candidate's SHA-256 and is the only
   source of that record (promotion refuses two disagreeing records for one
   gate). The VM observations of step 4 and the negative gates of step 5 are not
   covered by the tool — record them with the candidate hash and test OS.
   Promote only the exact tested candidate hash.

### What the tool does not establish

It tests the **channel**: apt's signature and hash verification and its version
selection, against an isolated package database. It does not launch the
upgraded browser, check that the profile, shortcuts and connection choice
survive, interrupt an upgrade, or offer a wrong-key repository — steps 4 and 5
on a VM remain manual. The tool has only been exercised with inert packages. A
real package's maintainer scripts run under `dpkg --root`, which needs at least
a shell inside that root: expect to prepare `<--work>/root` as a minimal chroot
before running it on a real candidate. That path is **not yet exercised**.

### The first release has no predecessor — an owner decision

`signed-update-n-to-n1` requires a previously **published**, signed release to
upgrade from. This project has no tags and no releases, so for the first release
the gate cannot be PASS by any test, and promotion refuses. Nothing in the
tooling resolves that, deliberately. The options, for the maintainer to choose:

| Option | What it means | Consequence |
|---|---|---|
| A. Bootstrap release | Build and promote an N₀ whose only purpose is to be upgraded from, then judge the real first release as N₀→N₁. | N₀ itself still cannot pass the gate, so it needs option B or C once. Costs a second full build and signing ceremony. |
| B. Explicit first-release exception in policy | Change `release/mandatory-gates.json` (and `promote_candidate.py`) so the gate may be satisfied, for one named version only, by a signed statement that no predecessor exists, plus a passing rehearsal against a staging channel. | A reviewed, visible policy change; the exception must be impossible to reuse for a later version. The first release ships with the upgrade path rehearsed, not proven. |
| C. First preview without an update channel | Publish the first preview as a direct download only (no APT repository), and state that it does not self-update; the gate applies from the second release on. | Needs the same kind of policy change as B to promote at all, or the first preview is distributed unpromoted and labelled as such. Users must reinstall manually once. |
| D. Do nothing | Keep the gate as it is. | No release can be promoted. This is today's state. |

Until one is chosen and implemented, a fixture rehearsal (synthetic packages,
disposable keys — `tests/install-upgrade/test_apt_repo.py SIGNED-UPDATE`) shows
the mechanism works and is recorded as BLOCKED, not PASS.
