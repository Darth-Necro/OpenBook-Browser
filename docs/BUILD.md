# Build Guide

OpenBook is a patch + settings + extension + native-host layer over a pinned, verified upstream
Firefox source tarball. Most of this guide runs anywhere; **building actual Firefox** needs a build
host with ≥30 GB free disk (≥40 GB on Windows), 8 GB+ RAM, Python 3.9+, and the `mach` toolchain, and
is orchestrated by scripts/CI — not run inline. For frontend-only iteration use **artifact builds**.

## The two commands

Checking OpenBook is **two** commands, and they answer different questions. Running only the
first and calling the result "green" is the mistake this section exists to prevent.

```bash
# 1. COMPONENT GATES — the layer's sources, settings and packaging logic.
#    Runs anywhere. No Firefox checkout, no build, no browser.
build/scripts/release-gate.sh

#    ...and the way CI runs it: in a pristine export of the tree with NO
#    node_modules anywhere, which proves the gates install their own
#    dependencies instead of borrowing a developer's leftovers.
build/scripts/release-gate.sh --clean

# 2. REAL-CANDIDATE ACCEPTANCE — a built, packaged, INSTALLED browser.
#    Needs a build host and the artifacts from `package.sh`. This is the only
#    command that can say anything about a running browser.
build/scripts/candidate-acceptance.sh --candidate <path-to-installed-root>
```

Run command 1 as an ordinary user with passwordless sudo (a CI runner, a developer machine): one
of its Python gates, `test_rehearse_update.py`, needs real root, and the script runs that one gate
through `sudo -n`, as CI does (ADR-0062). Without passwordless sudo that gate exits 77, which is a
FAIL. Started as root, the gate fails two suites that depend on the invoking uid (see the root
caveat in `tests/README.md`).

Command 1 exits `COMPONENT GATES: PASS | FAIL | INCOMPLETE`. `INCOMPLETE` and every `BLOCKED`
line are **non-green**: the script exits nonzero, because a gate that could not run has told you
nothing. Exit code `77` (the project's SKIP convention) is likewise a failure, never a pass.

### What kind of evidence each check is

| Kind | Meaning | Where it runs |
|---|---|---|
| **unit** | An offline assertion over repository sources. No artifact is produced or inspected. | Command 1 — `tests/phase0`, `tests/phase1`, `tests/privacy-regression`, `tests/release`, `tests/leak/leak_assertions.py`, `tests/leak/failclosed_sim.py` |
| **fixture integration** | A REAL tool is run over a REAL fixture — `dpkg-deb`, `xz`, `zip`/`unzip`, a real `es-module-lexer` parse, an assembled XPI, a locked `tsc` + `jest` run. | Command 1 — `tests/install-upgrade/*`, `tests/desktop-integration/*`, `tests/repro/test_repro_diff.py`, the extension build/test step |
| **installed browser** | Observed on a browser that was built, packaged, installed and launched: effective/locked pref values read out of the running process, add-on state, active policies, first-run egress capture, proxy leak capture, launcher and desktop entry. | Command 2 ONLY. Command 1 **never** produces this and must not be read as if it had. |
| **native** | `cargo test` / `cargo clippy` over the Rust hosts. | **Neither command.** `native/vault-host` and `native/vpn-helper` are EXCLUDED from the preview scope (`release/scope-manifest.json`), so nothing ships them; their CI is `.github/workflows/experimental.yml`. Command 1 says `NOT RUN` rather than implying coverage. |
| **reproducibility** | Two independent builds of the same input compared byte-for-byte. Command 1 only self-tests the *diff harness*; reproducibility of the **browser** needs the pinned container. Measured on 2026-12-20 on one host: two builds in two directories shipped byte-identical `tar.xz` archives (44 of 44 files); no independent rebuild has been made (`docs/SECURITY.md`, `tests/repro/README.md`, ADR-0056). | Component artifacts: the release workflow's determinism self-check. Browser: `ci/repro-diff.sh` in `build/docker/`. |
| **signing** | Detached OpenPGP signatures over the published artifacts. | **Neither command, and never CI.** Keys live in HSM / hardware tokens only; `build/scripts/sign.sh` runs on maintainer hardware (`docs/SECURITY.md`, §11). The one exception signs nothing that is published: the manual evidence workflow `.github/workflows/hosted-candidate-acceptance.yml` signs its own candidate with a one-day key it generates in the job, and that candidate is not promotable (`docs/ACCEPTANCE.md`, ADR-0059). |

Command 1 is a subset — it covers the component layer, and that is all it claims. The CI workflow
that runs it (`.github/workflows/ci.yml`) carries the same caveat.

### Running one gate at a time

Every gate is a plain script, so a single one can be run directly while iterating:

```bash
python3 tests/phase0/test_phase0_structure.py            # repo structure
python3 tests/phase1/test_phase1_config.py               # settings layer
python3 tests/privacy-regression/test_no_telemetry_endpoints.py
python3 tests/leak/failclosed_sim.py                     # fail-closed logic
python3 tests/repro/test_repro_diff.py                   # repro-diff harness self-test
for t in tests/release/test_*.py; do python3 "$t"; done  # release-layer consistency
```

One gate needs a dependency first — `tests/install-upgrade/test_component_assembly.py` parses
JavaScript with a real parser and exits `77` without it. `release-gate.sh` and CI install it before
the Python gates; to run that gate by hand, do the same:

```bash
npm ci --prefix tools/gate-deps
python3 tests/install-upgrade/test_component_assembly.py
```

### Upstream security tracking

```bash
ci/mfsa-track.sh --check-pin   # HARD gate: the pin must BE the current Firefox stable
ci/mfsa-track.sh               # report: advisories fixed in a Firefox newer than the pin
```

`--check-pin` also runs in `ci.yml` on every change and on a DAILY schedule (`17 6 * * *`; the copy of the
workflow on `main` was older and ran weekly). It makes a stale pin a failed check, not a notification:
A failed pin-currency job shows as a red check on the repository's Actions page. No person or channel is notified automatically and no alert owner exists (owner action pending, `docs/remediation/owner-actions.md` A2). On `main` the scheduled job failed every week from 2026-10-19 to 2026-12-07 (8 consecutive runs) without anyone acting.

## Native hosts (Rust)

The vault host's default feature set compiles **without** system TPM libraries (the `tpm` and
`secure-enclave` providers are feature-gated and off by default; the default build uses the software
fallback).

Both crates are **EXCLUDED** from the Linux x64 preview (`release/scope-manifest.json`): neither
ships, neither is built by `release-gate.sh` or the release workflow, and their CI is
`.github/workflows/experimental.yml` (pinned toolchain 1.90.0, `cargo test` + `cargo clippy -D
warnings`). Run them locally with the same commands that workflow uses:

```bash
# Vault host (Phase 2)
cargo build --manifest-path native/vault-host/Cargo.toml
cargo test  --manifest-path native/vault-host/Cargo.toml
cargo clippy --locked --manifest-path native/vault-host/Cargo.toml --all-targets -- -D warnings

# With hardware TPM 2.0 (needs tpm2-tss / libtss2 on the host):
cargo test --manifest-path native/vault-host/Cargo.toml --features tpm

# VPN-helper (Phase 3 — verification-only scaffold)
cargo build --manifest-path native/vpn-helper/Cargo.toml
cargo test  --manifest-path native/vpn-helper/Cargo.toml
```

Destructive lockout/erasure tests run only inside the disposable harness:

```bash
docker build -f build/docker/vault-harness.Dockerfile -t openbook-vault-harness .
docker run --rm openbook-vault-harness   # runs cargo test against throwaway data only
```

## Extensions (TypeScript)

The SHIPPING extensions are whichever ones `release/scope-manifest.json` marks as INCLUDED — CI,
the release workflow and `release-gate.sh` all derive the list from it rather than keeping their own
copy, so this loop does too. `extensions/vault-ui` is EXCLUDED and is covered by
`.github/workflows/experimental.yml`.

```bash
for ext in $(python3 -c 'import json;s=json.load(open("release/scope-manifest.json"));print(" ".join(c["id"] for c in s["preview"]["components"]["included"] if c.get("kind")=="extension"))'); do
  npm --prefix "extensions/$ext" ci
  npm --prefix "extensions/$ext" run build   # tsc, strict
  npm --prefix "extensions/$ext" test        # jest
done
```

## Settings layer (Phase 1)

`config/autoconfig/openbook.cfg` is privileged JavaScript installed at the browser's install root;
`config/autoconfig/autoconfig.js` is installed into `defaults/pref/`. Gotchas (see
`config/autoconfig/README.md`): the **first line of `openbook.cfg` is always ignored** and must be a
comment; values must be **real JS literals** (`false`, not `"false"`). `config/policies/policies.json`
is the enterprise-policy layer (validate against `github.com/mozilla/policy-templates`).

The privacy-regression suite (above) statically asserts these are hardened. The **first-run egress
test** that fails on any unexpected outbound connection is *specified* in
`tests/privacy-regression/FIRST_RUN_EGRESS.md` as a release-blocking gate; it requires a real browser
build. `ci.yml` asserts the scaffold still exits `77` (SKIP) so the missing coverage stays visible
instead of quietly reading as a pass; the capture itself is part of command 2 above.

## Fetch and verify upstream Firefox source

The pinned version (162.0) lives in `build/scripts/fetch-verify-upstream.sh` — the single source of truth every script and gate reads.

```bash
OPENBOOK_UPSTREAM_GPG_KEYRING=/path/to/mozilla-release-signing.gpg \
  build/scripts/fetch-verify-upstream.sh --dest /tmp/openbook-upstream
```

It downloads the source tarball, the Mozilla `SHA256SUMS` manifest, and its detached signature, then
**fails hard** if the manifest signature or the source checksum does not verify. On success it also
writes `<dest>/.openbook-verified.json`: the verified archive digest, the signer fingerprint
(parsed from gpg `--status-fd` VALIDSIG records, never from UID text) and the SHA-256 of the extracted
tree. A refused run leaves no record (a stale one is deleted at the start). The tarball, `SHA256SUMS` and
its signature are copied once into a private 0700 directory and the signature check, checksum check,
extraction and record all read THAT copy: the same bytes are verified and extracted, whatever happens to
the downloaded files afterwards.

## Apply patches

```bash
build/scripts/apply-patches.sh --source /tmp/openbook-upstream/firefox-162.0
```

Ordered series under `patches/{branding,privacy,features}` applied sorted by path; **fails on the
first conflict**. It reads the upstream record (autodetected beside the source, or
`--upstream-record FILE`), refuses a tree that does not hash to it (exit 6; release mode,
`OPENBOOK_BUILD_MODE=release`, also refuses a missing record) and writes `<source>.patch-record.json`
(`--record-out`): the patches **actually applied**, in order, each hashed from the private copy that was
applied, plus the resulting tree hash. A patch file that is empty or has no hunks is refused (it would
exit 0 and be recorded as applied). The patches target firefox-162.0 and are rebased in CI on each upstream stable.

**What the tree hash covers** (`source_chain.tree_hash`): every path, its type, the owner/group/other
execute bit, and the content digest or link target. **What it does not:** a TOP-LEVEL entry named `.git`
(so `.git/hooks/*` are invisible to it), a TOP-LEVEL entry whose name starts with `obj-openbook-` (the
objdir; a release build refuses a pre-existing one, but what a build writes there is not hashed), other
mode bits, mtimes and ownership. `build.sh` re-hashes the tree after `mach build` (ignoring only
`__pycache__` and `*.pyc`) and a release build refuses if it changed. The records are host claims,
authenticated only by the attestation signature.

## Build Firefox (on a suitable build host)

```bash
build/scripts/build.sh --source /tmp/openbook-upstream/firefox-162.0 --target linux-x64
build/scripts/build.sh --source /tmp/openbook-upstream/firefox-162.0 --target win-x64
build/scripts/build.sh --source /tmp/openbook-upstream/firefox-162.0 --target macos-universal
# Frontend-only iteration (downloads prebuilt internals, skips the C++ compile):
build/scripts/build.sh --source /tmp/openbook-upstream/firefox-162.0 --target linux-x64 --artifact
```

`build.sh` stages `branding/openbook/` into `browser/branding/openbook/` before the build and, after
it, installs the OpenBook settings layer into the dist via `install-config.sh` (AutoConfig +
`policies.json`). It **fails closed** if branding, the dist, or the config cannot be installed — a build
never reports success without the hardening layer. Before building it verifies the tree against the
patch record and the records against each other (`source_chain.py verify-chain`); an
`OPENBOOK_UPSTREAM_SHA256` that disagrees with the record is refused, and release mode requires both
records and a clean objdir. The build attestation embeds the chain: upstream digest and signer,
extraction tree, OpenBook revision, applied patches, mozconfig, toolchain and outputs. `--skip-config-install` is for local development only
and its output must not be released. To install the config into a dist manually:

```bash
build/scripts/install-config.sh --dist <objdir>/dist/bin                         # Linux/Windows
build/scripts/install-config.sh --dist <objdir>/dist/*.app/Contents/Resources    # macOS
```

## Package, sign, SBOM, reproducibility (Phase 5)

```bash
build/scripts/package.sh --source /tmp/openbook-upstream/firefox-162.0 --target linux-x64 --format deb
build/scripts/verify-release-permissions.sh --root <staged-package-root>     # §11 root-owned check
build/scripts/sign.sh    --target linux-x64 --artifact dist/openbook_*.deb   # keys from HSM/env only
ci/sbom.sh                                                                   # CycloneDX SBOM
ci/repro-diff.sh DIR_A DIR_B                                                 # rebuild-and-diff
ci/mfsa-track.sh                                                             # CVE coverage vs the pin
```

The `.deb` is staged from the archive `mach package` produced (links dereferenced, ELF stripped, chrome in
`omni.ja`), after that archive passes the same identity, attestation and signed-inventory checks as the
`.tar.xz`; it is not a copy of `dist/bin`. A manifest's `source_revision` is the revision the build
attestation records, never the packaging checkout's HEAD. The seal records what each build-output symlink
resolves to, so a link `mach package` dereferences is bound by content; `browser/.purgecaches` (deleted by
Firefox on first launch) is the one path the seal does not cover. See `docs/adr-pending/G1.md`.

The `.tar.xz` that `mach package` wrote is rewritten before it is checked, sealed or staged into the
`.deb` (`build/scripts/normalize_archive.py`, ADR-0056): every member's mtime is the build's
`SOURCE_DATE_EPOCH`, members are in byte order of their names, and the compressor is one fixed
`xz -6 --threads=1` invocation. Owners, modes, link targets and file bytes are copied as they are. The
timestamp is the attestation's `source_date_epoch`; a `SOURCE_DATE_EPOCH` in the packaging environment
that contradicts it stops a release, and so does a release with no epoch at all. The descriptor's
`content_sha256` and the seal's `archive_sha256` are the hash of the rewritten file.

`package.sh` and `sign.sh` **fail closed** when a required packager or signing-key handle is missing —
they never emit a half-signed or partial artifact. Signing keys live only in HSM/hardware tokens or
platform signing services, never in the repo or CI plaintext (see `docs/SECURITY.md`).

## Independent rebuild (`build/scripts/repro-build.sh`)

One runnable entry point; the pinned image's `ENTRYPOINT` runs it
(`build/docker/repro.Dockerfile`, `build/docker/README.md`):

```bash
build/scripts/repro-build.sh --workdir /abs/empty/work --out /abs/out --source-date-epoch <published> \
    [--jobs N] [--compare-with <other archive or dir>] [--plan] [--skip-resource-check]
```

It sets `LC_ALL=C.UTF-8`, `TZ=UTC`, `umask 022`, `PYTHONHASHSEED=0` and the epoch (no default: an
unset epoch is refused), requires x86_64 Linux, the toolchain and 30 GB / 8 GB (otherwise exit 77,
BLOCKED), refuses a non-empty workdir, then runs fetch-verify, apply-patches, `build.sh` in release mode
and `mach package`, copies the one archive to `--out`, and writes `repro-environment.json`: arch,
kernel, locale/TZ, epoch, jobs, resources, OpenBook revision, toolchain versions, base-image digest
(`OPENBOOK_BASE_IMAGE_DIGEST`) and the installed versions of the apt build packages. **Those apt versions
are recorded, not pinned** (no snapshot mirror is configured); two rebuilds are comparable only when the
two records agree. `--plan` validates and records the environment and builds nothing.
`--compare-with` runs `tests/repro/repro_diff.py`; "MATCH" is printed only after a comparison of two
archives actually succeeded. Three different claims, never to be conflated: component-assembly
determinism (`package-components.sh`, tested), one-host repeatability (two runs on one host; measured
once with `build.sh`/`package.sh`, not with this script, `tests/repro/README.md`) and
independent full-browser reproducibility (two builders, not demonstrated). The archive compared is the
`mach package` output after the same rewrite `package.sh` applies (`normalize_archive.py`), before
OpenBook sealing/signing. **NOT RUN:** the build itself through this entry point; only the
argument handling and failure modes are tested (`tests/repro/test_repro_build.py`).

## Component release artifacts (no Firefox build host required)

`build/scripts/package-components.sh` assembles, deterministically (sorted entries, normalized
ownership, `SOURCE_DATE_EPOCH` timestamps — byte-identical per commit), the artifacts the release
workflow attaches to a draft release:

```bash
# Prereq: the INCLUDED extensions built (npm run build). No Rust toolchain: the
# preview scope contains zero native hosts, so no crate is built or inventoried.
build/scripts/package-components.sh --out dist/release              # XPIs, settings overlay, SHA256SUMS
build/scripts/package-components.sh --out dist/release --with-sbom  # + strict CycloneDX SBOM (release mode)
```

With `--release` (the release workflow and `build.sh` in release mode pass it) every shipping
extension is rebuilt first: `npm ci --ignore-scripts && npm run build`, then `npm run verify-dist` when
the extension has that script, otherwise `build/scripts/verify_ext_dist.py` (recompiles `src/` with the
extension's own `tsc` into a scratch directory and compares it byte for byte with `dist/`). A stale
`dist/` is refused (exit 4) and a `dist/` that cannot be verified is BLOCKED (exit 77), never a pass.
The `.deb` is staged from the mach-packaged archive and bound by a signed deb inventory
(`deb_binding.py`; `package.sh` builds it with `dpkg-deb --root-owner-group -Zxz`).

It **fails closed** on an unbuilt extension, a missing toolchain, a `VERSION` ↔ upstream-pin
mismatch, or (under `--with-sbom`) an incomplete SBOM. Cutting a release is tag-driven — see
`ci/release-pipeline.md` and `docs/RELEASE-CHECKLIST.md`.
