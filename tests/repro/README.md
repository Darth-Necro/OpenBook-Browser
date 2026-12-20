<!-- SPDX-License-Identifier: MPL-2.0 -->

# `tests/repro/` — reproducible-build diff (Build Plan §5/§8)

Reproducible builds are the mechanism that lets a **distrustful user verify the
binary matches the source** — the same trust model Tor Browser and LibreWolf use.
Instead of "trust our build server," anyone can rebuild OpenBook from the pinned
source in a clean, pinned environment and confirm the result is **byte-identical**
to the published artifact.

## Files

- **`repro_diff.py`** — compares two build outputs (two directories, or two files)
  by a **normalized SHA-256 manifest** and reports `MATCH` / `MISMATCH`.
  - Directory walks are **sorted** (traversal order never affects the result).
  - Paths are compared **relative** to each root with `/` separators, so the two
    roots may sit at different absolute locations.
  - **Symlinks** are recorded by target (not followed), so a link-vs-file swap or
    a retargeted link is detected.
  - Exit codes: **0** = MATCH, **1** = MISMATCH, **2** = usage/input error.
  - Usage:
    ```sh
    python3 tests/repro/repro_diff.py REBUILD_DIR PUBLISHED_DIR
    python3 tests/repro/repro_diff.py rebuilt.tar.xz published.tar.xz
    python3 tests/repro/repro_diff.py --manifest-only DIR   # print a manifest
    ```
- **`test_repro_diff.py`** — runnable test (`python3 tests/repro/test_repro_diff.py`,
  also pytest-discoverable). Builds two byte-identical trees and asserts MATCH,
  then mutates a byte / adds / removes a file and asserts MISMATCH with a nonzero
  exit, and checks that traversal order and root location do not affect the result.

## The reproducible-build procedure (§8)

A build is reproducible when the **same source** + the **same toolchain** + the
**same build inputs** always yield the **same bytes**. OpenBook's approach:

1. **Pinned, containerized toolchain.** Build inside the pinned image
   (`build/docker/repro.Dockerfile` — pinned base image digest, pinned Rust/clang/
   Node, pinned `mach` bootstrap). No "latest" anywhere. See `build/docker/README.md`.
2. **Pinned, verified source.** `build/scripts/fetch-verify-upstream.sh` pins the
   exact Firefox stable release (**162.0**) and verifies Mozilla's SHA-256
   manifest + detached signature before anything is built. The OpenBook patch
   series is applied deterministically (`apply-patches.sh`, fail-on-conflict).
3. **`SOURCE_DATE_EPOCH`.** Export a fixed `SOURCE_DATE_EPOCH` (e.g. the upstream
   release commit time) so every timestamp baked into the build and the packaging
   step is deterministic rather than "now."
4. **Deterministic packaging.** `build/scripts/package.sh` rewrites the `.tar.xz`
   that `mach package` produced before anything certifies it
   (`build/scripts/normalize_archive.py`): member mtimes become the build's
   `SOURCE_DATE_EPOCH`, members are ordered by name, and one fixed `xz` invocation
   compresses it. Owners and modes are copied, never repaired (the release-permissions
   check judges them). `repro-build.sh` applies the same rewrite. The xz version is
   part of the build environment.
5. **Publish hashes + signatures + SBOM.** Each release publishes SHA-256 sums,
   detached signatures (`build/scripts/sign.sh`, keys in HSM only), and a
   CycloneDX SBOM (`ci/sbom.sh`).

## How a distrustful user verifies

> **Status: runnable entry point exists, the build is NOT RUN.** The image's
> `ENTRYPOINT` is `build/scripts/repro-build.sh` (verified source, patches, build,
> `mach package`, `repro-environment.json`, optional `--compare-with`). Its argument handling
> and failure modes are tested (`test_repro_build.py`); no full Firefox build has been run
> **through this entry point or in the image**. The apt build packages are recorded, not
> pinned. Independent full-browser reproducibility is not demonstrated (`docs/SECURITY.md`).
> Distinguish: (a) component-assembly determinism (tested), (b) one-host repeatability (two
> runs on one host; measured once outside the image, see "Measured status" below), (c)
> independent reproducibility (two builders with agreeing `repro-environment.json`; not
> done). Compare only archives whose environment records agree.

```sh
# 1. Build the published image from the pinned Dockerfile.
docker build -f build/docker/repro.Dockerfile -t openbook-repro .

# 2. Rebuild OpenBook from the pinned, verified source inside the container,
#    exporting the same SOURCE_DATE_EPOCH the release used.
docker run --rm -e SOURCE_DATE_EPOCH=<published-value> \
  -e OPENBOOK_UPSTREAM_GPG_KEYRING=/keys/mozilla.gpg -v "$PWD:/src:ro" -v "$KEYS:/keys:ro" \
  -v "$PWD/out:/out" -v "$(mktemp -d):/work" openbook-repro --compare-with /out/../published/<archive>

# 3. Download the published artifact and diff it against the local rebuild.
python3 tests/repro/repro_diff.py ./out/<archive>.tar.xz ./published/<archive>.tar.xz   # what --compare-with does
#   MATCH   -> exit 0: the published binary corresponds to this source.
#   MISMATCH-> exit 1: investigate (toolchain drift, non-determinism, tampering).
```

A convenience wrapper is provided at `ci/repro-diff.sh`.

## v2 target

Align with **Tor's `rbm`-style** fully reproducible pipeline (deterministic,
hermetic, multi-arch, with reproducibility tracked per artifact in CI). The
current tooling proves the *diff* mechanism and the per-tree determinism; the v2
work is hardening the *build* itself to be bit-for-bit across independent
rebuilders.

## Note

`repro_diff.py` compares already-produced trees/files; it does not itself make a
build deterministic. Determinism comes from the pinned toolchain +
`SOURCE_DATE_EPOCH` + deterministic packaging above. This tool is the **verifier**.

## Measured status (ADR-0056)

`repro_diff.py` records a symlink by its target, and `dist/bin` of a Firefox
objdir is mostly absolute symlinks into the source tree, so compare a
dereferenced copy (`cp -aL obj-*/dist/bin snap`), the packaged tree
(`obj-*/dist/openbook` after `mach package`) or the archive `package.sh`
ships, not the objdir path itself.

**2026-12-20, the 162.0.1 point release, shipped archive: MATCH.** Two builds of
the same verified source, five patches, toolchain and `SOURCE_DATE_EPOCH`
(1797801193), each from a freshly extracted tree through the whole chain
(fetch-verify, `apply-patches.sh`, `build.sh` and `package.sh` in release mode),
in two directories of different length on one host, one after the other:

| Compared | Identical | Result |
|---|---|---|
| `openbook-162.0.1.en-US.linux-x86_64.tar.xz` (86,749,100 bytes) | SHA-256 `63dc9f08d9f1e200ad6854af9b2615c34071ced23698ad3270855a403e338d9c` in both | MATCH |
| extracted tree | 44 of 44 files, same modes | MATCH |
| both `omni.ja` files, unpacked | every member | MATCH |

Neither build directory occurs in the shipped trees or in the unpacked `omni.ja`
files. A second `package.sh --format tar.xz` run and a following `--format deb`
run in one of the trees left an archive with the same hash.

What that result depends on, and does not show:

- Declared inputs that reach the shipped bytes: `SOURCE_DATE_EPOCH`;
  `MOZBUILD_STATE_PATH` (`/root/.mozbuild` is printed in `buildconfig.html`
  inside `omni.ja`; both builds used the same value); the xz program (5.4.5).
- One host, one user, one day. No second machine, container image or independent
  party has rebuilt it, and `repro-build.sh` was not the entry point.
- `openbook-build-provenance.json` (not in the archive) still differs between
  the two builds: it records absolute `dist/bin` symlink targets. `.lldbinit`
  is not packaged. The `.deb` was built once and not compared.

**2026-12-11, the 162.0 candidate source, before the generator patch and the
archive rewrite:** `dist/bin` (dereferenced) 8,159 of 8,162 identical
(`.lldbinit`, `modules/RFPTargetConstants.sys.mjs`,
`openbook-build-provenance.json` differed); packaged tree 43 of 44 (`omni.ja`,
through its `RFPTargetConstants.sys.mjs` member). The same 43 of 44 was measured
again on 2026-12-20 immediately before the two fixes.

Checks that do not rebuild anything: `tests/repro/test_path_remapping_config.py`
(the mozconfig and `build.sh` settings), `tests/repro/test_rfp_targets_patch.py`
(the generator patch applies and removes the directory) and
`tests/release/test_archive_normalization.py` (two stagings with different
mtimes and order become one archive; `package.sh` seals the rewritten file).
