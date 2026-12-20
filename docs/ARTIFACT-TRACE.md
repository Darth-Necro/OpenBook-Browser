<!-- SPDX-License-Identifier: MPL-2.0 -->

# From a downloaded artifact to its source and build

**Status: procedure.** It was executed once, on 2026-12-20, against a local linux-x64 candidate signed
with a disposable test key (ADR-0073 records the commands and results). No release signed with an
approved key exists, so no published key fingerprint exists to check against (`docs/UPDATE-CHANNEL.md`).

This is for a reviewer who holds a browser archive and wants to know what it is: its digest, the
source revision it was built from, the upstream Firefox archive and who signed it, the patches, the
build inputs that were recorded, where the SBOM is and what it covers, and what evidence exists about
the artifact. Each step names what it proves and what it does not. Section 9 lists what cannot be
determined at all.

## What you need

The archive alone identifies nothing about OpenBook's source: `application.ini` inside it carries the
Firefox version, the `BuildID` and Mozilla's `SourceStamp`, and no OpenBook revision. Everything
below rests on the files published next to the archive:

| File | What it is | Signed |
| --- | --- | --- |
| `<archive>.tar.xz` | The browser | No; bound by the seal |
| `<archive>.tar.xz.packageseal.json` + `.asc` | The package seal: SHA-256 of the archive, of every member, and of the attestation | Yes |
| `openbook-build-provenance.json` + `.asc` | The build attestation: source revision, upstream record, applied patches, build inputs, hashes of the built tree | Yes |
| `<archive>.manifest.json` | The descriptor: a summary written by `package_manifest.py` | **No.** Treat it as a convenience, not as evidence |
| the approved public keyring, and the key's fingerprint from a channel you trust | | |

A `.deb` adds `<deb>-inventory.json` + `.asc`, which binds the `.deb` to the same seal and attestation.

You also need a checkout of this repository. Set:

```bash
A=/path/to/artifact-directory
N=<archive>.tar.xz
K=/path/to/approved-keyring.gpg
FPR=<40-hex fingerprint of the approved signing key>
```

## 1. Digest

```bash
sha256sum "$A/$N"
```

This digest is the artifact's identity. Every later document must name it.

## 2. The seal and the attestation are signed by the approved key

```bash
gpgv --keyring "$K" "$A/$N.packageseal.json.asc" "$A/$N.packageseal.json"
gpgv --keyring "$K" "$A/openbook-build-provenance.json.asc" "$A/openbook-build-provenance.json"
```

`gpgv` proves a signature by *some* key in the keyring you supplied. Compare the fingerprint it
prints with `$FPR`. A keyring that arrived with the artifact proves nothing by itself.

## 3. The seal binds this archive to this attestation

```bash
python3 -I build/scripts/build_provenance.py --verify-package \
    --archive "$A/$N" --provenance "$A/openbook-build-provenance.json" \
    --package-inventory "$A/$N.packageseal.json" --approved-key "$FPR" --approved-keyring "$K"
```

`OK` means: both signatures verify against `$FPR`; the seal names the archive's SHA-256 and the
attestation's SHA-256; every archive member is in the seal; and each member is consistent with the
build tree the attestation sealed. Stripped ELF files differ in bytes from the build tree and are
matched by GNU build-id (`docs/ACCEPTANCE.md`). To see the two bindings yourself, compare
`sha256sum "$A/openbook-build-provenance.json"` with `attestation_sha256` in the seal, and the digest
of step 1 with `archive_sha256`.

For a `.deb`:

```bash
python3 -I build/scripts/deb_binding.py --verify --deb "$A/<deb>" --deb-inventory "$A/<deb>-inventory.json" \
    --package-inventory "$A/$N.packageseal.json" --provenance "$A/openbook-build-provenance.json" \
    --approved-key "$FPR" --approved-keyring "$K"
```

## 4. What the attestation says: source revision, upstream, patches, build inputs

```bash
python3 -I build/scripts/build_provenance.py --describe \
    --provenance "$A/openbook-build-provenance.json" --approved-key "$FPR" --approved-keyring "$K"
```

It prints one `field: value` line each and ends with `release_grade: yes` or the reasons it is not
(the same completeness and source-chain checks packaging and promotion apply). The fields:

| Line | Meaning |
| --- | --- |
| `source_revision`, `source_dirty` | The commit of this repository that was built, and whether the checkout was clean |
| `upstream`, `upstream_archive`, `upstream_archive_sha256` | The Firefox source archive, with the SHA-256 `fetch-verify-upstream.sh` verified |
| `upstream_sha256sums_sha256`, `upstream_signer_*` | Mozilla's `SHA256SUMS` that named that digest, and the key that signed it (primary and signing subkey); `upstream_signer_pin_overridden` must be `false` |
| `upstream_tree_sha256` | Hash of the tree extracted from that archive |
| `patch_set_sha256`, `patch[n]` | The patches applied, in order, each by SHA-256 |
| `patched_tree_sha256` | Hash of the source tree immediately before the build |
| `mozconfig_sha256`, `build_flags` | The build configuration, by hash and by its configure-visible lines |
| `build_id`, `source_date_epoch`, `builder` | Build identifiers and the builder's self-description (free text) |
| `host_path_tool[...]` | Version strings of `cc`, `rustc` and `node` on the build host's `PATH`. See section 9 |
| `artifact[...]` | Hashes and build-ids of the security-relevant built files |

Without `--approved-key` the same lines are printed under `signature: NOT CHECKED`.

## 5. Check the claims you can check

At the source revision (`git checkout <source_revision>`, or `git worktree add`):

```bash
python3 -I -c "import sys; sys.path.insert(0, 'build/scripts'); import build_provenance as bp; print(bp.patch_receipt('.')['sha256'])"
sha256sum build/mozconfig/mozconfig.linux-x64
```

The first must equal `patch_set_sha256`, the second `mozconfig_sha256`. This shows the patches and
mozconfig *in the repository at that revision* are the ones the attestation names.

The upstream archive, from Mozilla (needs a keyring holding Mozilla's release key; the script pins
the signer's fingerprint):

```bash
OPENBOOK_UPSTREAM_GPG_KEYRING=/path/to/mozilla-release.gpg \
    build/scripts/fetch-verify-upstream.sh --dest /tmp/upstream --no-extract
python3 -I -c "import json; r = json.load(open('/tmp/upstream/.openbook-verified.json')); print(r['archive_sha256'], r['sha256sums_sha256'], r['signer'])"
```

Run it from the checkout at the source revision, so the pinned version is the attested one. The
three values must equal `upstream_archive_sha256`, `upstream_sha256sums_sha256` and the
`upstream_signer_*` lines.

Inside the archive, `application.ini` must carry the attested `build_id` as `BuildID`, and
`readelf -n libxul.so` the build-id on the `artifact[libxul.so]` line.

## 6. The SBOM: where it is and what it covers

The SBOM is **not** part of the browser artifact set and is not named by the seal or the
attestation. Two places produce one:

- The release workflow attaches `openbook-browser.cdx.json` and one `npm-<extension>.cdx.json` per
  shipping extension to the draft release, listed in that release's `SHA256SUMS`. That run has no
  verified Firefox archive, so its Firefox component carries **no SHA-256**.
- On a build host, or by a reviewer at the source revision (`npm ci --ignore-scripts` in each shipping
  extension first):

  ```bash
  ci/sbom.sh --out /tmp/sbom --upstream-record /tmp/upstream/.openbook-verified.json
  ```

  Add `--upstream-source <extracted tree>` (and `--patch-record` for a patched tree) to list what the
  verified tree declares as vendored. The record must carry the tree hash, so fetch without
  `--no-extract` for that.

Tie an SBOM to the artifact through the attestation:

```bash
python3 -I ci/sbom_coverage.py --verify /tmp/sbom/openbook-browser.cdx.json \
    --attestation "$A/openbook-build-provenance.json"
```

`OK` means the two name the same source revision, upstream version, upstream archive SHA-256 and
upstream record. It checks no signature (step 2 did), and an SBOM without the upstream digest is
reported as a mismatch, not as a match.

Read the coverage statement in `metadata.properties` of `openbook-browser.cdx.json`:

```bash
python3 -I -c "
import json, sys
for p in json.load(open(sys.argv[1]))['metadata']['properties']:
    if p['name'].startswith('openbook:sbom:') and not p['name'].endswith((':detail', ':evidence')):
        print(p['name'], '=', p['value'])" /tmp/sbom/openbook-browser.cdx.json
```

| `openbook:sbom:coverage:<class>` | Default run | With `--upstream-source` |
| --- | --- | --- |
| `openbook-patches-config-branding`, `extensions-first-party-code` | `first-party`: this repository at the source revision, not listed file by file | same |
| `extensions-npm-runtime-dependencies` | `enumerated`: the count is stated; it is zero, the XPIs bundle no npm package | same |
| `extensions-npm-build-dependencies` | `enumerated` in `npm-<extension>.cdx.json`: development-only packages (compiler, test runner), not shipped | same |
| `native-hosts` | `not-shipped` | same |
| `firefox-upstream-source` | `single-component`: version, URL, signer pin; SHA-256 only with `--upstream-record` | same |
| `firefox-first-party-code` | `upstream-archive-only` | same |
| `firefox-vendored-rust-crates` | `upstream-archive-only`: **not listed** | `enumerated-superset`: the registry and git packages of the tree's `Cargo.lock`, more than is compiled in |
| `firefox-vendored-c-cpp-libraries` | `upstream-archive-only`: **not listed** (NSS, ICU, SQLite, codecs) | `partially-enumerated`: the `origin` block of each `moz.yaml`; libraries without one are absent |
| `build-toolchain`, `packaging-tools`, `runtime-system-libraries`, `ci-actions-and-test-tooling` | `not-covered` | same |

`openbook:sbom:omissions` lists every class whose status is not a full enumeration, and
`openbook:sbom:linkage` states that no component is shown to be compiled into a particular binary.
**The SBOM is not an inventory of the shipped browser runtime**, with or without `--upstream-source`.

## 7. Evidence about the artifact

An acceptance report (`candidate-acceptance.sh`, kind `openbook-candidate-acceptance`) names
`candidate.sha256` and `source_revision` and one status per gate. Check that the digest is the one
from step 1, that the revision is the attested one, and read every status: `BLOCKED`, `NOT_RUN` and
`FAIL` are not passes. A report is evidence for promotion only with a detached signature from an
evidence signer (`docs/PROMOTION.md`); an unsigned report is a log.

`release/evidence-manifest.json` in the repository records component-gate results for the revision
named in its own `source_revision` field and, where present, a `candidate` by hash. It describes
your artifact only if both match. Records under `release/evidence/` are historical and name the
candidate they belong to.

A promotion approval (`promote.sh`) exists only for a candidate whose mandatory gates all passed for
its exact hash. None has been issued.

## 8. What a complete pass shows

The archive you hold is the one a holder of the approved key sealed; that key holder attests that it
was built from `source_revision` of this repository, with the named patches and mozconfig, from a
Firefox archive whose digest Mozilla's release key signed; and you have confirmed the patch set,
mozconfig, upstream digest and upstream signer independently. It does **not** show that building
that source yields these bytes: no independent full-browser rebuild has been demonstrated
(`docs/SECURITY.md`).

## 9. What cannot be determined from the artifact set

- **The compilers that produced the binaries.** `--enable-bootstrap` lets `mach` download and use
  its own clang, Rust and sysroot. The attestation records only the version strings of `cc`, `rustc`
  and `node` found on the build host's `PATH`, which need not be the tools `mach` used, and the
  shipped `libxul.so` is stripped of compiler identification. Neither the toolchain's versions nor
  its hashes are recorded anywhere in the artifact set.
- **The build host's packages and the packaging tools.** Not recorded, except in the
  `repro-environment.json` of a `repro-build.sh` run.
- **Which vendored libraries and crates are linked into which binary.** See section 6.
- **An SBOM bound to the artifact by signature.** The SBOM is tied to the artifact only through the
  comparison in section 6; it is not signed and not named by the seal.
- **The OpenBook revision from the archive alone.** Without the seal and attestation there is none.
- **The identity of the builder.** `builder` is free text written by the build host.
- **Whether the source builds to these bytes.** Section 8.
