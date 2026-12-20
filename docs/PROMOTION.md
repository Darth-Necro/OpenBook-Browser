<!-- SPDX-License-Identifier: MPL-2.0 -->

# Promoting a candidate to the consumer channel

Until tester6, signing and publication took an artifact path and a key handle.
Nothing made them look at the candidate's evidence, so holding the release key
was enough to publish a package whose mandatory runtime gates had never run. The
release checklist was documentation, not a control. `build/scripts/promote.sh` is
that control.

## The rule

A candidate reaches the consumer channel only if **one exact artifact hash** ties
together the descriptor, the build attestation and every mandatory gate. Absence
is never consent: a gate that is missing, `SKIPPED`, `NOT_RUN`, `BLOCKED`,
`PARTIAL` or recorded against a different hash refuses the promotion, exactly like
a `FAIL`.

```sh
build/scripts/promote.sh \
  --candidate  dist/openbook-162.0.1-1-linux-x64.deb \
  --descriptor dist/openbook-162.0.1-1-linux-x64.manifest.json \
  --provenance dist/openbook-build-provenance.json \
  --package-inventory dist/<archive>.tar.xz.packageseal.json \
  --deb-inventory     dist/openbook-162.0.1-1-linux-x64.deb-inventory.json \
  --evidence   component-gates.json --evidence candidate.acceptance.json \
  --pin-currency pin-currency.json \
  --approved-keyring /path/to/approved-release-keys.gpg \
  --signing-key <40-hex fingerprint> \
  [--evidence-signer <40-hex> ...] [--publish-apt /srv/apt]
```

Every `--evidence` document and the `--pin-currency` result needs a detached
`<file>.asc` from an evidence signer (`gpg --armor --detach-sign -u <key> <file>`).
The policy and scope files are the checkout's (`release/mandatory-gates.json`,
`release/scope-manifest.json`) and must match `release/policy-pins.json`.

**There is no override on the production path.** `promote.sh` and
`promote_candidate.py` take the mandatory-gate policy, scope manifest and pins only
from the checkout; the environment variables `MANDATORY`, `SCOPE` and `POLICY_PINS`
are ignored (`promote.sh` unsets them), and `--mandatory`, `--scope-manifest` and
`--policy-pins` exit 2 ("not production inputs"). The one exception is a test/dev
flag, `--dev-override-inputs`, which is announced loudly on stderr, forces a dry run,
and writes an approval with `"promotable": false` and a recorded `dev_override`
object. `make-apt-repo.sh` refuses any approval that is not `promotable: true` or that
carries `dev_override`, so such an approval can never be published.

**All inputs are frozen first.** The descriptor, attestation, inventories, evidence
documents, pin-currency result, policy, scope and pins (with their detached
signatures) are copied once into a private 0700 directory; each JSON file is read as
bytes, hashed, and parsed from those same bytes. A writer racing the decision cannot
make a signature, a digest and the parsed content describe different bytes, and the
original candidate is re-hashed against the frozen copy at the end. Evidence
documents are merged order-independently: two signed documents that disagree about a
gate are refused whichever is named first.

`--dry-run` performs the whole decision and writes the approval without signing
or publishing anything.

## What it checks

1. **The descriptor describes this artifact.** `content_sha256` is recomputed
   from the file on disk (never taken from the descriptor), and the archive name,
   version and source revision must match. `classification` must be `release` and
   `dev_only` must be false.
2. **The build attestation is authenticated.** `verified` alone is not enough —
   the descriptor must record an authenticated signature, which means the detached
   signature verified against the approved key in an **isolated** keyring
   (OB6-01), not against whatever keyring the operator happened to have.
3. **Every mandatory gate passed against this hash.** `release/mandatory-gates.json`
   lists each required gate with the kinds of evidence allowed to satisfy it. A
   unit test cannot stand in for an installed-candidate observation: the egress
   capture, extension activation, runtime hardening, launch and signed-update
   gates accept `installed-candidate` evidence only.

4. **The candidate bytes are bound to the signed build chain (R3-01).** An archive
   (`.tar.xz`) is verified member by member against the signed package inventory,
   which `seal_consistency` relates to the attestation's seal. A `.deb` is verified by
   `build/scripts/deb_binding.py` against TWO signed documents: the archive inventory
   it was staged from (every file under `usr/lib/openbook` must match it byte for
   byte, and nothing else may be there) and a signed deb inventory
   (`<deb>.deb-inventory.json`) of every control and data member. The ar container is
   read strictly (exact member list, one complete xz or gzip stream, zstd only through
   `dpkg-deb`) and cross-checked against `dpkg-deb --ctrl-tarfile/--fsys-tarfile`, so
   there is no first-wins/last-wins difference between this reader and dpkg. Outside
   `usr/lib/openbook` only a narrow allowlist is accepted: `usr/bin/openbook`, the
   desktop file and hicolor icons; the only maintainer scripts are `postinst`,
   `prerm` and `postrm`; `preinst`, `conffiles`, `triggers` and anything such as
   `etc/cron.d/*` are refused. A swapped
   `libxul.so`, an extra `libevil.so`, a `DEBIAN/postinst` that was not signed, or an
   `etc/cron.d/evil` fails both `package-identity-and-seal` and
   `release-permissions-invariant` at acceptance and again at promotion.

On success it writes `<candidate>.approval.json` (with `promotable: true`), signs it
with the release key, signs the artifact through the release path, and only then may
publish. `make-apt-repo.sh --approval` re-verifies that signed approval itself, so
publication does not have to trust the process that invoked it. At publication it also
enforces approval freshness (`freshness.evidence_max_age_seconds`, future stamps
refused), the age of the pin-currency result, that the evidence signers recorded in
the approval are well formed (and a subset of `--evidence-signer` /
`OPENBOOK_EVIDENCE_SIGNERS` when supplied), the evidence and policy-pins digests
against the checkout, and, for a `.deb`, the archive and deb inventory hashes.

## Development signing is a separate act

`build/scripts/sign.sh --purpose dev` writes `<artifact>.dev.asc`. Promotion does
not accept it. Use it freely for local artifacts; it can never be mistaken for, or
escalated into, a consumer-channel release signature.

## Why gates are refused rather than warned about

Every prior OpenBook round shipped a document that said a gate was required and a
pipeline that ran without it. The list in `release/mandatory-gates.json` is the
single machine-readable answer to "what must be true", and
`tests/release/test_promotion.py` proves each refusal — including the subtle ones:
stale evidence from an earlier candidate, a gate with no recorded hash, and a
gate satisfied by the wrong kind of evidence.

## Trust model

Promotion is a CONSISTENCY check over inputs, each of which has a named producer
and a named endorsement. Anything not endorsed below is a claim, not evidence.

| Record | Produced by | Endorsed by | Checked where |
| --- | --- | --- | --- |
| Upstream record, patch-application record | the build host (`fetch-verify-upstream.sh`, `apply-patches.sh`) | the build-attestation signature (they are embedded) | `release_grade_errors` at packaging and at promotion |
| Build attestation | `build.sh` on the build host | detached signature, approved provenance key, isolated keyring | `promote_candidate.py` re-verifies; `package.sh` verifies |
| Package inventory (archives), deb inventory (`.deb`) | the packaging step | same key | re-verified at promotion and acceptance; the inventory records uid, gid, uname and gname per member and the archive's top-level member is judged too |
| Evidence documents (`component-gates`, candidate acceptance) | `release-gate.sh`, `candidate-acceptance.sh` | detached signature by an **evidence signer** | `promote_candidate.py` (`--evidence-signer`) |
| Pin-currency result | `ci/mfsa-track.sh --check-pin --release --result-out` | detached signature by an evidence signer | `promote_candidate.py` (`--pin-currency`) |
| Policy and scope | reviewed commits | `release/policy-pins.json` digests | promotion AND `make-apt-repo.sh` (no environment override) |
| Approval | `promote_candidate.py` | detached signature by the release key | `make-apt-repo.sh --approval` |

Rules this encodes:

- **A Boolean in untrusted JSON is not verification.** `signature_verified`,
  `verified`, `authenticated_signature` and similar fields inside an evidence file
  or descriptor are ignored for every decision. The attestation, the inventory,
  every evidence document and the pin-currency result are verified by a detached
  signature, in an isolated keyring, by `pin-signer.sh` status-record parsing.
- **Who approves policy.** Whoever can land a reviewed commit that changes BOTH the
  policy file and `release/policy-pins.json`. A policy file named on the command line
  that is not the pinned digest is refused; `make-apt-repo.sh` re-checks the
  checkout's policy against the pins and has no environment override. This is a
  review control: a person who can commit both files can change both, and the
  repository has no CODEOWNERS or branch protection recorded here, so who may merge
  is an owner decision this document cannot make.
- **Who endorses evidence.** The keys passed as `--evidence-signer`. With none given,
  `promote.sh` says so and falls back to the release key itself, which is the
  single-maintainer case and offers NO separation of duties between producing
  evidence and approving it. Give a distinct evidence key when there is a second
  person or device.
- **Component results identify their source.** A gate with `requires_source_identity`
  (`component-gates`) must carry the candidate's own `source_revision` and
  `source_tree_dirty: false`. A candidate hash alone is a label anyone can re-stamp.
  Without the evidence key, re-stamping is also refused by the signature.
- **Every evidence document names its source.** Each `--evidence` document must state
  `source_revision` at its own top level, equal to the descriptor's (`release-gate.sh` and
  `candidate-acceptance.sh` both write it there); the revision inside a row does not stand
  in for it. A document produced before ADR-0067 lacks the field and is refused, so the
  build to be promoted must be made at a commit that includes that change.
- **Schema.** Evidence documents must have a known `manifest_kind`, string gate ids,
  known statuses, well-formed hashes, no duplicate row for one gate and no
  disagreement between documents. A row for a gate that is not required is ignored.
- **Freshness.** `release/mandatory-gates.json` `freshness` bounds the age of every
  evidence document that supplies a required gate (7 days) and of the pin-currency
  result (24 h); a missing, malformed or future timestamp refuses.
- **Update rehearsal.** `rehearse-update.py` runs maintainer scripts of the candidate
  on the HOST (a chroot is not a security boundary), so it makes no isolation claim:
  the record says `result_class: "staging-rehearsal-NOT-ISOLATED"` and the tool needs
  `--i-accept-host-risk`. A PASS also needs a restart probe that meets the probe
  contract (one absolute path under `/usr/lib/openbook/`, owned by the installed
  package per `dpkg -L`, echoing the nonce and installed version with
  `browser_started` true); anything else is `probe-unverified` and the acceptance row
  is BLOCKED. `candidate-acceptance.sh` requires a detached signature by an evidence
  signer over the rehearsal record (`--evidence-signer`, `--evidence-keyring`); a
  hand-written record is not a PASS.
- **Upstream currency (F13).** Promotion needs a signed `openbook-pin-currency` PASS
  whose `pin` and `latest` equal the candidate's upstream version. No result is
  BLOCKED. A lookup that could not be made produces no result (`mfsa-track.sh
  --release` exits 5), so it cannot be turned into a pass. Editing version strings
  does not carry evidence: the signed attestation, the descriptor, the pin-currency
  result and every gate's candidate hash must all agree, and the hash of a
  re-versioned package differs.
- **Who is alerted.** `ci.yml` runs the pin-currency job daily and `release.yml`
  runs it before assembly; a failure is a failed workflow run. The repository
  configures no other alert route (no issue, mail or chat hook), so notification is
  GitHub's default for failed scheduled runs. Routing it to a named person is an
  owner action that has not been done here. GitHub disables scheduled workflows after
  60 days without repository activity, silently; the only in-repo mitigation is that
  `release.yml` job `scheduled-pin-check-fresh` fails a release when the last
  successful scheduled `ci.yml` run (Actions API, read-only token) is older than 48 h.
  It makes a dead schedule visible at release time; it does not alert anyone sooner.
- **Frozen candidate.** `promote.sh` copies the candidate once into a private (0700)
  staging directory and decides, signs and publishes that copy; signatures and the
  approval are placed beside the original only if it still hashes to the approved
  bytes. The publication pool is the staging directory (this candidate only);
  earlier versions stay in the repository's retained pool.

Not covered: a compromised build or packaging host that also holds the attestation
key, a single maintainer who holds every key, and anything the signed JSON merely
states about a browser that this repository has not observed (no Firefox 162.0.1
build was available when this was written).
