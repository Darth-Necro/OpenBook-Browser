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
  --candidate  dist/openbook-156.0-1-linux-x64.deb \
  --descriptor dist/openbook-156.0-1-linux-x64.manifest.json \
  --evidence   release/evidence-manifest.json \
  --mandatory  release/mandatory-gates.json \
  --approved-keyring /path/to/approved-release-keys.gpg \
  --signing-key <40-hex fingerprint> \
  [--publish-apt /srv/apt]
```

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

On success it writes `<candidate>.approval.json`, signs it with the release key,
signs the artifact through the release path, and only then may publish.
`make-apt-repo.sh --approval` re-verifies that signed approval itself, so
publication does not have to trust the process that invoked it.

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
