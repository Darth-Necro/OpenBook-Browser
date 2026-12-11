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
  --evidence   <artifact>.acceptance.json \
  --evidence   <the document recording component-gates for this hash> \
  --approved-keyring /path/to/approved-release-keys.gpg \
  --signing-key <40-hex fingerprint> \
  [--publish-apt /srv/apt]
```

`--evidence` is repeatable. The first document above is what
`build/scripts/candidate-acceptance.sh --candidate <artifact> --descriptor …
--package-seal … --build-provenance …` writes (with the approved key and
keyring; ADR-0035); it is the only source of installed-candidate evidence.
Every evidence document must name, in `source_revision`, the revision the
descriptor names: one that names none, or another, refuses. `--mandatory` and `--scope` default
to `release/mandatory-gates.json` and `release/scope-manifest.json`. `--dry-run`
performs the whole decision and writes the approval without signing or publishing
anything.

## The gates

Ten gates are mandatory. The list is `release/mandatory-gates.json`; this table is
a rendering of it, and `tests/release/test_promotion.py` exercises each row.

| Gate | Evidence that may satisfy it | What it establishes |
|---|---|---|
| `installed-candidate-launch` | installed-candidate | the artifact installs and starts as an ordinary user |
| `installed-extension-activation` | installed-candidate | the first-party extensions are active in the installed browser |
| `runtime-hardening-effective` | installed-candidate | the locked prefs are in force in the running browser |
| `independent-egress-capture` | installed-candidate | first-run traffic observed from outside the browser, with a negative control |
| `signed-update-n-to-n1` | installed-candidate | an older install upgrades over the signed channel; unsigned/downgrade refused |
| `proxy-live-leak-capture` | installed-candidate | **proxy-manager pre-ship gate:** no DNS/WebRTC/IPv6/direct bypass, captured on the installed browser |
| `ai-provider-integration` | installed-candidate | **ai-sidebar pre-ship gate:** nothing contacted or permitted before opt-in; per-action confirmation holds in the installed browser |
| `release-permissions-invariant` | fixture-integration, installed-candidate | privileged files are root-owned and not user-writable |
| `package-identity-and-seal` | fixture-integration, installed-candidate | the artifact matches its signed whole-tree attestation |
| `component-gates` | unit, fixture-integration | the offline component suite (`build/scripts/release-gate.sh`) |

**Current status.** `signed-update-n-to-n1`, `proxy-live-leak-capture` and
`ai-provider-integration` are **BLOCKED**. The first needs a previously published
signed build to upgrade from: its result is produced by
`build/scripts/signed_update_evidence.py run` and enters the acceptance report
through `candidate-acceptance.sh --signed-update-evidence`, which is the gate's
only record (see `docs/UPDATE-CHANNEL.md`, including the open first-release
decision). The other two are run by `candidate-acceptance.sh` through the
harnesses `tests/acceptance/proxy_leak_gate.py` and
`tests/acceptance/ai_provider_gate.py` (ADR-0046), which drive the INSTALLED
extensions through their own pages inside a network namespace watched by a
capture sidecar, against local fixtures only. Each harness needs Docker, root,
`nsenter`, `ip` and `openssl` on the acceptance host and reports `BLOCKED` with
the missing prerequisite otherwise; a sub-check that could not be exercised (for
example IPv6 on a host whose kernel has none) blocks its gate rather than
passing it. On the one candidate they have been run against (162.0, SHA-256
`4723e9f2…b4c3`, a test-key build) **neither gate passed**: both recorded `FAIL`,
with the observations in ADR-0046. The extension unit, `node:test` and Jest
suites run against a mocked `browser.*` API; they are `unit` /
`fixture-integration` evidence and cannot satisfy either gate. No candidate is
promotable until all three have really run and passed.

## What it checks

1. **The descriptor describes this artifact.** `content_sha256` is recomputed
   from the file on disk (never taken from the descriptor), and the archive name,
   version (this checkout's `VERSION`) and source revision must match.
   `classification` must be `release` and `dev_only` must be false.
2. **The build attestation is authenticated.** `verified` alone is not enough —
   the descriptor must record an authenticated signature, which means the detached
   signature verified against the approved key in an **isolated** keyring
   (OB6-01), not against whatever keyring the operator happened to have.
3. **The mandatory list still covers the scope.** `release/scope-manifest.json`
   gives each shipping component the acceptance gates it must pass before it
   ships. `build/scripts/promotion_policy.py` cross-checks the two manifests in
   both directions on every promotion: a scope gate that is not mandatory, a
   scope gate that admits anything but `installed-candidate` evidence, or a
   mandatory gate whose `scope_component` no longer claims it, refuses the
   promotion outright. The two files drifted once — the scope named
   `proxy-live-leak-capture` and `ai-provider-integration` while the mandatory
   list omitted both — and this is what stops a repeat.
4. **Every mandatory gate passed against this hash.** A unit or fixture test
   cannot stand in for an installed-candidate observation: a record whose `kind`
   is not in the gate's `allowed_kinds` refuses.
5. **Installed-candidate evidence is genuine and current.** Each such record
   must name `build/scripts/candidate-acceptance.sh` as its `producer` and carry
   the `observed_utc` it was taken at. Undated, future-dated, and evidence older
   than `evidence_rules.installed-candidate.max_age_days` (**30 days** — one
   upstream release cycle) all refuse; so does an acceptance document recorded
   for a different candidate. Re-run `candidate-acceptance.sh` to refresh it.
6. **The evidence is well-formed and tells one story.** Every record offered for
   a mandatory gate must pass on its own, in every `--evidence` document. Two
   records for the same gate that differ in status, kind or hash refuse
   regardless of order — a `PASS` never outvotes a `BLOCKED` filed beside it. A
   document that is not evidence-shaped, or a row that is not a record, refuses
   rather than being skipped.

On success it writes `<candidate>.approval.json`, signs it with the release key,
signs the artifact through the release path, and only then may publish.
`make-apt-repo.sh --approval` re-verifies that signed approval itself, so
publication does not have to trust the process that invoked it — and it derives
the required gates from its own checkout with the same cross-check, so an
approval that does not cover every currently mandatory gate (one issued under an
older list, or written by hand with fewer gates) is refused with exit 8.

## What this boundary does not cover

`promote.sh` governs the signed APT channel. Two acts remain procedural, bound
only by `docs/RELEASE-CHECKLIST.md`: flipping the GitHub draft release to
published, and running `build/scripts/sign.sh --purpose release` by hand on an
artifact (the same command signs build attestations, so it cannot demand an
approval). A release signature over a browser package must come from
`promote.sh`, never from a direct `sign.sh` call.

## Development signing is a separate act

`build/scripts/sign.sh --purpose dev` writes `<artifact>.dev.asc`. Promotion does
not accept it. Use it freely for local artifacts; it can never be mistaken for, or
escalated into, a consumer-channel release signature.

## Why gates are refused rather than warned about

Every prior OpenBook round shipped a document that said a gate was required and a
pipeline that ran without it. The list in `release/mandatory-gates.json` is the
single machine-readable answer to "what must be true", and
`tests/release/test_promotion.py` proves each refusal through `promote.sh` itself
— including the subtle ones: evidence from an earlier candidate, evidence past its
freshness window, a gate with no recorded hash, a gate satisfied by the wrong kind
of evidence, contradictory records, and a mandatory list that has drifted from the
scope manifest.
