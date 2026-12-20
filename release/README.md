# OpenBook release manifests

Three machine-readable manifests define, evidence, and gate the shipping scope
(`scope-manifest.json`, `evidence-manifest.json`, `mandatory-gates.json`). They are
the single source of truth that documentation, policies, packaging, and tests must
agree with. The directory also holds `policy-pins.json` (the digests promotion pins
the policy files to), `egress-policy.json` (the typed egress allow policy),
`tester6-ledger.json` (the historical tester6 finding disposition) and `evidence/`.

## `scope-manifest.json` — the component/claim scope

Defines the Linux x64 developer preview: the exact upstream pin and version, the
one install-root layout — including `install_root.extension_dir`, the single
definition of where the first-party XPIs install (Firefox's *application*
add-on scope, runtime-verified against the running build) — which components are **included** (hardened Firefox,
AutoConfig, policies, branding, the fail-closed proxy manager, the off-by-default
AI assistant) and which are **excluded** (the experimental vault UI + native
host, and the VPN helper — their source stays in the repo but never ships), and
which advertised capabilities are **UNAVAILABLE** in the preview (profile
encryption, TPM/Secure-Enclave lockout, destructive erasure, VPN / system kill
switch).

Consumed / validated by:

- `build/scripts/package-components.sh` — builds only the included components.
- `build/scripts/package.sh` — records the scope identity in each package
  provenance manifest (`package_manifest.py`).
- `config/policies/policies.json` — the one canonical policy file (the former
  config/distribution duplicate was deleted as unreferenced); names the
  included first-party extensions explicitly; its `"*"` ExtensionSettings entry
  still allows user-installed extensions (`installation_mode: allowed`). It carries
  no dead entry for excluded features.
- `README.md` — states the unavailable capabilities.
- `tests/release/test_scope_manifest.py` — fails CI if any of the above drift.
- `tests/release/test_doc_consistency.py` — fails CI if the shipping
  documentation drifts from the pin, the scope, or the filesystem (stale pins,
  links to deleted files, out-of-scope platform promises, overclaims).

**Change scope here first**, then update the consumers until the consistency
gate passes. That gate is how "all scope representations agree" is enforced.

## `evidence-manifest.json` — per-gate PASS / FAIL / NOT RUN / BLOCKED

Records the status of every release gate. There is **no blanket
`production_ready` flag** (`production_ready` is `false`) and none is inferred
from compilation or offline test success. Each gate carries the exact command,
what it proves, and — for NOT RUN / BLOCKED — the missing host / input / key and
the expected output. Dev-environment TypeScript behavior tests are labeled as
such (real sources via Node type-transform + mocks), distinct from the locked
npm/Jest suite and from real-browser behavior.

Overall: **NO-GO for production** (stated here in prose; the manifest has no
`overall` key, only `production_ready: false`). No accepted installed browser exists
for the current pin (Firefox 162.0.1), and no build of it exists at all. One local
candidate of the previous pin (the 162.0 candidate), built with a disposable
signing key and never promotable, was built and driven on 2026-12-12; its record is
`release/evidence/2026-12-12-linux-x64-local-candidate/` and this manifest is not
updated from it. `candidate` records a HISTORICAL candidate hash from the previous upstream pin
(`stale_for_current_pin: true`), and every installed-candidate row is `NOT_RUN`
for the current pin. Offline rows were last re-run against the commit in `source_revision`.

## `mandatory-gates.json` — what promotion requires

Names the gates that must be PASS, **bound to one candidate artifact hash**,
before `build/scripts/promote.sh` will approve a candidate for the consumer
channel, and the `allowed_kinds` of evidence that may satisfy each: a unit test
can never stand in for an installed-candidate observation. Absence is never
consent — a gate that is missing, `SKIPPED`, `NOT_RUN`, `BLOCKED` or `PARTIAL`,
or recorded against a different hash, refuses the promotion exactly like a
`FAIL`. Consumed by `build/scripts/promote_candidate.py`; enforced by
`tests/release/test_promotion.py`. See `docs/PROMOTION.md`.
