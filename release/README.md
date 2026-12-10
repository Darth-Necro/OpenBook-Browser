# OpenBook release manifests

Three machine-readable manifests define, evidence, and gate the shipping scope.
They are the single source of truth that documentation, policies, packaging, and
tests must agree with.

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
  config/distribution duplicate was deleted as unreferenced); allows exactly the
  included extensions and carries no dead entry for excluded features.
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

`overall`: **NOT-GO for production.** Component-level security remediation with
unit/gate evidence; no validated installed/updatable browser candidate exists in
this environment (no build host, VM, or signing keys). A real candidate hash is
intentionally absent — none was produced here.

## `mandatory-gates.json` — what promotion requires

Names the gates that must be PASS, **bound to one candidate artifact hash**,
before `build/scripts/promote.sh` will approve a candidate for the consumer
channel, and the `allowed_kinds` of evidence that may satisfy each: a unit test
can never stand in for an installed-candidate observation. Absence is never
consent — a gate that is missing, `SKIPPED`, `NOT_RUN`, `BLOCKED` or `PARTIAL`,
or recorded against a different hash, refuses the promotion exactly like a
`FAIL`. `evidence_rules` adds what installed-candidate evidence must carry: the
producer (`build/scripts/candidate-acceptance.sh`) and an observation time no
older than `max_age_days`.

**This list and `scope-manifest.json` cannot drift apart.** Every
`acceptance_gates` entry of an included scope component must appear here as an
installed-candidate-only gate naming that component in `scope_component`, and
vice versa. `build/scripts/promotion_policy.py` is the one cross-check; promotion
(`promote_candidate.py`), publication (`make-apt-repo.sh`), evidence generation
(`candidate-acceptance.sh`) and the offline gate
(`tests/release/test_scope_manifest.py`) all call it, and each refuses on a
mismatch. To add a pre-ship gate, add it to the component in the scope manifest
**and** here, and add its (honest) row to `evidence-manifest.json`.

Enforced by `tests/release/test_promotion.py`. See `docs/PROMOTION.md`.
