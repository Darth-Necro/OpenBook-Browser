# OpenBook release manifests

Two machine-readable manifests define and evidence the shipping scope. They are
the single source of truth that documentation, policies, packaging, and tests
must agree with.

## `scope-manifest.json` — the component/claim scope

Defines the Linux x64 developer preview: the exact upstream pin and version, the
one install-root layout, which components are **included** (hardened Firefox,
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
- `config/policies/policies.json` (+ distribution copy) — allows exactly the
  included extensions; carries no dead entry for excluded features.
- `README.md` — states the unavailable capabilities.
- `tests/release/test_scope_manifest.py` — fails CI if any of the above drift.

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
