<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook Browser changelog

OpenBook releases are versioned `<upstream-firefox-version>-<openbook-build>`
(ADR-0017), e.g. `145.0.2-1` is the first OpenBook build over Firefox 145.0.2.
Release tags are `v<version>`. Bundled components (extensions, native hosts)
carry their own semantic versions, listed per release.

## 156.0-1 (unreleased)

Upstream pin bumped to Firefox 156.0 on 2026-09-16 (MFSA 2026-90, impact high,
fixed in 156; the previous 155.0.1 pin was one day behind upstream stable when
the re-pin landed). Earlier: 145.0.2 -> 155.0.1 (OB-01). Security audit
remediation: 16 security-gap fixes across proxy leak controls, AI sidebar,
build pipeline, CI, and configuration layers (ADR-0023).

**Scope (developer preview, Linux x64):** defined in `release/scope-manifest.json`
and enforced by `tests/release/test_scope_manifest.py`. Ships hardened Firefox +
the fail-closed proxy manager + the opt-in, off-by-default AI assistant, plus one
package/update path. **Excluded** (source retained but segregated, absent from the
artifact/policy/permissions): the vault UI + native host and the VPN helper.
**Unavailable in this preview:** Firefox profile encryption, TPM/Secure-Enclave
lockout, destructive erasure, and VPN / system kill switch — the proxy is *not* a
VPN. Fourth-audit (R4) remediation, red-team validator hardening, and the
click-to-launch packaging work are detailed in `docs/R4-REMEDIATION.md`; per-gate
PASS/FAIL/NOT-RUN/BLOCKED status is in `release/evidence-manifest.json` (no blanket
"production ready" flag). Not production-ready; see `docs/RELEASE-CHECKLIST.md`.

Tester4 (T4/OBT4-01..20) remediation (`docs/T4-REMEDIATION.md`): packaging now
binds to a **verified build** — the build records artifact hashes
(`build/scripts/build_provenance.py`) and release packaging rejects any bytes
that do not match, so a 64-byte ELF stub or a renamed system binary can no longer
be certified as the browser. Hardening/loader/XPI validation defeats commented-out
and manifest-only fixtures; tar and installed-tree share one scope/permission
contract incl. ordinary-user executability; the `.deb` path refuses null
provenance. First-run persistence is transactional with a real options page; the
local home/new-tab renderer landed. APT publication is atomic + fail-preserving
with bounded `Valid-Until` freshness. The egress classifier enforces a typed
protocol/resolver/trigger policy; the module-closure gate uses a comment-aware
scanner and the exact-asset set rejects symlinks; a malformed SBOM scope fails
closed. The locked `npm ci && npm run build && npm test` suite that prior rounds
reported BLOCKED now **runs and passes** (proxy 52 + AI 43 + vault 32 Jest).
Still NO-GO: independent egress capture (OBT4-12), installed extension trust
(OBT4-17), and a built/installed/updatable candidate (OBT4-18) remain BLOCKED for
lack of a build host / VM / signing keys — no candidate hash exists.

Tester5 (T5-01..18) remediation (`docs/T5-REMEDIATION.md`): the provenance chain
was **circular** — the packager generated the attestation it then trusted. Fixed:
`build.sh` now emits a signed attestation over the build it produced (git commit,
upstream + patch-set SHAs, toolchain, flags, and the SHA-256 of every
security-relevant file), and `package.sh` **consumes + signature-verifies** it
against an approved key — a build is `verified` only with an authenticated
signature, so a **verified release is unreachable without the signing key**
(BLOCKED, not faked). Also: hardening/loader/policy/XPIs bound to the attestation
with dead-code (`if(false)`) + comment-only-background rejection; serialized
transactional proxy state (no direct-fallback after both writes fail); the home
page registered as the new-tab surface + conflict-aware shortcut persistence; APT
filename indexing, serving-account permissions, `flock` publication concurrency,
and legacy-layout migration; a real `es-module-lexer` dependency closure;
component-scoped draft reconciliation preserving maintainer-attached
browser/signature/evidence assets; and a strict egress flow-record schema. The
40-item release-readiness roadmap is dispositioned in `docs/T5-REMEDIATION.md`
(mostly BLOCKED on a build host / VM / GPU / keys / testers). Independent capture
(T5-13), installed extension trust (T5-14), and an installed/updatable candidate
(T5-15) remain BLOCKED.

## 145.0.2-1 (superseded)

First OpenBook release line, over pinned and verified Firefox 145.0.2
(ADR-0001).

### Browser layer

- Ordered patch series: branding (OpenBook brand directory, neutral default
  bookmarks/start page), privacy (default telemetry endpoints removed —
  `patches/privacy/0001-remove-default-telemetry-endpoints.patch`), features
  (bundled system extensions, native messaging host registration). Pocket and
  other services are disabled in the AutoConfig layer, not via a patch.
- AutoConfig hardening layer (`openbook.cfg`, 126 prefs): telemetry, data
  reporting, Normandy, studies, and captive-portal phone-home off and locked;
  `privacy.resistFingerprinting` on by default but user-changeable
  (ADR-0014); DoH default; SOCKS remote DNS.
- Enterprise policy layer (`distribution/policies.json`, 35 policies)
  mirroring the telemetry/studies/Pocket posture as defense in depth.
- Branding: OpenBook name, icons, and strings; no Firefox trademarks shipped.

### Bundled components

- `vault-host` 0.1.0 (Rust): cryptographic lockout — Argon2id (RFC 9106
  params), hardware-bound KEK (TPM 2.0 / Secure Enclave providers
  feature-gated; labeled software fallback), monotonic pre-attempt counter,
  cryptographic erasure by key invalidation, fuzzed native-messaging parser.
- `vpn-helper` 0.1.0 (Rust): exit-IP verification scaffold (status/verify).
- `vault-ui` 0.1.0: setup wizard with no-recovery acknowledgement, lock
  screen, attempt feedback with escalating delays.
- `proxy-manager` 0.1.0: per-profile proxy with fail-closed kill-switch and
  the four leak controls (WebRTC, DNS, IPv6, fail-closed).
- `ai-sidebar` 0.1.0: opt-in, off-by-default assistant; pluggable providers
  (local Ollama default, BYOK with egress warning); read-only by default;
  per-action confirmation; prompt-injection guard.

### Release engineering

- Fail-hard pipeline: fetch → verify (Mozilla SHA-256 manifest + detached
  signature) → patch → build → test → package → sign → publish.
- Offline CI gates: privacy regression, leak/fail-closed simulation,
  reproducible-diff self-test, native + extension suites.
- Tag-driven release workflow producing component artifacts (extension XPIs,
  linux-x64 native hosts, settings overlay bundle), CycloneDX SBOM, and
  SHA256SUMS as a draft release; signing stays on maintainer hardware
  (ADR-0017).

### Security fixes from the pre-release audit

- vault-host: a malformed attempt-counter file now fails closed to the erased
  state instead of reading as a fresh budget; counter/secret writes are atomic
  (temp + rename + dir fsync) so a power loss can never truncate them; `unlock`
  on an unlocked vault is a real re-authentication under the counter policy.
- vault-ui: native-messaging `id` is numeric per the host's i64 wire contract
  (string ids made every vault request time out); added the missing `idle`
  permission so auto-lock arms.
- proxy-manager: kill-switch and proxy handlers now register synchronously at
  startup (closing a session-restore leak window); the health probe is routed
  through the proxy and exempted from self-cancellation via a per-probe nonce
  (previously health could never become healthy); health-check URL is
  user-supplied — OpenBook ships no default probe endpoint; dropped the unused
  `dns` permission.
- ai-sidebar: the "local" Ollama provider refuses non-loopback endpoints.
- Updater: in-app updater disabled (ADR-0018) — it would poll Mozilla's AUS
  and could serve stock Firefox; updates ship via signed package channels.
  System-add-on pipeline locked off; remaining endpoints documented in
  `openbook.cfg` §12; release mozconfigs compile out the crash reporter and
  updater.
- Packaging/signing scripts: unimplemented per-OS recipes now fail closed
  instead of reporting success; `mach package` gets the right MOZCONFIG; the
  packaging manifest patch genuinely adds the hardening layer + distribution
  XPIs (it previously listed them as context, which could never apply);
  obsolete patches dropped (Pocket is gone upstream; bundled extensions use
  `distribution/extensions/`); patch application enforces `--fuzz=0`; the
  AutoConfig sandbox stays enabled (least privilege); §11 permission checks
  cover parent directories.

### Security fixes from the second pre-release audit

- vault-host: `status` no longer reports a fresh attempt budget when
  `counter.bin` is missing after setup (it now fails closed to 0 remaining,
  matching the unlock path that erases on that state); a correct secret against
  a corrupt/truncated `container.enc` resets the counter the moment the MK is
  proven, so it can never walk the budget to erasure; the erased state is
  re-checked under the exclusive lock (a concurrent erase reports `erased`, not
  `internal`); the weak-secret periodicity filter operates on Unicode scalar
  values, so a periodic non-ASCII passphrase can no longer bypass it.
- ai-sidebar: removed the blanket `https://*/*` optional host permission (a
  latent grantable all-HTTPS capability); host access is now a curated,
  least-privilege provider allowlist plus loopback, with a clear message when a
  BYOK host is outside it. A manifest regression test forbids any all-hosts
  pattern.
- proxy-manager: the WebRTC leak control is derived from the fail-closed block
  decision (not merely `proxy !== null`), closing a state where traffic was
  blocked yet peer connections stayed enabled; the background message relay
  rejects non-self senders and re-validates any incoming proxy config.
- vault-ui: the irreversible erase relay requires an explicit confirmation
  token in the message, never a bare `{cmd:"erase"}`.
- Build/CI/supply chain: all GitHub Actions are SHA-pinned (incl.
  `dtolnay/rust-toolchain`, no longer a moving branch); phase workflows are
  `contents: read`; a Dependabot config is added; `apply-patches.sh` fails
  closed on an empty patch set; the §11 packaging gate verifies the shipped
  archive's recorded ownership (root-owned, not user-writable) and is no longer
  bypassable by default (the env override is replaced by an explicit `--dev`
  flag); Docker base images are pinned by digest and CI asserts it; the Node and
  Rust toolchains install from checksum-verified artifacts (no `curl | bash`);
  the MFSA tracker fails closed on feed schema drift; `SOURCE_DATE_EPOCH`
  derivation is consistent across the build and component packagers.
- Config/tests: the telemetry-endpoint and DoH-resolver gates now use the
  string-aware comment lexer and assert the resolver URL (a re-enabled `https://`
  telemetry endpoint or a resolver swap previously passed green); Gecko's
  built-in AI/ML prefs are asserted off **and** `lockPref`'d; the fail-closed
  leak gate asserts the real `resolveProxyInfo`/`BLACKHOLE_PROXY` structure
  instead of grepping comments; the ESR-only `SearchEngines` policy no-op on the
  stable channel is documented (ADR-0019) with a real-build acceptance gate.
