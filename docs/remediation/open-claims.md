<!-- SPDX-License-Identifier: MPL-2.0 -->

# Release-blocking claims

This is the list of **public claims that exceed what is implemented or proven**. Each row records the
claim, where it appears or could be inferred, the gap, and the **product decision** required. A wording
change never closes a row: a row closes only when code or accepted evidence closes the gap, or when the
owner decides to remove the claim and the product behavior it described. Until then the claim must stay
absent from, or explicitly bounded in, user-facing text, and a release must not be cut.

Status is as of the current source tree; no current-pin build has been accepted, so every
installed-browser item is open.

| # | Claim at risk | Implemented / proven today | Gap | Decision required (owner) |
|---|---|---|---|---|
| C1 | "Zero telemetry / no unexpected egress" | Static pref/policy gates; typed policy `release/egress-policy.json`; a harness with negative control and liveness. | No valid capture of a current-pin build. Only a historical previous-pin run (first run invalid; valid run saw five security-service connections; raw captures not retained). Approved services connect by design, so "no connections" is false. | Accept the "no telemetry and no unattributed connection" wording permanently, or decide to remove approved services (revocation, Remote Settings, DoH) and accept the security cost. Then run the capture on a current-pin candidate. |
| C2 | DoH described as private DNS | Quad9 default, `DNSOverHTTPS.Locked: false`, `Fallback: true`, `network.trr.mode` 2. | A DoH failure silently falls back to the system plaintext resolver; users can change the resolver. Not DoH-only, not enforced. | Choose: keep preferred-with-fallback (and keep the documented wording), or ship strict no-fallback and lock it (breaks name resolution when Quad9 is unreachable). Also reconcile `release/egress-policy.json`'s fallback-resolver rule (names Quad9 addresses) with a fallback that actually uses the system resolver (stream C2 owns that file). |
| C3 | Fail-closed proxy covers the browser | Tested state machine and one routing decision inside the extension; `failover_direct=false` and `socks_remote_dns` locked. | No claim possible before the extension loads, after it is disabled or removed (no warning, browsing becomes normal), or for non-browser/system traffic. No browser-level (Necko) boundary. | Decide whether protected mode must survive extension removal (needs a Necko/policy-level patch and a visible indicator) or whether the preview documents the gap permanently. |
| C4 | Fail-closed proxy covers private windows | `"incognito": "spanning"`, policy `private_browsing: true` for proxy-manager only; static test. | Not observed. Neither the key nor the policy proves protection; needs `isAllowedIncognitoAccess()` + behavior + traffic in an installed browser. Unverified that the policy applies to an application-scope unsigned add-on. | Decide whether private-window protection is a preview promise. If yes, run step 6 on a candidate; if it fails, change product behavior (not wording). |
| C5 | Safe Browsing | Disabled by Firefox itself in any build without a Google API key; prefs left on so a keyed build works. | The protection does not exist in the candidate. Runtime verification was on the previous pin. | Decide whether OpenBook will ever carry a key (cost, Google terms, an outbound service) or permanently documents "UNAVAILABLE". Re-verify on the current pin. |
| C6 | AI assistant is "local-first" and safe by default | Off by default; no provider until opt-in; credential bound to its endpoint origin; per-action confirmation. | A model name containing `cloud` is treated as off-device, but a local alias of a cloud model is indistinguishable by name (not proven local). Remembered API keys are stored in plaintext in an unencrypted profile. Installed-browser provider integration is NOT_RUN. | Decide whether "local" may be advertised at all, whether to probe the model (`/api/show`), and whether "remember key" ships without the vault. |
| C7 | Profile encryption, hardware lockout, cryptographic erasure, vault UI/native hosts, system VPN | EXCLUDED experiments; skeletons only. | Not shipped. Any user-facing text implying them is an overclaim. The security requirements 4 and 5 in `docs/SECURITY.md` describe future gates. | None for the preview beyond keeping them EXCLUDED. Re-scoping requires a scope-manifest change and new acceptance gates. |
| C8 | Reproducible builds | Component repacking determinism only. | No independent full-browser rebuild; scoped SBOM is not a runtime inventory. | Decide whether to claim or fund a full-browser reproduction. Until then keep the bounded claim. |
| C9 | Signed, verified releases | Tooling exists; keys only on maintainer hardware. | No approved signing key, no published fingerprint, no signed N to N+1 upgrade, no candidate hash for the current pin. | Owner supplies the publication inputs listed in `docs/UPDATE-CHANNEL.md`. |
| C10 | Security contact / disclosure | `security.txt` placeholder; private vulnerability reporting disabled. | Nobody is reading any channel. | See `docs/remediation/owner-actions.md` (A1-A3). A public release is blocked until done. |
| C11 | Extension trust in the installed fork | Source to XPI binding in the signed attestation. | Activation and lifecycle in an installed browser unobserved; `installation_mode: "allowed"` is not force-install. | Decide the trust model for unsigned application-scope add-ons and run the installed-boundary plan. |
| C12 | Dependency review | Lockfiles carry integrity hashes; install scripts blocked in the release workflow. | Integrity is not a vulnerability assessment. See "Dependency review" in `docs/remediation/design-decisions.md`. | Decide a dependency-update owner and cadence (Dependabot alerts are disabled on the repository). |

## How a row is closed

1. Code or accepted evidence closes the gap on a current-pin candidate, recorded against that
   artifact's hash; or
2. the owner removes the claim **and** the behavior that implied it, and the scope manifest and tests
   agree.

Anything else (rewording, a footnote, a softer adjective) leaves the row open. Reviewers should treat
a diff that edits a row's prose without one of the two above as a regression.
