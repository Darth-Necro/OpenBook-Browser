> Status update (stream E2): this text was merged into `docs/DECISIONS.md` as ADR-0041. The file is kept as the long-form record; where the two differ, `docs/DECISIONS.md` governs.

## ADR-E (pending number) - Stream E: claims are bounded by the implementation, and the gap is tracked, not reworded (2026-12-11)

Number to be assigned by the lead when merged into `docs/DECISIONS.md`.

### Context

Public text (README, security policy, threat model, acceptance plans, scope-manifest prose, extension
READMEs) promised "zero telemetry", implied DoH-only and full-coverage protection, described private
windows by a manifest key, and summarized a first-run capture as "zero routable flows". The approved
egress policy permits security services, DoH has a plaintext fallback, the routing gate is an extension,
and the first capture was an invalid observation of a browser that never launched.

### Decision

1. The telemetry contract is "no telemetry and no connection the typed policy cannot attribute", not
   network silence. `release/egress-policy.json` is the authority; prose points at it.
2. The historical egress evidence is corrected, not re-graded: invalid first observation, later valid run
   with five security-service connections, raw captures not retained, previous-pin candidate, not
   current-pin evidence. All previous-pin installed results are historical.
3. Private-window acceptance requires `isAllowedIncognitoAccess()` plus behavior plus traffic. An omitted
   `incognito` key alone is not failure; `"incognito": "spanning"` alone is not protection.
4. The extension-lifetime boundary (before load, after disable/removal, non-browser/system traffic) is
   stated as an absence of claim.
5. Claims that exceed implemented coverage go to `docs/remediation/open-claims.md` with the product
   decision required; wording never closes a row.
6. Vulnerability intake is a proposal marked OWNER-ACCEPTANCE-PENDING. No mailbox, maintainer or
   monitoring is invented; owner decisions are in `docs/remediation/owner-actions.md`. The upstream
   advisory / release-failure role is a placeholder.
7. `docs/remediation/design-decisions.md` summarizes ADR-0035/0036 and links pending streams.

### Limits

- Documentation only: no code or test behavior changed, so no fail-first code regression exists; the
  doc-consistency gate was extended for the new owned docs.
- Technical references (GNU ld, WHATWG SSE, MDN incognito, Ollama, CSP3) were unreachable; their claims
  are not re-verified.
- `release/egress-policy.json` (stream C2) names Quad9 plaintext addresses as the fallback resolver while
  `DNSOverHTTPS.Fallback: true` falls back to the system resolver; flagged, not edited.
- `release/evidence-manifest.json` and `release/tester6-ledger.json` still carry previous-pin prose
  (for example the "Firefox-156 branding" why-it-matters); owned by C2, not edited.
