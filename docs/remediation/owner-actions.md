<!-- SPDX-License-Identifier: MPL-2.0 -->

# Owner actions required

Decisions and settings only the repository owner can make. This repository does not invent a mailbox, a
maintainer, or a monitoring commitment, and nothing here has been done on the owner's behalf. Read-only
facts below come from the GitHub repository settings API.

## Vulnerability intake (blocks any public release)

Observed (read-only): repository `Darth-Necro/OpenBook-Browser` is public; **private vulnerability
reporting is disabled** (`enabled: false`); Dependabot alerts are disabled; the community profile has no
security policy file recognized at the repository root (the policy lives at `docs/SECURITY.md`); no
maintainer is named for security. `security.txt` (and its byte-identical copy under `.well-known/`) carries the contact
`mailto:security@openbook.browser`. **UNVERIFIED**: nobody has confirmed that this mailbox exists or is read, and the
`openbook.browser` domain could not be checked from this environment (proxy 403). The `TODO-maintainer` marker is in a
comment only, so the machine-readable value looks live. It is left unchanged; no contact was invented. Facts above are as of
2026-12-11 (private vulnerability reporting `enabled: false`).

The minimal owner decision list:

| ID | Decision | Owner action |
|---|---|---|
| A1 | Enable private reporting | In repository Settings, Code security, enable **Private vulnerability reporting**. |
| A2 | Name the responsible person or role | Name who acknowledges and triages reports and who watches upstream Mozilla security advisories and release failures. Today this role is **unfilled**; the repository does not claim any monitoring. |
| A3 | Provide a real address | Supply a monitored address (and optionally a PGP key) to replace the UNVERIFIED `mailto:security@openbook.browser` in `security.txt` and `.well-known/security.txt` (kept byte-identical). RFC 9116 requires a `Contact:` field, so removing the mailbox is not an option: point `Contact:` at the GitHub private reporting URL (`https://github.com/Darth-Necro/OpenBook-Browser/security/advisories/new`) after A1 is done, or at a verified address. |
| A4 | Accept or change the proposed expectations | Acknowledge within 5 business days; triage within 14 days; high/critical fixes within 30 days; 90-day coordinated disclosure; only the current preview build is supported. These numbers are proposals marked OWNER-ACCEPTANCE-PENDING in `docs/SECURITY.md`; remove the marker only when accepted. |
| A5 | Renew `Expires:` | `security.txt` expires 2027-06-08; someone must own renewal. No check or reminder exists. |
| A6 | Own the pin-currency alert | The scheduled CI job "Upstream pin is the CURRENT Firefox stable" shows as a red check only; no person or channel is notified. It failed every week 2026-10-19 to 2026-12-07 on `main` unacted. Name an owner and route failures to them (an issue, mail or chat hook is not configured). Also own the apt `Valid-Until` republish cadence (`docs/UPDATE-CHANNEL.md`). |
| A7 | Say whether the recurring audit runs | `docs/SECURITY-AUDIT-PROCESS.md` describes a Saturday audit by an out-of-repository runner; its log has one entry (2026-09-19). |

## Other open owner decisions

| ID | Decision | Pointer |
|---|---|---|
| B1 | DoH: strict DoH-only is now the shipped default (stream G2a, recommended); confirm it, or revert to preferred-with-fallback (two settings, see C2). Costs of strict: no name resolution when the resolver is unreachable | `docs/remediation/open-claims.md` C2, `docs/adr-pending/G2a.md` |
| B1a | Background add-on update checks are now OFF (`extensions.update.enabled` locked false, `ExtensionUpdate: false`): confirm, or approve `versioncheck-bg.addons.mozilla.org` as a documented service in `release/egress-policy.json`. Cost: a user's own add-ons stop updating in the background | `docs/adr-pending/G2a.md` |
| B2 | Safe Browsing: obtain a key or stay UNAVAILABLE (now locked OFF in the config; a key means flipping the locks) | C5 |
| B3 | Private-window protection as a preview promise | C4 |
| B3a | AI `data_collection_permissions`: keep `required: ["none"]` and add optional categories, or change it | C19, `docs/adr-pending/B3.md` |
| B3b | `CLAUDE.md` invariant 1 wording ("no unsolicited outbound connections" versus "no telemetry and no unattributed connection"); the CI egress test is not run | README, `docs/SECURITY.md`, `release/egress-policy.json` |
| B4 | Whether protected mode must survive extension removal | C3 |
| B5 | "Local" AI wording and remembered API keys | C6 |
| B6 | Signing key, published fingerprint, release channel inputs | C9, `docs/UPDATE-CHANNEL.md` |
| B7 | Dependency-update owner and cadence; enable Dependabot alerts | C12 |
| B8 | Funding entity that owns the disclosure channel | `docs/DECISIONS.md` ADR-0004 |

## Not done on purpose

No setting was changed, no message was sent, and no contact was invented. The text proposed for A4 is
documentation only.
