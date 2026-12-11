<!-- SPDX-License-Identifier: MPL-2.0 -->

# Owner actions required

Decisions and settings only the repository owner can make. This repository does not invent a mailbox, a
maintainer, or a monitoring commitment, and nothing here has been done on the owner's behalf. Read-only
facts below come from the GitHub repository settings API.

## Vulnerability intake (blocks any public release)

Observed (read-only): repository `Darth-Necro/OpenBook-Browser` is public; **private vulnerability
reporting is disabled** (`enabled: false`); Dependabot alerts are disabled; the community profile has no
security policy file recognized at the repository root (the policy lives at `docs/SECURITY.md`); no
maintainer is named for security. `security.txt` carries the placeholder contact
`mailto:security@openbook.browser`, marked `TODO-maintainer`, which resolves to no known mailbox.

The minimal owner decision list:

| ID | Decision | Owner action |
|---|---|---|
| A1 | Enable private reporting | In repository Settings, Code security, enable **Private vulnerability reporting**. |
| A2 | Name the responsible person or role | Name who acknowledges and triages reports and who watches upstream Mozilla security advisories and release failures. Today this role is **unfilled**; the repository does not claim any monitoring. |
| A3 | Provide a real address | Supply a monitored address (and optionally a PGP key) to replace the `TODO-maintainer` placeholder in `security.txt` and `.well-known/security.txt` (kept byte-identical), or state that GitHub private reporting is the only channel and remove the `Contact:` mailbox. |
| A4 | Accept or change the proposed expectations | Acknowledge within 5 business days; triage within 14 days; high/critical fixes within 30 days; 90-day coordinated disclosure; only the current preview build is supported. These numbers are proposals marked OWNER-ACCEPTANCE-PENDING in `docs/SECURITY.md`; remove the marker only when accepted. |
| A5 | Renew `Expires:` | `security.txt` expires 2027-06-08; someone must own renewal. |

## Other open owner decisions

| ID | Decision | Pointer |
|---|---|---|
| B1 | DoH: strict DoH-only is now the shipped default (stream G2a, recommended); confirm it, or revert to preferred-with-fallback (two settings, see C2). Costs of strict: no name resolution when the resolver is unreachable | `docs/remediation/open-claims.md` C2, `docs/adr-pending/G2a.md` |
| B1a | Background add-on update checks are now OFF (`extensions.update.enabled` locked false, `ExtensionUpdate: false`): confirm, or approve `versioncheck-bg.addons.mozilla.org` as a documented service in `release/egress-policy.json` | `docs/adr-pending/G2a.md` |
| B2 | Safe Browsing: obtain a key or stay UNAVAILABLE (now locked OFF in the config; a key means flipping the locks) | C5 |
| B3 | Private-window protection as a preview promise | C4 |
| B4 | Whether protected mode must survive extension removal | C3 |
| B5 | "Local" AI wording and remembered API keys | C6 |
| B6 | Signing key, published fingerprint, release channel inputs | C9, `docs/UPDATE-CHANNEL.md` |
| B7 | Dependency-update owner and cadence; enable Dependabot alerts | C12 |
| B8 | Funding entity that owns the disclosure channel | `docs/DECISIONS.md` ADR-0004 |

## Not done on purpose

No setting was changed, no message was sent, and no contact was invented. The text proposed for A4 is
documentation only.
