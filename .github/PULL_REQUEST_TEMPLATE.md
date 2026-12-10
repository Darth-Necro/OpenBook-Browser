<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Security fixes for an undisclosed vulnerability do not start as a public
     pull request: use the private channel in docs/SECURITY.md first. -->

## Problem

<!-- What is wrong or missing today, and how you know (a failing command, an
     issue number, a doc that disagrees with the code). -->

## Change

<!-- What this PR does, and anything it deliberately does not do. -->

## Affected component

<!-- Tick what the change touches. "Ships in the preview" follows
     release/scope-manifest.json. -->

- [ ] Hardening settings / patches / branding — ships in the preview
- [ ] proxy-manager or ai-sidebar — ships in the preview
- [ ] Packaging, release scripts, gates, CI
- [ ] vault-ui / vault-host / vpn-helper — experimental, not shipped
- [ ] Documentation only

## Evidence

<!-- Paste the commands you ran and their result lines. Say NOT RUN for
     anything you could not run; do not describe a check you did not execute. -->

```text
$ build/scripts/release-gate.sh
…
COMPONENT GATES: …
```

## Compatibility and risk

<!-- Does this change behavior for someone running a build, the preference or
     policy set, a package layout, or a CI requirement? "None" is a fine answer. -->

## Checklist

- [ ] `build/scripts/release-gate.sh` ends in `COMPONENT GATES: PASS` (or the
      failure is explained above).
- [ ] No security invariant is weakened (`CLAUDE.md`): no new outbound
      connection, no fail-open path, AI stays off by default.
- [ ] A hardening change adds or extends an assertion in
      `tests/privacy-regression/`.
- [ ] A decision of consequence is recorded in `docs/DECISIONS.md`.
- [ ] No secrets, keys, credentials or personal data in the diff, logs or
      screenshots.

<!-- Dependency-update PRs (Dependabot or by hand): name the root that changed
     (for example extensions/proxy-manager), whether that root ships, and the
     CI job that exercises it — see CONTRIBUTING.md, "Dependency updates". -->
