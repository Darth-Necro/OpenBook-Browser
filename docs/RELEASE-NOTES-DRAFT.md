<!-- SPDX-License-Identifier: MPL-2.0 -->

# Release notes — DRAFT for the first developer-preview candidate

> **This is a draft. No artifact exists.** Nothing has been tagged, built for
> release, signed or published, and there is nothing to download. The draft was
> written 2026-12-10 against `main` at `b660a8d`, which pins Firefox 156.0
> (`VERSION` = `156.0-1`). `main` has since been rebased to Firefox 162.0
> (`VERSION` = `162.0-1`); the candidate will carry that version, and every place below
> marked ⟨…⟩ is filled in from the real candidate, not before.
> `CHANGELOG.md` remains the record of changes; the release workflow builds the
> published notes from it. This page is the reader-facing summary that goes
> with them.

## Maturity

**Developer preview. Not production ready.** `release/scope-manifest.json`
classifies it `developer-preview` with `production_ready: false`.

Use it to evaluate the hardening, read the code, and report bugs. Do not rely
on it as your only browser, and do not rely on it for protection against a
capable adversary:

- it has had no external security audit;
- it has no demonstrated update path yet (see "If an upgrade fails");
- Safe Browsing is unavailable;
- your profile is **not** encrypted at rest.

## What changed

This is the first candidate, so everything is new. In one paragraph: OpenBook is
Firefox ⟨version⟩ with telemetry reporting compiled out, a locked privacy
configuration (AutoConfig plus enterprise policy), its own branding, and two
built-in extensions — a fail-closed proxy manager that also provides the home
page, and an AI assistant that is off until you turn it on.

What was learned by building and observing a real browser rather than reading
its configuration (details in `CHANGELOG.md`):

- The built-in extensions did not load at all until they were moved to the
  application add-on scope; the browser is now asked whether they are active.
- Safe Browsing was never on, because the build carries no Google API key. The
  documentation now says UNAVAILABLE instead of "retained".
- The `DisablePocket` policy no longer exists upstream; Pocket is disabled by a
  locked preference instead.
- Before encrypted DNS started, the browser looked up the resolver's own name
  in cleartext. `network.trr.bootstrapAddr` removes that query.
- On first launch the observed browser made five connections, all to security
  services (encrypted DNS, Remote Settings blocklists and their signature
  chain), and none to telemetry, Normandy, Pocket, accounts, sync or crash
  reporting. That observation was made on the Firefox 156.0 build on
  2026-09-18 and must be repeated for the candidate: ⟨result for this
  candidate⟩.

## Does it affect me?

| If you… | Then… |
|---|---|
| run Linux on x86-64 | This preview is for you. It is the only target. |
| run Windows, macOS, or Linux on arm64 | Nothing is built for you. Not in this preview. |
| expect malware/phishing warnings | You will not get them: Safe Browsing is **unavailable**. |
| expect your history, cookies and sessions to be encrypted on disk | They are not. Profile encryption is **unavailable**; use full-disk encryption. |
| expect a lockout or "erase after N wrong attempts" feature | It is **unavailable**. Hardware-backed lockout and cryptographic erasure are not implemented. |
| expect a VPN or a system-wide kill switch | There is none. The proxy manager routes **browser** traffic through a proxy you configure and blocks it if that proxy fails. It is not a VPN and does not hide your IP address. |
| use the AI assistant | It is off by default and makes no network calls until you enable it and choose a provider. A provider API key you enter is stored unencrypted in the extension's local storage. |
| rely on sites that need DRM (EME) or Firefox Sync / accounts | These are disabled. |
| have an existing Firefox installation | `docs/INSTALL.md` states it and its profiles are never touched; OpenBook keeps its own profile and does not migrate yours. ⟨confirm on the candidate⟩ |

The tested platforms, toolchains and package formats are in
`docs/SUPPORT-MATRIX.md`.

## How do I verify it?

**Today**, with no artifact, you can verify the source layer from a clean
clone — see "Start here" in `README.md`:

```bash
git clone https://github.com/Darth-Necro/OpenBook-Browser.git
cd OpenBook-Browser
build/scripts/release-gate.sh        # ends: COMPONENT GATES: PASS
```

**Once a candidate is published**, in this order:

1. Get the release key fingerprint from ⟨location — the key does not exist
   yet⟩ and import the key.
2. `gpg --verify SHA256SUMS.asc SHA256SUMS`
3. `sha256sum -c SHA256SUMS --ignore-missing`
4. Compare the `tar.xz` hash with the one the acceptance evidence was recorded
   against: ⟨sha256⟩ in `release/evidence-manifest.json` at tag ⟨tag⟩.
5. Optional, after installing: open `about:policies` (policies should be
   listed as active) and `about:config` (hardened preferences show as locked).

What the published records do and do not cover — the SBOM lists the
extensions' build toolchain, not the browser's contents — is set out in
`docs/SUPPORT-MATRIX.md`, "What the provenance and SBOM records cover".

## If an upgrade fails

**There is no upgrade path to fail yet, and that is a known gap.** This is the
first candidate, so nothing older exists to upgrade from; the
`signed-update-n-to-n1` gate is `BLOCKED` for exactly that reason, and the
in-app updater is disabled by design. Until a second signed build has been
published and the upgrade demonstrated:

- Treat every new build as a fresh install. Remove the old one first
  (`tar.xz`: delete the unpacked directory; `.deb`: `sudo apt remove openbook`).
- Your profile lives outside the installation directory and is not deleted by
  removing the program. Back it up before installing a new build anyway.
- If a new build will not start with your existing profile, start it with a
  fresh throwaway one (`openbook -profile "$(mktemp -d)"`) to tell a profile
  problem from a build problem,
  and report it with the bug form — without attaching the profile.
- Going back to an older build over a newer profile is not supported by
  upstream Firefox and is not tested here.

`docs/UPDATE-CHANNEL.md` describes the intended signed APT route.

## Still pending before this draft can become real

Owner-controlled steps, none of which CI can do (`docs/NEXT-MILESTONE.md` has
the full list and order):

- [ ] Rebase onto the current Firefox stable merged; pin-currency gate green.
- [ ] Release-enforcement fixes merged.
- [ ] Candidate built on a build host in the pinned image.
- [ ] `candidate-acceptance.sh` run against the candidate; evidence recorded
      against its hash.
- [ ] Decision on the first-release `signed-update-n-to-n1` gate.
- [ ] Release signing key created on maintainer hardware; fingerprint published.
- [ ] A monitored private security contact published.
- [ ] `CHANGELOG.md` heading finalized (the release workflow refuses a heading
      still marked "(unreleased)"), `VERSION` set, tag pushed.
- [ ] Every ⟨…⟩ above replaced with a value taken from the candidate.
