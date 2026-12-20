<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook patch series

Ordered patches applied on top of the pinned, verified upstream **Firefox
162.0** source tarball, in the LibreWolf/Mullvad model. They are the part of
OpenBook that cannot be expressed as preferences (`config/autoconfig/`),
policies (`config/policies/`) or bundled extensions.

## How they are applied

`build/scripts/apply-patches.sh` applies the series declared in `patches/SERIES`
(authoritative; falls back to the documented phase order — **branding, then
privacy, then features**, sorted by path *within* each phase under `LC_ALL=C`):

```
patches/branding/0002-neutral-default-bookmarks-and-start.patch
patches/branding/0003-app-vendor-openbook.patch
patches/privacy/0001-remove-default-telemetry-endpoints.patch
patches/features/0002-package-openbook-hardening-layer.patch
patches/features/0003-rfp-target-constants-path-independent-comment.patch
```

When the extracted source is a git worktree the runner uses `git am --3way`;
otherwise it falls back to `patch -p1 --forward --fuzz=0 --batch`. **Fuzz is
zero on purpose:** a privacy hunk applying at drifted context is a silent
semantic change, so the series demands exact line matches (offsets are allowed,
fuzzy context is not). **`--batch` is deliberate too:** without it, a hunk whose
target file no longer exists makes `patch(1)` prompt `File to patch:` and wait
on the terminal; with it the hunk is skipped with a non-zero exit and the
series fails closed. Each patch is written in **`git format-patch` style**
(`From`/`Date`/`Subject` headers and a commit-message body) so the series is
auditable, reviewable, and rebaseable.

## Authoring rules (learned the hard way)

1. **A patch must never list its own output as context.** Lines OpenBook adds
   are `+` additions; context lines must be REAL upstream lines. (An earlier
   revision of the packaging patch listed `openbook.cfg` as pre-existing
   context — such a hunk can never apply anywhere, and worse, would have let
   `mach package` ship a build without the hardening layer.)
2. **Anchor hunks on the most stable upstream strings** (e.g. the pref lines
   being replaced), not on volatile surroundings.
3. **Prefer no patch at all.** Bundled first-party extensions need no source
   patch: they ship as unsigned XPIs in Firefox's *application* add-on scope,
   `<install root>/browser/extensions/<addon_id>.xpi` (`XRE_ADDON_APP_DIR` is `<install root>/browser`, observed on the 162.0 candidate; enabled by
   `--with-unsigned-addon-scopes=app` in the mozconfig) and are allowlisted by
   `ExtensionSettings` in policies.json. They are **not** placed in the
   profile-scope `distribution/` auto-install directory, where
   `MOZ_REQUIRE_SIGNING` refuses unsigned add-ons on a release build. The
   earlier `builtinExtensions.json` patch targeted a file that does not exist
   upstream and was removed. The Pocket-removal patch was dropped likewise:
   Mozilla discontinued and removed Pocket from Firefox before 145, so upstream
   already achieves its goal (the cfg/policy locks remain as belt and
   suspenders).
4. **The packaging patch is scope-driven (OB6-09).** `mach package` errors on
   any listed file that `dist/` does not contain, so
   `features/0002-package-openbook-hardening-layer.patch` may list only what
   `release/scope-manifest.json` ships: the hardening layer plus one
   `@RESPATH@/<extension_dir>/<addon_id>.xpi` per *included* extension, where
   `extension_dir` is `preview.install_root.extension_dir` — the single place
   that directory name is written. Excluded components (the experimental vault
   UI, both native hosts while `install_root.native_hosts` is `[]`) must not
   appear. `tests/release/test_patch_scope.py` enforces this line by line and
   dry-runs the hunk with the runner's exact `patch(1)` flags.

## Important: these are written against upstream, not validated in *this* repo

The upstream Firefox tree is **not** checked out here (it is ~20M+ lines; see
`docs/OpenBook-Browser-Build-Plan.md` §0). These patches target real upstream
paths for Firefox 162.0. They are structurally valid unified diffs
(`git apply --stat` clean) and their hunk numbers are reconciled against a
verified checkout of the pinned tarball — `apply-patches.sh` runs there and
fails hard on any conflict. The CI job that applies the series (`patch-apply-smoke`
in `.github/workflows/ci.yml`) runs daily on a schedule and when started by hand
with `run_patch_apply_smoke`. It needs the Mozilla keyring secret; an unset secret
fails the run on purpose. See also `docs/RELEASE-CHECKLIST.md` §3.

## The series

| Patch | Purpose |
|---|---|
| *(no patch)* | The brand directory `browser/branding/openbook/` is **staged**, not patched: `build/scripts/stage-branding.sh` copies `branding/openbook/` and renders its rasters (called by `apply-patches.sh` and `build.sh`). |
| `branding/0002-neutral-default-bookmarks-and-start.patch` | Neutralize Firefox-branded default bookmarks and start/onboarding content. |
| `branding/0003-app-vendor-openbook.patch` | `MOZ_APP_VENDOR=OpenBook` (the app ID stays Firefox's so Remote Settings / blocklist / GMP / search keep filtering on it). |
| `privacy/0001-remove-default-telemetry-endpoints.patch` | Belt-and-suspenders: neutralize compiled-in telemetry/Normandy endpoint defaults at their real locations (complements the locked AutoConfig). |
| `features/0002-package-openbook-hardening-layer.patch` | Package the hardening layer (autoconfig.js, openbook.cfg, policies.json) and the scope-included application-scope XPIs (`browser/extensions/proxy-manager@openbook.browser.xpi`, `browser/extensions/ai-sidebar@openbook.browser.xpi`, as in the patch's `@RESPATH@/browser/extensions/` entries) — all as additions, anchored on `[Browser Chrome Files]` (§11 root-owned at install time). No excluded extension and no native host is listed. |
| `features/0003-rfp-target-constants-path-independent-comment.patch` | Reproducible builds (ADR-0056): `toolkit/components/resistfingerprinting/extract_rfp_targets.py` names its three inputs by file name in the header comment of the generated `modules/RFPTargetConstants.sys.mjs` (shipped inside `omni.ja`) instead of printing their absolute build paths. Comment only; the exported constants are unchanged. `tests/repro/test_rfp_targets_patch.py` applies it to the unmodified upstream file and runs the generator before and after. |

## Relationship to the settings layer

The privacy patches **duplicate** protections already locked in
`config/autoconfig/openbook.cfg` and `config/policies/policies.json`. That is
intentional defense in depth: removing the compiled-in endpoint defaults means
that even a code path that ignored the pref has nothing to phone home to. The
patch layer is the floor; the settings layer is enforced on top.

## TODO (real checkout / build host)

- Re-verify every hunk against each new upstream pin; CI fails hard on
  conflict (§9). Update line numbers as upstream moves.
- Stage the built XPIs into `dist/bin/<extension_dir>/` (`browser/extensions/`, from
  the scope manifest) on the build host before `mach package` — the manifest
  lines in `features/0002` expect them there, and `mach package` fails on a
  listed file that is absent.
