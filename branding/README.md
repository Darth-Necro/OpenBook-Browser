<!-- SPDX-License-Identifier: MPL-2.0 -->

# OpenBook branding layer

This directory is OpenBook's **brand identity**: names, strings, preferences and
artwork that replace Firefox's. It mirrors the layout of Firefox's
`browser/branding/<channel>/` directory so the branding patch can drop it in
verbatim.

## Why this is mandatory, not cosmetic

Firefox **code** is MPL-2.0 (we keep the license headers and disclose
modifications). The Firefox **name and logo are Mozilla trademarks.** A fork
**must rebrand** — you cannot ship a browser called Firefox, and you cannot ship
Mozilla's logos. LibreWolf, Mullvad Browser and Tor Browser all rebrand for this
reason. See `docs/OpenBook-Browser-Build-Plan.md` §13.

Consequences enforced here:

- **No Firefox/Mozilla trademark or artwork** appears in this directory. Every
  SVG is original OpenBook work (an open-book glyph), authored for this project.
- The trademark/legal line in `locales/en-US/brand.ftl` (`trademarkInfo`) states
  plainly that OpenBook is independent and not endorsed by Mozilla.
- The `configure.sh` identity strings (`MOZ_APP_DISPLAYNAME`, `MOZ_APP_VENDOR`,
  `MOZ_APP_REMOTINGNAME`, bundle id) are all `OpenBook` / `openbook` /
  `org.openbook.*`, never Mozilla/Firefox.

## Layout

This mirrors what the pinned Firefox's (162.0.1) branding build glue expects, so the directory can
be staged into the source tree as-is.

```
branding/openbook/
├── moz.build                        # branding dir entry point; pulls in content/ and locales/
├── configure.sh                     # MOZ_APP_DISPLAYNAME=OpenBook, vendor, remoting name, bundle id
├── locales/
│   ├── moz.build
│   ├── jar.mn
│   └── en-US/
│       ├── brand.ftl                # Fluent brand terms ({ -brand-short-name } etc.)
│       └── brand.properties         # legacy .properties brand strings still read in parts of the tree
├── pref/
│   └── firefox-branding.js          # branding-scoped default prefs (start page, neutral support URLs) — NO phone-home
└── content/
    ├── moz.build
    ├── jar.mn                       # the authoritative list of branding assets the build packages
    ├── icon.svg                     # MASTER app icon (open-book glyph); source for every raster
    ├── about-logo.svg               # glyph for about: surfaces / About dialog
    ├── about-wordmark.svg           # wordmark for about: surfaces
    ├── firefox-wordmark.svg         # upstream-expected FILE NAME; the artwork inside is OpenBook's
    ├── document_pdf.svg             # PDF document icon
    └── aboutDialog.css              # About-dialog styling for the branding above
```

**No raster is committed.** `default16/32/48/64/128.png` and the `about*.png`
files are generated at staging time and are deliberately absent from git. There
is no `branding.json`: `content/jar.mn` is the single list of assets, and
`build/scripts/stage-branding.sh` verifies every entry in it resolves.

> The file name `pref/firefox-branding.js` is the **upstream-expected path** that
> Firefox's branding build logic loads; the *contents* are 100% OpenBook and
> contain no telemetry or Mozilla URLs. Keeping the path lets the branding patch
> map 1:1 without touching upstream build files.

## How it maps into the Firefox source tree

This directory is **staged, not patched**. `build/scripts/stage-branding.sh
--source <firefox-tree>` (called by `apply-patches.sh` after the series, and by
`build.sh` before `mach`):

1. Copies this directory to `<source>/browser/branding/openbook/`.
2. Renders the required rasters from the committed SVGs via
   `build/scripts/generate-icons.sh --firefox-branding`.
3. **Verifies the staged directory is complete** — every file referenced by
   `moz.build`, `content/jar.mn`, `locales/jar.mn` and Firefox's
   `branding-common.mozbuild` must exist, and no staged asset may carry a
   Mozilla/Firefox reference outside comments. A missing rasterizer or a missing
   referenced asset is a hard error (exit 4): a build without brand art would
   fall back to Mozilla trademarks, which may not ship (§13).

A copy step rather than a patch means there is nothing to rebase when upstream
moves. The build selects it with `ac_add_options --with-branding=browser/branding/openbook`
in `build/mozconfig/mozconfig.linux-x64`, so the Firefox-trademarked default
branding is never chosen for a release build.

Two patches still touch branding-adjacent files **outside** this directory:
`patches/branding/0002-neutral-default-bookmarks-and-start.patch` neutralizes
the Firefox-branded default bookmarks and start content, and
`patches/branding/0003-app-vendor-openbook.patch` sets `MOZ_APP_VENDOR=OpenBook`.

> **The application ID stays Firefox's** (`{ec8030f7-c20a-464f-9b0e-13a3a9e97384}`).
> That is deliberate (ADR-0025): Remote Settings, the blocklist, GMP and the
> search configuration are all keyed on it. The vendor and display name are
> OpenBook; only the ID is inherited.

## How raster icons are generated

The repository stays **text-only and reviewable**: we commit SVGs, never binary
`.png` files. `build/scripts/generate-icons.sh` renders them with a deterministic
SVG→raster converter (`rsvg-convert`, pinned in the build image) in two modes:

```sh
# Branding rasters the Firefox build glue requires, into a staged brand dir:
build/scripts/generate-icons.sh --firefox-branding <staged-branding-dir>

# Desktop-integration icons (hicolor PNG set + scalable SVG) for packaging:
build/scripts/generate-icons.sh --out <dir> --linux
```

Both **fail closed** when no rasterizer is available rather than emitting a
partial icon set. The required names come from `content/jar.mn` and from
`stage-branding.sh`'s completeness list — there is no separate manifest file.

> `content/firefox-wordmark.svg` keeps the upstream **file name** only because
> the front-end references that path. Its **artwork is entirely OpenBook** and
> carries no Mozilla mark; `stage-branding.sh` scans it like every other asset.

## Outstanding

- **Done:** the asset list was reconciled against what upstream expects during
  a real build (on the previous upstream pin); `stage-branding.sh` now enforces
  it, so a drift in the upstream branding glue fails staging instead of failing
  `mach build` late. Re-checked against the Firefox **162.0.1** source on
  2026-12-20: no file under `browser/branding/` differs between the previous
  pin's verified tarball and this one (every member of both archives was
  hashed and compared), and `stage-branding.sh` stages into the 162.0.1 tree
  cleanly (28 files, staged and verified). A `mach build` of the current pin
  has not consumed it yet; the build of the 162.0 candidate (previous pin) did.
- **TODO-maintainer:** confirm current Mozilla trademark/redistribution terms
  before any public release (§13). This is a legal review, not a code change.
- **TODO-maintainer:** installed visual QA (icon rendering across scales, the
  About dialog, window identity) on a desktop session.
