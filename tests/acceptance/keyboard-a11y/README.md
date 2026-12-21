<!-- SPDX-License-Identifier: MPL-2.0 -->

# Keyboard-only run against a built candidate

These scripts drive an **unpacked, built** OpenBook with the keyboard only and record where
focus goes, what each focused control is called, whether the focus indicator is drawn and
what the status regions say. They collect evidence; they are **not a gate**, they are not in
`tests/gate-manifest.json`, and nothing in CI runs them (they need a built browser and root).
The decision record is ADR-0072 in `docs/DECISIONS.md`.

```sh
# as root; the browser itself runs as uid 65534 with no capabilities
OB_INSTALL_ROOT=/path/to/unpacked/openbook OB_OUT=/path/to/evidence \
  tests/acceptance/keyboard-a11y/run.sh scen_proxy.py    # welcome page, settings page, popup page
... run.sh scen_ai.py       # assistant settings (opt-in) and panel, local mock provider
... run.sh scen_chrome.py   # the real toolbar popup and the docked sidebar, from the browser chrome
tests/acceptance/keyboard-a11y/summarize.py /path/to/evidence   # focus-order.md + checks.json
```

## What reaches the browser

- **Input:** WebDriver key actions only (Tab, Shift+Tab, Enter, Space, arrows, Escape, typed
  characters, Ctrl+A in a field, Ctrl+L and Ctrl+Alt+Z in the browser chrome, and the access key
  of Firefox's own permission prompt). No pointer event and no scripted `click()` or `focus()`.
  If the permission prompt cannot be answered by its access key the run says so in
  `prompt_answered_by` instead of hiding a scripted click.
- **Reads:** scripts that only read (focused element, computed outline, `:focus-visible`, the
  text of status regions) and a `MutationObserver` that logs status-region changes and focus
  moves. Role and accessible name are the browser's own (`WebDriver:GetComputedRole` /
  `GetComputedLabel`, i.e. the accessibility tree).
- **Not keyboard:** opening `popup.html` and `sidebar.html` as tabs in `scen_proxy.py` and
  `scen_ai.py`, and switching between tabs. Marionette cannot address the document inside the
  toolbar panel or the docked sidebar, so the long flows use the same documents in tabs;
  `scen_chrome.py` covers the real containers (open, focus order of the popup, first control of
  the sidebar, Escape) through a read-only frame script.
- **Trust for the fixtures:** `scen_proxy.py` adds a per-run throwaway CA to the throwaway
  profile so the local HTTPS health-check fixture is accepted, as `proxy_leak_gate.py` does.

## Isolation

`run.sh` creates a new network namespace with loopback only (nothing can leave it) and private
mounts (the install root read-only, a tmpfs home that disappears with the namespace). The mock
provider, the SOCKS fixture and the health-check origin (from `../local_fixtures.py`) listen on
that loopback. Content is synthetic; no credential is used.

## Re-checking a source fix against an existing binary

`OB_EXT_SRC=<dir>` names a directory of **built** extension directories (`manifest.json`, pages,
`_locales`, `dist/`). Each is loaded as a temporary add-on into the throwaway profile and
replaces the packaged copy with the same id for that run only; the install root is not changed.
The record says so (`loaded_from_source`). This shows the fixed pages inside that browser build.
It is not evidence about a packaged candidate: that needs a build that contains the fix.

## Limits

No screen reader is involved: "announced" here means the text changed inside an element that is
a live region in the accessibility tree. Headless rendering; screenshots of pages are real,
browser-chrome popups are not drawn in them. The first Tab past the last control of a page
moves focus into the browser chrome, where this driver's page-level key events stop being
meaningful, so the scenarios never tab past the last control.
