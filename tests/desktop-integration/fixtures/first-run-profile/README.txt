First-run profile files of a Firefox 162.0 based OpenBook, test data for
`python3 -I tests/desktop-integration/verify_installed_deb.py --unit`.

The verifier step first_run_toolbar_and_sidebar copies two files out of the
profile of the RUNNING browser: prefs.js (the saved toolbar layout, the pref
browser.uiCustomization.state) and sessionstore-backups/recovery.jsonlz4 (the
saved window, which includes the sidebar state). The unit checks run the same
parsers on files shaped by a real browser, because a file written by hand from
the parser's own assumptions only proves that the parser reads what its author
imagined.

old-package/
    What the browser of the preview .deb that was built before the toolbar and
    sidebar fixes (commits f629236, the status button on the toolbar, and
    3697539, the assistant panel closed at install) saved on its first start:
    openbook-162.0-1-linux-x64.deb,
    sha256 be6d82477b64898b417f95a391551ece3fb4cf5973fa9f3a77d0353a825efba2,
    installed with apt in a clean Ubuntu 24.04 container and started by the
    verifier as an unprivileged user with a fresh HOME under Xvfb and openbox.
    It shows the OpenBook Proxy button in the Extensions panel
    (unified-extensions-area), not on the toolbar, and the OpenBook Assistant
    sidebar panel open next to the Welcome page.
      prefs.js        REAL: only the lines that name the toolbar layout, the
                      toolbar version and the sidebar prefs; every kept line is
                      verbatim, the rest of the file (per-profile random ids) is
                      dropped
      recovery.json   SYNTHESIZED from the real session store: the key names and
                      nesting Firefox 162.0 wrote (windows[].tabs[].entries[].url,
                      windows[].sidebar.{command,panelOpen}, ...) with invented
                      values. The real file is a mozLz40 (*.jsonlz4) session
                      store, which holds browsing history, cookies and open
                      tabs: the repository's .gitignore keeps those out, and a
                      fixture has to be synthesized, not captured. The decoder
                      is checked against LZ4 vectors written by the reference
                      implementation instead (see the unit checks).

manifest-edits/
    What the same browser saved on its first start when the two package fixes
    were applied: the old package with exactly two files changed, the proxy-manager
    manifest with browser_action.default_area "navbar" (as f629236 edits it) and
    the ai-sidebar manifest with sidebar_action.open_at_install false (as 3697539
    edits it). This was a development copy made for the verifier's author to prove
    the PASS path against a real browser, NOT a release candidate and not built
    from the repository; replace these files with those of the rebuilt package once
    it has been run through the verifier. The OpenBook Proxy button is in nav-bar,
    the Extensions panel is empty, and no sidebar panel is open.
      prefs.js        REAL, reduced the same way as in old-package/
      recovery.json   SYNTHESIZED the same way as in old-package/
