#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Private-window acceptance for proxy-manager: PLAN and HARNESS. NOT RUN.

STATUS: NOT RUN. No OpenBook/Firefox 162.0 build exists where this was written, so
nothing here has driven a browser. What IS tested (test_private_window_plan.py) is
the harness's own JUDGEMENT, on fabricated observations: that it refuses to pass on
a missing leg, on disagreeing flags, or on traffic that left directly. Do not cite
this file as evidence that private windows are protected.

Why it exists. proxy-manager enforces fail-closed routing from webRequest/proxy
listeners. Firefox runs an extension in a private window only if it has been
GRANTED private-browsing access; `manifest.json` `incognito: "spanning"` alone does
not grant it (ADR-0040 item 9), so `config/policies/policies.json` sets
`ExtensionSettings -> proxy-manager@openbook.browser -> private_browsing: true`. That
rests on documented behaviour and has only been checked statically. A flag is not
protection, so this plan requires THREE independent legs, for BOTH access modes:

  leg 1  FLAG       the browser's own answers, which must agree with each other:
                    chrome `WebExtensionPolicy.getByID(id).privateBrowsingAllowed`
                    and the extension's own `browser.extension.isAllowedIncognitoAccess()`
                    read from its options page (Promise<boolean>);
  leg 2  BEHAVIOUR  a REAL private window (PrivateBrowsingUtils.isWindowPrivate) issues
                    a request and the extension either did (allowed) or did not
                    (denied) see/gate it;
  leg 3  TRAFFIC    the independent egress capture (tests/leak) shows where that request
                    actually went: nothing direct when allowed, a direct flow when denied.

Modes:
  allowed-access   the SHIPPED configuration. Must PASS for a build to be accepted.
  denied-access    a deliberately de-configured disposable profile (no
                   `private_browsing` grant). It is the NEGATIVE CONTROL: it must show
                   the hazard (flag false, extension blind, traffic direct), proving
                   the harness can tell protected from unprotected. If the denied mode
                   shows NO hazard the harness cannot detect one and the allowed-mode
                   PASS means nothing.

Disposable VMs/containers and throwaway profiles only (CLAUDE.md invariant 7).

Usage:
    private_window_acceptance.py --plan                    print the plan
    private_window_acceptance.py --binary B --traffic-evidence DIR --mode allowed-access
                                                           run the browser legs, judge with a capture
Without a browser AND a capture it prints NOT RUN and exits 77 (BLOCKED), never 0.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

EXTENSION_ID = "proxy-manager@openbook.browser"
MODES = ("allowed-access", "denied-access")
EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_BLOCKED = 0, 1, 2, 77

PLAN = [
    {"id": "PW-1", "mode": "both", "leg": "flag",
     "do": "launch the candidate on a throwaway profile (allowed: shipped distribution/policies.json; "
           "denied: the same install with the ExtensionSettings private_browsing grant removed)",
     "evidence": "CHROME_STATE_SCRIPT -> policy_private_browsing_allowed; extension options page -> "
                 "extension_reported_allowed (browser.extension.isAllowedIncognitoAccess())",
     "pass": "allowed: both true; denied: both false; and the two AGREE",
     "status": "NOT RUN"},
    {"id": "PW-2", "mode": "both", "leg": "behaviour",
     "do": "open a private window (OpenBrowserWindow({private:true})), load the loopback test origin in it",
     "evidence": "window_is_private; the extension's request counter for the test origin",
     "pass": "the window really is private; allowed: the extension gated the request; denied: it never saw it",
     "status": "NOT RUN"},
    {"id": "PW-3", "mode": "both", "leg": "traffic",
     "do": "with the egress observer's collector attached, repeat PW-2 in the proxy-blocked state "
           "(unset proxy + kill switch) and in the proxy-active state",
     "evidence": "the scenario's flows.json: flows to the test origin, direct vs via the configured proxy",
     "pass": "allowed: ZERO direct flows (blocked, or via the proxy); denied: >= 1 direct flow (the hazard)",
     "status": "NOT RUN"},
    {"id": "PW-4", "mode": "allowed-access", "leg": "behaviour",
     "do": "close the private window; reopen; toggle the kill switch from the normal window while a "
           "private window is open",
     "evidence": "the extension's routing decision as seen from the private window",
     "pass": "the private window follows the same routing decision as a normal window, immediately",
     "status": "NOT RUN"},
]

# Evaluated in the chrome context (Marionette ExecuteAsyncScript, sandbox "system").
# UNVERIFIED against a real browser: the API names are the documented ones.
CHROME_STATE_SCRIPT = r"""
const resolve = arguments[arguments.length - 1];
const extId = arguments[0], testUrl = arguments[1];
(async () => {
  const out = {};
  const policy = WebExtensionPolicy.getByID(extId);
  out.policy_found = !!policy;
  out.policy_private_browsing_allowed = policy ? policy.privateBrowsingAllowed : null;
  const { PrivateBrowsingUtils } = ChromeUtils.importESModule("resource://gre/modules/PrivateBrowsingUtils.sys.mjs");
  const base = Services.wm.getMostRecentWindow("navigator:browser");
  const win = base.OpenBrowserWindow({ private: true });
  await new Promise(r => win.addEventListener("load", r, { once: true }));
  out.private_window_opened = true;
  out.window_is_private = PrivateBrowsingUtils.isWindowPrivate(win);
  win.gBrowser.selectedBrowser.loadURI(Services.io.newURI(testUrl), {
    triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() });
  await new Promise(r => setTimeout(r, 5000));
  resolve(out);
})().catch(e => resolve({ error: String(e) }));
"""

# Evaluated in CONTENT context on a tab showing the extension's own options page.
EXTENSION_FLAG_SCRIPT = r"""
const resolve = arguments[arguments.length - 1];
const b = window.wrappedJSObject.browser;
if (!b || !b.extension || !b.extension.isAllowedIncognitoAccess) { resolve({ error: "no browser.extension API on this page" }); }
else { b.extension.isAllowedIncognitoAccess().then(v => resolve({ extension_reported_allowed: v }), e => resolve({ error: String(e) })); }
"""


def traffic_leg(flows: list, *, origin_addr: str, origin_port: int, proxy_addr: str = "") -> dict:
    """Count where the private window's requests to the loopback test origin went,
    from the egress observer's flow records. `direct` = a flow to the origin that
    did not go through the configured proxy."""
    direct = via_proxy = 0
    for f in flows:
        if f.get("addr") == origin_addr and f.get("port") == origin_port:
            direct += 1
        elif proxy_addr and f.get("addr") == proxy_addr:
            via_proxy += 1
    return {"direct": direct, "via_proxy": via_proxy, "flows_seen": len(flows)}


def judge(mode: str, obs: dict) -> dict:
    """Judge one mode from the three legs. PASS / FAIL / BLOCKED, with reasons.

    BLOCKED = a leg is missing (it was not run); never PASS. FAIL = a leg
    contradicts the mode, or the legs contradict EACH OTHER (a flag that says
    allowed while the extension never saw the request is a lie, whichever is
    wrong). For `denied-access` PASS means the HAZARD was demonstrated, i.e. the
    negative control works; it says nothing good about the shipped build."""
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")
    want = mode == "allowed-access"
    why: list = []
    missing = [k for k in ("policy_private_browsing_allowed", "extension_reported_allowed", "window_is_private",
                           "extension_saw_request", "traffic")
               if obs.get(k) is None]
    if missing:
        return {"verdict": "BLOCKED", "reasons": [f"leg evidence not collected: {missing}"], "mode": mode}
    pol, ext = obs["policy_private_browsing_allowed"], obs["extension_reported_allowed"]
    if not (isinstance(pol, bool) and isinstance(ext, bool)):
        return {"verdict": "FAIL", "reasons": ["a flag is not a boolean"], "mode": mode}
    if pol != ext:
        why.append(f"the browser's two answers disagree (policy {pol}, extension {ext})")
    elif pol != want:
        why.append(f"flag is {pol}, this mode requires {want}")
    if obs["window_is_private"] is not True:
        why.append("the window the request was issued from is not a private window: the test measured nothing")
    saw = obs["extension_saw_request"]
    if saw != want:
        why.append(f"extension saw the request: {saw}; this mode requires {want}"
                   + (" (the flag says access is allowed but the extension was blind)" if pol and not saw else ""))
    t = obs["traffic"]
    if not isinstance(t, dict) or not isinstance(t.get("direct"), int) or not isinstance(t.get("flows_seen"), int):
        why.append("the traffic leg is malformed")
    elif t["flows_seen"] == 0:
        why.append("the capture holds no flows at all: an empty capture cannot show 'nothing left directly'")
    elif want and t["direct"] > 0:
        why.append(f"{t['direct']} direct flow(s) left a private window although access is allowed: LEAK")
    elif not want and t["direct"] == 0:
        why.append("no direct flow in the denied control: the harness did not demonstrate the hazard, so it cannot be trusted")
    return {"verdict": "FAIL" if why else "PASS", "reasons": why, "mode": mode}


def render_plan() -> str:
    out = ["PRIVATE-WINDOW ACCEPTANCE PLAN (every step: NOT RUN - no browser exists in this checkout)", ""]
    for s in PLAN:
        out += [f"{s['id']} [{s['mode']}] ({s['leg']}) {s['status']}",
                f"    do:       {s['do']}", f"    evidence: {s['evidence']}", f"    pass:     {s['pass']}"]
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--binary", default="")
    ap.add_argument("--traffic-evidence", default="", help="directory holding the observer's flows.json for this mode")
    ap.add_argument("--mode", choices=MODES, default="allowed-access")
    ap.add_argument("--origin", default="127.0.0.1:8099")
    args = ap.parse_args(argv)
    if args.plan:
        print(render_plan())
        return EXIT_OK
    missing = []
    if not args.binary or not Path(args.binary).is_file():
        missing.append("a built browser (--binary)")
    flows_file = Path(args.traffic_evidence) / "flows.json" if args.traffic_evidence else None
    if flows_file is None or not flows_file.is_file():
        missing.append("an independent egress capture of the same run (--traffic-evidence DIR holding flows.json)")
    if missing:
        print("NOT RUN / BLOCKED: private-window acceptance needs " + " and ".join(missing) + ".")
        print("Nothing was executed and nothing is claimed. This is not a pass (exit 77).")
        return EXIT_BLOCKED
    # The browser legs are driven with tests/acceptance/marionette_probe.Marionette using
    # CHROME_STATE_SCRIPT / EXTENSION_FLAG_SCRIPT. That driver has never been exercised
    # against a real browser, so it is deliberately not wired up here: claiming a run
    # that cannot be verified would be worse than this refusal.
    print("BLOCKED: the browser-driving leg is specified (CHROME_STATE_SCRIPT, EXTENSION_FLAG_SCRIPT) but has "
          "never been run against a real browser; run it by hand per --plan and feed judge().", file=sys.stderr)
    return EXIT_BLOCKED


if __name__ == "__main__":
    sys.exit(main())
