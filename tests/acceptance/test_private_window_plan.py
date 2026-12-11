#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The private-window acceptance harness judges honestly (it is NOT RUN against a browser).

Fabricated observations only: this proves the harness cannot be talked into a
PASS by a missing leg, disagreeing flags, an empty capture or a leak. It proves
nothing about Firefox.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import private_window_acceptance as pw  # noqa: E402

checks = 0
failures: list = []


def check(cond: bool, msg: str) -> None:
    global checks
    checks += 1
    print(("  ok: " if cond else "  FAIL: ") + msg)
    if not cond:
        failures.append(msg)


ALLOWED = dict(policy_private_browsing_allowed=True, extension_reported_allowed=True, window_is_private=True,
               extension_saw_request=True, traffic={"direct": 0, "via_proxy": 2, "flows_seen": 4})
DENIED = dict(policy_private_browsing_allowed=False, extension_reported_allowed=False, window_is_private=True,
              extension_saw_request=False, traffic={"direct": 3, "via_proxy": 0, "flows_seen": 5})


def v(mode, **kw):
    base = dict(ALLOWED if mode == "allowed-access" else DENIED)
    base.update(kw)
    return pw.judge(mode, base)


def main() -> int:
    check(v("allowed-access")["verdict"] == "PASS", "allowed mode: flags agree true, extension gated, zero direct flows -> PASS")
    check(v("denied-access")["verdict"] == "PASS", "denied control: flags false, extension blind, direct traffic seen -> PASS (hazard demonstrated)")
    for k in ("policy_private_browsing_allowed", "extension_reported_allowed", "window_is_private", "extension_saw_request", "traffic"):
        r = v("allowed-access", **{k: None})
        check(r["verdict"] == "BLOCKED", f"allowed mode with the {k} leg missing is BLOCKED, never PASS")
    check(v("allowed-access", extension_reported_allowed=False)["verdict"] == "FAIL", "the browser's two answers disagreeing FAILS")
    check(v("allowed-access", policy_private_browsing_allowed=False, extension_reported_allowed=False)["verdict"] == "FAIL",
          "allowed mode with the grant absent FAILS")
    check(v("allowed-access", extension_saw_request=False)["verdict"] == "FAIL", "a flag that says allowed while the extension never saw the request FAILS")
    check(v("allowed-access", traffic={"direct": 1, "via_proxy": 0, "flows_seen": 3})["verdict"] == "FAIL", "a direct flow from an allowed private window is a LEAK (FAIL)")
    check(v("allowed-access", traffic={"direct": 0, "via_proxy": 0, "flows_seen": 0})["verdict"] == "FAIL", "an EMPTY capture cannot show 'nothing left directly'")
    check(v("allowed-access", window_is_private=False)["verdict"] == "FAIL", "a request from a non-private window measures nothing")
    check(v("allowed-access", policy_private_browsing_allowed="true", extension_reported_allowed="true")["verdict"] == "FAIL", "string 'true' is not a boolean flag")
    check(v("denied-access", traffic={"direct": 0, "via_proxy": 0, "flows_seen": 5})["verdict"] == "FAIL",
          "a denied control showing NO hazard means the harness cannot detect one: FAIL")
    check(v("denied-access", extension_saw_request=True)["verdict"] == "FAIL", "denied flags but an extension that saw the request: inconsistent, FAIL")
    try:
        pw.judge("sometimes", ALLOWED)
        check(False, "an unknown mode must be refused")
    except ValueError:
        check(True, "an unknown mode is refused")
    flows = [{"addr": "127.0.0.1", "port": 8099}, {"addr": "10.1.1.1", "port": 3128}, {"addr": "9.9.9.9", "port": 53}]
    t = pw.traffic_leg(flows, origin_addr="127.0.0.1", origin_port=8099, proxy_addr="10.1.1.1")
    check(t == {"direct": 1, "via_proxy": 1, "flows_seen": 3}, f"traffic leg counts direct vs proxied flows ({t})")

    ids = {s["id"] for s in pw.PLAN}
    check({"both", "allowed-access"} >= {s["mode"] for s in pw.PLAN} and {"flag", "behaviour", "traffic"} <= {s["leg"] for s in pw.PLAN},
          "the plan covers flag, behaviour and traffic legs for both modes")
    check(all(s["status"] == "NOT RUN" for s in pw.PLAN) and len(ids) == len(pw.PLAN), "every plan step is marked NOT RUN and ids are unique")
    check("isAllowedIncognitoAccess" in pw.EXTENSION_FLAG_SCRIPT and "privateBrowsingAllowed" in pw.CHROME_STATE_SCRIPT
          and "isWindowPrivate" in pw.CHROME_STATE_SCRIPT, "the browser scripts read the documented flag APIs and verify the window is private")
    check("NOT RUN" in pw.__doc__.split("\n")[0], "the module states NOT RUN on its first line")

    for args, label in (([], "no arguments"), (["--binary", "/nonexistent/openbook"], "a missing binary"),
                        (["--binary", sys.executable], "a binary but no capture")):
        r = subprocess.run([sys.executable, "-I", str(HERE / "private_window_acceptance.py")] + args, capture_output=True, text=True)
        check(r.returncode == 77 and "NOT RUN" in r.stdout + r.stderr, f"{label}: exit 77 with NOT RUN, never 0 ({r.returncode})")
    r = subprocess.run([sys.executable, "-I", str(HERE / "private_window_acceptance.py"), "--plan"], capture_output=True, text=True)
    check(r.returncode == 0 and r.stdout.count("NOT RUN") >= len(pw.PLAN), "--plan prints every step as NOT RUN")
    print(f"\n{checks} checks, {len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
