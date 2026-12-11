#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""The egress scenarios must observe what their names claim (review A5-5).

The harness itself needs a netns and a built browser (build host). What can be proven
here is that the scenario DEFINITIONS are honest: "returning-profile" really reuses one
profile, the new-tab and preferences pages are actually opened, the capture window covers
every run, and no two scenarios are the same command under different names.

Run: python3 -I tests/release/test_leak_scenarios.py
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "leak" / "capture"))
import scenarios as sc  # noqa: E402

FAILS: list[str] = []
N = 0


def expect(cond: bool, msg: str) -> None:
    global N
    N += 1
    if not cond:
        FAILS.append(msg)
        print("  FAIL:", msg)


def script(scen: dict) -> str:
    return scen["command"]("/opt/openbook")[2]


def main() -> int:
    by_id = {s["id"]: s for s in sc.BROWSER_SCENARIOS}
    expect({"first-launch-idle", "returning-profile", "newtab-and-preferences", "ai-disabled-default"} <= set(by_id),
           f"expected scenarios are present: {sorted(by_id)}")

    ret = script(by_id["returning-profile"])
    expect(ret.count("mktemp -d") == 1, "returning-profile creates ONE profile directory")
    # Merge note: main's script looped `for run in $(seq 1 2)`; the branch's script (ADR-0045)
    # calls launch/stop_clean/persisted once per launch against the same $P. The property is the
    # same and is asserted on this form: two launches, on the profile created before them.
    expect("launch 1" in ret and "launch 2" in ret and "launch 3" not in ret,
           "returning-profile launches the browser twice against that profile")
    expect(ret.index("mktemp -d") < ret.index("launch 1") < ret.index("launch 2"),
           "the profile is created BEFORE the launches, so the second launch reuses it")
    expect(by_id["returning-profile"]["seconds"] >= 2 * 45,
           "the capture window must cover both sequential runs")

    nt = script(by_id["newtab-and-preferences"])
    expect("about:newtab" in nt and "about:preferences" in nt,
           "the new-tab page and about:preferences are actually opened")

    cmds = [script(s) for s in sc.BROWSER_SCENARIOS]
    # strip the scenario-specific ok-marker, then no two scenarios may be identical
    norm = [re.sub(r"scenario-[a-z-]+-ok", "", c) for c in cmds]
    expect(len(set(norm)) == len(norm), "no two scenarios are the same command under different names")

    for s in sc.BROWSER_SCENARIOS:
        r = subprocess.run(["bash", "-n", "-c", script(s)], capture_output=True, text=True)
        expect(r.returncode == 0, f"{s['id']}: the wrapper script is valid bash ({r.stderr.strip()[:80]})")
        expect("exit 20" in script(s) and "exit 21" in script(s),
               f"{s['id']}: a dead browser or an empty profile still fails the scenario")

    if FAILS:
        print(f"FAILED: {len(FAILS)} of {N} checks")
        return 1
    print(f"OK: leak scenarios - {N} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
