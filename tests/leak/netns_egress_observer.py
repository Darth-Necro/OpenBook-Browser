#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Independent egress observer (T2-15) — design + fail-closed harness.

The loopback HTTP sink (test_first_run_egress.py) cannot see DNS/direct-TCP/UDP/
IPv6/proxy-bypass traffic. This observer runs the REAL built browser inside a
dedicated network namespace with a default-deny egress filter and packet
capture, so it observes traffic REGARDLESS of the browser's proxy settings, and
evaluates it against release/egress-policy.json.

Requirements to actually run (all BLOCKED in a plain dev checkout):
  * root (to create the netns + nftables/iptables rules + tcpdump), and
  * a real built OpenBook binary (OPENBOOK_BIN), and
  * an OS with `ip netns`, a packet filter, and a capture tool.

Without those this script prints a precise NOT RUN / BLOCKED report (exit 77,
TAP SKIP) — it never fakes an observation or reports a leak that did not happen.
It is a scaffold + evaluator, not a passed acceptance gate.

Procedure (documented for the maintainer / build host):
  1. `ip netns add openbook-obs`; veth pair to a controlled router namespace.
  2. Default-deny egress; log+capture all packets (tcpdump -w capture.pcap).
  3. Launch OPENBOOK_BIN in the namespace with a clean profile; assert readiness
     (a real first paint / remote-debugging probe) and continuous liveness.
  4. Drive: idle first-run; then deliberate direct DNS / TCP / UDP / IPv6 /
     proxy-bypass attempts (these MUST be blocked+observed).
  5. Classify every observed flow against release/egress-policy.json
     (verdict_rule): prohibited categories/hosts FAIL; allowed background
     services are attributed and pass; a fallback DNS event is distinguished per
     resolver_fallback. A crashed/non-browser process FAILS.
  6. Store capture.pcap + the exact browser artifact hash + policy hash + test OS.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

SKIP_EXIT = 77
ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "release" / "egress-policy.json"


def _missing_prereqs() -> list[str]:
    missing = []
    if os.geteuid() != 0:
        missing.append("root (netns + packet filter + capture)")
    if not os.environ.get("OPENBOOK_BIN"):
        missing.append("OPENBOOK_BIN (a real built browser)")
    for tool in ("ip", "tcpdump"):
        if shutil.which(tool) is None:
            missing.append(f"tool: {tool}")
    if shutil.which("nft") is None and shutil.which("iptables") is None:
        missing.append("tool: nft or iptables")
    return missing


def main() -> int:
    if not POLICY.is_file():
        print(f"egress observer: missing policy {POLICY}", file=sys.stderr)
        return 2
    # The policy must be loadable + evaluable regardless of run capability.
    policy = json.loads(POLICY.read_text(encoding="utf-8"))
    assert policy.get("verdict_rule"), "egress policy must define a verdict_rule"
    assert policy.get("acceptance_status") == "BLOCKED", "policy must mark live acceptance BLOCKED until run"

    missing = _missing_prereqs()
    if missing:
        print("egress observer: NOT RUN / BLOCKED — independent observation requires:")
        for m in missing:
            print(f"  - {m}")
        print("This is a BLOCKED acceptance gate, not a pass. See the docstring for the")
        print("exact netns/capture procedure; store the pcap + artifact/policy/OS hashes.")
        return SKIP_EXIT

    # Prereqs present (a real build host): the full netns+capture+classify run
    # would execute here. It is intentionally not implemented as a silent stub —
    # a maintainer wires the documented steps and this evaluator classifies the
    # capture against `policy`. Until that is implemented on the build host, do
    # not report a pass.
    print("egress observer: prerequisites present but the netns capture pipeline "
          "is not implemented in this checkout — wire it on the build host (BLOCKED).")
    return SKIP_EXIT


if __name__ == "__main__":
    sys.exit(main())
