#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
#
# Regression for the c3631cd review: tests/leak/leak_assertions.py used to pass on
# a pref's NAME alone. Each fixture below assigns a LEAKING value and must FAIL;
# the shipped cfg must still pass; a missing control set must be BLOCKED (77).

import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import leak_assertions as la  # noqa: E402

REAL_CFG = la.CFG_PATH
FAILURES = []


def check(cond, msg):
    print(("  PASS: " if cond else "  FAIL: ") + msg)
    if not cond:
        FAILURES.append(msg)


def run_with_cfg(text):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "openbook.cfg")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        old = la.CFG_PATH
        la.CFG_PATH = path
        try:
            return la.run()
        finally:
            la.CFG_PATH = old


def main():
    real = open(REAL_CFG, encoding="utf-8").read()
    check(run_with_cfg(real) == 0, "the shipped openbook.cfg passes")

    check(run_with_cfg(real + '\nlockPref("media.peerconnection.enabled", true);\n') == 1,
          "media.peerconnection.enabled=true FAILS (was a name-only pass)")
    check(run_with_cfg(real.replace('defaultPref("network.dns.disableIPv6", true);',
                                    'defaultPref("network.dns.disableIPv6", false);')) == 1,
          "network.dns.disableIPv6=false FAILS (was a name-only pass)")
    check(run_with_cfg(real.replace('lockPref("network.proxy.socks_remote_dns", true);',
                                    'lockPref("network.proxy.socks_remote_dns", false);')) == 1,
          "network.proxy.socks_remote_dns=false FAILS (was a name-only pass)")
    # A commented-out LEAKING assignment is ignored (comments are stripped), so it
    # must not turn a passing configuration into a failing one.
    check(run_with_cfg(real + '\n// lockPref("media.peerconnection.enabled", true);\n') == 0,
          "a commented-out assignment is ignored")
    if FAILURES:
        print(f"FAILED: {len(FAILURES)} assertion(s)", file=sys.stderr)
        return 1
    print("OK: leak_assertions value checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
