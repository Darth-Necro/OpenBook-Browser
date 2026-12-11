#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""test_first_run_egress.py cannot report a clean pass it has not earned.

Driven with a fake browser that sends nothing and one that hits the sink; the
real scaffold is run as a subprocess with a shortened window.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
fails = []


def check(c, m):
    print(("  ok: " if c else "  FAIL: ") + m)
    if not c:
        fails.append(m)


def run(script: str, name: str):
    with tempfile.TemporaryDirectory(prefix="ob-fr-") as t:
        b = Path(t) / name
        b.write_text(script)
        b.chmod(0o755)
        env = dict(os.environ, OPENBOOK_BIN=str(b), OPENBOOK_EGRESS_WINDOW="6")
        for k in ("http_proxy", "https_proxy", "ALL_PROXY"):
            env.pop(k, None)
        r = subprocess.run([sys.executable, "-I", str(HERE / "test_first_run_egress.py")],
                           capture_output=True, text=True, env=env, timeout=120)
        return r.returncode, r.stdout + r.stderr


quiet = "#!/bin/sh\nsleep 30\n"
leaker = ('#!/usr/bin/env python3\nimport os, time, urllib.request\ntime.sleep(1)\n'
          'p = os.environ["http_proxy"]\n'
          'import http.client\nh, _, port = p.replace("http://", "").partition(":")\n'
          'c = http.client.HTTPConnection(h, int(port)); c.request("POST", "/submit"); c.getresponse()\ntime.sleep(30)\n')
dies = "#!/bin/sh\nexit 1\n"

rc, out = run(quiet, "quiet")
check(rc == 77 and "NOT evidence of zero egress" in out, f"a browser that sends nothing is BLOCKED (77), never 0 ({rc})")
rc, out = run(leaker, "leaker")
check(rc == 1 and "POST /submit" in out, f"a browser that reaches the sink FAILS (1) ({rc})")
rc, out = run(dies, "dies")
check(rc == 3, f"a browser that exits during the window FAILS (3) ({rc})")
print(f"\n{len(fails)} failures")
sys.exit(1 if fails else 0)
