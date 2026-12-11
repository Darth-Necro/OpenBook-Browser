#!/usr/bin/env python3
"""First-run egress test scaffold.

Required by CLAUDE.md security invariant 1 and THREAT-MODEL.md ("CI must
include first-run egress tests"). Launches the OpenBook binary in a clean
profile pointed at a loopback HTTP sink and asserts that no outbound
connection is attempted in a fixed window after first launch.

RESULT SEMANTICS (corrected by stream D2): this scaffold can PROVE egress (a hit on
the sink is a hard FAIL, exit 1) but it can never prove the ABSENCE of egress: the
proxy environment variables it sets are ignored by a browser whose proxy prefs are
locked, so "zero hits" is what a leaking browser also produces. Zero hits therefore
exits 77 (BLOCKED: no conclusion), never 0, and the sink is first shown to record a
request (a positive control) so a dead sink cannot read as silence. The result that
counts is tests/leak/netns_egress_observer.py.

Skip semantics: this test exits with code 77 (TAP "SKIP") when
OPENBOOK_BIN is unset, so CI can wire it up before a build pipeline exists
without failing the workflow. When OPENBOOK_BIN is set, the test runs and
non-zero outbound traffic is a hard failure.

R4-05 SCOPE LIMIT (read this): the loopback HTTP sink below only observes traffic
that the OS proxy env routes to it. It CANNOT see direct DNS, direct TCP/UDP,
IPv6, or proxy-bypass egress — so on its own it does not establish the network
contract. The authoritative gate is an INDEPENDENT network-namespace / VM
observer evaluating a real build against the versioned destination/protocol
policy in release/egress-policy.json (telemetry prohibited; a documented set of
security services allowed). That observer is BLOCKED here (needs a built browser
+ VM); this scaffold is a coverage aid and a liveness/method check, not the
observed-Internet-leak verdict. See docs/CLICK-TO-LAUNCH.md for the maintainer
procedure.
"""

from __future__ import annotations

import http.server
import os
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WINDOW_SECONDS = int(os.environ.get("OPENBOOK_EGRESS_WINDOW", "30"))
SKIP_EXIT = 77


class CountingHandler(http.server.BaseHTTPRequestHandler):
    hits: list[tuple[str, str]] = []

    def _record(self, method: str) -> None:
        CountingHandler.hits.append((method, self.path))

    def do_GET(self):  # noqa: N802
        self._record("GET")
        self.send_response(204)
        self.end_headers()

    def do_POST(self):  # noqa: N802
        self._record("POST")
        self.send_response(204)
        self.end_headers()

    def do_HEAD(self):  # noqa: N802
        self._record("HEAD")
        self.send_response(200)
        self.end_headers()

    def do_PUT(self):  # noqa: N802
        self._record("PUT")
        self.send_response(204)
        self.end_headers()

    def do_DELETE(self):  # noqa: N802
        self._record("DELETE")
        self.send_response(204)
        self.end_headers()

    def do_OPTIONS(self):  # noqa: N802
        self._record("OPTIONS")
        self.send_response(204)
        self.end_headers()

    def do_CONNECT(self):  # noqa: N802
        # HTTPS CONNECT tunnel attempts must be counted as egress even though we
        # cannot actually proxy the TLS: record it and refuse, which surfaces the
        # hit in the failure output.
        self._record("CONNECT")
        self.send_response(407)  # Proxy Authentication Required — connection denied
        self.end_headers()

    def do_PATCH(self):  # noqa: N802
        self._record("PATCH")
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_args, **_kwargs):
        return


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _serve_in_background(port: int) -> socketserver.ThreadingTCPServer:
    server = socketserver.ThreadingTCPServer(("127.0.0.1", port), CountingHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def main() -> int:
    binary = os.environ.get("OPENBOOK_BIN", "").strip()
    if not binary:
        print(
            "OPENBOOK_BIN not set; first-run egress test SKIPPED. "
            "Set OPENBOOK_BIN to a built OpenBook binary path to run."
        )
        return SKIP_EXIT

    bin_path = Path(binary).expanduser()
    if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
        print(f"OPENBOOK_BIN is not an executable file: {bin_path}", file=sys.stderr)
        return 2

    port = _free_port()
    server = _serve_in_background(port)
    proxy_addr = f"127.0.0.1:{port}"

    # Positive control: the sink must record a request made to it, or "no hits"
    # below would be indistinguishable from a sink that cannot hear anything.
    import urllib.request
    try:
        urllib.request.urlopen(f"http://{proxy_addr}/sink-self-test", timeout=5).read()
    except OSError as exc:
        print(f"the sink did not answer its own self-test ({exc}): nothing it reports can be trusted", file=sys.stderr)
        server.shutdown()
        return 2
    if ("GET", "/sink-self-test") not in CountingHandler.hits:
        print("the sink answered but did not record the self-test request: it cannot count egress", file=sys.stderr)
        server.shutdown()
        return 2
    CountingHandler.hits.clear()

    with tempfile.TemporaryDirectory(prefix="openbook-egress-") as profile_dir:
        env = os.environ.copy()
        env.update(
            {
                "http_proxy": f"http://{proxy_addr}",
                "https_proxy": f"http://{proxy_addr}",
                "ALL_PROXY": f"http://{proxy_addr}",
            }
        )
        proc = subprocess.Popen(
            [
                str(bin_path),
                "-profile",
                profile_dir,
                "-no-remote",
                "-headless",
                "about:blank",
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        liveness_exit: int | None = None
        try:
            # Brief liveness window: the browser must survive at least this long
            # or the test result is meaningless (a crashed browser sends nothing).
            LIVENESS_SECONDS = 5
            time.sleep(LIVENESS_SECONDS)
            liveness_exit = proc.poll()
            if liveness_exit is not None:
                print(
                    f"OPENBOOK_BIN exited after {LIVENESS_SECONDS}s (code {liveness_exit}); "
                    "test requires a running browser — FAIL.",
                    file=sys.stderr,
                )
                return 3
            # Continuous liveness monitoring for the rest of the observation
            # window. Without this, a process that crashes after the 5-second
            # checkpoint but before the window closes still produces a pass — the
            # test measured a dead browser for most of the window. Poll every
            # second so a late crash is caught within one tick.
            elapsed = LIVENESS_SECONDS
            POLL_INTERVAL = 1
            while elapsed < WINDOW_SECONDS:
                time.sleep(POLL_INTERVAL)
                elapsed += POLL_INTERVAL
                late_exit = proc.poll()
                if late_exit is not None:
                    print(
                        f"OPENBOOK_BIN exited at ~{elapsed}s into the observation window "
                        f"(code {late_exit}); result from a dead browser is meaningless — FAIL.",
                        file=sys.stderr,
                    )
                    return 3
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
            server.shutdown()

    if CountingHandler.hits:
        print("First-run egress detected:", file=sys.stderr)
        for method, path in CountingHandler.hits:
            print(f"  {method} {path}", file=sys.stderr)
        return 1
    print("BLOCKED: no request reached the loopback sink in the window. That is NOT evidence of zero egress: "
          "this scaffold only sees traffic the proxy environment variables route to it, and a browser with "
          "locked proxy prefs ignores them. The authoritative result is tests/leak/netns_egress_observer.py "
          "(exit 77: not a pass).")
    return SKIP_EXIT


if __name__ == "__main__":
    sys.exit(main())
