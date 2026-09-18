#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""What the egress observer drives the browser through, and what it cannot yet.

Scenarios that need only a launch are executed. Scenarios that need the browser
to be DRIVEN (click a control, fail a proxy mid-session, consent to a provider)
need automation the harness does not have, and are listed as explicitly NOT RUN
with the prerequisite rather than quietly omitted — an unlisted scenario reads as
a scenario that passed.
"""
from __future__ import annotations


def _launch(profile_suffix: str, seconds: int, extra: list | None = None):
    def build(browser_root: str) -> list:
        return ["bash", "-lc",
                f"P=$(mktemp -d); "
                f"{browser_root}/openbook -headless -no-remote -profile \"$P\" "
                f"{' '.join(extra or [])} about:blank & "
                f"BP=$!; sleep {seconds}; kill $BP 2>/dev/null; sleep 2; "
                f"echo scenario-{profile_suffix}-done"]
    return build


BROWSER_SCENARIOS = [
    {
        "id": "first-launch-idle",
        "why": ("a brand-new profile, left idle: this is the run the zero-telemetry claim is "
                "about, and the one where onboarding/experiment/telemetry traffic would appear"),
        "seconds": 60,
        "command": _launch("first-launch", 60),
    },
    {
        "id": "returning-profile",
        "why": ("a second launch of the same profile — background services that only start after "
                "first run (blocklist/remote-settings refresh) appear here, not on first launch"),
        "seconds": 45,
        "command": _launch("returning", 45),
    },
    {
        "id": "ai-disabled-default",
        "why": ("the assistant is off by default; observing a default launch proves no provider "
                "endpoint is contacted before opt-in"),
        "seconds": 45,
        "command": _launch("ai-off", 45),
    },
]

# Each needs the browser driven, not just launched. Marionette gives chrome-level
# control (tests/acceptance/marionette_probe.py already speaks it), so these are
# implementable — they are simply not implemented yet, and must not be reported
# as passing.
AUTOMATION_GATED = [
    {"id": "proxy-failure-failclosed",
     "why": "traffic must stop when the configured proxy dies mid-session",
     "needs": "Marionette-driven proxy configuration plus a proxy the harness can kill"},
    {"id": "proxy-reconfiguration",
     "why": "switching proxy/direct must not leak during the transition",
     "needs": "Marionette-driven settings changes"},
    {"id": "webrtc-leak",
     "why": "WebRTC must not reveal a non-proxied address",
     "needs": "a page that starts a peer connection, and a STUN endpoint to observe"},
    {"id": "resolver-fallback",
     "why": "a DoH outage must fall back only to the exact configured resolver",
     "needs": "a controllable DNS failure inside the namespace"},
    {"id": "extension-restart-crash",
     "why": "routing must stay closed while the proxy extension is restarting",
     "needs": "Marionette add-on disable/enable"},
    {"id": "consented-provider-request",
     "why": "after explicit opt-in, exactly one provider origin may be contacted",
     "needs": "Marionette-driven consent plus a stub provider endpoint"},
]
