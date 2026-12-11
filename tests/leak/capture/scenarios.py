#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""What the egress observer drives the browser through, and what it cannot yet.

Scenarios that need only a launch are executed. Scenarios that need the browser
to be DRIVEN (click a control, fail a proxy mid-session, consent to a provider)
need automation the harness does not have, and are listed as explicitly NOT RUN
with the prerequisite rather than quietly omitted — an unlisted scenario reads as
a scenario that passed.

Since ADR-0048 ("block until chosen") a launch-only scenario observes a browser
on which no connection mode was ever chosen: the start-up block is in place and
the expected capture is EMPTY — any packet off the machine is a failure. That
is a stronger statement about the default state, and a weaker one about normal
browsing: the background services the policy allows AFTER "Start Browsing"
(Remote Settings, DoH) are no longer exercised by these scenarios. Observing
them needs the browser driven through the welcome page, listed below.
"""
from __future__ import annotations


def _launch(profile_suffix: str, seconds: int, extra: list | None = None, *,
            runs: int = 1, urls: list | None = None):
    """Run the browser and FAIL if it was not alive throughout.

    `runs` launches the browser that many times in SEQUENCE against ONE profile
    directory, each for `seconds`. The first version made a fresh `mktemp -d` per
    scenario, so "returning-profile" was a second NEW profile and the background
    services that only start after a first run (blocklist / remote-settings
    refresh, update checks) were never observed. `urls` are opened as tabs; the
    default `about:blank` never touches the new-tab page or about:preferences, the
    two surfaces that carry the sponsored/remote-content code paths.

    An observation of a browser that never started is indistinguishable from a
    browser that sent nothing — and the first version of this harness made
    exactly that mistake: the subject image had no GTK, the browser exited
    immediately with "XPCOMGlueLoad error ... libgtk-3.so.0", and every scenario
    reported PASS with zero flows because the wrapper shell exited 0. The
    wrapper now polls the process for the whole window and exits non-zero the
    moment it is gone, so a dead subject can never look like a clean run.
    """
    page_args = " ".join(urls or ["about:blank"])

    def build(browser_root: str) -> list:
        return ["bash", "-lc",
                f"set -u; P=$(mktemp -d); chmod 777 \"$P\"; "
                f"for run in $(seq 1 {runs}); do "
                f"  {browser_root}/openbook -headless -no-remote -profile \"$P\" "
                f"  {' '.join(extra or [])} {page_args} > /tmp/browser.log 2>&1 & "
                f"  BP=$!; "
                f"  for i in $(seq 1 {seconds}); do sleep 1; "
                f"    if ! kill -0 $BP 2>/dev/null; then "
                f"      echo \"SCENARIO FAILED: the browser exited after ${{i}}s (run $run)\" >&2; "
                f"      tail -20 /tmp/browser.log >&2; exit 20; fi; done; "
                f"  if [ ! -s \"$P/prefs.js\" ] && [ ! -d \"$P/cache2\" ]; then "
                f"    echo 'SCENARIO FAILED: the browser wrote no profile — it did not really start' >&2; "
                f"    tail -20 /tmp/browser.log >&2; exit 21; fi; "
                f"  kill $BP 2>/dev/null; sleep 2; "
                f"done; "
                f"echo scenario-{profile_suffix}-ok"]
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
        "why": ("the SAME profile launched twice in sequence: background services that only "
                "start after first run (blocklist/remote-settings refresh, update checks) "
                "appear on the second launch, not the first"),
        "seconds": 45 * 2 + 20,  # two sequential runs of 45s plus the 2s stop each, with margin
        "command": _launch("returning", 45, runs=2),
    },
    {
        "id": "newtab-and-preferences",
        "why": ("the new-tab page and about:preferences opened on a fresh profile: sponsored "
                "tiles, Merino/weather, discovery-stream and remote-content fetches start only "
                "when these pages load, so an about:blank launch cannot see them"),
        "seconds": 60,
        "command": _launch("newtab-prefs", 60, urls=["about:newtab", "about:preferences"]),
    },
    {
        "id": "ai-disabled-default",
        "why": ("the assistant is off by default; a default launch with its sidebar page open "
                "proves no provider endpoint is contacted before opt-in"),
        "seconds": 45,
        "command": _launch("ai-off", 45, urls=["about:addons"]),
    },
]

# Each needs the browser driven, not just launched. Marionette gives chrome-level
# control (tests/acceptance/marionette_probe.py already speaks it), so these are
# implementable — they are simply not implemented yet, and must not be reported
# as passing.
#
# This list is about the EGRESS OBSERVER (tests/leak/netns_egress_observer.py),
# which still only launches the browser. Proxy failure, WebRTC and the consented
# provider request are driven separately, as their own acceptance gates, by
# tests/acceptance/proxy_leak_gate.py and ai_provider_gate.py (ADR-0046); those
# results are never reported through this observer.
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
    {"id": "normal-mode-background-egress",
     "why": ("after 'Start Browsing', only the allowed background services and DoH may be "
             "contacted; launch-only scenarios no longer reach this state (ADR-0048)"),
     "needs": "Marionette-driven click on the welcome page's Start Browsing"},
    {"id": "resolver-fallback",
     "why": "a DoH outage must produce NO plaintext DNS at all (DoH only, ADR-0048)",
     "needs": "a controllable DNS failure inside the namespace"},
    {"id": "extension-restart-crash",
     "why": "routing must stay closed while the proxy extension is restarting",
     "needs": "Marionette add-on disable/enable"},
    {"id": "consented-provider-request",
     "why": "after explicit opt-in, exactly one provider origin may be contacted",
     "needs": "Marionette-driven consent plus a stub provider endpoint"},
]
