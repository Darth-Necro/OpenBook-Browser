#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""What the egress observer drives the browser through, and what it cannot yet.

Scenarios that need only a launch are executed. Scenarios that need the browser
to be DRIVEN (click a control, fail a proxy mid-session, consent to a provider)
need automation the harness does not have, and are listed as explicitly NOT RUN
with the prerequisite rather than quietly omitted — an unlisted scenario reads as
a scenario that passed.

Since ADR-0058 ("block until chosen") a launch-only scenario observes a browser
on which no connection mode was ever chosen: the start-up block is in place and
the expected capture holds NO browser flow - any packet off the machine is a
failure. Each such scenario therefore declares "mode": "unconfigured", which the
observer stamps on its flows (release/egress-policy.json blocked_until_chosen).
That is a stronger statement about the default state and a weaker one about
normal browsing: the background services the policy allows AFTER "Start
Browsing" (Remote Settings, DoH) are no longer exercised by these scenarios.
Observing them needs the browser driven through the welcome page, listed below.
"""
from __future__ import annotations


import shlex

_AI_LOCKS = ('lockPref("browser.ml.enable", false)',
             'lockPref("browser.ai.control.default", "blocked")',
             'lockPref("browser.ai.control.sidebarChatbot", "blocked")')

# A hostile profile: user.js asks for every AI surface the install locks off. A
# default install must neutralise it, which is what makes the AI scenario a
# different experiment from a plain first launch.
_HOSTILE_USER_JS = (
    'user_pref("browser.ml.enable", true);\n'
    'user_pref("browser.ai.control.default", "available");\n'
    'user_pref("browser.ai.control.sidebarChatbot", "available");\n')


def _script(scenario_id: str, browser_root: str, *, launches: int, seconds: int,
            ai_check: bool = False, urls: tuple = ("about:blank",)) -> list:
    """The in-subject workload as a bash program.

    The wrapper polls the browser for the whole window and exits non-zero the
    moment it is gone (exit 20), because an observation of a browser that never
    started is indistinguishable from a browser that sent nothing - the first
    version of this harness reported PASS with zero flows for a browser that died
    on a missing libgtk.

    With launches > 1 the SAME profile directory is reused: it is created once,
    the browser is stopped (SIGTERM, must exit 0 within 30s - a hard kill is a
    failure, not a shutdown), a marker written into the profile before launch 1
    must have been persisted BY THE BROWSER into prefs.js, and launch 2 is
    started on that very directory. A returning-profile scenario that quietly
    built a fresh profile for each launch would measure first launch twice.

    `urls` are opened as tabs. The default about:blank never touches the new-tab
    page or about:preferences, the surfaces that carry the sponsored/remote-content
    code paths, so scenarios aimed at those pass them explicitly (review A5-5).
    """
    pages = " ".join(shlex.quote(u) for u in urls)
    root = shlex.quote(browser_root)
    mark = f"ob-marker-{scenario_id}"
    user_js = f'user_pref("openbook.harness.marker", "{mark}");\n'
    pre = []
    if ai_check:
        pre.append(f'[ -f {root}/openbook.cfg ] || {{ echo "SCENARIO FAILED: {browser_root}/openbook.cfg is missing" >&2; exit 23; }}')
        for lock in _AI_LOCKS:
            pre.append(f"grep -qF {shlex.quote(lock)} {root}/openbook.cfg || "
                       f"{{ echo 'SCENARIO FAILED: the install does not lock {lock}' >&2; exit 23; }}")
        user_js = _HOSTILE_USER_JS + user_js
    pre.append(f'printf %s {shlex.quote(mark)} > "$P/openbook-harness-marker"')
    pre.append(f'printf %s {shlex.quote(user_js)} > "$P/user.js"')
    lines = [
        "set -u",
        'P=$(mktemp -d); chmod 777 "$P"',
        'echo "profile-dir=$P"',
        *pre,
        'BP=""',
        "launch() {",
        f'  {root}/openbook -headless -no-remote -profile "$P" {pages} > /tmp/browser-$1.log 2>&1 &',
        "  BP=$!",
        f"  for i in $(seq 1 {seconds}); do sleep 1;",
        '    if ! kill -0 $BP 2>/dev/null; then',
        '      echo "SCENARIO FAILED: the browser exited after ${i}s (launch $1)" >&2;',
        '      tail -20 /tmp/browser-$1.log >&2; exit 20; fi; done',
        "}",
        "stop_clean() {",
        "  kill -TERM $BP 2>/dev/null",
        "  for i in $(seq 1 30); do",
        '    if ! kill -0 $BP 2>/dev/null; then wait $BP; rc=$?;',
        '      [ $rc -eq 0 ] || { echo "SCENARIO FAILED: unclean shutdown, exit $rc (launch $1)" >&2; exit 22; };',
        "      return 0; fi; sleep 1; done",
        '  kill -KILL $BP 2>/dev/null; echo "SCENARIO FAILED: the browser did not shut down within 30s (launch $1)" >&2; exit 22',
        "}",
        'persisted() {',
        f'  [ -s "$P/prefs.js" ] && grep -qF {shlex.quote(mark)} "$P/prefs.js" && '
        f'[ "$(cat "$P/openbook-harness-marker" 2>/dev/null)" = {shlex.quote(mark)} ] || '
        '{ echo "SCENARIO FAILED: the profile did not persist the marker after launch $1 - the browser did not really run on it" >&2; exit 21; }',
        "}",
    ]
    for n in range(1, launches + 1):
        lines.append(f"launch {n}")
        lines.append(f"stop_clean {n}")
        lines.append(f"persisted {n}")
        if ai_check:
            lines.append('if grep -E \'"browser.ml.enable", true|"available"\' "$P/prefs.js" >/dev/null; then '
                         'echo "SCENARIO FAILED: a profile could switch an AI feature on" >&2; exit 24; fi')
    lines.append(f'echo "SCENARIO-OK {scenario_id} launches={launches} profile=$P"')
    return ["bash", "-c", "\n".join(lines)]


def _launch(scenario_id: str, seconds: int, *, launches: int = 1, ai_check: bool = False,
            urls: tuple = ("about:blank",)):
    def build(browser_root: str) -> list:
        return _script(scenario_id, browser_root, launches=launches, seconds=seconds, ai_check=ai_check, urls=urls)
    return build


BROWSER_SCENARIOS = [
    {
        "id": "first-launch-idle",
        "why": ("a brand-new profile, left idle: this is the run the zero-telemetry claim is "
                "about, and the one where onboarding/experiment/telemetry traffic would appear"),
        "seconds": 90,
        "launches": 1,
        "mode": "unconfigured",
        "command": _launch("first-launch-idle", 60),
    },
    {
        "id": "returning-profile",
        "why": ("the SAME profile directory launched twice with a clean shutdown between: background "
                "services that only start once a profile exists (blocklist/remote-settings refresh) "
                "appear on the second launch, not the first"),
        "seconds": 130,
        "launches": 2,
        "mode": "unconfigured",
        "command": _launch("returning-profile", 45, launches=2),
    },
    {
        "id": "newtab-and-preferences",
        "why": ("the new-tab page and about:preferences opened on a fresh profile: sponsored tiles, "
                "Merino/weather, discovery-stream and remote-content fetches start only when these "
                "pages load, so an about:blank launch cannot see them"),
        "seconds": 90,
        "launches": 1,
        "mode": "unconfigured",
        "command": _launch("newtab-and-preferences", 60, urls=("about:newtab", "about:preferences")),
    },
    {
        "id": "ai-disabled-default",
        "why": ("the assistant is off by default and a hostile profile (user.js enabling every AI "
                "surface) must not change that: the install must lock the AI prefs, the profile must "
                "not be able to override them, and no provider endpoint may be contacted"),
        "seconds": 90,
        "launches": 1,
        "mode": "unconfigured",
        "command": _launch("ai-disabled-default", 45, ai_check=True, urls=("about:addons",)),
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
    {"id": "normal-mode-background-egress",
     "why": ("after 'Start Browsing', only the allowed background services and DoH may be "
             "contacted; launch-only scenarios no longer reach this state (ADR-0058)"),
     "needs": "Marionette-driven click on the welcome page's Start Browsing"},
    {"id": "startup-window-with-url",
     "why": ("a profile that chose normal browsing, launched with a URL: nothing may leave before "
             "the extension lifts the start-up block, and nothing to the OS resolver ever (ADR-0058)"),
     "needs": "a profile carried through 'Start Browsing' first, then relaunched with a URL"},
    {"id": "resolver-fallback",
     "why": "a DoH outage must produce NO plaintext DNS at all (DoH only; ADR-0049, ADR-0058)",
     "needs": "a controllable DNS failure inside the namespace"},
    {"id": "extension-restart-crash",
     "why": "routing must stay closed while the proxy extension is restarting",
     "needs": "Marionette add-on disable/enable"},
    {"id": "consented-provider-request",
     "why": "after explicit opt-in, exactly one provider origin may be contacted",
     "needs": "Marionette-driven consent plus a stub provider endpoint"},
]
