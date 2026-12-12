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

How a scenario stops the browser (ADR-0066). Gecko installs a fatal-signal handler for
SIGTERM (nsProfileLock) that releases the profile lock and re-raises the signal, so
`kill -TERM` ends it in about 0.1 s BY the signal (exit status 143) without the shutdown
sequence: it can never satisfy "exit 0 on a clean shutdown". The scenario therefore asks the
browser to quit through its own Marionette server, on loopback inside the namespace being
observed, which is the shutdown path a user's quit takes. Marionette's recommended
preferences stay OFF (`remote.prefs.recommended` false, ADR-0049) so the observed browser
keeps the preferences it ships with.
"""
from __future__ import annotations


import json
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


# Marionette listens on loopback inside the subject's own namespace. The subject image has bash
# (with its /dev/tcp) and perl, no python, nc or curl, so the client is bash. Protocol 3 frames are
# `<byte length>:<json>`; the greeting arrives first, a session is opened (as the acceptance
# harness does), and Marionette:Quit with eForceQuit ends the application through its normal
# shutdown (no quit-application-requested veto, no prompt: there is no window to ask).
MARIONETTE_PORT = 2828

# What the AI scenario reads from the RUNNING browser: the effective value and the lock state of
# the three preferences the install locks off (chrome context; the launch sets
# MOZ_REMOTE_ALLOW_SYSTEM_ACCESS for this scenario only). The reply is one string, compared whole.
_AI_PREFS = ("browser.ml.enable", "browser.ai.control.default", "browser.ai.control.sidebarChatbot")
_AI_EXPECTED = ("browser.ml.enable=false:true;browser.ai.control.default=blocked:true;"
                "browser.ai.control.sidebarChatbot=blocked:true")
_AI_READ_JS = ("const p = Services.prefs; return [" + ", ".join(json.dumps(n) for n in _AI_PREFS) +
               "].map(k => k + \"=\" + (p.getPrefType(k) == p.PREF_BOOL ? p.getBoolPref(k) : p.getStringPref(k, \"\")) + \":\" + "
               "p.prefIsLocked(k)).join(\";\");")

_MARIONETTE_CLIENT = [
    "mread() {",
    "  local len='' c=''",
    "  while IFS= read -r -n1 -t 20 c <&3; do [ \"$c\" = : ] && break; len=\"$len$c\"; done",
    "  case \"$len\" in ''|*[!0-9]*) return 1;; esac",
    "  IFS= read -r -N \"$len\" -t 20 MSG <&3",
    "}",
    "msend() { printf '%d:%s' \"${#1}\" \"$1\" >&3; }",
    "mcmd() { msend \"[0,$1,\\\"$2\\\",$3]\"; mread; }    # mcmd ID NAME PARAMS-JSON: the reply lands in $MSG",
    "mopen() {",
    # the 2>/dev/null belongs to the group: on a bare `exec` it would redirect the script's stderr for good
    f"  {{ exec 3<>/dev/tcp/127.0.0.1/{MARIONETTE_PORT}; }} 2>/dev/null || return 1",
    "  mread || return 1                                  # the greeting",
    "  mcmd 1 WebDriver:NewSession '{\"capabilities\":{}}'",
    "}",
    "mclose() { exec 3<&- 3>&-; }",
]


def _ai_effective_check() -> list:
    """Bash: read the AI preferences from the running browser and fail (exit 24) unless every one is
    locked at its blocked/false value. A profile's user.js value for a locked preference is kept
    in prefs.js by Gecko's shutdown but is not what the browser uses; what the scenario claims -
    the profile cannot switch an AI feature on - is a statement about the EFFECTIVE value."""
    params = json.dumps({"script": _AI_READ_JS, "args": [], "sandbox": "system"})
    return [
        "ai_effective() {",
        '  mcmd 3 Marionette:SetContext \'{"value":"chrome"}\' && '
        f"mcmd 4 WebDriver:ExecuteScript {shlex.quote(params)} || "
        '{ echo "SCENARIO FAILED: the AI preferences could not be read from the running browser (launch $1)" >&2; '
        "mclose; kill -KILL $BP 2>/dev/null; exit 24; }",
        f'  case "$MSG" in *"\\"{_AI_EXPECTED}\\""*) echo "ai-effective launch $1: {_AI_EXPECTED}";;',
        # an error reply ([1,4,{"error":...},null]) is the browser refusing the read, which says nothing about the profile
        "    '[1,4,{'*) echo \"SCENARIO FAILED: the AI preferences could not be read from the running browser: $MSG (launch $1)\" >&2; "
        "mclose; kill -KILL $BP 2>/dev/null; exit 24;;",
        '    *) echo "SCENARIO FAILED: a profile could switch an AI feature on: the running browser reports $MSG (launch $1)" >&2; '
        "mclose; kill -KILL $BP 2>/dev/null; exit 24;; esac",
        "}",
    ]


def _script(scenario_id: str, browser_root: str, *, launches: int, seconds: int,
            ai_check: bool = False, urls: tuple = ("about:blank",)) -> list:
    """The in-subject workload as a bash program.

    The wrapper polls the browser for the whole window and exits non-zero the
    moment it is gone (exit 20), because an observation of a browser that never
    started is indistinguishable from a browser that sent nothing - the first
    version of this harness reported PASS with zero flows for a browser that died
    on a missing libgtk.

    With launches > 1 the SAME profile directory is reused: it is created once,
    the browser is stopped (asked to quit through Marionette, must exit 0 within 30s - a
    hard kill, or a death by signal, is a failure, not a shutdown), a marker written into the profile before launch 1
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
    user_js = 'user_pref("remote.prefs.recommended", false);\n' + user_js
    pre.append(f'printf %s {shlex.quote(mark)} > "$P/openbook-harness-marker"')
    pre.append(f'printf %s {shlex.quote(user_js)} > "$P/user.js"')
    env = "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1 " if ai_check else ""
    lines = [
        "set -u",
        'P=$(mktemp -d); chmod 777 "$P"',
        'echo "profile-dir=$P"',
        *pre,
        'BP=""',
        "launch() {",
        f'  {env}{root}/openbook -headless -no-remote -marionette -profile "$P" {pages} > /tmp/browser-$1.log 2>&1 &',
        "  BP=$!",
        f"  for i in $(seq 1 {seconds}); do sleep 1;",
        '    if ! kill -0 $BP 2>/dev/null; then',
        '      echo "SCENARIO FAILED: the browser exited after ${i}s (launch $1)" >&2;',
        '      tail -20 /tmp/browser-$1.log >&2; exit 20; fi; done',
        "}",
        *_MARIONETTE_CLIENT,
        *(_ai_effective_check() if ai_check else []),
        "stop_clean() {",
        '  mopen || { mclose; kill -KILL $BP 2>/dev/null; echo "SCENARIO FAILED: the browser could not be asked to quit through Marionette (launch $1)" >&2; exit 22; }',
        *(["  ai_effective $1"] if ai_check else []),
        '  msend \'[0,9,"Marionette:Quit",{"flags":["eForceQuit"]}]\'',
        "  mread || true    # the browser may close the socket as it goes: the exit status below is the verdict",
        "  mclose",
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

# These scenarios OPERATE the browser rather than launch it: they configure a proxy through the
# extension's popup, kill it, switch routes, click Start Browsing, relaunch with a URL, turn the
# extension off, answer the consent prompt (ADR-0069). tests/leak/driven_scenarios.py drives them, in
# a watched namespace of their own per scenario, and tests/leak/capture/driven.py judges them: every
# captured flow is classified in the mode the browser was in WHEN IT WAS SENT. `needs` says what a host
# must provide; the observer reports BLOCKED, never a pass, when it does not.
DRIVEN_SCENARIOS = [
    {"id": "proxy-failure-failclosed",
     "why": "traffic must stop when the configured proxy dies mid-session",
     "needs": "root on the host (network namespaces) and a proxy the harness can kill"},
    {"id": "proxy-reconfiguration",
     "why": "switching proxy/direct must not leak during the transition",
     "needs": "root on the host (network namespaces)"},
    {"id": "webrtc-leak",
     "why": "WebRTC must not reveal a non-proxied address",
     "needs": "root on the host (network namespaces) and a STUN endpoint to observe"},
    {"id": "normal-mode-background-egress",
     "why": ("after 'Start Browsing', only the allowed background services and DoH may be "
             "contacted; launch-only scenarios no longer reach this state (ADR-0058)"),
     "needs": "root on the host (network namespaces)"},
    {"id": "startup-window-with-url",
     "why": ("a profile that chose normal browsing, launched with a URL: nothing may leave before "
             "the extension lifts the start-up block, and nothing to the OS resolver ever (ADR-0058)"),
     "needs": "root on the host (network namespaces)"},
    {"id": "resolver-fallback",
     "why": "a DoH outage must produce NO plaintext DNS at all (DoH only; ADR-0049, ADR-0058)",
     "needs": "root on the host (network namespaces)"},
    {"id": "extension-restart-crash",
     "why": "routing must stay closed while the proxy extension is restarting",
     "needs": "root on the host (network namespaces)"},
    {"id": "consented-provider-request",
     "why": "after explicit opt-in, exactly one provider origin may be contacted",
     "needs": "root on the host (network namespaces) and a stub provider endpoint"},
]

# Scenarios the egress gate names that nothing runs. Empty: every one has a driver and a judge, and
# tests/leak/test_driven_scenarios_logic.py fails if a scenario is added above without both.
AUTOMATION_GATED: list = []
