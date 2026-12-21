#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Turn the scenario records (proxy-run.json, ai-run.json, chrome-run.json) in one
evidence directory into a focus-order log (focus-order.md) and a list of checks
(checks.json). It reads what the scenarios recorded and judges nothing else:
a check that has no record is reported as "not-observed", never as passed.

    summarize.py <evidence dir>
"""
import json
import sys
from pathlib import Path


def load(d: Path, name: str) -> dict:
    p = d / name
    return json.loads(p.read_text()) if p.exists() else {}


def main(argv) -> int:
    d = Path(argv[1])
    proxy, ai, chrome = load(d, "proxy-run.json"), load(d, "ai-run.json"), load(d, "chrome-run.json")
    lines = ["# Focus order (keyboard only)", "",
             "Each row is one key press and where focus was afterwards. Role and name come from the",
             "browser's accessibility tree (WebDriver computed role / label); `fv` is `:focus-visible`;",
             "`outline` is the computed outline of the focused element.", ""]
    stops = []
    for label, run in (("welcome + proxy controls", proxy), ("AI settings + panel", ai)):
        if not run:
            continue
        lines += [f"## {label}", "", "| step | key | element | role | accessible name | fv | outline |", "|---|---|---|---|---|---|---|"]
        for e in run.get("keylog", []):
            f = e.get("focus") or {}
            if "tag" not in f:
                continue
            el = f"{f.get('tag')}" + (f"#{f['id']}" if f.get("id") else "")
            lines.append(f"| {e.get('step', '')} | {e.get('key', '')} | {el} | {f.get('role', '')} | "
                         f"{(f.get('name') or '')[:70]} | {f.get('focusVisible')} | {f.get('outline', '')} |")
            # A focus STOP is where Tab / Shift+Tab put focus. After Enter or Space the page may
            # have opened another tab or a browser prompt, and the record then describes a
            # document that no longer has focus.
            if f.get("tag") not in (None, "body", "html") and e.get("key") in ("Tab", "Shift+Tab"):
                stops.append((label, el, f))
        lines.append("")
    if chrome:
        lines += ["## browser chrome (toolbar popup, docked sidebar)", "", "| key | focused chrome element | label |", "|---|---|---|"]
        for e in chrome.get("keylog", []):
            f = e.get("focus") or {}
            if "el" in f:
                lines.append(f"| {e.get('key')} | {f.get('el')}#{f.get('id') or ''} | {f.get('label') or ''} |")
        lines.append("")
    (d / "focus-order.md").write_text("\n".join(lines) + "\n")

    def get(run, *path):
        cur = run.get("steps", {})
        for k in path:
            if not isinstance(cur, dict) or k not in cur:
                return None
            cur = cur[k]
        return cur

    def check(cid, value, ok, detail=""):
        return {"id": cid, "result": "not-observed" if value is None else ("pass" if ok else "fail"),
                "observed": value, "detail": detail}

    named = [s for s in stops if (s[2].get("name") or "").strip()]
    unnamed = sorted({f"{s[0]}: {s[1]}" for s in stops if not (s[2].get("name") or "").strip()})
    notvis = sorted({f"{s[0]}: {s[1]}" for s in stops if s[2].get("focusVisible") is not True})
    rings = sorted({s[2].get("outline", "").split(" rgb")[0] for s in stops if s[2].get("focusVisible")})
    out = [
        check("every-focus-stop-has-an-accessible-name", {"stops": len(stops), "named": len(named), "unnamed": unnamed} if stops else None,
              not unnamed),
        check("every-focus-stop-matches-focus-visible", {"stops": len(stops), "not_focus_visible": notvis} if stops else None, not notvis),
        check("focus-ring-is-the-page's-own-solid-ring", rings or None, rings == ["solid 2px"],
              "`auto` is the browser default ring: accent blue flush against a filled blue button"),
    ]
    v = get(proxy, "options-keyboard", "unreachable", "history_t_mode_health_error")
    out.append(check("settings-page-shows-the-health-check-result-without-reload", v, bool(v) and len(v) > 1,
                     "more than one distinct (mode, health, error) reading after Save"))
    v = get(proxy, "options-keyboard", "recovered", "save_status")
    out.append(check("settings-page-announces-a-save", get(proxy, "options-keyboard", "recovered") and {"save_status": v},
                     bool(v and v.get("text") and v.get("role") == "status")))
    v = get(proxy, "options-keyboard", "recovered", "mode", "text")
    out.append(check("settings-page-shows-recovery-without-reload", v, v == get(proxy, "options-keyboard", "recovered", "after_reload", "mode")))
    v = get(proxy, "popup-page-keyboard", "normal", "focus_after")
    out.append(check("popup-keeps-focus-after-use-normal-browsing", v, bool(v) and v.get("tag") not in (None, "body", "html")))
    for k, want in (("loss", "status-blocked"), ("recovery", "status-protected")):
        v = get(proxy, "popup-page-keyboard", k)
        out.append(check(f"popup-status-{k}", v and {"cls": v.get("cls"), "text": v.get("text")}, bool(v) and want in (v.get("cls") or "")))
    v = get(proxy, "welcome-start-browsing", "tab_closed")
    out.append(check("welcome-start-browsing-by-keyboard", v, v is True))
    v = get(proxy, "welcome-configure-proxy", "opened_new_tab")
    out.append(check("welcome-configure-proxy-by-keyboard", v, v == 1))
    v = get(ai, "settings-opt-in", "prompt_answered_by")
    out.append(check("opt-in-permission-prompt-answered-by-keyboard", v, bool(v) and v.startswith("keyboard")))
    for k, want in (("completion", "complete"), ("interruption", "interrupted"), ("cancellation", "cancelled")):
        v = get(ai, k, "end")
        out.append(check(f"assistant-{k}", v and {"data_state": v.get("data_state"), "status": v.get("status"),
                                                  "focus": (v.get("focus") or {}).get("id")},
                         bool(v) and v.get("data_state") == want and (v.get("focus") or {}).get("tag") not in (None, "body", "html")))
    v = get(ai, "completion", "dialog_open", "focus", "id")
    out.append(check("confirmation-dialog-takes-focus-on-cancel", v, v == "action-deny"))
    v = get(ai, "completion", "after_escape")
    out.append(check("confirmation-dialog-escape-returns-focus", v and {"visible": v.get("visible"), "focus": (v.get("focus") or {}).get("id")},
                     bool(v) and v.get("visible") is False and (v.get("focus") or {}).get("id") == "copy-response"))
    v = get(ai, "provider-error-and-recovery")
    out.append(check("assistant-error-then-retry", v and {"error": (v.get("error") or {}).get("status"), "retry": (v.get("recovered") or {}).get("data_state")},
                     bool(v) and (v.get("error") or {}).get("data_state") == "error" and (v.get("recovered") or {}).get("data_state") == "complete"))
    v = get(ai, "completion", "changes")
    chunks = [c for c in (v or []) if c.get("kind") == "live" and c.get("el") == "div#output" and c.get("nodes_added")]
    out.append(check("streamed-text-is-appended-not-replaced", [{"added": c["nodes_added"], "removed": c["nodes_removed"], "new": c.get("added_text")}
                                                               for c in chunks] or None,
                     bool(chunks) and all(c["nodes_removed"] == 0 for c in chunks[1:]),
                     "after the first chunk no text node may be removed: a replaced node presents everything so far as new"))
    v = get(ai, "sidebar-composer", "focus_after_enable")
    out.append(check("panel-focus-after-turning-on", v, bool(v) and v.get("id") == "question",
                     "focus was on the off notice's button when the assistant was enabled from the settings tab"))
    v = get(ai, "turn-off-while-focused", "panel", "focus")
    out.append(check("panel-focus-after-turning-off", v, bool(v) and v.get("id") == "open-settings"))
    v = get(chrome, "toolbar-popup")
    out.append(check("toolbar-popup-opens-and-closes-by-keyboard", v and {"button": (v.get("proxy_button_focused") or {}).get("label"),
                     "open": (v.get("after_enter") or {}).get("open_panels"), "first_inner": [(x.get("id"), x.get("name")) for x in (v.get("popup_inner_tab_order") or [])[:3]],
                     "after_escape": (v.get("after_escape") or {}).get("id")},
                     bool(v) and bool((v.get("after_enter") or {}).get("open_panels")) and "proxy-manager" in ((v.get("after_escape") or {}).get("id") or "")))
    v = get(chrome, "docked-sidebar")
    inner = [x.get("inner") or {} for x in ((v or {}).get("tab_sequence_after_open") or [])]
    out.append(check("docked-sidebar-opens-by-keyboard", v and {"tool": (v.get("assistant_tool_focused") or {}).get("label"),
                     "open": (v.get("after_enter") or {}).get("sidebar_open"),
                     "inner_focus": [(x.get("id"), x.get("name")) for x in inner if x.get("id")]},
                     bool(v) and (v.get("after_enter") or {}).get("sidebar_open") is True and any(x.get("id") == "open-settings" for x in inner)))
    sw = (v or {}).get("docked_switch_over")
    out.append(check("docked-sidebar-switch-over-leaves-focus-in-the-settings-tab",
                     sw and {"after_on": {"settings": sw.get("settings_focus_after_on"), "sidebar_has_focus": (sw.get("sidebar_after_on") or {}).get("hasFocus"),
                                          "sidebar_active": (sw.get("sidebar_after_on") or {}).get("id")},
                             "after_off": {"settings": sw.get("settings_focus_after_off"), "sidebar_has_focus": (sw.get("sidebar_after_off") or {}).get("hasFocus"),
                                           "sidebar_active": (sw.get("sidebar_after_off") or {}).get("id")}},
                     bool(sw) and all((sw.get(k) or {}).get("hasFocus") is False for k in ("sidebar_after_on", "sidebar_after_off"))
                     and all((sw.get(k) or {}).get("id") == "enabled" and (sw.get(k) or {}).get("focusVisible") is True
                             for k in ("settings_focus_after_on", "settings_focus_after_off")),
                     "the sidebar document must not take window focus when it swaps its sections"))
    doc = {"evidence_dir": d.name,
           "extensions": "source build loaded as temporary add-ons" if any(r.get("loaded_from_source") for r in (proxy, ai, chrome)) else "as packaged in the candidate",
           "loaded_from_source": {k: r.get("loaded_from_source") for k, r in (("proxy", proxy), ("ai", ai), ("chrome", chrome)) if r},
           "step_errors": {k: r.get("errors") for k, r in (("proxy", proxy), ("ai", ai), ("chrome", chrome)) if r and r.get("errors")},
           "checks": out}
    (d / "checks.json").write_text(json.dumps(doc, indent=1) + "\n")
    for c in out:
        print(f"{c['result']:13} {c['id']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
