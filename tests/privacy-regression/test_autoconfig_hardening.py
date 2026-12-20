#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Privacy-regression: parse config/autoconfig/openbook.cfg and assert the
hardened baseline is present with correct *literal* values.

This is the core Phase 1 guard. It catches:
  * a missing/regressed hardening pref,
  * the "literals not strings" bug (lockPref("x", "false") instead of false),
  * a first line that is not a comment (the AutoConfig parser ignores line 1,
    so a real pref there silently does nothing).

Pure stdlib; runnable as `python3 tests/privacy-regression/test_autoconfig_hardening.py`
and also pytest-discoverable via the test_* functions.
"""
from __future__ import annotations

import re
from pathlib import Path

from cfgparse import strip_js_comments

ROOT = Path(__file__).resolve().parents[2]
CFG = ROOT / "config" / "autoconfig" / "openbook.cfg"

# Tolerant matcher for AutoConfig calls:
#   <func>("pref.name", <value>);
# value is captured raw (literal) up to the closing paren.
_CALL = re.compile(
    r"""(?P<func>lockPref|defaultPref|pref|clearPref)\s*\(\s*
        (?P<q>["'])(?P<name>[^"']+)(?P=q)\s*
        (?:,\s*(?P<value>.+?)\s*)?\)\s*;""",
    re.VERBOSE,
)


def parse_calls() -> list[tuple[str, str, str]]:
    """Every AutoConfig call in file order as (func, name, raw_value).

    Unlike parse_prefs() this keeps DUPLICATES, so a pref assigned twice is
    visible. A duplicate is not harmless: the two calls can disagree (or one can
    be a lockPref and the other a defaultPref), and whichever runs last silently
    wins, so review of the first one is meaningless."""
    text = CFG.read_text(encoding="utf-8")
    body = "\n".join(text.splitlines()[1:])
    code = strip_js_comments(body)
    return [
        (m.group("func"), m.group("name"), (m.group("value") or "").strip())
        for m in _CALL.finditer(code)
    ]


def parse_prefs() -> dict[str, tuple[str, str]]:
    """Return {pref_name: (func, raw_value_literal)} for the last assignment
    of each pref. JS comments (both // and /* */) are stripped first — via a
    string-aware lexer, so a "//" INSIDE a value (e.g. a DoH resolver URL) is
    preserved and URL-valued prefs are parsed correctly — so neither a
    commented-out example pref nor a truncated URL value skews the result. The
    always-ignored first line is excluded per AutoConfig rules."""
    text = CFG.read_text(encoding="utf-8")
    body = "\n".join(text.splitlines()[1:])
    code = strip_js_comments(body)
    result: dict[str, tuple[str, str]] = {}
    for m in _CALL.finditer(code):
        name = m.group("name")
        value = (m.group("value") or "").strip()
        result[name] = (m.group("func"), value)
    return result


PREFS = parse_prefs()
CALLS = parse_calls()


def _val(name: str) -> str:
    assert name in PREFS, f"missing pref: {name}"
    return PREFS[name][1]


def _func(name: str) -> str:
    assert name in PREFS, f"missing pref: {name}"
    return PREFS[name][0]


def test_first_line_is_comment() -> None:
    first = CFG.read_text(encoding="utf-8").splitlines()[0].strip()
    assert first.startswith("//"), (
        "AutoConfig ignores line 1; it MUST be a comment, got: %r" % first
    )


def test_no_string_literal_booleans() -> None:
    """The classic AutoConfig bug: quoting a boolean. "false"/"true" are truthy
    strings. No pref in the file may have a quoted boolean as its value."""
    offenders = []
    for name, (func, value) in PREFS.items():
        v = value.strip()
        if v in ('"true"', "'true'", '"false"', "'false'"):
            offenders.append(f"{func}({name!r}, {value})")
    assert not offenders, (
        "string-literal booleans found (must be bare true/false): "
        + "; ".join(offenders)
    )


def test_telemetry_disabled_and_locked() -> None:
    assert _val("toolkit.telemetry.enabled") == "false"
    assert _func("toolkit.telemetry.enabled") == "lockPref"
    assert _val("toolkit.telemetry.unified") == "false"
    # Server endpoint must be the empty string (nowhere to phone home).
    assert _val("toolkit.telemetry.server") in ('""', "''")
    assert _func("toolkit.telemetry.server") == "lockPref"
    assert _val("toolkit.telemetry.archive.enabled") == "false"


def test_datareporting_off() -> None:
    assert _val("datareporting.healthreport.uploadEnabled") == "false"
    assert _val("datareporting.policy.dataSubmissionEnabled") == "false"


def test_studies_and_normandy_off() -> None:
    assert _val("app.shield.optoutstudies.enabled") == "false"
    assert _val("app.normandy.enabled") == "false"
    assert _val("app.normandy.api_url") in ('""', "''")


def test_coverage_ping_prefs_are_gone() -> None:
    # Until the 162 re-pin this asserted `toolkit.coverage.endpoint.base` was
    # blank. Firefox 162 removed the coverage ping (CoveragePing.sys.mjs and
    # every toolkit.coverage.* pref), so the cfg must NOT carry the dead names
    # (DEAD_IN_162 below); there is no endpoint left to blank.
    for name in ("toolkit.coverage.endpoint.base", "toolkit.coverage.opt-out"):
        assert name not in PREFS, f"{name} does not exist in Firefox 162"


# Prefs found TRUE/ON and UNLOCKED in the REAL 162.0 browser by Stream F (read with
# Marionette remote.prefs.recommended=false; see docs/adr-pending/G2a.md). The name
# `feeds.telemetry` was previously rejected as "dead in 156": it has no declaration,
# it is generated from the newtab feed table, and the real browser reports it true.
REAL_BROWSER_LOCKS = {
    "browser.newtabpage.activity-stream.feeds.telemetry": "false",
    "browser.search.serpEventTelemetryCategorization.enabled": "false",
    "browser.contentblocking.report.lockwise.enabled": "false",
    "browser.contentblocking.report.monitor.enabled": "false",
    "extensions.update.enabled": "false",
    "browser.safebrowsing.malware.enabled": "false",
    "browser.safebrowsing.phishing.enabled": "false",
    "browser.safebrowsing.blockedURIs.enabled": "false",
    "browser.safebrowsing.downloads.enabled": "false",
    "browser.safebrowsing.downloads.remote.enabled": "false",
    "browser.safebrowsing.realTime.enabled": "false",
    "browser.safebrowsing.globalCache.enabled": "false",
    "services.settings.server": '"https://firefox.settings.services.mozilla.com/v2"',
}


def test_real_browser_findings_are_locked() -> None:
    for name, want in REAL_BROWSER_LOCKS.items():
        assert _func(name) == "lockPref", f"{name} must be LOCKED (found on and unlocked in the real browser)"
        assert _val(name) == want, f"{name}: {_val(name)} != {want}"


def test_discovery_and_newtab_telemetry_off() -> None:
    assert _val("browser.discovery.enabled") == "false"
    # NOTE: this used to also assert
    # `browser.newtabpage.activity-stream.feeds.telemetry`, which Firefox 156
    # no longer implements (zero references in the pinned source). Asserting a
    # dead pref proves nothing, so the check moved to the live pref below and
    # the dead name is now rejected by test_no_dead_firefox_prefs.
    assert _val("browser.newtabpage.activity-stream.telemetry") == "false"


def test_captive_portal_and_connectivity_off() -> None:
    assert _val("network.captive-portal-service.enabled") == "false"
    assert _val("network.connectivity-service.enabled") == "false"


def test_resist_fingerprinting_present() -> None:
    # RFP is ON; it is a defaultPref (user-overridable) by design.
    assert _val("privacy.resistFingerprinting") == "true"
    assert _func("privacy.resistFingerprinting") == "defaultPref"
    assert _val("privacy.fingerprintingProtection") == "true"


def test_tracking_protection_enabled() -> None:
    assert _val("privacy.trackingprotection.enabled") == "true"
    assert _val("privacy.trackingprotection.socialtracking.enabled") == "true"
    # Total Cookie Protection / dFPI behavior.
    assert _val("network.cookie.cookieBehavior") == "5"


def test_dns_and_connection_hardening() -> None:
    # DoH default mode 3 (DoH only, NO plaintext fallback), user-changeable.
    # Mode 2 sent plaintext UDP/53 to the OS resolvers in the real 162.0 browser
    # whenever the resolver was unreachable (Stream G2a, docs/adr-pending/G2a.md).
    assert _val("network.trr.mode") == "3"
    assert _func("network.trr.mode") == "defaultPref"
    # The DoH resolver URI must be the vetted default. This is the assertion the
    # old "//"-splitting parser could not make (it truncated the URL value), so a
    # silent swap to a hostile resolver went unnoticed. Now it fails closed.
    assert _val("network.trr.uri") == '"https://dns.quad9.net/dns-query"', (
        "DoH resolver URI changed from the vetted Quad9 default"
    )
    assert _func("network.trr.uri") == "defaultPref"
    assert _val("network.trr.default_provider_uri") == '"https://dns.quad9.net/dns-query"'
    # SOCKS remote DNS must be locked true (no DNS leak around a SOCKS proxy).
    assert _val("network.proxy.socks_remote_dns") == "true"
    assert _func("network.proxy.socks_remote_dns") == "lockPref"
    assert _val("network.dns.disablePrefetch") == "true"
    # `network.predictor.enabled` was asserted here until the 156 re-pin. The
    # Necko predictor is GONE from Firefox 156 (only the unrelated
    # network.predictor.enable-hover-on-ssl survives), so the assertion tested a
    # pref the browser never reads. Speculative connections are now covered by
    # the prefetch/speculative-limit prefs that 156 does implement.
    assert _val("network.prefetch-next") == "false"
    assert _val("browser.urlbar.speculativeConnect.enabled") == "false"


def test_pocket_prefs_not_carried_for_retired_feature() -> None:
    """Pocket was retired upstream and Firefox 156 ships NO extensions.pocket.*
    pref at all. The previous test asserted `extensions.pocket.enabled` was
    locked false, which was a no-op the browser never reads — it read as
    protection while proving nothing. The honest assertion is that the dead
    prefs are gone from the shipped config."""
    for dead in ("extensions.pocket.enabled", "extensions.pocket.api",
                 "extensions.pocket.site"):
        assert dead not in PREFS, (
            f"{dead} does not exist in Firefox 156 (Pocket is retired upstream); "
            "setting it is a silent no-op that reads as protection")


def test_sponsored_and_firstrun_off() -> None:
    assert _val("browser.newtabpage.activity-stream.showSponsored") == "false"
    assert _val("browser.newtabpage.activity-stream.showSponsoredTopSites") == "false"
    # `browser.shopping.experience2023.enabled` was asserted here; Review Checker
    # / Shopping was removed in Firefox 156 and the pref no longer exists.
    # Sponsored TOP SITES still do, and are now asserted above plus at their
    # real egress source (Contile) in test_sponsored_and_partner_endpoints_dead.
    assert _val("browser.aboutwelcome.enabled") == "false"


# Firefox's OWN built-in AI/ML features (distinct from OpenBook's opt-in
# ai-sidebar extension). Invariant #5 (AI off by default) applies to Gecko's ML
# too: each must be false AND lockPref'd, so a profile cannot re-enable it and a
# downgrade of lockPref→defaultPref (which would let a profile turn it on) is
# caught. Previously only a bare presence substring-check existed (phase1), which
# a `lockPref("browser.ml.enable", true)` would have satisfied.
# Extended for Firefox 156: the feature prefs the AIControls enterprise policy
# also drives (Policies.sys.mjs AIControls) plus Smart Window, so the cfg and the
# policy layer are asserted to the SAME off state. The string-valued
# browser.ai.control.* family is checked separately (AI_CONTROL_PREFS) because
# its off value is "blocked", not false.
AI_ML_PREFS = (
    "browser.ml.enable",
    "browser.ml.chat.enabled",
    "browser.ml.chat.menu",
    "browser.ml.chat.page",
    "browser.ml.linkPreview.enabled",
    "extensions.ml.enabled",
    "browser.tabs.groups.smart.enabled",
    "browser.tabs.groups.smart.userEnabled",
    "browser.translations.enable",
    "browser.translations.automaticallyPopup",
    "pdfjs.enableAltText",
    "pdfjs.enableAltTextModelDownload",
    "browser.smartwindow.enabled",
    "browser.smartwindow.memories.generateFromHistory",
    "browser.smartwindow.memories.generateFromConversation",
    # Firefox 162: Web Speech recognition is on-device-model backed, classified
    # by upstream as an AI feature, and its enable pref flipped to TRUE on
    # desktop; generated ("custom") widgets are a new LLM-backed surface.
    "media.webspeech.recognition.enable",
    "browser.widgets.generated.enabled",
)


def test_ai_features_off_and_locked() -> None:
    for name in AI_ML_PREFS:
        assert _val(name) == "false", f"{name} must be false (AI off by default), got {_val(name)!r}"
        assert _func(name) == "lockPref", (
            f"{name} must be lockPref (a profile must not re-enable Gecko AI), got {_func(name)!r}"
        )


def test_search_suggestions_locked_off() -> None:
    assert _val("browser.search.suggest.enabled") == "false"
    assert _func("browser.search.suggest.enabled") == "lockPref"
    assert _val("browser.urlbar.suggest.quicksuggest.sponsored") == "false"


def test_webrtc_conservative_default_only() -> None:
    # proxy-manager owns WebRTC policy (§6). The .cfg must NOT blanket-disable
    # media.peerconnection.enabled, only set the conservative address default.
    assert _val("media.peerconnection.ice.default_address_only") == "true"
    assert "media.peerconnection.enabled" not in PREFS, (
        "WebRTC must not be blanket-disabled in openbook.cfg; proxy-manager "
        "owns that policy per docs §6"
    )


def test_misc_privacy() -> None:
    assert _val("beacon.enabled") == "false"
    # Geo off by default, user-overridable.
    assert _val("geo.enabled") == "false"
    assert _func("geo.enabled") == "defaultPref"
    # HTTPS-only locked on.
    assert _val("dom.security.https_only_mode") == "true"
    assert _func("dom.security.https_only_mode") == "lockPref"


def test_in_app_updater_disabled() -> None:
    # ADR-0018: OpenBook runs no update server; the compiled-in endpoint is
    # Mozilla's. The in-app updater must therefore be OFF (unsolicited egress +
    # would offer stock Firefox MARs). Security updates flow via the package
    # channels (ADR-0013) on the MFSA-tracked 1–2 day SLA.
    assert _val("app.update.auto") == "false"
    assert _func("app.update.auto") == "lockPref"
    assert _val("app.update.background.scheduling.enabled") == "false"
    assert _func("app.update.background.scheduling.enabled") == "lockPref"
    # And the cfg must keep saying WHY + where updates come from instead.
    text = CFG.read_text(encoding="utf-8")
    assert "ADR-0018" in text and "package" in text.lower(), (
        "openbook.cfg must document the package-channel update path"
    )


def test_remaining_background_egress_controlled() -> None:
    # Invariant 1: every fresh-profile endpoint is disabled or documented.
    # System add-on pipeline (silent privileged code swaps) must be hard-off.
    assert _val("extensions.systemAddon.update.enabled") == "false"
    assert _func("extensions.systemAddon.update.enabled") == "lockPref"
    assert _val("extensions.systemAddon.update.url") == '""'
    assert _func("extensions.systemAddon.update.url") == "lockPref"
    # The documented-exceptions block must name each deliberate exception.
    text = CFG.read_text(encoding="utf-8")
    assert "DOCUMENTED EXCEPTIONS" in text
    for exception in ("Remote Settings", "Safe Browsing", "gmp", "DoH"):
        assert exception in text, f"egress exception not documented: {exception}"


# ===========================================================================
# Firefox 156 AI control surface (finding P-a).
#
# `browser.ai.chatEnabled` — locked in openbook.cfg until the 156 re-pin — does
# not exist in Firefox 156. The real control surface is the string-valued
# `browser.ai.control.*` family (modules/libpref/init/all.js:3625-3633 in 162.0), whose
# OFF value is the literal "blocked" (browser/components/enterprisepolicies/
# schemas/policies-schema.json AIControls, and the aiwindow browser tests).
# ===========================================================================
AI_CONTROL_PREFS = (
    "browser.ai.control.default",
    "browser.ai.control.translations",
    "browser.ai.control.pdfjsAltText",
    "browser.ai.control.smartTabGroups",
    "browser.ai.control.linkPreviewKeyPoints",
    "browser.ai.control.sidebarChatbot",
    "browser.ai.control.smartWindow",
    # Added by Firefox 162 (AIControls policy keys SpeechRecognition and
    # CustomWidgets).
    "browser.ai.control.speechRecognition",
    "browser.ai.control.generatedWidgets",
)

def test_ai_control_prefs_blocked_and_locked() -> None:
    for name in AI_CONTROL_PREFS:
        assert _val(name) == '"blocked"', (
            f'{name} must be the literal "blocked" (the 156 AI-off value), '
            f"got {_val(name)!r}"
        )
        assert _func(name) == "lockPref", (
            f"{name} must be lockPref so a profile cannot re-enable Gecko AI, "
            f"got {_func(name)!r}"
        )


def test_ai_control_default_blocks_future_features() -> None:
    """`browser.ai.control.default` is the family fallback: a feature whose own
    control pref is absent inherits it. Locking it to "blocked" is what makes a
    FUTURE upstream AI feature off-by-default on the next re-pin instead of
    silently shipping enabled."""
    assert _val("browser.ai.control.default") == '"blocked"'
    assert _func("browser.ai.control.default") == "lockPref"


def test_smartwindow_endpoint_blank() -> None:
    """Smart Window is a Mozilla-cloud AI surface added in 156. Its flags are in
    AI_ML_PREFS above (note `memories.generateFrom*` default TRUE upstream — i.e.
    stock Firefox generates AI "memories" from browsing history). This asserts
    the remaining half: there is no endpoint to reach even if a code path
    ignores the flags."""
    assert _val("browser.smartwindow.endpoint") in ('""', "''"), (
        "browser.smartwindow.endpoint must be blank (stock Firefox points it at "
        "a Mozilla cloud inference URL)"
    )
    assert _func("browser.smartwindow.endpoint") == "lockPref"


def test_ml_model_downloads_blocked() -> None:
    """ML model fetches are outbound connections to Mozilla infrastructure
    (invariant #1). The hub root must be blank and the pdf.js alt-text model
    download — which defaults TRUE upstream — off."""
    assert _val("browser.ml.modelHubRootUrl") in ('""', "''")
    assert _func("browser.ml.modelHubRootUrl") == "lockPref"
    assert _val("pdfjs.enableAltTextModelDownload") == "false"
    assert _val("browser.translations.automaticallyPopup") == "false", (
        "the translations popup triggers an unsolicited model download"
    )


# ===========================================================================
# Finding P-b: no preference may be assigned twice.
# ===========================================================================
def test_no_duplicate_pref_assignments() -> None:
    seen: dict[str, str] = {}
    dupes = []
    for func, name, value in CALLS:
        # ONE exception (ADR-0058): `clearPref(name)` following that pref's own
        # `defaultPref(name, v)` is not a second assignment - it drops the user
        # value so the default just set is the effective one. Anything after
        # that, or a clearPref after any other kind of call, is still a duplicate.
        if func == "clearPref" and seen.get(name, "").startswith("defaultPref("):
            seen[name] = f"cleared-after-{seen[name]}"
            continue
        if name in seen:
            dupes.append(f"{name} (first {seen[name]}, again {func}({value}))")
        seen[name] = f"{func}({value})"
    assert not dupes, (
        "preference assigned more than once in openbook.cfg — the last call "
        "silently wins, so reviewing the first is meaningless: " + "; ".join(dupes)
    )


# ===========================================================================
# ADR-0058: "block until chosen". The browser starts every launch with all
# traffic pointed at a dead loopback SOCKS endpoint; only proxy-manager lifts
# it, and only when its routing decision authorizes direct browsing.
# ===========================================================================
_BLOCK_DEFAULTS = {
    "network.proxy.type": "1",                  # manual
    "network.proxy.socks": '"127.0.0.1"',       # loopback
    "network.proxy.socks_port": "9",            # discard: nothing listens
    "network.proxy.socks_version": "5",
    "network.proxy.socks5_remote_dns": "true",  # names "resolved" at the dead proxy: no DNS query
    "network.proxy.no_proxies_on": '""',        # no host may go around it
}
# Every pref a proxy configuration is made of (ext-proxy.js proxy.settings).
_BLOCK_CLEARED = set(_BLOCK_DEFAULTS) | {
    "network.proxy.http", "network.proxy.http_port", "network.proxy.ssl", "network.proxy.ssl_port",
    "network.proxy.share_proxy_settings", "network.proxy.autoconfig_url",
}


def _calls_for(name: str) -> list[tuple[str, str]]:
    return [(f, v) for f, n, v in CALLS if n == name]


def test_startup_block_is_the_default_route() -> None:
    for name, want in _BLOCK_DEFAULTS.items():
        calls = _calls_for(name)
        assert calls and calls[0] == ("defaultPref", want), (
            f"{name} must be defaultPref({want}) - the start-up block (ADR-0058) - got {calls!r}"
        )


def test_startup_block_is_reapplied_on_every_start() -> None:
    """Firefox persists the extension's "no proxy" (and anything typed into
    Settings) as user values in prefs.js. Without the clearPref, the NEXT launch
    would start direct - the leak window this block exists to close."""
    for name in sorted(_BLOCK_CLEARED):
        calls = _calls_for(name)
        assert calls and calls[-1][0] == "clearPref", (
            f"{name} must end with clearPref() so a stored user value cannot open "
            f"the route before the extension has verified its state; got {calls!r}"
        )


def test_startup_block_is_not_locked() -> None:
    """A locked proxy pref cannot be changed by browser.proxy.settings, and
    proxy.onRequest cannot turn a pref-level proxy into "direct": locking would
    make the user's explicit normal-browsing choice impossible."""
    for name in sorted(_BLOCK_CLEARED):
        assert all(f != "lockPref" for f, _ in _calls_for(name)), (
            f"{name} must not be lockPref: normal browsing could never be chosen"
        )
    # The fail-closed proxy locks stay locked.
    assert _func("network.proxy.failover_direct") == "lockPref"
    assert _val("network.proxy.failover_direct") == "false"
    assert _func("network.proxy.allow_bypass") == "lockPref"
    assert _val("network.proxy.allow_bypass") == "false"


def test_startup_block_leaves_loopback_reachable() -> None:
    """Loopback is deliberately not sent to the dead proxy (local AI provider,
    automation). Setting allow_hijacking_localhost would change that silently."""
    assert not _calls_for("network.proxy.allow_hijacking_localhost"), (
        "network.proxy.allow_hijacking_localhost must stay at Firefox's default"
    )


def test_duplicate_rule_still_rejects_real_duplicates() -> None:
    """The defaultPref+clearPref exception must not hide a second assignment."""
    for name in sorted(_BLOCK_CLEARED):
        assert len(_calls_for(name)) <= 2, f"{name} is set more than default+clear"
    twice = [n for n in {n for _, n, _ in CALLS}
             if sum(1 for f, m, _ in CALLS if m == n and f != "clearPref") > 1]
    assert not twice, f"assigned a value more than once: {twice}"


def test_generated_widgets_endpoint_blank() -> None:
    """Generated widgets (new in 162) read their LLM endpoint from a pref that
    ships empty. Locked blank so it cannot be pointed anywhere."""
    assert _val("browser.widgets.generated.endpoint") in ('""', "''")
    assert _func("browser.widgets.generated.endpoint") == "lockPref"


# ===========================================================================
# Finding P-d: every pref name must exist in the pinned Firefox (162.0.1).
#
# A lockPref() on a pref upstream does not implement is a SILENT NO-OP that
# reads as protection. known_prefs_162.txt is the committed result of the
# source-tree sweep; see its header for the re-pin procedure.
# ===========================================================================
ALLOWLIST = ROOT / "tests" / "privacy-regression" / "known_prefs_162.txt"


def _allowlist() -> set[str]:
    return {
        ln.strip()
        for ln in ALLOWLIST.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }


# Names proven DEAD in Firefox 156 by the 2026-09-18 sweep: zero references in
# the pinned source tree outside test fixtures. Listed explicitly (not just
# "absent from the allowlist") so a future re-add is rejected with the reason.
DEAD_IN_156 = (
    "browser.ai.chatEnabled",
    "browser.messaging-system.whatsNewPanel.enabled",
    "browser.newtabpage.activity-stream.feeds.snippets",
    "browser.newtabpage.activity-stream.section.highlights.includePocket",
    "browser.newtabpage.activity-stream.telemetry.ut.events",
    "browser.ping-centre.telemetry",
    "browser.safebrowsing.reportMalwareMistakeURL",
    "browser.safebrowsing.reportPhishMistakeURL",
    "browser.shopping.experience2023.enabled",
    "browser.urlbar.quicksuggest.remoteSettings.enabled",
    "dom.private-attribution.submission.enabled",
    "extensions.pocket.api",
    "extensions.pocket.enabled",
    "extensions.pocket.site",
    "geo.provider.ml.enabled",
    "identity.fxa.enabled",
    "media.gmp-gmpopenh264.autoupdate",
    "media.gmp-widevinecdm.autoupdate",
    "network.predictor.enabled",
    "services.sync.enabled",
    "toolkit.telemetry.coverage.opt-out",
    "toolkit.telemetry.dap_enabled",
    "trailhead.firstrun.branches",
)

# Names that were live in Firefox 156 and are DEAD in Firefox 162 (source sweep
# of 2026-12-10 against the signature-verified 162.0 tarball). Each was locked
# in openbook.cfg until the 162 re-pin.
DEAD_IN_162 = (
    # PartnerLinkAttribution.sys.mjs and both browser.partnerlink.* prefs removed.
    "browser.partnerlink.attributionURL",
    # Legacy webcompat-reporter system add-on prefs removed; the built-in
    # reporter is gated by ui.new-webcompat-reporter.enabled.
    "extensions.webcompat-reporter.enabled",
    "extensions.webcompat-reporter.newIssueEndpoint",
    # CoveragePing.sys.mjs and every toolkit.coverage.* pref removed.
    "toolkit.coverage.endpoint.base",
    "toolkit.coverage.opt-out",
    # Declaration and UpdatePing.sys.mjs removed; only an unread constant in
    # TelemetryUtils.sys.mjs still spells the name.
    "toolkit.telemetry.updatePing.enabled",
)
DEAD_PREFS = DEAD_IN_156 + DEAD_IN_162


def test_every_pref_name_is_implemented_by_pinned_firefox() -> None:
    unknown = sorted(set(PREFS) - _allowlist())
    assert not unknown, (
        "openbook.cfg sets preference names that are NOT in the Firefox 162 "
        "allowlist (tests/privacy-regression/known_prefs_162.txt). A pref "
        "upstream does not implement is a silent no-op. Re-run the sweep in "
        "that file's header, then add the name with its provenance: "
        + ", ".join(unknown)
    )


def test_allowlist_has_no_stale_entries() -> None:
    """The allowlist must not outlive the cfg either: a name left behind after a
    pref is dropped would silently re-authorise it later."""
    stale = sorted(_allowlist() - set(PREFS))
    assert not stale, (
        "known_prefs_162.txt lists prefs openbook.cfg no longer sets; remove "
        "them in the same commit: " + ", ".join(stale)
    )


def test_no_dead_firefox_prefs() -> None:
    present = sorted(n for n in DEAD_PREFS if n in PREFS)
    assert not present, (
        "openbook.cfg sets preferences the pinned Firefox does not implement (silent "
        "no-ops that read as protection): " + ", ".join(present)
    )


def test_dead_prefs_are_not_on_the_allowlist() -> None:
    leaked = sorted(set(DEAD_PREFS) & _allowlist())
    assert not leaked, (
        "known_prefs_162.txt allowlists prefs proven dead upstream: " + ", ".join(leaked)
    )


# ===========================================================================
# Finding P-d follow-up: the Firefox Accounts / Sync kill switch.
#
# openbook.cfg locked `identity.fxa.enabled` — a name Firefox has never used.
# The real pref is `identity.fxaccounts.enabled` (browser/app/profile/
# firefox.js:2464, default TRUE). The lock was a no-op, so FxA was live.
# ===========================================================================
def test_firefox_accounts_kill_switch_uses_the_real_pref() -> None:
    assert "identity.fxa.enabled" not in PREFS, (
        "identity.fxa.enabled is not a Firefox pref and never was; the lock was "
        "a no-op that left Firefox Accounts enabled"
    )
    assert _val("identity.fxaccounts.enabled") == "false", (
        "identity.fxaccounts.enabled (the real 156 FxA gate) must be false"
    )
    assert _func("identity.fxaccounts.enabled") == "lockPref"
    # The FxA toolbar button is a separate pref and defaults true upstream.
    assert _val("identity.fxaccounts.toolbar.enabled") == "false"
    assert _func("identity.fxaccounts.toolbar.enabled") == "lockPref"


# ===========================================================================
# Finding P-e: remote-configuration and sponsored/partner surfaces.
# ===========================================================================
def test_nimbus_remote_experiments_disabled() -> None:
    """Nimbus is what lets Mozilla flip prefs in a shipped browser remotely, and
    it is ALSO the only gate left on DAP telemetry in 156 (toolkit/components/
    dap/* is Nimbus-gated, which is why the old `toolkit.telemetry.dap_enabled`
    lock is both dead and unnecessary).

    ExperimentAPI.enabled == labsEnabled || rolloutsEnabled || studiesEnabled
    (toolkit/components/nimbus/ExperimentAPI.sys.mjs:511 in 162.0). Disabling studies —
    all openbook.cfg did — leaves ROLLOUTS on, because `nimbus.rollouts.enabled`
    defaults TRUE. So experiment recipes were still being fetched and applied.
    """
    assert _val("nimbus.rollouts.enabled") == "false", (
        "nimbus.rollouts.enabled defaults TRUE upstream; with studies off it is "
        "what keeps ExperimentAPI.enabled true and remote recipes flowing"
    )
    assert _func("nimbus.rollouts.enabled") == "lockPref"
    assert _val("app.normandy.enabled") == "false"
    assert _val("app.shield.optoutstudies.enabled") == "false"


def test_asrouter_remote_message_providers_disabled() -> None:
    """The cfr / message-groups / messaging-experiments providers are
    `"type":"remote-settings"` (or remote-experiments) JSON configs that poll
    Mozilla hourly for messages to show. Blanked so ASRouter has no remote
    provider to poll. `onboarding` is `"type":"local"` and is left alone."""
    for name in (
        "browser.newtabpage.activity-stream.asrouter.providers.cfr",
        "browser.newtabpage.activity-stream.asrouter.providers.message-groups",
        "browser.newtabpage.activity-stream.asrouter.providers.messaging-experiments",
    ):
        assert _val(name) in ('""', "''"), (
            f"{name} must be blank; upstream ships a remote-settings provider "
            f"config that polls Mozilla hourly, got {_val(name)!r}"
        )
        assert _func(name) == "lockPref"
    assert _val("browser.newtabpage.activity-stream.asrouter.useRemoteL10n") == "false"


def test_sponsored_and_partner_endpoints_dead() -> None:
    """Sponsored top sites are fetched from Contile; urlbar suggestions are
    fetched from Merino. Each flag is off AND each endpoint is blank, so there
    is no host to reach. (The partnerlink attribution endpoint asserted here
    until the 162 re-pin was removed upstream — see DEAD_IN_162.)"""
    for name in ("browser.topsites.contile.enabled",
                 "browser.urlbar.quicksuggest.online.enabled",
                 "browser.urlbar.suggest.quicksuggest.all",
                 "browser.vpn_promo.enabled",
                 "browser.preferences.moreFromMozilla"):
        assert _val(name) == "false", f"{name} must be false, got {_val(name)!r}"
        assert _func(name) == "lockPref", f"{name} must be lockPref"
    for name in ("browser.topsites.contile.endpoint",
                 "browser.urlbar.merino.endpointURL",
                 "browser.urlbar.merino.weather.hourlyEndpointURL",
                 "browser.urlbar.merino.weather.reportEndpointURL"):
        assert _val(name) in ('""', "''"), (
            f"{name} must be blank (it is a live Mozilla/partner endpoint "
            f"upstream), got {_val(name)!r}"
        )
        assert _func(name) == "lockPref", f"{name} must be lockPref"


def test_weather_widget_off() -> None:
    """The new-tab weather widget calls the Merino weather endpoints, which
    implies a coarse location. Off by default."""
    assert _val("browser.newtabpage.activity-stream.showWeather") == "false"


def test_report_broken_site_off() -> None:
    """Report Broken Site uploads the URL plus browser/graphics details to
    webcompat.com. The live pref is `ui.new-webcompat-reporter.enabled`
    (default TRUE). The legacy system add-on's `extensions.webcompat-reporter.*`
    prefs were removed in Firefox 162 (DEAD_IN_162)."""
    assert _val("ui.new-webcompat-reporter.enabled") == "false"
    assert _func("ui.new-webcompat-reporter.enabled") == "lockPref"


def test_relay_integration_disabled() -> None:
    """Firefox Relay is a Mozilla account service offered in the password
    manager. "disabled" is the pref's own off value (browser/components/
    preferences/config/privacy.mjs)."""
    assert _val("signon.firefoxRelay.feature") == '"disabled"', (
        f'signon.firefoxRelay.feature must be "disabled", got {_val("signon.firefoxRelay.feature")!r}'
    )
    assert _func("signon.firefoxRelay.feature") == "lockPref"


def main() -> None:
    assert CFG.is_file(), f"missing {CFG}"
    fns = [v for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    for fn in fns:
        fn()
    print(f"OK: openbook.cfg hardening verified ({len(PREFS)} prefs parsed, "
          f"{len(fns)} checks).")


if __name__ == "__main__":
    main()
