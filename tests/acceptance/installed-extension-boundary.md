<!-- SPDX-License-Identifier: MPL-2.0 -->
# Acceptance: the first-party extension boundary in an INSTALLED browser (OB6-14)

**Status: PLAN — not yet executed. Nothing here has been run.** Every command
below is written to be pasted as-is; each step states the exact pass condition
and what a failure means. Until a maintainer runs this against a built
candidate and attaches the output, OB6-14 is *implemented*, not *accepted*.

## Why this file exists

`extensions/proxy-manager` is unit-tested against a mocked `browser.*`. Those
tests prove the *logic* of the fail-closed gate. They prove nothing about
whether the XPI actually loads in the shipped browser, whether its listeners are
registered before the first request of a session, or what the user sees when it
is missing. Those are runtime-acceptance questions and they need a real build.

The model for "is it really enforced?" is `tests/acceptance/marionette_probe.py`:
it asks the RUNNING browser over Marionette, with chrome privileges. **Do not
conclude anything about extension state from files on disk** — in particular,
`<profile>/extensions.json` is a cache the add-on manager rewrites on its own
schedule, and a profile's `prefs.js` says nothing about whether a pref is
locked. Ask the running browser.

## Preconditions

```bash
# A packaged candidate. The layout below is the one the 2026-09-16 build
# actually produced (verified by inspection of dist/openbook/).
INSTALL=/path/to/dist/openbook          # install root: contains ./openbook and ./application.ini
test -x "$INSTALL/openbook"             # the real ELF launcher
test -f "$INSTALL/application.ini"      # application.ini is at the root; XRE_ADDON_APP_DIR is <root>/browser

# The add-on directory is defined in ONE place:
#   release/scope-manifest.json -> preview.install_root.extension_dir
EXTDIR=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["preview"]["install_root"].get("extension_dir","browser/extensions"))' \
         release/scope-manifest.json)
# Fallback literal is "browser/extensions" — the value of that same manifest key.
ls -l "$INSTALL/$EXTDIR/proxy-manager@openbook.browser.xpi"
ls -l "$INSTALL/$EXTDIR/ai-sidebar@openbook.browser.xpi"

PROBE=tests/acceptance/marionette_probe.py
```

> **Observed on the 162.0 packaged candidate (Stream F, 2026-12-11, extracted
> archive run as uid nobody):** the XPIs are at
> `<root>/browser/extensions/<id>.xpi`, which is where
> `browser/installer/package-manifest.in` lists them (`@RESPATH@/browser/extensions/`)
> and where the add-on manager scans: `Services.dirsvc.get("XREAddonAppDir")` is
> `<root>/browser`, and the probe's `dirs.scanDir` reported
> `<root>/browser/extensions`; both add-ons were active with scope 4
> (application). An earlier version of this note said the XPIs were at
> `<root>/extensions/`; that was wrong (it described the previous pin and was not
> repeated). **Step 1 is what settles this**; if it fails, reconcile the manifest
> line with `extension_dir` before anything else in this file is meaningful.

Every step writes a JSON transcript. Keep them: they are the evidence.

```bash
mkdir -p release/evidence/acceptance/ob6-14
OUT=release/evidence/acceptance/ob6-14
```

---

## Step 1 — Fresh profile: does the XPI activate at all, in the application scope?

```bash
PROF=$(mktemp -d)
python3 "$PROBE" --binary "$INSTALL/openbook" --profile "$PROF" \
        --expect tests/acceptance/expect-preview.json \
        --json "$OUT/01-fresh-profile.json" --timeout 180
echo "exit=$?"
python3 - "$OUT/01-fresh-profile.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
for a in d.get("addons",[]):
    if a["id"].endswith("@openbook.browser"):
        print(a["id"], "isActive=",a["isActive"], "appDisabled=",a["appDisabled"],
              "userDisabled=",a["userDisabled"], "signedState=",a["signedState"],
              "scope=",a["scope"], "locationName=",a["locationName"])
PY
```

**PASS requires all of:**

| field | required value | meaning |
|---|---|---|
| `isActive` | `true` | the extension is running, not merely present |
| `appDisabled` | `false` | the app did not refuse it (signing/scope) |
| `locationName` | `app-global` | it loaded from the APPLICATION scope, not the profile |

`signedState`: **record the observed value on the first green run and pin it in
`expect-preview.json` in the same commit.** It is deliberately not asserted
blind here — an unsigned XPI in a scope exempted by
`--with-unsigned-addon-scopes=app` can legitimately report either
`SIGNEDSTATE_MISSING (0)` or `SIGNEDSTATE_NOT_REQUIRED (-2)` and guessing would
make this gate either vacuous or falsely red.

**If `isActive` is false**, get the reason instead of guessing:

```bash
python3 "$PROBE" --binary "$INSTALL/openbook" --profile "$(mktemp -d)" \
        --try-install "$INSTALL/$EXTDIR/proxy-manager@openbook.browser.xpi" \
        --json "$OUT/01b-why-not.json" --timeout 180
python3 -c 'import json,sys;print(json.dumps(json.load(open(sys.argv[1])).get("installProbe"),indent=2))' "$OUT/01b-why-not.json"
```

Known causes, in the order worth checking: the build lacks
`--with-unsigned-addon-scopes=app`; `--allow-addon-sideload` was not passed;
`extensions.autoDisableScopes` (locked to 11) does not exempt the app scope;
`extensions.enabledScopes` (locked to 5) excludes it; MV2 disabled.

## Step 2 — Startup ordering: is the gate up before the first request?

This is the one property the unit tests *cannot* reach.
`nodetests/startupgate.nodetest.ts` proves the callbacks are registered
synchronously at module top level, before the persisted state is read — but only
against a mock.

```bash
PROF=$(mktemp -d)
# Force a request at the very first paint: a homepage the browser must fetch.
"$INSTALL/openbook" --profile "$PROF" --headless \
   --setDefaultBrowser=false "https://example.test/first-request" &
BPID=$!
sleep 20; kill $BPID 2>/dev/null
```

Run this **inside a network namespace with no route** (see
`tests/leak/README.md` and `tests/leak/netns_egress_observer.py` for the netns harness used by the leak-capture gate)
and capture on the veth with `tcpdump -n -i veth0 -w "$OUT/02-startup.pcap"`.

**PASS:** no packet leaves for `example.test` on the host's real route. A
request at t=0 must be blocked, because a fresh profile is `connectionChoice:
"unset"` and `DEFAULT_STATE.killSwitch` is `true`.
**FAIL:** any packet — that is a startup-ordering leak, and it is exactly the
window the fail-closed default exists to cover.

## Step 3 — Missing XPI

```bash
WORK=$(mktemp -d); cp -a "$INSTALL" "$WORK/openbook-missing"
rm "$WORK/openbook-missing/$EXTDIR/proxy-manager@openbook.browser.xpi"
python3 "$PROBE" --binary "$WORK/openbook-missing/openbook" --profile "$(mktemp -d)" \
        --json "$OUT/03-missing.json" --timeout 180
```

**PASS:** the browser starts, and `proxy-manager@openbook.browser` is absent
from `addons`. **This is the honest, and bad, result** — see
`docs/PROTECTED-MODE.md`: with the extension gone there is no fail-closed gate
at all. Since ADR-0058 the expected observation is a browser that is offline
(the pref-level start-up block is never lifted), not one that routes normally;
if it routes normally the start-up block is not working. Record it. Do not report it as a pass
of *protection*; it is a pass of *"the browser still launches"*.

Then confirm what the user is told:

```bash
python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
print("proxy-manager present:", any(a["id"].startswith("proxy-manager") for a in d["addons"]))' \
  "$OUT/03-missing.json"
```

**A missing first-party XPI must be a packaging gate failure**, because the
running browser cannot detect it. Assert it in packaging, not at runtime:

```bash
for id in proxy-manager ai-sidebar; do
  test -f "$INSTALL/$EXTDIR/$id@openbook.browser.xpi" || { echo "MISSING $id"; exit 1; }
done
```

## Step 4 — Corrupt XPI

```bash
WORK=$(mktemp -d); cp -a "$INSTALL" "$WORK/openbook-corrupt"
head -c 4096 /dev/urandom > "$WORK/openbook-corrupt/$EXTDIR/proxy-manager@openbook.browser.xpi"
python3 "$PROBE" --binary "$WORK/openbook-corrupt/openbook" --profile "$(mktemp -d)" \
        --json "$OUT/04-corrupt.json" --timeout 180
```

**PASS:** the browser starts and the add-on is absent or `appDisabled: true`.
**FAIL:** the browser refuses to start, or hangs — a corrupt bundled add-on must
not brick the application.

Same caveat as Step 3: an absent gate is not a protecting gate.

## Step 5 — User-disabled extension

```bash
PROF=$(mktemp -d)
python3 "$PROBE" --binary "$INSTALL/openbook" --profile "$PROF" --json "$OUT/05a-before.json"
# Disable via the add-on manager, then re-probe the SAME profile.
```

Disable through `about:addons` (or a chrome-privileged
`AddonManager.getAddonByID(...).disable()`), then:

```bash
python3 "$PROBE" --binary "$INSTALL/openbook" --profile "$PROF" --json "$OUT/05b-after.json"
```

**Record:** `userDisabled: true`, `isActive: false`, and what routing then does.
Since ADR-0058 the expected observation is: unchanged for the rest of that
session, and offline (start-up block never lifted) after a restart. Either way
the kill switch, health probe and WebRTC control are gone. **This is a user-visible failure state that OpenBook currently does
not surface** (see `docs/PROTECTED-MODE.md` §"User-visible failure states" and §"Extension-lifetime boundary"). The gate here
is honesty: the transcript must show it, and the README must not claim
protection that a single toggle removes.

## Step 6 — Private window

An omitted `incognito` key does **not** by itself prove failure, and adding
`"incognito": "spanning"` does **not** by itself prove protection. The effective
condition is whether the extension is actually allowed to run in private windows
(user or policy grant) and whether it then behaves. All three of the following are
required; any one alone is not a PASS.

```bash
PROF=$(mktemp -d)
"$INSTALL/openbook" --profile "$PROF" --private-window "https://example.test/private" &
```

1. **Access (asked of the browser, from the extension).** From the extension's own
   background context in the installed browser, evaluate
   `await browser.extension.isAllowedIncognitoAccess()` and record the result.
   `true` is required for the gate to run in private windows. Record the manifest key
   for context only:

   ```bash
   unzip -p "$INSTALL/$EXTDIR/proxy-manager@openbook.browser.xpi" manifest.json \
     | python3 -c 'import json,sys; m=json.load(sys.stdin); print("incognito:", m.get("incognito"))'
   ```

   Also record whether the `private_browsing: true` policy entry for
   `proxy-manager@openbook.browser` took effect for this application-scope add-on;
   that has not been verified in any built browser.
2. **Behavior.** In a fresh-profile private window with the proxy unconfigured/unhealthy,
   record whether the navigation is blocked exactly like a normal window.
3. **Traffic.** Capture as in Step 2 and show no private-window flow leaves directly.

**PASS:** (1) is `true`, (2) blocks, and (3) shows no direct flow.

**FAIL:** (1) is `false`, or (2) allows, or (3) shows a direct flow. A `false` here means
private windows run with NO fail-closed gate while normal windows have one, which is worse
than no extension because the UI implies protection. If this check fails, change the
product behavior (the manifest or the policy), not the wording of this file.

**Not run on any current-pin build.** Until it is, private-window protection is an open
release-blocking claim (`docs/remediation/open-claims.md`).

## Step 7 — Session restore

```bash
PROF=$(mktemp -d)
# 1. Configure a proxy and let it prove healthy, then kill -9 the browser.
kill -9 $BPID
# 2. Restart with session restore and capture from t=0.
"$INSTALL/openbook" --profile "$PROF" &
```

**PASS:** restored tabs are blocked until the extension has re-read its state
and re-proven the path. `statestore.parseStoredState` forces `health:"unknown"`
on load (it never trusts a persisted `"healthy"`), and
`nodetests/revocation.nodetest.ts` test 1 proves that in-process. **Step 7 is
what proves it in the browser**, where session restore issues requests during
extension startup.
**FAIL:** any restored tab loads before the first successful current-epoch
probe.

## Step 8 — Crash mid-session

```bash
kill -9 $BPID       # SIGKILL the parent process while traffic is in flight
```

**PASS:** while the browser is dead, nothing egresses (trivially true), and on
restart Step 7's condition holds. **The real question is the content process:**
if the parent dies, the extension dies with it. Firefox tears down content
processes with the parent, so this is expected to hold structurally — **record
the pcap rather than asserting it from reasoning.**

---

## What this plan does NOT establish

- It does not prove packet-level privacy. It proves the extension's gate is
  active and that specific requests did not egress on the observed interface.
  The live DNS/WebRTC/IPv6/direct-bypass leak capture is the separate
  `proxy-live-leak-capture` gate in `release/scope-manifest.json`.
- It does not test a browser-level boundary, because there isn't one. See
  `docs/PROTECTED-MODE.md`.
