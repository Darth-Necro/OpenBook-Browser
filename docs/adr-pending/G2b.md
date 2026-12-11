## ADR-G2b: Real-browser proxy defects - stale compiled output shipped (F7) and WebRTC enforcement livelock (F9) (Stream G2b)

Status: proposed (lead renumbers into docs/DECISIONS.md). Evidence is from the real Firefox 162.0 build
(candidate extracted to a private copy, uid nobody, loopback-only netns, throwaway profiles).

### F7: kill switch lost after restart under "normal" - root cause is the build, not the loader

Observed (candidate XPI): `chooseNormal` then `setKillSwitch(true)` returned `ok:true, mode:"config-error"`;
storage held `{connectionChoice:"normal", killSwitch:true}`; after restart `getState` reported `killSwitch:false`.
The stored bytes were exactly as intended; the loader of the shipped XPI discarded them.

Cause: the shipped `dist/statestore.js` contains `killSwitch = false` under "normal" and no `unloadableReason`
anywhere in `dist/*.js`, while `src/statestore.ts` at the same commit (704446c) has the fix. `dist/` is gitignored and
`build/scripts/package-components.sh` packages whatever `dist/` exists (it only checks that one exists), so an old
compiled `dist/` was shipped. The unit regressions ran against `src/`, never against the shipped bytes, which is why
they could not see it. (The `ok:true, mode:"config-error"` reply is the old rawMode for normal+killSwitch.)

Proof in the real browser, same driver (`obdrive.py proxy1` then `proxy2`, fresh profile each):
- candidate XPI (sha256 87c05b9e...): after restart `killSwitch:false`, `mode:"normal"`; reply to setKillSwitch
  `mode:"config-error"`, no `status` field (old code).
- XPI rebuilt from lead-base2 sources (sha256 15e7c86e...): setKillSwitch reply `ok:true, mode:"blocked",
  status:"blocked"`; after restart `connectionChoice:"normal", killSwitch:true, mode:"blocked"`, stored record unchanged.

Decision: the extension build removes `dist/` before compiling and offers `npm run verify-dist`
(`scripts/verify-dist.mjs`), which recompiles `src/` into a temp dir and fails if `dist/*.js` differs, is missing or
has extra files (exit 77 when tsc is not installed). Verified to fail on the 14 files of the stale candidate dist and to
pass on a fresh build. NOT done (outside this stream): `package-components.sh` / `build.sh` must run
`npm ci && npm run build && npm run verify-dist` per extension and refuse to package otherwise (the same hole applies to
every extension with a gitignored `dist/`, including ai-sidebar).

### F9: webRtcControlFailed stuck true in proxy mode - a real livelock, not an artifact

Instrumentation added (extension-side only, no secrets): `getState` now returns `debug` with the required/verified
policy keys, safety reason, counters, and the last apply (set outcome, readback value and levelOfControl, error
names). With it the real browser showed, 25 s after `setProxy`: `applyCount 19033, verifiedCount 0`, every readback
correct (`peerRead {false, controlled_by_this_extension}`, `ok:true`).

Cause: Firefox dispatches `privacy.network.peerConnectionEnabled.onChange` after our own `set()` (also when the value is
unchanged). `WebRtcEnforcement.onDrift()` answered every event, matching or not, with `request()`; each request
supersedes the in-flight one, whose result is discarded as stale; the next apply fires another event. The loop never
terminates, `setControlFailed(false)` is never written, `webRtcControlFailed` stays true and `decideRequest` blocks all
proxied traffic with `block-webrtc-uncontrolled`. Normal mode hid it because its first apply happened to settle. The
mock-based tests never fired `onChange` from `set()`.

Decision: a matching `onChange` needs no new apply when a verified result already holds or a request is already
pending; an idle UNVERIFIED controller still re-verifies. A drift to an unsafe value is unchanged: unverified at once
(synchronous latch), then re-assert, whose own matching echo is now quiescent. No rate limiter or timer was added.

Proof in the real browser (`diag-proxy`, same driver as Stream F): before `webRtcControlFailed` true for all 14 polls;
after (XPI with the fix) `false` from poll 0, `applyCount 2, verifiedCount 2`.

### Healthy-proxy observations (real browser; loopback SOCKS5 + TLS canary, same netns)

With the fix, kill switch on, `setProxy socks 127.0.0.1:18080 proxyDNS` with an https `checkUrl`: health healthy,
`mode proxy-active`, `status protected`, route proxy. Page loads of `https://canary.test:18099/...` (name resolvable only
by the proxy) reached the canary through the proxy (canary peer port equals the proxy's upstream local port) in a normal
window and in a private window (`privateBrowsingAllowed` true). After a restart with the same profile the proxy, kill
switch and choice persisted and the state was healthy again in under 3 s. With the proxy killed, a restart gave
`health failing`, `route blocked`, and a direct-reachable loopback IP request got 0 canary hits (also with kill switch
set false, also in a private window); restarting the proxy and `probeNow` restored `proxy-active` and traffic flowed
through the proxy again.

Known property (not a defect of this extension): Firefox does not route loopback destinations through a proxy
(`network.proxy.allow_hijacking_localhost=false`), so a healthy-proxy request to `127.0.0.1` goes direct. Browser DoH
(TRR) traffic did go through the proxy handler (SOCKS saw `dns.quad9.net:443`), i.e. not direct.

### Consequences / limits

- Test doubles: `nodetests/faithful.ts` is the reference for privacy-API fakes (value changes only on a successful
  set, levelOfControl transitions, async onChange after every set, competing-controller pin, JSON-roundtrip storage).
- Session restore: restored tab URLs were present after restart, but the restored tabs were not loaded by the browser
  in this headless setup (no canary/SOCKS traffic in either the proxy-up or proxy-dead restart, also with
  `browser.sessionstore.restore_on_demand=false`), so the restore-vs-gate startup race was NOT exercised by restore.
