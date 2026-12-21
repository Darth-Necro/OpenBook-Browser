// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — popup controller. Browser glue; pure logic is imported.

import { t, applyI18n } from "./i18n.js";
import { type ProxyManagerState, type ProxyConfig, type ProxyType, type DisplayStatus } from "./types.js";
import { displayStatus, isValidCheckUrl, isValidEndpoint } from "./failclosed.js";
import { webrtcPolicyFor, ipv6WarningFor } from "./leakcontrols.js";

function byId<T extends HTMLElement = HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}
function setText(id: string, text: string): void {
  const el = byId(id);
  if (el) el.textContent = text;
}

async function send<T = unknown>(msg: Record<string, unknown>): Promise<T> {
  return browser.runtime.sendMessage(msg) as Promise<T>;
}

/** What the background answers: the state rides along on refusals too. */
interface StateResponse {
  ok: boolean;
  state?: ProxyManagerState;
  /** The status derived by the background from the real routing decision. */
  status?: DisplayStatus;
  /** True while a change awaits its durable write (the acknowledged route stays in force). */
  pending?: boolean;
  /** True only when the EFFECTIVE WebRTC value was read back as the required policy. */
  webRtcVerified?: boolean;
  /** The browser-level route (ADR-0058). While `inPlace` is false the start-up
   * block is not confirmed or not lifted, and everything is blocked. */
  baseRoute?: { wanted?: string; verified?: string | null; inPlace?: boolean };
  error?: string;
}

/**
 * Reply ordering: replies to overlapping commands can arrive out of order. Each
 * command takes a number when it is SENT; a reply may paint the view only if no
 * reply to a command sent LATER has already painted it, so an older reply can
 * never overwrite a newer state.
 */
let sentSeq = 0;
let renderedSeq = 0;

/**
 * Send a command and SAY what happened. A refusal ({ok:false}) or a failed
 * message is written to #form-error — a role="alert" region, so it is both
 * visible and announced — instead of being dropped; a success clears it.
 *
 * On a refusal the state the background reports is rendered too, so a control
 * (the kill-switch checkbox in particular) never keeps showing a value that
 * was not applied. `keepForm` opts out of that for the proxy form itself: what
 * the user typed must survive a refusal so they can correct it and retry.
 */
async function command(
  msg: Record<string, unknown>,
  failure: string,
  keepForm = false
): Promise<void> {
  let res: StateResponse;
  const seq = ++sentSeq;
  try {
    res = await send<StateResponse>(msg);
  } catch (e) {
    setText("form-error", `${failure}: ${e instanceof Error && e.message ? e.message : "no response"}.`);
    return;
  }
  const fresh = seq > renderedSeq;
  if (res && res.ok) {
    if (fresh) {
      renderedSeq = seq;
      if (res.state) render(res.state, res.status, res.pending, res.webRtcVerified, res.baseRoute?.inPlace);
      setText("form-error", "");
    }
  } else {
    if (fresh && res && res.state && !keepForm) {
      renderedSeq = seq;
      render(res.state, res.status, res.pending, res.webRtcVerified, res.baseRoute?.inPlace);
    }
    // A refusal is always reported (the user's change was NOT applied), even
    // when a newer reply already painted the state.
    setText("form-error", `${failure}: ${res && res.error ? String(res.error) : "no response"}.`);
  }
}

function render(
  state: ProxyManagerState,
  reported?: DisplayStatus,
  pending?: boolean,
  webRtcVerified?: boolean,
  routeInPlace?: boolean
): void {
  // Status pill. The background derives the status from the SAME routing
  // decision the request callbacks use; the local fallback only exists for a
  // reply that predates that field.
  const status = reported ?? displayStatus(state);
  const paused = state.connectionChoice === "proxy" && !state.proxyEnabled && state.proxy !== null;
  const statusEl = byId("status");
  if (statusEl) statusEl.className = `status status-${status}`;
  const statusText: Record<typeof status, string> = {
    protected: t("status_protected"),
    "proxied-dns-local": t("status_partial"),
    // The reason shown is the one that is true (ADR-0058): the browser-level
    // route is not the one this state needs; or no mode was ever chosen and the
    // browser is offline by design until one is.
    blocked: routeInPlace === false
      ? t("status_blocked_route")
      : paused
      ? t("status_blocked_paused")
      : state.connectionChoice === "unset" && !state.proxyEnabled
      ? t("status_blocked_unchosen")
      : state.webRtcControlFailed
      ? t("status_blocked_webrtc")
      : state.proxyEnabled && state.proxy !== null && !state.proxy.checkUrl
        ? t("status_blocked_nocheck")
        : t("status_blocked"),
    leaky: t("status_leaky"),
    direct: t("status_direct"),
    pending: t("status_pending"),
    unavailable: t("status_unavailable"),
    corrupt: t("status_corrupt"),
    paused: t("status_blocked_paused"),
    unverified: t("status_unverified")
  };
  setText("status-text", statusText[status]);
  // A change that is being saved while the acknowledged route stays in force.
  setText("status-note", pending && status !== "pending" ? t("status_pending_note") : "");

  // Form fields.
  if (state.proxy) {
    const typeSel = byId<HTMLSelectElement>("type");
    if (typeSel) typeSel.value = state.proxy.type;
    const host = byId<HTMLInputElement>("host");
    if (host) host.value = state.proxy.host;
    const port = byId<HTMLInputElement>("port");
    if (port) port.value = String(state.proxy.port);
    const checkUrl = byId<HTMLInputElement>("checkurl");
    if (checkUrl) checkUrl.value = state.proxy.checkUrl ?? "";
  }
  // The explicit way out of a blocked/proxy profile: hidden only when already
  // browsing normally.
  const normalBtn = byId<HTMLButtonElement>("normal");
  if (normalBtn) {
    const hide = state.connectionChoice === "normal" && !state.killSwitch;
    // Hiding the focused control drops keyboard focus onto <body>: the user who
    // just pressed it would be sent back to the top of the page with nothing
    // focused. Hand focus to the neighbouring control first.
    if (hide && !normalBtn.hidden && document.activeElement === normalBtn) byId("probe")?.focus();
    normalBtn.hidden = hide;
  }
  const enabled = byId<HTMLInputElement>("enabled");
  if (enabled) enabled.checked = state.proxyEnabled;
  const ks = byId<HTMLInputElement>("killswitch");
  if (ks) ks.checked = state.killSwitch;

  // Leak controls summary (derived from pure helpers).
  const webrtc = webrtcPolicyFor(state);
  // The line describes the EFFECTIVE, verified state, not the configuration: a
  // policy that wants peer connections off is only "disabled" when the
  // background read the effective value back as applied.
  const rtcVerified = webRtcVerified ?? !state.webRtcControlFailed;
  setText(
    "ctl-webrtc",
    t(
      webrtc.peerConnectionEnabled
        ? "ctl_webrtc_default"
        : rtcVerified && !state.webRtcControlFailed
        ? "ctl_webrtc_off"
        : "ctl_webrtc_unverified"
    )
  );
  // What is known: this extension REQUESTS proxy-side resolution (proxyDNS) for
  // a SOCKS endpoint. It cannot read the resolver preference or observe where
  // lookups go, so nothing here claims more than the request.
  const isSocks = state.proxy?.type === "socks" || state.proxy?.type === "socks4";
  setText("ctl-dns", t(isSocks && state.proxy?.proxyDNS ? "ctl_dns_proxy" : "ctl_dns_local"));
  // We do not know the tunnel's v6 coverage from the browser; assume v4-only
  // for a SOCKS endpoint unless told otherwise -> warn conservatively.
  const v6 = ipv6WarningFor(state, false);
  setText("ctl-ipv6", t(v6.warn ? "ctl_ipv6_warn" : "ctl_ipv6_ok"));
  const ipv6Banner = byId("ipv6-warning");
  if (ipv6Banner) {
    ipv6Banner.hidden = !v6.warn;
    ipv6Banner.textContent = v6.warn ? t("ctl_ipv6_banner") : "";
  }
  setText(
    "ctl-failclosed",
    t("ctl_failclosed", [t(state.killSwitch ? "state_on" : "state_off"), t(`health_${state.health}`)])
  );
}

async function refresh(): Promise<void> {
  await command({ cmd: "getState" }, "Could not read the proxy state");
}

async function onSave(ev: Event): Promise<void> {
  ev.preventDefault();
  const type = (byId<HTMLSelectElement>("type")?.value ?? "socks") as ProxyType;
  const host = byId<HTMLInputElement>("host")?.value.trim() ?? "";
  const port = Number(byId<HTMLInputElement>("port")?.value ?? "0");
  const checkUrlRaw = byId<HTMLInputElement>("checkurl")?.value.trim() ?? "";
  const proxyEnabled = byId<HTMLInputElement>("enabled")?.checked ?? false;

  if (proxyEnabled && !isValidEndpoint(host, port)) {
    setText("form-error", t("popup_err_endpoint"));
    return;
  }
  if (checkUrlRaw.length > 0 && !isValidCheckUrl(checkUrlRaw)) {
    setText("form-error", t("popup_err_checkurl"));
    return;
  }
  setText("form-error", "");

  const proxy: ProxyConfig | null =
    host.length > 0 && port > 0
      ? {
          type,
          host,
          port,
          proxyDNS: type === "socks" || type === "socks4",
          ...(checkUrlRaw.length > 0 ? { checkUrl: checkUrlRaw } : {})
        }
      : null;

  await command(
    { cmd: "setProxy", proxy, proxyEnabled },
    "Proxy settings were not applied",
    true
  );
}

async function onKillSwitch(): Promise<void> {
  const killSwitch = byId<HTMLInputElement>("killswitch")?.checked ?? true;
  await command(
    { cmd: "setKillSwitch", killSwitch },
    "The kill-switch was not changed"
  );
}

async function onNormal(): Promise<void> {
  await command({ cmd: "chooseNormal" }, "Normal browsing was not applied");
}

async function onProbe(): Promise<void> {
  await command({ cmd: "probeNow" }, "The re-check did not run");
}

function init(): void {
  applyI18n();
  byId<HTMLFormElement>("proxy-form")?.addEventListener("submit", (e) => {
    void onSave(e);
  });
  byId<HTMLInputElement>("killswitch")?.addEventListener("change", () => {
    void onKillSwitch();
  });
  byId<HTMLButtonElement>("normal")?.addEventListener("click", () => {
    void onNormal();
  });
  byId<HTMLButtonElement>("probe")?.addEventListener("click", () => {
    void onProbe();
  });
  void refresh();
}

document.addEventListener("DOMContentLoaded", init);
