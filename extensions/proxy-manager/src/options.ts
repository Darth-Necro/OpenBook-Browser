// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — options page (OBT4-07). A REAL, manifest-declared settings
// surface (options_ui in manifest.json -> options.html -> dist/options.js). It
// is the recoverable destination of the welcome page's "Configure Proxy"
// action: it must exist and be reachable so openOptionsPage() resolves instead
// of rejecting against an undeclared page.
//
// Scope (minimum viable settings, per OBT4-07): view + edit the proxy endpoint
// and the fail-closed kill switch, reflecting the PERSISTED background state via
// the same authoritative message protocol the popup uses (getState / setProxy /
// setKillSwitch). All mutations go through the background controller, which is
// the single place that validates + transactionally persists (OBT4-06); the
// options page never writes storage directly and never falls back to direct
// browsing on its own.
//
// The rendering + wiring logic is factored into pure-ish functions with an
// injected messaging port so it is unit-testable in node:test WITHOUT a browser
// (mirrors welcome.ts). The page self-bootstraps only inside a real document.

import { type ProxyManagerState, type ProxyConfig, type ProxyType } from "./types.js";

/** The subset of the background responses the options page relies on. */
export interface StateResponse {
  ok?: boolean;
  error?: string;
  state?: ProxyManagerState;
  mode?: string;
  corrupt?: boolean;
  /** Status derived by the background from the real routing decision. */
  status?: string;
  /** A change is awaiting its durable write. */
  pending?: boolean;
}

/**
 * The line shown for the connection. It names the REAL status the background
 * derived from routing (never "direct" while callbacks block, never "protected"
 * while enforcement is unverified). The options page is English-only today.
 */
export function describeConnection(res: StateResponse): string {
  const base = res.mode ? String(res.mode) : "unknown";
  const text: Record<string, string> = {
    pending: "pending (traffic blocked until your settings load or the change is saved)",
    unavailable: "unavailable (saved settings could not be read; traffic blocked)",
    corrupt: "corrupt (saved settings are invalid; traffic blocked)",
    paused: "paused (proxy switched off; traffic blocked)",
    unverified: "not verified (proxy path works but the WebRTC control is unconfirmed; traffic blocked)",
    blocked: "blocked (fail-closed)",
    protected: "protected",
    "proxied-dns-local": "proxied (DNS not proxied)",
    direct: "direct"
  };
  const label = res.status !== undefined && res.status in text ? text[res.status]! : base;
  return res.pending && res.status !== "pending" ? `${label}; a change is being saved` : label;
}

/** Outbound message shapes (must match background.ts PopupMessage). */
export type OptionsMessage =
  | { cmd: "getState" }
  | { cmd: "setProxy"; proxy: ProxyConfig | null; proxyEnabled: boolean }
  | { cmd: "setKillSwitch"; killSwitch: boolean }
  | { cmd: "chooseNormal" };

/** Injected messaging port (browser.runtime.sendMessage in production). */
export interface OptionsPort {
  send(msg: OptionsMessage): Promise<StateResponse>;
}

/** Minimal field accessors the renderer needs — a thin, testable DOM view. */
export interface OptionsView {
  getValue(id: string): string;
  setValue(id: string, value: string): void;
  getChecked(id: string): boolean;
  setChecked(id: string, checked: boolean): void;
  setText(id: string, text: string): void;
  /**
   * Say that the last save was applied (a polite status region next to the
   * Save button), or clear it with "". Optional so a minimal view still works.
   */
  setSaved?(message: string): void;
  /** Show/hide the error alert with a message. */
  setError(message: string): void;
  clearError(): void;
  onSubmit(cb: () => void): void;
  onKillSwitchToggle(cb: () => void): void;
  /** The explicit "use normal browsing" control (the way out of a proxy). */
  onChooseNormal?(cb: () => void): void;
}

const VALID_TYPES: ReadonlySet<string> = new Set(["socks", "socks4", "http", "https"]);

/** Read the form into a proxy config + enabled flag (pure). Returns a typed
 * validation error string, or the parsed value. Validation MIRRORS the
 * background/failclosed rules only enough to give fast local feedback; the
 * background remains the authoritative validator. */
export function readForm(view: OptionsView):
  | { ok: true; proxy: ProxyConfig | null; proxyEnabled: boolean }
  | { ok: false; error: string } {
  const typeRaw = view.getValue("type");
  const type = (VALID_TYPES.has(typeRaw) ? typeRaw : "socks") as ProxyType;
  const host = view.getValue("host").trim();
  const portRaw = view.getValue("port").trim();
  const checkUrl = view.getValue("checkurl").trim();
  const proxyEnabled = view.getChecked("enabled");

  if (!proxyEnabled && host === "" && portRaw === "") {
    // Cleared + disabled: an explicit "no proxy" edit.
    return { ok: true, proxy: null, proxyEnabled: false };
  }
  const port = Number(portRaw);
  if (host === "" || !Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, error: "Enter a valid host and a port between 1 and 65535." };
  }
  if (checkUrl !== "") {
    try {
      const u = new URL(checkUrl);
      if (u.protocol !== "https:") return { ok: false, error: "The health-check URL must be https://." };
    } catch {
      return { ok: false, error: "The health-check URL must be a valid https:// URL." };
    }
  }
  const proxy: ProxyConfig = {
    type,
    host,
    port,
    proxyDNS: type === "socks" || type === "socks4",
    ...(checkUrl !== "" ? { checkUrl } : {})
  };
  return { ok: true, proxy, proxyEnabled };
}

/** Render the persisted state into the view (pure w.r.t. the view interface). */
export function renderState(view: OptionsView, res: StateResponse): void {
  const state = res.state;
  if (!res.ok || !state) {
    view.setError(res.error ? String(res.error) : "Could not load proxy settings.");
    view.setText("mode", describeConnection(res));
    return;
  }
  view.clearError();
  view.setText("mode", describeConnection(res));
  if (res.corrupt) {
    // A corrupt saved state fails closed; make it explicit and DO NOT present it
    // as normal/direct browsing.
    view.setError(
      "Saved settings could not be read and are being treated as unsafe (fail-closed). " +
      "Re-enter your proxy or choose normal browsing from the welcome page — traffic stays blocked until then."
    );
  }
  if (state.proxy) {
    view.setValue("type", state.proxy.type);
    view.setValue("host", state.proxy.host);
    view.setValue("port", String(state.proxy.port));
    view.setValue("checkurl", state.proxy.checkUrl ?? "");
  } else {
    view.setValue("host", "");
    view.setValue("port", "");
    view.setValue("checkurl", "");
  }
  view.setChecked("enabled", state.proxyEnabled);
  view.setChecked("killswitch", state.killSwitch);
  view.setText("health", healthLine(state));
}

/** The health line (also a status region: a probe result changes it later). */
function healthLine(state: ProxyManagerState): string {
  return `Health: ${state.health} — kill-switch ${state.killSwitch ? "ON (fail-closed)" : "off"}`;
}

/**
 * Render ONLY what the background reports about the connection: the mode line
 * and the health line. Used when the state changed without the user submitting
 * anything (a health probe finished after a save). It never touches the form,
 * so it cannot overwrite what the user is typing, and it writes a line only
 * when its text really changed, so a status region is not re-announced for
 * nothing. `shown` remembers what was last written.
 */
export function renderStatus(view: OptionsView, res: StateResponse, shown: Map<string, string>): void {
  if (!res.ok || !res.state) return;
  const lines: Array<[string, string]> = [["mode", describeConnection(res)], ["health", healthLine(res.state)]];
  for (const [id, text] of lines) {
    if (shown.get(id) === text) continue;
    shown.set(id, text);
    view.setText(id, text);
  }
}

/** What the page needs in order to follow changes it did not make itself. */
export interface OptionsWatch {
  /** Call `cb` whenever the stored proxy state changes (storage.onChanged). */
  subscribe?(cb: () => void): void;
  /** Run `cb` once after `ms` (setTimeout in production). */
  schedule?(cb: () => void, ms: number): void;
}

/**
 * After a save the background probes the proxy on its own; the result arrives
 * seconds later. These are the moments at which the page asks again, so the
 * outcome is shown (and announced) without a reload. Bounded: no timer is left
 * running once the last one fired.
 */
export const FOLLOW_UP_MS: readonly number[] = [1500, 4000, 9000, 20000, 40000];

/** Wire the options page: load state, save on submit, toggle kill switch. */
export function wireOptions(
  view: OptionsView,
  port: OptionsPort,
  watch: OptionsWatch = {}
): { refresh(): Promise<void>; refreshStatus(): Promise<void> } {
  // Reply ordering: each command takes a number when SENT, and a reply paints
  // the view only if no reply to a LATER command has painted it already, so an
  // older reply can never overwrite a newer state.
  let sentSeq = 0;
  let renderedSeq = 0;
  const send = (msg: OptionsMessage): { seq: number; reply: Promise<StateResponse> } => {
    const seq = ++sentSeq;
    return { seq, reply: port.send(msg) };
  };
  /** The mode / health text last written, so a status-only refresh can tell a change from a repeat. */
  const shown = new Map<string, string>();
  const paint = (seq: number, res: StateResponse): void => {
    if (seq <= renderedSeq) return;
    renderedSeq = seq;
    renderState(view, res);
    if (res.ok && res.state) {
      shown.set("mode", describeConnection(res));
      shown.set("health", healthLine(res.state));
    }
  };
  /**
   * Ask the background for the current state and show only the connection and
   * health lines. Failures are ignored here: this is a background follow-up,
   * and an error the user did not cause must not replace the page's own.
   */
  const refreshStatus = async (): Promise<void> => {
    try {
      const { seq, reply } = send({ cmd: "getState" });
      const res = await reply;
      if (seq <= renderedSeq) return;
      if (!res.ok || !res.state) return;
      renderedSeq = seq;
      renderStatus(view, res, shown);
    } catch {
      /* see above */
    }
  };
  const followUp = (): void => {
    for (const ms of FOLLOW_UP_MS) watch.schedule?.(() => void refreshStatus(), ms);
  };
  watch.subscribe?.(() => void refreshStatus());
  const refresh = async (): Promise<void> => {
    try {
      const { seq, reply } = send({ cmd: "getState" });
      paint(seq, await reply);
    } catch (e) {
      view.setError(e instanceof Error ? e.message : "Could not load proxy settings.");
    }
  };

  view.onSubmit(() => {
    const parsed = readForm(view);
    if (!parsed.ok) {
      view.setError(parsed.error);
      return;
    }
    view.clearError();
    view.setSaved?.("");
    const sent = send({ cmd: "setProxy", proxy: parsed.proxy, proxyEnabled: parsed.proxyEnabled });
    void sent.reply
      .then((res) => {
        if (!res.ok) {
          view.setError(res.error ? String(res.error) : "Could not save proxy settings.");
        } else {
          paint(sent.seq, res);
          // Say so: the connection line often reads the same before and after a
          // save ("blocked" until the first health check), which left a user
          // with no sign that anything had happened.
          view.setSaved?.(
            parsed.proxyEnabled
              ? "Settings saved. Checking the proxy; the connection status above updates when the check finishes."
              : "Settings saved."
          );
          followUp();
        }
      })
      .catch((e: unknown) => {
        view.setError(e instanceof Error ? e.message : "Could not save proxy settings.");
      });
  });

  view.onKillSwitchToggle(() => {
    const killSwitch = view.getChecked("killswitch");
    const sent = send({ cmd: "setKillSwitch", killSwitch });
    void sent.reply
      .then((res) => {
        if (!res.ok) {
          view.setError(res.error ? String(res.error) : "Could not update the kill switch.");
        } else {
          paint(sent.seq, res);
        }
      })
      .catch((e: unknown) => {
        view.setError(e instanceof Error ? e.message : "Could not update the kill switch.");
      });
  });

  view.onChooseNormal?.(() => {
    const sent = send({ cmd: "chooseNormal" });
    void sent.reply
      .then((res) => {
        if (!res.ok) {
          view.setError(res.error ? String(res.error) : "Could not switch to normal browsing.");
        } else {
          paint(sent.seq, res);
        }
      })
      .catch((e: unknown) => {
        view.setError(e instanceof Error ? e.message : "Could not switch to normal browsing.");
      });
  });

  return { refresh, refreshStatus };
}

/** Build a real DOM-backed view from a document. */
export function domView(doc: Document): OptionsView {
  const el = (id: string) => doc.getElementById(id);
  const err = () => doc.getElementById("options-error");
  return {
    getValue: (id) => (el(id) as HTMLInputElement | HTMLSelectElement | null)?.value ?? "",
    setValue: (id, v) => {
      const e = el(id) as HTMLInputElement | HTMLSelectElement | null;
      if (e) e.value = v;
    },
    getChecked: (id) => (el(id) as HTMLInputElement | null)?.checked ?? false,
    setChecked: (id, c) => {
      const e = el(id) as HTMLInputElement | null;
      if (e) e.checked = c;
    },
    setText: (id, t) => {
      const e = el(id);
      if (e) e.textContent = t;
    },
    setSaved: (m) => {
      const e = el("save-status");
      if (e) e.textContent = m;
    },
    setError: (m) => {
      const e = err();
      if (e) {
        e.textContent = m;
        (e as HTMLElement).hidden = false;
      }
    },
    clearError: () => {
      const e = err();
      if (e) {
        e.textContent = "";
        (e as HTMLElement).hidden = true;
      }
    },
    onSubmit: (cb) => {
      const form = doc.getElementById("proxy-form");
      form?.addEventListener("submit", (ev) => {
        ev.preventDefault();
        cb();
      });
    },
    onKillSwitchToggle: (cb) => {
      doc.getElementById("killswitch")?.addEventListener("change", () => cb());
    },
    onChooseNormal: (cb) => {
      doc.getElementById("normal")?.addEventListener("click", () => cb());
    }
  };
}

/** Bootstrap in a real page: wire the DOM view to the runtime messaging port. */
export function bootstrap(
  doc: Document,
  runtime: { sendMessage: (m: unknown) => Promise<unknown> },
  storage?: { onChanged?: { addListener(cb: (changes: unknown, area: string) => void): void } }
): void {
  const view = domView(doc);
  const port: OptionsPort = { send: (m) => runtime.sendMessage(m) as Promise<StateResponse> };
  const ctl = wireOptions(view, port, {
    subscribe: (cb) => storage?.onChanged?.addListener((_changes, area) => {
      if (area === "local") cb();
    }),
    schedule: (cb, ms) => void setTimeout(cb, ms)
  });
  void ctl.refresh();
}

// Auto-bootstrap only inside a real browser page (node has no `document`).
declare const browser: {
  runtime: { sendMessage: (m: unknown) => Promise<unknown> };
  storage?: { onChanged?: { addListener(cb: (changes: unknown, area: string) => void): void } };
};
if (
  typeof document !== "undefined" &&
  typeof (globalThis as { browser?: unknown }).browser !== "undefined" &&
  document.getElementById("proxy-form")
) {
  bootstrap(document, browser.runtime, browser.storage);
}
