// SPDX-License-Identifier: MPL-2.0
// OpenBook Proxy — the browser-level ("base") route under the extension.
//
// ADR-0058. OpenBook's AutoConfig starts EVERY launch with all traffic pointed
// at a SOCKS5 endpoint on the loopback discard port (nothing listens there) and
// names resolved "at the proxy". That block exists before this extension does,
// and it holds if this extension never loads. This module is the only thing
// that changes it, through browser.proxy.settings:
//
//   "blocked"  the start-up block. Wanted whenever background.ts's routing
//              decision does NOT authorize direct browsing: nothing chosen
//              yet, proxy mode, paused, kill switch, unreadable or corrupt
//              saved state, a change still awaiting its durable write. In
//              proxy mode proxy.onRequest answers each request with the
//              user's proxy on top of it; whatever this extension is never
//              asked about (Firefox's DNS-over-HTTPS channel is the observed
//              case) still dies on loopback, so there is no direct connection
//              to the DoH resolver while a proxy is expected.
//   "direct"   proxyType "none". Wanted only while the routing decision
//              authorizes the direct route (ADR-0042: a loaded, acknowledged,
//              explicit normal-browsing choice).
//
// This module holds NO opinion about the saved state: what is wanted is asked
// of background.ts each time, so there is one authority for "direct is
// authorized" and this is only the hand that moves the browser setting.
//
// Why proxy.settings and not proxy.onRequest alone: Firefox hands an
// extension's {type:"direct"} answer back as the DEFAULT proxy when one is
// configured, so onRequest cannot turn the start-up block into a direct
// connection. And a request this extension is never asked about cannot be
// answered by it at all.
//
// Nothing here is trusted on the say-so of set(): the effective value is read
// back and compared (BrowserSetting.set() can resolve without changing
// anything, and levelOfControl was observed to read "not_controllable" for the
// whole setting because one of its prefs, socks_remote_dns, is locked by
// AutoConfig).
//
// The decisions are pure; the browser API is injected so the behaviour is unit
// tested without a browser.

/** The two base routes OpenBook ever wants. */
export type BaseRoute = "blocked" | "direct";

/** Loopback host of the dead-end endpoint (matches openbook.cfg). */
export const DEAD_END_HOST = "127.0.0.1";
/** Discard port: nothing listens, so the connection is refused locally. */
export const DEAD_END_PORT = 9;

/** The subset of browser.proxy.settings' value we set and read back. */
export interface ProxySettingsValue {
  proxyType?: string;
  socks?: string;
  socksVersion?: number;
  proxyDNS?: boolean;
  http?: string;
  ssl?: string;
  passthrough?: string;
  autoConfigUrl?: string;
  httpProxyAll?: boolean;
}

/** The start-up block, as a proxy.settings value. Mirrors openbook.cfg. */
export const BLOCKED_SETTINGS: Readonly<ProxySettingsValue> = Object.freeze({
  proxyType: "manual",
  socks: `${DEAD_END_HOST}:${DEAD_END_PORT}`,
  socksVersion: 5,
  proxyDNS: true,
  http: "",
  ssl: "",
  httpProxyAll: false,
  passthrough: ""
});

/** No browser-level proxy: requests the extension answers "direct" go direct. */
export const DIRECT_SETTINGS: Readonly<ProxySettingsValue> = Object.freeze({
  proxyType: "none"
});

/** Minimal browser.proxy.settings surface (injected). */
export interface ProxySettingsApi {
  set(details: { value: ProxySettingsValue }): Promise<unknown>;
  get(details: Record<string, never>): Promise<{ value?: ProxySettingsValue } | undefined>;
}

/**
 * Pure: classify an EFFECTIVE proxy.settings value. Anything that is neither
 * exactly the start-up block nor plainly "no proxy" is "other" — a manual
 * proxy typed into Settings, a PAC URL, the system proxy, a pass-through list
 * that would let named hosts around the block. "other" never satisfies either
 * wanted route.
 */
export function classifyBaseRoute(value: ProxySettingsValue | null | undefined): BaseRoute | "other" {
  if (!value || typeof value !== "object") return "other";
  if (value.proxyType === "none") return "direct";
  if (
    value.proxyType === "manual" &&
    value.socks === BLOCKED_SETTINGS.socks &&
    value.socksVersion === 5 &&
    value.proxyDNS === true &&
    !value.http &&
    !value.ssl &&
    !value.passthrough
  ) {
    return "blocked";
  }
  return "other";
}

/**
 * Put the wanted base route in place and VERIFY it. Returns true only when the
 * effective value, read back after the attempt, is the wanted route.
 *
 * A set() that throws is not fatal by itself: without the private-windows
 * permission Firefox refuses set() but the start-up block is still the
 * browser's own default, so a "blocked" request can still verify. A "direct"
 * request cannot — and then the browser stays blocked, which is the fail-closed
 * outcome. A missing API or an unreadable value never verifies.
 */
export async function applyBaseRoute(
  api: ProxySettingsApi | null | undefined,
  want: BaseRoute
): Promise<boolean> {
  if (!api || typeof api.get !== "function") return false;
  try {
    if (typeof api.set === "function") {
      await api.set({ value: { ...(want === "direct" ? DIRECT_SETTINGS : BLOCKED_SETTINGS) } });
    }
  } catch {
    // Fall through to the readback: only the effective value counts.
  }
  try {
    const got = await api.get({});
    return classifyBaseRoute(got?.value) === want;
  } catch {
    return false;
  }
}

/** Read and classify the effective base route; null when it cannot be read. */
export async function readBaseRoute(
  api: ProxySettingsApi | null | undefined
): Promise<BaseRoute | "other" | null> {
  if (!api || typeof api.get !== "function") return null;
  try {
    const got = await api.get({});
    return classifyBaseRoute(got?.value);
  } catch {
    return null;
  }
}

/**
 * Serialized owner of the base route. Every request re-reads what is wanted
 * when its turn starts, so a burst of state changes ends on the route the
 * LATEST state calls for, and `verified` only ever names a route that was read
 * back from the browser.
 */
export class BaseRouteController {
  /** The route last verified in the browser, or null when none is. */
  private current: BaseRoute | null = null;
  private chain: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly api: () => ProxySettingsApi | null | undefined,
    private readonly wanted: () => BaseRoute
  ) {}

  /** The verified route, or null while unverified / mid-change / failed. */
  get verified(): BaseRoute | null {
    return this.current;
  }

  /** True when the verified route is exactly what the current state wants. */
  get inPlace(): boolean {
    return this.current !== null && this.current === this.wanted();
  }

  /**
   * Bring the browser to the wanted route. Resolves true when, at the end of
   * this request's turn, the verified route is what the state wants.
   */
  sync(): Promise<boolean> {
    const turn = this.chain.then(() => this.run(false));
    this.chain = turn.catch(() => undefined);
    return turn;
  }

  /**
   * Put the start-up block back NOW, whatever the state says. Used before a
   * change that will expect protection is written, so the direct route is
   * closed before — not after — the new intention exists.
   */
  close(): Promise<boolean> {
    const turn = this.chain.then(() => this.run(true));
    this.chain = turn.catch(() => undefined);
    return turn;
  }

  private async run(forceBlocked: boolean): Promise<boolean> {
    const want: BaseRoute = forceBlocked ? "blocked" : this.wanted();
    if (this.current !== want) {
      // Mid-change: nothing is verified until the readback says so.
      this.current = null;
    }
    const api = this.api();
    // Already there? Then only read: a periodic re-verification must not
    // rewrite the setting every time.
    let ok = (await readBaseRoute(api)) === want;
    if (!ok) ok = await applyBaseRoute(api, want);
    this.current = ok ? want : null;
    return ok && (forceBlocked || want === this.wanted());
  }
}
