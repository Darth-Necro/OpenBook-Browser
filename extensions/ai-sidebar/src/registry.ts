// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — provider registry (build plan §7).
//
// OFF BY DEFAULT. `getActiveProvider` returns null unless the assistant is
// explicitly enabled AND a provider is configured. This is the code-level proof
// that no network call can occur out of the box: with the default settings
// there is simply no provider to call.

import { type Provider, type ProviderConfig } from "./providers/provider.js";
import { LocalOllamaProvider, DEFAULT_OLLAMA_BASE_URL } from "./providers/ollama.js";
import { BringYourOwnKeyProvider } from "./providers/byok.js";

/** Persisted assistant settings. Defaults below are the off-by-default state. */
export interface AssistantSettings {
  /** Master switch. MUST default to false. */
  enabled: boolean;
  /** Active provider config, or null when none chosen. MUST default to null. */
  provider: ProviderConfig | null;
  /**
   * For BYOK, the user must explicitly acknowledge the egress implication
   * before the provider is usable. MUST default to false.
   */
  acknowledgedEgress: boolean;
}

/** The canonical off-by-default settings. No provider, disabled, no egress ack. */
export const DEFAULT_SETTINGS: AssistantSettings = {
  enabled: false,
  provider: null,
  acknowledgedEgress: false
};

/** Provider ids we know how to build. */
export const KNOWN_PROVIDER_IDS = ["ollama", "byok"] as const;
export type KnownProviderId = (typeof KNOWN_PROVIDER_IDS)[number];

/**
 * True when the URL's host is a loopback address we can BOTH validate and grant
 * a host permission for: `localhost` or 127.0.0.0/8. PURE.
 *
 * The "local model" provider is labeled "nothing leaves the machine"
 * (sendsDataOffDevice=false) and is exempt from the egress acknowledgement —
 * so its endpoint MUST actually be local AND must be coverable by a granted
 * host permission. Without this check, a remote baseUrl on the ollama provider
 * would ship page content off-device while the UI says "local only".
 *
 * IPv6 loopback ([::1]) is REJECTED on purpose (R4-07): WebExtension match
 * patterns cannot express an IPv6-literal host, so `originsFor()` and the
 * manifest can only grant `http://localhost/*` and `http://127.0.0.1/*`. If we
 * accepted `http://[::1]:11434` here, endpoint acceptance would disagree with
 * the permission grant — the provider would be constructed but its fetch would
 * be blocked for lack of a matching host permission. Users should point Ollama
 * at `localhost` or `127.0.0.1`. `isRejectedLoopback()` explains this to the UI.
 */
export function isLoopbackBaseUrl(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  const host = u.hostname.toLowerCase();
  if (host === "localhost") return true;
  const v4 = host.match(/^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!v4) return false;
  return v4.slice(1).every((o) => Number(o) <= 255);
}

/**
 * True when the URL is an IPv6-loopback endpoint we deliberately reject (so the
 * settings UI can show a specific, actionable message instead of a generic
 * "disabled"). PURE. See isLoopbackBaseUrl for why [::1] is not grantable.
 */
export function isRejectedLoopback(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  const host = u.hostname.toLowerCase();
  // URL.hostname returns "[::1]" with brackets for IPv6 literals.
  return host === "[::1]" || host === "::1";
}

/**
 * Build the active provider from settings, or return null. PURE (fetch is
 * injected into the constructed provider, not called here).
 *
 * Returns null when:
 *   - the assistant is disabled, OR
 *   - no provider is configured, OR
 *   - the provider id is unknown, OR
 *   - a BYOK provider lacks the egress acknowledgement, OR
 *   - required fields are missing.
 *
 * @param fetchImpl optional fetch to inject into the provider (tests).
 */
export function getActiveProvider(
  settings: AssistantSettings,
  fetchImpl?: typeof fetch
): Provider | null {
  if (!settings.enabled) return null;
  const cfg = settings.provider;
  if (!cfg) return null;

  const f = fetchImpl ?? (typeof fetch !== "undefined" ? fetch : undefined);

  switch (cfg.id) {
    case "ollama": {
      // "Local" must be provably local: refuse non-loopback endpoints rather
      // than construct a mislabeled provider (see isLoopbackBaseUrl).
      const base = cfg.baseUrl || DEFAULT_OLLAMA_BASE_URL;
      if (!isLoopbackBaseUrl(base)) return null;
      return new LocalOllamaProvider(cfg.model || undefined, base, f as typeof fetch);
    }
    case "byok": {
      // Remote provider: require explicit egress acknowledgement + full config.
      if (!settings.acknowledgedEgress) return null;
      if (!cfg.baseUrl || !cfg.apiKey || !cfg.model) return null;
      return new BringYourOwnKeyProvider(
        cfg.baseUrl,
        cfg.apiKey,
        cfg.model,
        f as typeof fetch
      );
    }
    default:
      return null; // unknown id: never construct anything
  }
}

/** True when the assistant may make ANY network call given these settings. */
export function networkAllowed(settings: AssistantSettings): boolean {
  return getActiveProvider(settings) !== null;
}

/**
 * The optional host permissions a provider needs, as WebExtension match
 * patterns. PURE. Returns `[]` when no valid host can be derived — the caller
 * MUST treat an empty result as "cannot enable", NEVER as "request everything".
 *
 * An earlier version fell back to a wildcard over EVERY https host when the BYOK
 * base URL failed to parse, so a scheme-less entry like `api.example.com/v1`
 * requested access to every https site (and then didn't even work). We now
 * request only the exact host, or nothing. Match-pattern hosts must not carry a
 * port, so `hostname`
 * (portless) is used — it matches the endpoint on whatever port it uses and
 * keeps non-default-port endpoints grantable.
 */
export function originsFor(providerId: string, baseUrl: string): string[] {
  if (providerId === "ollama") {
    // Local daemon only.
    return ["http://localhost/*", "http://127.0.0.1/*"];
  }
  if (providerId === "byok") {
    let u: URL;
    try {
      u = new URL(baseUrl);
    } catch {
      return []; // unparseable -> request NOTHING (never broaden to all hosts)
    }
    if (u.protocol !== "https:" && u.protocol !== "http:") {
      return []; // only http(s) endpoints are addressable
    }
    return [`${u.protocol}//${u.hostname}/*`];
  }
  return [];
}
