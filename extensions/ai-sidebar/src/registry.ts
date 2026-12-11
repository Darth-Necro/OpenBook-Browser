// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — provider registry (build plan §7).
//
// OFF BY DEFAULT. `getActiveProvider` returns null unless the assistant is
// explicitly enabled AND a valid provider is configured. This is the code-level
// proof that no network call can occur out of the box: with the default
// settings there is simply no provider to call.
//
// This module owns THREE things, deliberately kept together because they must
// never disagree:
//   1. the persisted settings SCHEMA (versioned, validated, fail-closed),
//   2. the canonical ENDPOINT model (what a base URL may be), and
//   3. provider construction, which consumes both.

import { type Provider, type ProviderConfig } from "./providers/provider.js";
import {
  LocalOllamaProvider,
  DEFAULT_OLLAMA_BASE_URL,
  ollamaModelMayRunOffDevice
} from "./providers/ollama.js";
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
  /**
   * The endpoint origin (a `proto://host/*` match pattern) the egress
   * acknowledgement was given FOR. An acknowledgement is consent to send data to
   * one operator; it does not carry over when the endpoint changes. When present
   * and different from the configured endpoint's origin the provider is NOT
   * active. Absent on records saved before this field existed (accepted as
   * before) and whenever there is nothing acknowledged.
   */
  acknowledgedOrigin?: string;
  /**
   * WHERE a BYOK API key is kept. This is a saved PREFERENCE (it says nothing
   * about whether a key is currently held):
   *   "session"  — only in `storage.session` (memory; gone at browser exit,
   *                extension reload or disable). NEVER written to storage.local.
   *   "remember" — in storage.local, in plain text (the pre-existing behaviour).
   * Defaults to "session" for a new setup.
   */
  keyStorage: KeyStorage;
}

export type KeyStorage = "session" | "remember";

/** The canonical off-by-default settings. No provider, disabled, no egress ack. */
export const DEFAULT_SETTINGS: AssistantSettings = {
  enabled: false,
  provider: null,
  acknowledgedEgress: false,
  keyStorage: "session"
};

/** Provider ids this build knows how to construct. */
const PROVIDER_IDS = ["ollama", "byok"];

// ---------------------------------------------------------------------------
// 1. Persisted settings schema (OB6-12)
// ---------------------------------------------------------------------------
//
// storage.local is UNTRUSTED input: it survives downgrades, sync, profile
// copies and anything else with write access to the profile. The previous code
// spread whatever it found over the typed defaults and then tested the flags
// for TRUTHINESS, so a record holding the STRINGS "false" activated a remote
// provider. Everything below is therefore parsed from `unknown` and fails
// closed to DEFAULT_SETTINGS.

/** Bump when the persisted shape changes; older records are migrated. */
export const SETTINGS_SCHEMA_VERSION = 2;

/** What actually goes into storage.local. */
export interface StoredSettings extends AssistantSettings {
  v: number;
}

/**
 * Why a persisted record was rejected. A CODE, never the offending value: the
 * record can contain an API key and diagnostics get rendered into the UI.
 */
export type SettingsProblem = "corrupt-record" | "unsupported-version" | "storage-error";

export interface SettingsLoad {
  /** Always a valid, safe value — DEFAULT_SETTINGS when anything was wrong. */
  settings: AssistantSettings;
  /** null when the record was absent or valid. */
  problem: SettingsProblem | null;
  /** True when an older/unversioned record was upgraded in place. */
  migrated: boolean;
  /**
   * Observed runtime state of a session-only key (set by storage.ts, not by
   * parseSettings): "present" | "missing" (nothing in memory, e.g. after a
   * restart) | "unavailable" (this browser has no storage.session). Absent when
   * the key is not session-only.
   */
  sessionKey?: "present" | "missing" | "unavailable" | "mismatch";
}

function isPlainObject(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

/**
 * Parse a persisted provider config. PURE.
 *
 * Returns the validated config, `null` for "no provider configured" (a valid
 * state), or `undefined` for "this record is corrupt". Only declared keys are
 * copied out, so unknown persisted properties can never reach the rest of the
 * code.
 */
function parseProviderConfig(raw: unknown): ProviderConfig | null | undefined {
  if (raw === null || raw === undefined) return null;
  if (!isPlainObject(raw)) return undefined;
  const id = raw["id"];
  if (typeof id !== "string" || !PROVIDER_IDS.includes(id)) return undefined;
  const model = raw["model"];
  if (typeof model !== "string") return undefined;
  const cfg: ProviderConfig = { id, model };
  const baseUrl = raw["baseUrl"];
  if (baseUrl !== undefined) {
    if (typeof baseUrl !== "string") return undefined;
    cfg.baseUrl = baseUrl;
  }
  const apiKey = raw["apiKey"];
  if (apiKey !== undefined) {
    if (typeof apiKey !== "string") return undefined;
    cfg.apiKey = apiKey;
  }
  return cfg;
}

/** A boolean field: only a literal boolean is accepted; absent means false. */
function parseFlag(raw: unknown): boolean | undefined {
  if (raw === undefined) return false;
  if (raw === true || raw === false) return raw;
  return undefined; // "false", 0, 1, null, [], {} … all corrupt, never truthy
}

function failClosed(problem: SettingsProblem): SettingsLoad {
  return { settings: { ...DEFAULT_SETTINGS }, problem, migrated: false };
}

/**
 * Validate an arbitrary persisted record into settings. PURE, total, and
 * fail-closed: any type confusion, unknown provider id, or version we do not
 * understand yields DEFAULT_SETTINGS (assistant OFF, no provider object, so no
 * network call is even constructible).
 *
 * Migration: a record with no `v` is a legacy (pre-versioning) record. It is
 * accepted when every field type-checks and reported as `migrated` so the next
 * save rewrites it in the current shape. A record from a FUTURE version is not
 * guessed at — we cannot know what its flags mean, so it is refused.
 */
export function parseSettings(raw: unknown): SettingsLoad {
  if (raw === undefined || raw === null) {
    return { settings: { ...DEFAULT_SETTINGS }, problem: null, migrated: false };
  }
  if (!isPlainObject(raw)) return failClosed("corrupt-record");

  let migrated = false;
  const v = raw["v"];
  if (v === undefined) {
    migrated = true; // legacy, unversioned
  } else if (typeof v !== "number" || !Number.isInteger(v) || v < 1) {
    return failClosed("corrupt-record");
  } else if (v > SETTINGS_SCHEMA_VERSION) {
    return failClosed("unsupported-version");
  } else if (v < SETTINGS_SCHEMA_VERSION) {
    migrated = true;
  }

  const enabled = parseFlag(raw["enabled"]);
  const acknowledgedEgress = parseFlag(raw["acknowledgedEgress"]);
  const rawAckOrigin = raw["acknowledgedOrigin"];
  if (rawAckOrigin !== undefined && typeof rawAckOrigin !== "string") return failClosed("corrupt-record");
  if (enabled === undefined || acknowledgedEgress === undefined) {
    return failClosed("corrupt-record");
  }
  const provider = parseProviderConfig(raw["provider"]);
  if (provider === undefined) return failClosed("corrupt-record");

  // Key storage preference. A record that predates the choice and holds a key
  // keeps that key where it is ("remember"): migration must not silently
  // discard a working credential or silently move it. Without a key, the safer
  // "session" default applies.
  const rawKs = raw["keyStorage"];
  let keyStorage: KeyStorage;
  if (rawKs === undefined) {
    keyStorage = provider?.apiKey ? "remember" : "session";
    if (provider?.apiKey) migrated = true;
  } else if (rawKs === "session" || rawKs === "remember") {
    keyStorage = rawKs;
  } else {
    return failClosed("corrupt-record");
  }
  // A session-only record must never carry a persisted key. If one is present
  // (hand-edited or corrupted) it is IGNORED here and the next save rewrites
  // the record without it; the live key comes from storage.session only.
  if (keyStorage === "session" && provider?.apiKey !== undefined) {
    delete provider.apiKey;
    migrated = true;
  }

  const settings: AssistantSettings = { enabled, provider, acknowledgedEgress, keyStorage };
  if (typeof rawAckOrigin === "string" && rawAckOrigin !== "") settings.acknowledgedOrigin = rawAckOrigin;
  return { settings, problem: null, migrated };
}

/** The record to persist. */
export function toStoredSettings(s: AssistantSettings): StoredSettings {
  const provider = s.provider === null ? null : { ...s.provider };
  // Never persist keys that carry no value — in particular a stale apiKey.
  const keyStorage: KeyStorage = s.keyStorage === "remember" ? "remember" : "session";
  // The single choke point that keeps a session-only key out of storage.local:
  // whatever the caller passes, the persisted record has no apiKey unless the
  // user chose "remember".
  if (provider && keyStorage === "session") delete provider.apiKey;
  if (provider) {
    if (provider.baseUrl === undefined || provider.baseUrl === "") delete provider.baseUrl;
    if (provider.apiKey === undefined || provider.apiKey === "") delete provider.apiKey;
  }
  const out: StoredSettings = {
    v: SETTINGS_SCHEMA_VERSION,
    enabled: s.enabled === true,
    provider,
    acknowledgedEgress: s.acknowledgedEgress === true,
    keyStorage
  };
  if (out.acknowledgedEgress && typeof s.acknowledgedOrigin === "string" && s.acknowledgedOrigin !== "") {
    out.acknowledgedOrigin = s.acknowledgedOrigin;
  }
  return out;
}

// ---------------------------------------------------------------------------
// 2. The canonical endpoint model (OB6-11)
// ---------------------------------------------------------------------------
//
// ONE function decides what a base URL may be, and it derives the host
// permission from the SAME parse. Previously two rules disagreed:
// `isLoopbackBaseUrl` accepted `https://localhost` and any 127.0.0.0/8 address,
// while the grant was always the fixed pair localhost + 127.0.0.1 over http.
// An endpoint could therefore be accepted (provider built, UI claiming "local
// only") while no grantable host permission could ever cover its request.

/** The only local hosts expressible as a WebExtension match pattern here. */
export const LOCAL_ENDPOINT_HOSTS = ["localhost", "127.0.0.1"];

export type EndpointReason =
  | "provider"
  | "empty"
  | "unparseable"
  | "credentials"
  | "scheme"
  | "host";

export type EndpointResult =
  | {
      ok: true;
      /** Normalised endpoint: origin + path, no credentials, query or fragment. */
      url: string;
      /** The single host permission this endpoint needs. */
      origin: string;
    }
  | { ok: false; reason: EndpointReason; message: string };

function reject(reason: EndpointReason, message: string): EndpointResult {
  return { ok: false, reason, message };
}

/**
 * Classify a base URL for a provider. PURE, and the single source of truth for
 * validation, the settings-page message, and the requested host permission.
 *
 * Local ("ollama"): `http://localhost:<port>` or `http://127.0.0.1:<port>`
 * only. https is refused because `https://localhost/*` is not a pattern this
 * extension declares (so it could never be granted); other 127/8 addresses and
 * `[::1]` are refused for the same reason — a WebExtension match pattern cannot
 * name them, so the request would be blocked after the UI promised it worked.
 *
 * Remote ("byok"): https only — an http endpoint would put the user's API key
 * and prompt on the wire in the clear.
 *
 * Credentials embedded in the URL are refused for both: they would be sent on
 * every request and, unlike the rest of the config, are invisible in the UI.
 */
export function classifyEndpoint(providerId: string, raw: string): EndpointResult {
  const local = providerId === "ollama";
  if (!local && providerId !== "byok") {
    return reject("provider", "Unknown provider.");
  }
  const text = (raw ?? "").trim();
  if (text === "") {
    if (!local) {
      return reject("empty", "Enter the base URL of your OpenAI-compatible endpoint.");
    }
    return classifyEndpoint(providerId, DEFAULT_OLLAMA_BASE_URL);
  }

  let u: URL;
  try {
    u = new URL(text);
  } catch {
    return reject(
      "unparseable",
      local
        ? `That is not a valid URL. Use ${DEFAULT_OLLAMA_BASE_URL}.`
        : "That is not a valid URL. Include the scheme, e.g. https://api.openai.com/v1."
    );
  }

  if (u.username !== "" || u.password !== "") {
    return reject(
      "credentials",
      "Remove the credentials from the endpoint URL — a user:password@ URL is not supported."
    );
  }

  if (local) {
    if (u.protocol !== "http:") {
      return reject(
        "scheme",
        `The local model endpoint must start with http:// — only ${LOCAL_ENDPOINT_HOSTS.map(
          (h) => `http://${h}`
        ).join(" and ")} can be granted.`
      );
    }
    if (!LOCAL_ENDPOINT_HOSTS.includes(u.hostname)) {
      return reject(
        "host",
        `The local model endpoint must be http://localhost:<port> or http://127.0.0.1:<port>; "${u.hostname}" cannot be granted.`
      );
    }
  } else if (u.protocol !== "https:") {
    return reject(
      "scheme",
      "The base URL must use https:// — an http:// endpoint would send your API key in the clear."
    );
  }

  return {
    ok: true,
    // Drop query/fragment (and, already refused above, credentials) so the
    // provider appends its path to a clean base.
    url: `${u.origin}${u.pathname}`,
    origin: `${u.protocol}//${u.hostname}/*`
  };
}

/**
 * The remote origins OpenBook will send a BYOK request to: exactly the https
 * match patterns manifest.json declares in `optional_permissions` (a nodetest
 * pins the two lists equal). This is enforced where the provider is CONSTRUCTED
 * (getActiveProvider), not only in the settings page: a stored record is
 * untrusted input, and the manifest CSP is the only other barrier.
 */
export const REMOTE_PROVIDER_ORIGINS: readonly string[] = [
  "https://api.openai.com/*",
  "https://api.anthropic.com/*",
  "https://api.mistral.ai/*",
  "https://api.groq.com/*",
  "https://openrouter.ai/*",
  "https://api.together.xyz/*",
  "https://api.deepseek.com/*",
  "https://api.perplexity.ai/*",
  "https://generativelanguage.googleapis.com/*",
  "https://api.cohere.com/*"
];

/** True when a provider may send to this origin: the loopback pair for the local provider, the allowlist for BYOK. */
export function isAllowedProviderOrigin(providerId: string, origin: string): boolean {
  if (providerId === "ollama") return LOCAL_ENDPOINT_HOSTS.some((h) => origin === `http://${h}/*`);
  if (providerId === "byok") return REMOTE_PROVIDER_ORIGINS.includes(origin);
  return false;
}

/**
 * The host permissions a provider needs, as WebExtension match patterns. PURE.
 * Derived from `classifyEndpoint`, so acceptance and grant can never drift:
 * an endpoint we refuse is granted NOTHING, and an endpoint we accept is
 * granted EXACTLY the one pattern its request needs — not the whole loopback
 * pair, and never a wildcard. The caller MUST treat `[]` as "cannot enable".
 *
 * Match-pattern hosts must not carry a port, so `hostname` (portless) is used;
 * it matches the endpoint on whatever port it uses.
 */
export function originsFor(providerId: string, baseUrl: string): string[] {
  const r = classifyEndpoint(providerId, baseUrl);
  return r.ok ? [r.origin] : [];
}

// ---------------------------------------------------------------------------
// 3. Provider construction
// ---------------------------------------------------------------------------

/**
 * Build the active provider from settings, or return null. PURE (fetch is
 * injected into the constructed provider, not called here).
 *
 * Settings reaching this function may have come straight from storage, so the
 * flags are compared to the LITERAL `true` and the provider config is
 * re-validated here too — truthiness checks are what let `"false"` switch the
 * assistant on.
 *
 * Returns null when:
 *   - the assistant is not explicitly enabled, OR
 *   - no valid provider config is present, OR
 *   - the endpoint is not one we both accept and can be granted, OR
 *   - a BYOK provider lacks the egress acknowledgement or required fields.
 *
 * @param fetchImpl optional fetch to inject into the provider (tests).
 */
export function getActiveProvider(
  settings: AssistantSettings,
  fetchImpl?: typeof fetch
): Provider | null {
  if (!isPlainObject(settings)) return null;
  if (settings.enabled !== true) return null;
  const cfg = parseProviderConfig(settings.provider);
  if (!cfg) return null; // null (none configured) or undefined (invalid)

  const endpoint = classifyEndpoint(cfg.id, cfg.baseUrl ?? "");
  if (!endpoint.ok) return null;
  // Runtime allowlist: an endpoint that is well-formed but not one OpenBook
  // declares (and so can never be granted) must not become a provider, whatever
  // storage says.
  if (!isAllowedProviderOrigin(cfg.id, endpoint.origin)) return null;
  // An acknowledgement belongs to the origin it was given for.
  if (
    settings.acknowledgedOrigin !== undefined &&
    settings.acknowledgedOrigin !== endpoint.origin
  ) {
    return null;
  }

  const f = fetchImpl ?? (typeof fetch !== "undefined" ? fetch : undefined);

  switch (cfg.id) {
    case "ollama": {
      // The ENDPOINT is provably this machine (and grantable): see
      // classifyEndpoint. Where the MODEL runs is the daemon's business, and some
      // names (e.g. "...-cloud") are executed by a hosted service. Those need the
      // same egress acknowledgement as a remote provider.
      if (ollamaModelMayRunOffDevice(cfg.model) && settings.acknowledgedEgress !== true) return null;
      return new LocalOllamaProvider(cfg.model || undefined, endpoint.url, f as typeof fetch);
    }
    case "byok": {
      // Remote provider: require explicit egress acknowledgement + full config.
      if (settings.acknowledgedEgress !== true) return null;
      if (!cfg.apiKey || !cfg.model) return null;
      return new BringYourOwnKeyProvider(endpoint.url, cfg.apiKey, cfg.model, f as typeof fetch);
    }
    default:
      return null; // unreachable: parseProviderConfig gates the id
  }
}

/** True when the assistant may make ANY network call given these settings. */
export function networkAllowed(settings: AssistantSettings): boolean {
  return getActiveProvider(settings) !== null;
}

/**
 * True when two settings records would drive the SAME active provider. Used by
 * the sidebar to decide whether an in-flight request still belongs to the
 * configuration the user has now. PURE.
 */
export function sameActiveProvider(a: AssistantSettings, b: AssistantSettings): boolean {
  if (a.enabled !== b.enabled) return false;
  if (a.acknowledgedEgress !== b.acknowledgedEgress) return false;
  if (a.acknowledgedOrigin !== b.acknowledgedOrigin) return false;
  const p = a.provider;
  const q = b.provider;
  if (p === null || q === null) return p === q;
  return p.id === q.id && p.model === q.model && p.baseUrl === q.baseUrl && p.apiKey === q.apiKey;
}
