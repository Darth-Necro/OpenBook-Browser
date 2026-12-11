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
   * The full endpoint IDENTITY (see `identityOf`: provider, scheme, host, port,
   * base path) the acknowledgement was given for, and the inference locality
   * ("cloud" or "unknown") that was disclosed when it was given. An
   * acknowledgement is consent for ONE destination under ONE disclosure: it does
   * not carry to another path, port or host, nor from "unknown" to "cloud".
   */
  acknowledgedIdentity?: string;
  acknowledgedLocality?: Locality;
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

/**
 * Where inference may run, as far as THIS BROWSER can know. There is no
 * "local" value on purpose: the extension can verify that a connection goes to
 * loopback (transport), never that the daemon behind it runs the model on this
 * computer (a compatible daemon, an alias of a hosted model or a forwarder are
 * all indistinguishable from outside).
 *   cloud   — the endpoint is a remote operator, or the model name says it is hosted.
 *   unknown — a loopback endpoint whose model is not known to be hosted.
 */
export type Locality = "cloud" | "unknown";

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
export const SETTINGS_SCHEMA_VERSION = 3;

/**
 * What actually goes into storage.local (schema 3). The record NEVER carries an
 * API key: a credential is a separate, immutable, revision-numbered record
 * (storage.ts) that this one REFERENCES through `credRev`, and the reference is
 * only honoured when the credential's own identity equals `identity`.
 */
export interface StoredSettings {
  v: number;
  /** Revision of the commit that wrote this record (monotonic, never reused). */
  rev: number;
  enabled: boolean;
  provider: Omit<ProviderConfig, "apiKey"> | null;
  acknowledgedEgress: boolean;
  acknowledgedOrigin?: string;
  acknowledgedIdentity?: string;
  acknowledgedLocality?: Locality;
  keyStorage: KeyStorage;
  /** Revision of the credential record this configuration commits to (absent: no credential). */
  credRev?: number;
  /** Identity of the endpoint this configuration was committed for. */
  identity?: string;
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
  /** Revision of the committed record (0 when there is none). */
  rev: number;
  /** The credential revision the record references, when it references one. */
  credRev?: number;
  /** True when the key came from a legacy (schema <3) record, where key and endpoint share one write. */
  legacyInlineKey?: boolean;
  /**
   * Set by storage.ts when the provider must not be used even though the record
   * is intact (see owner.ts: a failed rollback leaves the pair unverifiable).
   */
  blocked?: "rollback-failed";
  /**
   * True when a record from before consent was bound to an endpoint identity and
   * locality (schema <3) had enabled the assistant on the strength of a bare
   * acknowledgement. That acknowledgement is NOT carried over (see parseSettings):
   * the assistant is off until the person reviews the disclosure and confirms.
   */
  consentReview?: boolean;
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
  return { settings: { ...DEFAULT_SETTINGS }, problem, migrated: false, rev: 0 };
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
    return { settings: { ...DEFAULT_SETTINGS }, problem: null, migrated: false, rev: 0 };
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

  // --- schema 3 fields -------------------------------------------------------
  const rawRev = raw["rev"];
  let rev = 0;
  if (rawRev !== undefined) {
    if (typeof rawRev !== "number" || !Number.isInteger(rawRev) || rawRev < 0) return failClosed("corrupt-record");
    rev = rawRev;
  }
  const rawCredRev = raw["credRev"];
  let credRev: number | undefined;
  if (rawCredRev !== undefined) {
    if (typeof rawCredRev !== "number" || !Number.isInteger(rawCredRev) || rawCredRev < 1) return failClosed("corrupt-record");
    credRev = rawCredRev;
  }
  const rawIdentity = raw["identity"];
  if (rawIdentity !== undefined && typeof rawIdentity !== "string") return failClosed("corrupt-record");
  const rawAckId = raw["acknowledgedIdentity"];
  const rawAckLoc = raw["acknowledgedLocality"];
  if (rawAckId !== undefined && typeof rawAckId !== "string") return failClosed("corrupt-record");
  if (rawAckLoc !== undefined && rawAckLoc !== "cloud" && rawAckLoc !== "unknown") return failClosed("corrupt-record");

  // A schema-3 record never holds a key; one that does was hand-edited. Ignore it.
  let legacyInlineKey = false;
  if (typeof v === "number" && v >= 3) {
    if (provider?.apiKey !== undefined) {
      delete provider.apiKey;
      migrated = true;
    }
  } else if (provider?.apiKey) {
    // Legacy: key and endpoint were written in ONE record, so the key's
    // destination is unambiguous. It is carried, bound to this record's endpoint.
    legacyInlineKey = true;
  }

  const settings: AssistantSettings = { enabled, provider, acknowledgedEgress, keyStorage };
  if (typeof rawAckOrigin === "string" && rawAckOrigin !== "") settings.acknowledgedOrigin = rawAckOrigin;
  if (typeof rawAckId === "string" && rawAckId !== "") settings.acknowledgedIdentity = rawAckId;
  if (rawAckLoc === "cloud" || rawAckLoc === "unknown") settings.acknowledgedLocality = rawAckLoc;
  // Legacy consent is NOT carried over. Before schema 3 the settings page saved
  // ONE global acknowledgement checkbox whatever provider was selected, so a
  // stored `acknowledgedEgress: true` says nothing about the destination or the
  // locality the person is now being sent to (a leftover from an earlier
  // provider would otherwise activate a cloud-named Ollama model with no
  // disclosure ever shown). Binding it to the record's current endpoint would
  // turn a stale checkbox into valid consent, so every provider needs a fresh
  // acknowledgement after migration; the assistant stays off until then.
  let consentReview = false;
  if (typeof v !== "number" || v < 3) {
    if (acknowledgedEgress && enabled && provider) consentReview = true;
    settings.acknowledgedEgress = false;
    delete settings.acknowledgedOrigin;
    delete settings.acknowledgedIdentity;
    delete settings.acknowledgedLocality;
  }
  const load: SettingsLoad = { settings, problem: null, migrated, rev };
  if (credRev !== undefined) load.credRev = credRev;
  if (legacyInlineKey) load.legacyInlineKey = true;
  if (consentReview) load.consentReview = true;
  // The identity the record was committed for must still be the identity of the
  // configuration it holds; a hand-edit that changes only one is not trusted.
  if (typeof rawIdentity === "string" && provider) {
    const ep = classifyEndpoint(provider.id, provider.baseUrl ?? "");
    if (!ep.ok || ep.identity !== rawIdentity) delete load.credRev;
  }
  return load;
}

/**
 * The record to persist. It never carries an API key: the credential is staged
 * as its own record and referenced by `meta.credRev` (see storage.ts).
 */
export function toStoredSettings(
  s: AssistantSettings,
  meta: { rev: number; credRev?: number }
): StoredSettings {
  let provider: StoredSettings["provider"] = null;
  if (s.provider !== null) {
    provider = { id: s.provider.id, model: s.provider.model };
    if (s.provider.baseUrl !== undefined && s.provider.baseUrl !== "") provider.baseUrl = s.provider.baseUrl;
  }
  const keyStorage: KeyStorage = s.keyStorage === "remember" ? "remember" : "session";
  const out: StoredSettings = {
    v: SETTINGS_SCHEMA_VERSION,
    rev: meta.rev,
    enabled: s.enabled === true,
    provider,
    acknowledgedEgress: s.acknowledgedEgress === true,
    keyStorage
  };
  if (out.acknowledgedEgress) {
    if (typeof s.acknowledgedOrigin === "string" && s.acknowledgedOrigin !== "") {
      out.acknowledgedOrigin = s.acknowledgedOrigin;
    }
    if (typeof s.acknowledgedIdentity === "string" && s.acknowledgedIdentity !== "") {
      out.acknowledgedIdentity = s.acknowledgedIdentity;
    }
    if (s.acknowledgedLocality === "cloud" || s.acknowledgedLocality === "unknown") {
      out.acknowledgedLocality = s.acknowledgedLocality;
    }
  }
  if (provider) {
    const ep = classifyEndpoint(provider.id, provider.baseUrl ?? "");
    if (ep.ok) out.identity = ep.identity;
  }
  if (meta.credRev !== undefined) out.credRev = meta.credRev;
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
  | "host"
  | "port";

export type EndpointResult =
  | {
      ok: true;
      /** Normalised endpoint: origin + path, no credentials, query or fragment. */
      url: string;
      /** The single host permission this endpoint needs. */
      origin: string;
      /**
       * The endpoint's IDENTITY: the provider id plus the normalised scheme,
       * host, EFFECTIVE port and base path (no query, fragment or trailing
       * slash). A credential and a consent are bound to this, not to the
       * origin alone, so a path or port change is a different destination.
       */
      identity: string;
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
  } else {
    if (u.protocol !== "https:") {
      return reject(
        "scheme",
        "The base URL must use https:// — an http:// endpoint would send your API key in the clear."
      );
    }
    // PORT POLICY (remote): the standard HTTPS port only. A host permission is a
    // match pattern with no port, so it would cover any port; the shipped
    // connect-src names each provider host WITHOUT a port, which allows only
    // 443. Accepting :8443 would therefore pass every check here, prompt for
    // access, save, and then be blocked at request time. `URL` drops an
    // explicit :443, so `u.port` is non-empty only for a non-default port.
    if (u.port !== "") {
      return reject(
        "port",
        "Only the standard HTTPS port is supported for this endpoint; remove the port number from the address."
      );
    }
  }

  const effectivePort = u.port !== "" ? u.port : u.protocol === "https:" ? "443" : "80";
  const path = u.pathname.replace(/\/+$/, "");
  return {
    ok: true,
    // Drop query/fragment (and, already refused above, credentials) so the
    // provider appends its path to a clean base.
    url: `${u.origin}${u.pathname}`,
    origin: `${u.protocol}//${u.hostname}/*`,
    identity: JSON.stringify([providerId, u.protocol, u.hostname, effectivePort, path])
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

/** The identity of a provider configuration's endpoint, or null when the endpoint is not acceptable. PURE. */
export function identityOf(providerId: string, baseUrl: string | undefined): string | null {
  const r = classifyEndpoint(providerId, baseUrl ?? "");
  return r.ok ? r.identity : null;
}

/**
 * What the BROWSER can know about where inference runs for a configuration.
 * A remote endpoint is "cloud". A loopback endpoint proves only that the
 * TRANSPORT is local: a cloud-named model is "cloud", and every other model is
 * "unknown" because a name cannot prove locality (an alias, a compatible daemon
 * or a forwarder looks the same). Both classes require an acknowledgement.
 */
export function inferenceLocality(providerId: string, model: string | undefined): Locality {
  if (providerId === "byok") return "cloud";
  return ollamaModelMayRunOffDevice(model) ? "cloud" : "unknown";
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
  // Consent is required for BOTH inference localities ("cloud" and "unknown":
  // the browser cannot verify that a loopback daemon runs the model locally),
  // and it is only valid for the exact endpoint identity AND the locality that
  // were disclosed when it was given. Nothing carries over to a different
  // path, port, host or a materially different locality.
  const locality = inferenceLocality(cfg.id, cfg.model);
  if (settings.acknowledgedEgress !== true) return null;
  if (settings.acknowledgedIdentity !== endpoint.identity) return null;
  if (settings.acknowledgedLocality !== locality) return null;

  const f = fetchImpl ?? (typeof fetch !== "undefined" ? fetch : undefined);

  switch (cfg.id) {
    case "ollama": {
      // The ENDPOINT is provably this machine (and grantable): see
      // classifyEndpoint. Where the MODEL runs is the daemon's business and the
      // browser cannot check it (acknowledged above, whatever the model name).
      return new LocalOllamaProvider(cfg.model || undefined, endpoint.url, f as typeof fetch);
    }
    case "byok": {
      // Remote provider: acknowledgement is checked above; require full config.
      if (!cfg.apiKey || !cfg.model) return null;
      return new BringYourOwnKeyProvider(endpoint.url, cfg.apiKey, cfg.model, f as typeof fetch);
    }
    default:
      return null; // unreachable: parseProviderConfig gates the id
  }
}

/**
 * The host origins the COMMITTED configuration needs right now: the one
 * endpoint of an active provider, nothing otherwise (a blocked configuration
 * needs nothing). The single definition every keep-set is derived from.
 */
export function neededOrigins(settings: AssistantSettings, blocked?: string): string[] {
  if (blocked) return [];
  if (getActiveProvider(settings) === null || !settings.provider) return [];
  return originsFor(settings.provider.id, settings.provider.baseUrl ?? "");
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
  if (a.acknowledgedIdentity !== b.acknowledgedIdentity) return false;
  if (a.acknowledgedLocality !== b.acknowledgedLocality) return false;
  const p = a.provider;
  const q = b.provider;
  if (p === null || q === null) return p === q;
  return p.id === q.id && p.model === q.model && p.baseUrl === q.baseUrl && p.apiKey === q.apiKey;
}
