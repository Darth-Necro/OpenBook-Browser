// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — the endpoint CONTRACT: one check that a configured
// endpoint, the URL the provider will actually request, the optional host
// permission the page would ask for, and the CSP the extension ships all agree.
//
// Nothing here widens anything. A mismatch is REFUSED (before any permission
// prompt and before anything is saved); it is never repaired by opening more
// hosts, loosening the CSP or following redirects.

import { classifyEndpoint, isAllowedProviderOrigin, type EndpointReason } from "./registry.js";
import { BYOK_REQUEST_PATH, OLLAMA_REQUEST_PATH, appendRequestPath } from "./providers/urls.js";

export interface ManifestLike {
  optional_permissions?: string[];
  content_security_policy?: string | { extension_pages?: string };
}

export type ContractFailure =
  | { ok: false; reason: "endpoint"; endpointReason: EndpointReason; message: string }
  | { ok: false; reason: "allowlist" | "permission" | "csp" | "request-url"; message: string };

export type ContractResult =
  | { ok: true; url: string; requestUrl: string; origin: string; identity: string }
  | ContractFailure;

/** The URL a provider will POST to, for a normalised endpoint URL. */
export function requestUrlFor(providerId: string, endpointUrl: string): string {
  return appendRequestPath(endpointUrl, providerId === "ollama" ? OLLAMA_REQUEST_PATH : BYOK_REQUEST_PATH);
}

/** Parse a CSP string into directive -> sources. */
export function parseCsp(csp: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of csp.split(";")) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length > 0) out.set(tokens[0]!.toLowerCase(), tokens.slice(1));
  }
  return out;
}

function defaultPort(protocol: string): string {
  return protocol === "https:" ? "443" : protocol === "http:" ? "80" : "";
}

/**
 * True when connect-src permits a request to `url`. Implements the CSP
 * host-source rule this manifest uses: `scheme://host[:port|:*]`. A source
 * WITHOUT a port matches only the scheme's default port.
 */
export function cspAllowsConnect(csp: string, url: URL): boolean {
  const sources = parseCsp(csp).get("connect-src") ?? parseCsp(csp).get("default-src") ?? [];
  const port = url.port !== "" ? url.port : defaultPort(url.protocol);
  for (const src of sources) {
    const m = /^(https?):\/\/([^:/]+)(?::(\*|\d+))?$/.exec(src);
    if (!m) continue; // 'self', wildcards and anything else never match a remote endpoint
    if (`${m[1]}:` !== url.protocol || m[2]!.toLowerCase() !== url.hostname) continue;
    if (m[3] === "*" || (m[3] ?? defaultPort(url.protocol)) === port) return true;
  }
  return false;
}

function cspOf(manifest: ManifestLike): string {
  const c = manifest.content_security_policy;
  return typeof c === "string" ? c : (c?.extension_pages ?? "");
}

/**
 * The single contract check. PURE (the manifest is passed in; callers use
 * `browser.runtime.getManifest()`).
 */
export function checkEndpointContract(
  providerId: string,
  baseUrl: string | undefined,
  manifest: ManifestLike
): ContractResult {
  const ep = classifyEndpoint(providerId, baseUrl ?? "");
  if (!ep.ok) return { ok: false, reason: "endpoint", endpointReason: ep.reason, message: ep.message };
  if (!isAllowedProviderOrigin(providerId, ep.origin)) {
    return { ok: false, reason: "allowlist", message: "The host is not in OpenBook's provider allowlist." };
  }
  const declared = (manifest.optional_permissions ?? []).filter((p) => p.includes("://"));
  if (!declared.includes(ep.origin)) {
    return { ok: false, reason: "permission", message: "The manifest does not declare this host as grantable." };
  }
  const requestUrl = requestUrlFor(providerId, ep.url);
  let u: URL;
  try {
    u = new URL(requestUrl);
  } catch {
    return { ok: false, reason: "request-url", message: "The request URL is not valid." };
  }
  // The appended URL must still be on the endpoint's own origin (a path can
  // never move it) and on the host the permission names.
  if (`${u.protocol}//${u.hostname}/*` !== ep.origin || u.username !== "" || u.password !== "") {
    return { ok: false, reason: "request-url", message: "The request URL leaves the endpoint's host." };
  }
  if (!cspAllowsConnect(cspOf(manifest), u)) {
    return { ok: false, reason: "csp", message: "The extension's content security policy does not allow this address." };
  }
  return { ok: true, url: ep.url, requestUrl, origin: ep.origin, identity: ep.identity };
}
