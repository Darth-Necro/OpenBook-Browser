// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — the ONE place a provider's request URL is built, so the
// settings page, the endpoint contract (contract.ts) and the providers cannot
// disagree about where a request goes.

export const BYOK_REQUEST_PATH = "/chat/completions";
export const OLLAMA_REQUEST_PATH = "/api/chat";

/** Append a fixed request path to a normalised endpoint base URL (no query/fragment). */
export function appendRequestPath(baseUrl: string, path: string): string {
  return `${baseUrl.replace(/\/+$/, "")}${path}`;
}
