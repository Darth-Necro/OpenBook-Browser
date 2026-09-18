// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — Bring-Your-Own-Key provider (build plan §7, Option 2).
//
// Generic OpenAI-compatible /chat/completions client. The USER supplies the
// base URL + API key; OpenBook ships NEITHER. sendsDataOffDevice is true, and
// the settings UI MUST surface the egress implication (browsing context goes to
// that endpoint under its operator's terms) before this provider is enabled.

import {
  type Provider,
  type CompletionRequest,
  type ChatMessage
} from "./provider.js";
import { OutputAccountant, assertBufferWithinLimit } from "./streaming.js";

/** In-memory unparsed buffer guard, UTF-16 code units (memory bound). */
const MAX_BUFFER_CHARS = 1_048_576;
/** Total yielded output cap, UTF-8 bytes. */
const MAX_TOTAL_OUTPUT_BYTES = 4_194_304;

/**
 * Parse ONE SSE frame (a delimited "data:" line OR the final residual). The
 * SINGLE parser + accounting path for both (R4-06). Returns content to yield
 * (already counted) and whether the stream is done ([DONE]). Throws on a
 * provider error frame or when the byte cap is exceeded.
 */
function handleByokFrame(
  text: string,
  acct: OutputAccountant
): { piece?: string; done?: boolean } {
  const line = text.trim();
  if (!line || !line.startsWith("data:")) return {};
  const payload = line.slice(5).trim();
  if (payload === "[DONE]") return { done: true };
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload);
  } catch {
    return {}; // malformed SSE chunk — skip without crashing the generator
  }
  if (parsed === null || typeof parsed !== "object") return {};
  const chunk = parsed as Record<string, unknown>;
  // Surface provider-side error frames (normal + tail) rather than ending empty.
  if (chunk["error"] !== undefined) {
    const errObj = chunk["error"];
    const errMsg =
      errObj !== null && typeof errObj === "object"
        ? (errObj as Record<string, unknown>)["message"] ?? "provider error"
        : String(errObj);
    throw new Error(`Provider error: ${String(errMsg)}`);
  }
  const choices = chunk["choices"];
  if (!Array.isArray(choices) || choices.length === 0) return {};
  const first = choices[0];
  if (first === null || typeof first !== "object") return {};
  const delta = (first as Record<string, unknown>)["delta"];
  if (delta === null || typeof delta !== "object") return {};
  const content = (delta as Record<string, unknown>)["content"];
  let piece: string | undefined;
  if (typeof content === "string" && content) {
    piece = acct.admit(content); // counts UTF-8 bytes; throws on cap
  }
  return { piece };
}

export class BringYourOwnKeyProvider implements Provider {
  readonly id = "byok";
  readonly label = "Bring your own API key (OpenAI-compatible)";
  /** Remote: data goes to the user-supplied endpoint. Surfaced in the UI. */
  readonly sendsDataOffDevice = true;

  constructor(
    private readonly baseUrl: string,
    private readonly apiKey: string,
    private readonly model: string,
    /** Injected for tests; defaults to global fetch. */
    private readonly fetchImpl: typeof fetch = fetch
  ) {
    if (!baseUrl) throw new Error("BYOK provider requires a base URL");
    if (!apiKey) throw new Error("BYOK provider requires an API key");
    if (!model) throw new Error("BYOK provider requires a model name");
  }

  async *complete(req: CompletionRequest): AsyncIterable<string> {
    const url = `${this.baseUrl.replace(/\/+$/, "")}/chat/completions`;
    const body = JSON.stringify({
      model: this.model,
      messages: req.messages.map((m: ChatMessage) => ({
        role: m.role,
        content: m.content
      })),
      stream: true,
      temperature: req.temperature
    });
    // Compose the caller's AbortSignal with a wall-clock timeout so a stalled
    // server (hangs after 200, never terminates the SSE stream) cannot hold the
    // request open indefinitely.
    const timeout = AbortSignal.timeout(120_000); // 2-minute hard limit
    const signal = req.signal
      ? AbortSignal.any([req.signal, timeout])
      : timeout;
    const res = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.apiKey}`
      },
      body,
      signal,
      // A 3xx must NOT be followed: the granted host permission covers ONE
      // origin, and following a redirect would replay this request — API key
      // header included — to whatever origin the endpoint names.
      redirect: "error"
    });
    if (!res.ok || !res.body) {
      throw new Error(`Provider request failed: ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    // ONE accountant shared by delimited frames AND the final frame (R4-06).
    const acct = new OutputAccountant(MAX_TOTAL_OUTPUT_BYTES);
    // Always cancel and release the reader in all exit paths (normal end, [DONE],
    // buffer overflow, abort) so the response body is not held open indefinitely.
    // cancel() and releaseLock() are distinct operations per the Streams spec.
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        assertBufferWithinLimit(buffer, MAX_BUFFER_CHARS, "Provider");
        // Server-Sent Events: lines prefixed with "data: ".
        let nl: number;
        while ((nl = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + 1);
          const r = handleByokFrame(line, acct);
          if (r.piece) yield r.piece;
          if (r.done) return;
        }
      }
      // Final residual frame (a last "data:" line without a trailing newline):
      // SAME parser + SAME accountant, so it is validated and counted too.
      const tail = handleByokFrame(buffer, acct);
      if (tail.piece) yield tail.piece;
    } finally {
      // cancel() signals the server; releaseLock() releases the reader's hold
      // on the stream. Both are needed: cancel() alone does not always release.
      reader.cancel().catch(() => undefined);
      try { reader.releaseLock(); } catch { /* already released */ }
    }
  }
}
