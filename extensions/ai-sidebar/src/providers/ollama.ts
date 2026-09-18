// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — local Ollama provider (build plan §7, Option 1).
//
// Talks to a local Ollama daemon (default http://localhost:11434). NOTHING
// leaves the machine: sendsDataOffDevice is false. No API key. The host
// permission `http://localhost/*` is granted only when the user opts in.

import {
  type Provider,
  type CompletionRequest,
  type ChatMessage
} from "./provider.js";
import { OutputAccountant, assertBufferWithinLimit } from "./streaming.js";

export const DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434";
export const DEFAULT_OLLAMA_MODEL = "llama3.1";

/** In-memory unparsed buffer guard, UTF-16 code units (memory bound). */
const MAX_BUFFER_CHARS = 4_194_304;
/** Total yielded output cap, UTF-8 bytes. */
const MAX_TOTAL_OUTPUT_BYTES = 16_777_216;

/**
 * Parse ONE Ollama NDJSON frame (a delimited line OR the final residual). The
 * SINGLE parser + accounting path for both, so the trailing frame can neither
 * bypass error handling nor bypass the output cap (R4-06). Returns the content
 * to yield (already counted) and whether this frame signals completion. Throws
 * on an error frame or when the byte cap is exceeded.
 */
function handleOllamaFrame(
  text: string,
  acct: OutputAccountant
): { piece?: string; done?: boolean } {
  const line = text.trim();
  if (!line) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    return {}; // malformed frame — skip without crashing the generator
  }
  // JSON.parse can yield null/number/etc.; accessing .message would throw.
  if (parsed === null || typeof parsed !== "object") return {};
  const chunk = parsed as Record<string, unknown>;
  // Surface Ollama {"error":"..."} frames via the same path for normal + tail.
  if (typeof chunk["error"] === "string") {
    throw new Error(`Ollama error: ${chunk["error"]}`);
  }
  let piece: string | undefined;
  const msg = chunk["message"];
  if (msg !== null && typeof msg === "object") {
    const content = (msg as Record<string, unknown>)["content"];
    if (typeof content === "string" && content) {
      piece = acct.admit(content); // counts UTF-8 bytes; throws on cap
    }
  }
  return { piece, done: chunk["done"] === true };
}

export class LocalOllamaProvider implements Provider {
  readonly id = "ollama";
  readonly label = "Local model (Ollama)";
  /** Local-only: never sends data off the device. */
  readonly sendsDataOffDevice = false;

  constructor(
    private readonly model: string = DEFAULT_OLLAMA_MODEL,
    private readonly baseUrl: string = DEFAULT_OLLAMA_BASE_URL,
    /** Injected for tests; defaults to global fetch. */
    private readonly fetchImpl: typeof fetch = fetch
  ) {}

  async *complete(req: CompletionRequest): AsyncIterable<string> {
    const url = `${this.baseUrl.replace(/\/+$/, "")}/api/chat`;
    const body = JSON.stringify({
      model: this.model,
      messages: req.messages.map((m: ChatMessage) => ({
        role: m.role,
        content: m.content
      })),
      stream: true,
      options:
        req.temperature !== undefined ? { temperature: req.temperature } : undefined
    });
    // Wall-clock timeout so a stalled local Ollama daemon cannot hang the
    // request indefinitely. Compose with the caller's AbortSignal.
    const timeout = AbortSignal.timeout(300_000); // 5-minute hard limit for local models
    const signal = req.signal
      ? AbortSignal.any([req.signal, timeout])
      : timeout;
    const res = await this.fetchImpl(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal,
      // A 3xx must NOT be followed: the granted host permission covers ONE
      // loopback origin, so a redirect would carry the prompt off the machine
      // while the UI still says "local only". fetch rejects instead.
      redirect: "error"
    });
    if (!res.ok || !res.body) {
      throw new Error(`Ollama request failed: ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    // ONE accountant shared by delimited frames AND the final frame (R4-06):
    // the tail can no longer bypass the total-output cap.
    const acct = new OutputAccountant(MAX_TOTAL_OUTPUT_BYTES);
    // Always cancel and release the reader in all exit paths (normal end, done:true,
    // buffer overflow, abort) so the response body is not held open indefinitely.
    // cancel() and releaseLock() are distinct operations per the Streams spec.
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        assertBufferWithinLimit(buffer, MAX_BUFFER_CHARS, "Ollama");
        // Ollama emits newline-delimited JSON objects.
        let nl: number;
        while ((nl = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + 1);
          const r = handleOllamaFrame(line, acct);
          if (r.piece) yield r.piece;
          if (r.done) return;
        }
      }
      // Final residual frame: SAME parser + SAME accountant as delimited frames
      // — a trailing content chunk IS counted toward the cap, and a trailing
      // error frame is surfaced.
      const tail = handleOllamaFrame(buffer, acct);
      if (tail.piece) yield tail.piece;
    } finally {
      // cancel() signals the daemon; releaseLock() releases the reader's hold
      // on the stream. Both are needed: cancel() alone does not always release.
      reader.cancel().catch(() => undefined);
      try { reader.releaseLock(); } catch { /* already released */ }
    }
  }
}
