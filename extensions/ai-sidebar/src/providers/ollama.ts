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

export const DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434";
export const DEFAULT_OLLAMA_MODEL = "llama3.1";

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
      signal
    });
    if (!res.ok || !res.body) {
      throw new Error(`Ollama request failed: ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    // Cap in-memory buffer: a daemon that sends one enormous line with no
    // newline would otherwise grow the buffer without bound.
    const MAX_BUFFER_BYTES = 4_194_304; // 4 MiB (larger for local models)
    // Cap total response output to defend against runaway generation.
    const MAX_TOTAL_OUTPUT = 16_777_216; // 16 MiB across all yielded chunks
    let totalYielded = 0;
    // Always cancel and release the reader in all exit paths (normal end, done:true,
    // buffer overflow, abort) so the response body is not held open indefinitely.
    // cancel() and releaseLock() are distinct operations per the Streams spec.
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        if (buffer.length > MAX_BUFFER_BYTES) {
          throw new Error("Ollama response buffer exceeded 4 MiB without a line delimiter — aborting");
        }
        // Ollama emits newline-delimited JSON objects.
        let nl: number;
        while ((nl = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (!line) continue;
          let parsed: unknown;
          try {
            parsed = JSON.parse(line);
          } catch {
            continue; // malformed line — skip without crashing the generator
          }
          // Runtime shape validation: JSON.parse can return null, a number, etc.
          // Accessing .message on a non-object causes an uncaught TypeError.
          if (parsed === null || typeof parsed !== "object") continue;
          const chunk = parsed as Record<string, unknown>;
          // Ollama signals errors via {"error":"..."} frames — surface them.
          if (typeof chunk["error"] === "string") {
            throw new Error(`Ollama error: ${chunk["error"]}`);
          }
          const msg = chunk["message"];
          if (msg !== null && typeof msg === "object") {
            const piece = (msg as Record<string, unknown>)["content"];
            if (typeof piece === "string" && piece) {
              totalYielded += piece.length;
              if (totalYielded > MAX_TOTAL_OUTPUT) {
                throw new Error("Total response exceeded 16 MiB — aborting");
              }
              yield piece;
            }
          }
          if (chunk["done"] === true) return;
        }
      }
      // Process any remaining buffered bytes through the same parser as normal
      // lines so a trailing error frame ({"error":"tail failure"}) is not silently
      // swallowed — consistent error handling regardless of stream framing.
      const rest = buffer.trim();
      if (rest) {
        let parsed: unknown;
        try { parsed = JSON.parse(rest); } catch { parsed = null; }
        if (parsed !== null && typeof parsed === "object") {
          const chunk = parsed as Record<string, unknown>;
          // Surface trailing error frames via the same path as normal frames.
          if (typeof chunk["error"] === "string") {
            throw new Error(`Ollama error: ${chunk["error"]}`);
          }
          const msg = chunk["message"];
          if (msg !== null && typeof msg === "object") {
            const piece = (msg as Record<string, unknown>)["content"];
            if (typeof piece === "string" && piece) yield piece;
          }
        }
      }
    } finally {
      // cancel() signals the daemon; releaseLock() releases the reader's hold
      // on the stream. Both are needed: cancel() alone does not always release.
      reader.cancel().catch(() => undefined);
      try { reader.releaseLock(); } catch { /* already released */ }
    }
  }
}
