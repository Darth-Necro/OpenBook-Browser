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
      signal
    });
    if (!res.ok || !res.body) {
      throw new Error(`Provider request failed: ${res.status}`);
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    // Cap the in-memory buffer: a server that sends one enormous line with no
    // newline would otherwise grow the buffer without bound and OOM the tab.
    const MAX_BUFFER_BYTES = 1_048_576; // 1 MiB
    // Cap total response output to defend against runaway generation.
    const MAX_TOTAL_OUTPUT = 4_194_304; // 4 MiB across all yielded chunks
    let totalYielded = 0;
    // Always cancel and release the reader in all exit paths (normal end, [DONE],
    // buffer overflow, abort) so the response body is not held open indefinitely.
    // cancel() and releaseLock() are distinct operations per the Streams spec.
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        if (buffer.length > MAX_BUFFER_BYTES) {
          throw new Error("Response buffer exceeded 1 MiB without a line delimiter — aborting");
        }
        // Server-Sent Events: lines prefixed with "data: ".
        let nl: number;
        while ((nl = buffer.indexOf("\n")) >= 0) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (!line || !line.startsWith("data:")) continue;
          const payload = line.slice(5).trim();
          if (payload === "[DONE]") return;
          let parsed: unknown;
          try {
            parsed = JSON.parse(payload);
          } catch {
            // Malformed SSE chunk — skip without crashing the generator.
            continue;
          }
          // Runtime shape validation: JSON.parse can produce null, a number, a
          // string, etc. — none of which have .choices. Accessing .choices on
          // null causes a TypeError that would escape the generator uncaught.
          if (parsed === null || typeof parsed !== "object") continue;
          const chunk = parsed as Record<string, unknown>;
          // Surface provider-side error frames so callers see a meaningful error
          // rather than an empty stream that silently ends.
          if (chunk["error"] !== undefined) {
            const errObj = chunk["error"];
            const errMsg =
              errObj !== null && typeof errObj === "object"
                ? (errObj as Record<string, unknown>)["message"] ?? "provider error"
                : String(errObj);
            throw new Error(`Provider error: ${String(errMsg)}`);
          }
          const choices = chunk["choices"];
          if (!Array.isArray(choices) || choices.length === 0) continue;
          // choices[0] may itself be null (e.g. {"choices":[null]}) — validate
          // before accessing its properties or a TypeError escapes the generator.
          const first = choices[0];
          if (first === null || typeof first !== "object") continue;
          const delta = (first as Record<string, unknown>)["delta"];
          if (delta === null || typeof delta !== "object") continue;
          const piece = (delta as Record<string, unknown>)["content"];
          if (typeof piece === "string" && piece) {
            totalYielded += piece.length;
            if (totalYielded > MAX_TOTAL_OUTPUT) {
              throw new Error("Total response exceeded 4 MiB — aborting");
            }
            yield piece;
          }
        }
      }
    } finally {
      // cancel() signals the server; releaseLock() releases the reader's hold
      // on the stream. Both are needed: cancel() alone does not always release.
      reader.cancel().catch(() => undefined);
      try { reader.releaseLock(); } catch { /* already released */ }
    }
  }
}
