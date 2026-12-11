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
import {
  OutputAccountant,
  StreamError,
  streamCompletion,
  type FrameResult
} from "./streaming.js";

export const DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434";
export const DEFAULT_OLLAMA_MODEL = "llama3.1";

/** One NDJSON line / the unfinished remainder, UTF-16 code units (memory bound). */
const MAX_FRAME_CHARS = 4_194_304;
/** Total yielded output cap, UTF-8 bytes. */
const MAX_TOTAL_OUTPUT_BYTES = 16_777_216;
/** Wall-clock limit for one request (local models can be slow). */
const DEFAULT_TIMEOUT_MS = 300_000;

/**
 * Parse ONE Ollama NDJSON frame (a delimited line OR the final residual). The
 * SINGLE parser + accounting path for both, so the trailing frame can neither
 * bypass error handling nor bypass the output cap (R4-06). Returns the content
 * to yield (already counted) and whether this frame signals completion. Throws
 * on an error frame or when the byte cap is exceeded.
 *
 * The terminal signal of Ollama's /api/chat stream is the final object's
 * `"done": true` (every earlier object carries `"done": false`). A body that
 * ends without it was cut short.
 */
function handleOllamaFrame(text: string, acct: OutputAccountant): FrameResult {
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
    throw new StreamError("provider-error", `Ollama error: ${chunk["error"]}`);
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
    private readonly fetchImpl: typeof fetch = fetch,
    /** Wall-clock limit for one request (injected for tests). */
    private readonly timeoutMs: number = DEFAULT_TIMEOUT_MS
  ) {}

  /**
   * Streams the reply. Returns normally ONLY after a `"done": true` frame; any
   * other ending throws a StreamError (see streaming.ts) and leaves the text
   * already yielded as partial output.
   */
  complete(req: CompletionRequest): AsyncIterable<string> {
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
    // Call fetch DETACHED. The platform fetch is an operation of the global
    // object: invoked as `this.fetchImpl(...)` its receiver would be this
    // provider, and the browser rejects that ("Illegal invocation") before any
    // request is made.
    const fetchImpl = this.fetchImpl;
    return streamCompletion({
      who: "Ollama",
      userSignal: req.signal,
      timeoutMs: this.timeoutMs,
      maxFrameChars: MAX_FRAME_CHARS,
      maxTotalOutputBytes: MAX_TOTAL_OUTPUT_BYTES,
      handleFrame: handleOllamaFrame,
      send: (signal) =>
        fetchImpl(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
          signal,
          // A 3xx must NOT be followed: the granted host permission covers ONE
          // loopback origin, so a redirect would carry the prompt off the machine
          // while the UI still says "local only". fetch rejects instead.
          redirect: "error"
        })
    });
  }
}
