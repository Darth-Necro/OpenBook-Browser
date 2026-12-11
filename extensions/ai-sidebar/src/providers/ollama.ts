// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — local Ollama provider (build plan §7, Option 1).
//
// Talks to an Ollama daemon on THIS machine (default http://localhost:11434).
// This extension itself only ever connects to that loopback address. Where the
// MODEL runs is the daemon's business: Ollama can forward a request for a
// cloud-hosted model (names such as "gpt-oss:120b-cloud") to its hosting
// service, and a locally created model can be a thin wrapper around one. So
// "local" describes the connection, not the computation, and a model that may
// run off the device is treated like a remote provider (sendsDataOffDevice, and
// the egress acknowledgement). No API key. The host permission
// `http://localhost/*` is granted only when the user opts in.

import {
  type Provider,
  type CompletionRequest,
  type ChatMessage
} from "./provider.js";
import { appendRequestPath, OLLAMA_REQUEST_PATH } from "./urls.js";
import {
  OutputAccountant,
  StreamError,
  sanitizeServerText,
  streamCompletion,
  type FrameResult
} from "./streaming.js";

export const DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434";
export const DEFAULT_OLLAMA_MODEL = "llama3.1";

/**
 * True when the model NAME says it may be executed off this device: any
 * name/tag segment equal to "cloud" (`gpt-oss:120b-cloud`, `glm-4.6:cloud`,
 * `qwen3-coder:480b-cloud`). Deliberately conservative and NOT a proof of the
 * opposite: a name without it is merely not known to be remote, because a local
 * alias of a cloud model is indistinguishable by name.
 */
export function ollamaModelMayRunOffDevice(model: string | undefined): boolean {
  if (typeof model !== "string") return false;
  return model
    .toLowerCase()
    .split(/[:\-_/.@\s]+/)
    .includes("cloud");
}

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
function handleOllamaFrame(text: string, acct: OutputAccountant, isTail = false): FrameResult {
  const line = text.trim();
  if (!line) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(line);
  } catch {
    // Every non-empty NDJSON line is a JSON object. One that is not is a
    // protocol error, never silently skipped: a dropped frame is a missing piece
    // of the answer that could still end in "Done.".
    throw isTail
      ? new StreamError("interrupted", "Ollama connection ended in the middle of a streaming line")
      : new StreamError("protocol", "Ollama sent a malformed streaming line (not valid JSON)");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new StreamError("protocol", "Ollama sent a streaming line that is not a JSON object");
  }
  const chunk = parsed as Record<string, unknown>;
  // Surface Ollama {"error":"..."} frames via the same path for normal + tail.
  // An empty / null error field is no error.
  if (typeof chunk["error"] === "string" && chunk["error"] !== "") {
    throw new StreamError("provider-error", `Ollama error: ${sanitizeServerText(chunk["error"])}`);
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
  readonly label = "Ollama (service on this computer)";
  /**
   * The connection is to this machine, but a cloud-named model is executed by
   * Ollama's hosting service: then the data does leave the device.
   */
  readonly sendsDataOffDevice: boolean;
  /**
   * "cloud" for a name known to be hosted; otherwise "unknown": the connection
   * is to this computer, but the browser cannot verify where the daemon runs
   * the model, so it is never described as local inference.
   */
  readonly inferenceLocality: "cloud" | "unknown";

  constructor(
    private readonly model: string = DEFAULT_OLLAMA_MODEL,
    private readonly baseUrl: string = DEFAULT_OLLAMA_BASE_URL,
    /** Injected for tests; defaults to global fetch. */
    private readonly fetchImpl: typeof fetch = fetch,
    /** Wall-clock limit for one request (injected for tests). */
    private readonly timeoutMs: number = DEFAULT_TIMEOUT_MS
  ) {
    this.sendsDataOffDevice = ollamaModelMayRunOffDevice(model);
    this.inferenceLocality = this.sendsDataOffDevice ? "cloud" : "unknown";
  }

  /**
   * Streams the reply. Returns normally ONLY after a `"done": true` frame; any
   * other ending throws a StreamError (see streaming.ts) and leaves the text
   * already yielded as partial output.
   */
  complete(req: CompletionRequest): AsyncIterable<string> {
    const url = appendRequestPath(this.baseUrl, OLLAMA_REQUEST_PATH);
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
      framing: "ndjson",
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
