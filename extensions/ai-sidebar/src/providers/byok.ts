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
import { appendRequestPath, BYOK_REQUEST_PATH } from "./urls.js";
import {
  OutputAccountant,
  StreamError,
  sanitizeServerText,
  streamCompletion,
  type FrameResult
} from "./streaming.js";

/** One SSE line / the unfinished remainder, UTF-16 code units (memory bound). */
const MAX_FRAME_CHARS = 1_048_576;
/** Total yielded output cap, UTF-8 bytes. */
const MAX_TOTAL_OUTPUT_BYTES = 4_194_304;
/** Wall-clock limit for one request. */
const DEFAULT_TIMEOUT_MS = 120_000;

/**
 * Parse ONE assembled SSE event (its `data` lines already joined by the SseFramer,
 * comments / `event:` / `id:` already dropped). The SINGLE parser + accounting
 * path for delimited events and the final residual (R4-06). Returns content to
 * yield (already counted) and whether this event is the terminal signal. Throws
 * on a provider error event, on a malformed event, or when the byte cap is
 * exceeded.
 *
 * The terminal signal of the OpenAI-compatible stream is the `data: [DONE]`
 * sentinel, and only that. `choices[0].finish_reason` says why the MODEL
 * stopped generating; it arrives on a content chunk, may be followed by further
 * chunks (e.g. usage), and is not the end of the stream — so it is deliberately
 * NOT treated as completion.
 *
 * A payload that is not JSON, or is JSON that is not an object, is a PROTOCOL
 * error. It used to be skipped, which silently dropped a piece of the answer
 * and could still end in "Done.". Legitimate non-content traffic (comments,
 * heartbeats, events with no data, objects with no choices) never gets here or
 * returns an empty result.
 */
function handleByokFrame(text: string, acct: OutputAccountant, isTail = false): FrameResult {
  const payload = text.trim();
  if (!payload) return {};
  if (payload === "[DONE]") return { done: true };
  let parsed: unknown;
  try {
    parsed = JSON.parse(payload);
  } catch {
    throw isTail
      ? new StreamError("interrupted", "Provider connection ended in the middle of a streaming event")
      : new StreamError("protocol", "Provider sent a malformed streaming event (not valid JSON)");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new StreamError("protocol", "Provider sent a streaming event that is not a JSON object");
  }
  const chunk = parsed as Record<string, unknown>;
  // Surface provider-side error events (normal + tail) rather than ending empty.
  // `"error": null` (sent by some gateways on every chunk) means NO error, as
  // does an empty string.
  const errObj = chunk["error"];
  if (errObj !== undefined && errObj !== null && errObj !== "") {
    const errMsg =
      typeof errObj === "object"
        ? (errObj as Record<string, unknown>)["message"] ?? "provider error"
        : String(errObj);
    throw new StreamError("provider-error", `Provider error: ${sanitizeServerText(String(errMsg))}`);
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
  readonly inferenceLocality = "cloud" as const;

  constructor(
    private readonly baseUrl: string,
    private readonly apiKey: string,
    private readonly model: string,
    /** Injected for tests; defaults to global fetch. */
    private readonly fetchImpl: typeof fetch = fetch,
    /** Wall-clock limit for one request (injected for tests). */
    private readonly timeoutMs: number = DEFAULT_TIMEOUT_MS
  ) {
    if (!baseUrl) throw new Error("BYOK provider requires a base URL");
    if (!apiKey) throw new Error("BYOK provider requires an API key");
    if (!model) throw new Error("BYOK provider requires a model name");
  }

  /**
   * Streams the reply. Returns normally ONLY after `data: [DONE]`; any other
   * ending throws a StreamError (see streaming.ts) and leaves the text already
   * yielded as partial output.
   */
  complete(req: CompletionRequest): AsyncIterable<string> {
    const url = appendRequestPath(this.baseUrl, BYOK_REQUEST_PATH);
    const body = JSON.stringify({
      model: this.model,
      messages: req.messages.map((m: ChatMessage) => ({
        role: m.role,
        content: m.content
      })),
      stream: true,
      temperature: req.temperature
    });
    // Call fetch DETACHED. The platform fetch is an operation of the global
    // object: invoked as `this.fetchImpl(...)` its receiver would be this
    // provider, and the browser rejects that ("Illegal invocation") before any
    // request is made.
    const fetchImpl = this.fetchImpl;
    return streamCompletion({
      who: "Provider",
      userSignal: req.signal,
      timeoutMs: this.timeoutMs,
      maxFrameChars: MAX_FRAME_CHARS,
      maxTotalOutputBytes: MAX_TOTAL_OUTPUT_BYTES,
      framing: "sse",
      handleFrame: handleByokFrame,
      send: (signal) =>
        fetchImpl(url, {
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
        })
    });
  }
}
