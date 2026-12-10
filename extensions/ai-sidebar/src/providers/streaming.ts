// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — the ONE streaming path shared by both providers:
// framing, limits, output accounting, and how a stream is allowed to end.
//
// Units are explicit:
//   * total OUTPUT is capped in UTF-8 BYTES (utf8ByteLength), counted the same
//     way for delimited and final frames via OutputAccountant.admit();
//   * a single FRAME, and the unfinished remainder after the last delimiter,
//     are capped in UTF-16 code units (string.length; a direct memory guard).
//
// Two properties this module exists to guarantee:
//   1. Chunk-boundary independence. Where the transport splits the body into
//      reads is not part of either protocol. Complete frames are consumed as
//      they are found, so the per-frame limit is applied to FRAMES — never to
//      however many complete frames one read happened to carry.
//   2. Honest endings. A stream has completed only when the provider's own
//      terminal signal was seen. Anything else is reported as a StreamError
//      whose `kind` says what happened; text already yielded stays yielded.

/** Why a stream did not complete. */
export type StreamFailureKind =
  /** The body ended, or the connection failed, before the terminal signal. */
  | "interrupted"
  /** The caller's AbortSignal fired (the user stopped the request). */
  | "cancelled"
  /** The wall-clock limit for the whole request elapsed. */
  | "timeout"
  /** The provider refused the request or reported an error in the stream. */
  | "provider-error"
  /** A local resource limit (frame size / total output) was exceeded. */
  | "limit";

/**
 * The only error a provider stream ends with. Pieces yielded before it was
 * thrown are valid partial output; `kind` tells the UI how to label them.
 */
export class StreamError extends Error {
  constructor(
    readonly kind: StreamFailureKind,
    message: string
  ) {
    super(message);
    this.name = "StreamError";
  }
}

/**
 * Exact UTF-8 byte length of a JS string, matching TextEncoder semantics,
 * without allocating an encoded copy. A high surrogate counts as 4 bytes ONLY
 * when actually followed by a low surrogate (a valid pair); a LONE surrogate
 * (high not followed by low, or a stray low) encodes to U+FFFD = 3 bytes and
 * does NOT consume the next unit (T2-18: the old code assumed every high
 * surrogate began a valid pair and skipped the following code unit).
 */
export function utf8ByteLength(s: string): number {
  let bytes = 0;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      // High surrogate: only a following LOW surrogate forms a 4-byte code point.
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i++; // consume the low surrogate of the valid pair
      } else {
        bytes += 3; // lone high surrogate -> U+FFFD (3 bytes); do NOT skip next
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      bytes += 3; // stray low surrogate -> U+FFFD (3 bytes)
    } else {
      bytes += 3;
    }
  }
  return bytes;
}

/**
 * Accumulates total yielded output and enforces a UTF-8 BYTE cap. The SAME
 * instance is used for delimited frames and the final residual frame, so the
 * tail cannot bypass the cap.
 */
export class OutputAccountant {
  private totalBytes = 0;

  constructor(private readonly maxTotalOutputBytes: number) {}

  /**
   * Count a to-be-yielded piece toward the total and return it. Throws if the
   * running total would exceed the byte cap (units: UTF-8 bytes).
   */
  admit(piece: string): string {
    this.totalBytes += utf8ByteLength(piece);
    if (this.totalBytes > this.maxTotalOutputBytes) {
      throw new StreamError(
        "limit",
        `Total response exceeded ${this.maxTotalOutputBytes} bytes (UTF-8) — aborting`
      );
    }
    return piece;
  }

  get bytes(): number {
    return this.totalBytes;
  }
}

/**
 * Incremental line framer for newline-delimited protocols (SSE lines, NDJSON).
 * Text goes in exactly as the transport delivered it; complete frames come out
 * one at a time, so the result does not depend on how the text was split.
 *
 * Limits (UTF-16 code units == string.length), each with its own message:
 *   * one complete frame longer than `maxFrameChars`;
 *   * an unfinished remainder (no delimiter yet) longer than `maxFrameChars`.
 * Frames that precede an oversized one in the same read are still delivered.
 */
export class LineFramer {
  private rest = "";

  constructor(
    private readonly maxFrameChars: number,
    private readonly who: string
  ) {}

  /** Feed decoded text; yields every frame it completes, without its "\n". */
  *push(text: string): Generator<string, void, undefined> {
    // The held remainder is known to contain no delimiter: resume the search
    // where the new text starts instead of rescanning it on every read.
    const scanFrom = this.rest.length;
    const buf = this.rest + text;
    this.rest = "";
    let start = 0;
    let nl = buf.indexOf("\n", scanFrom);
    while (nl >= 0) {
      if (nl - start > this.maxFrameChars) {
        throw new StreamError(
          "limit",
          `${this.who} response frame exceeded ${this.maxFrameChars} code units — aborting`
        );
      }
      yield buf.slice(start, nl);
      start = nl + 1;
      nl = buf.indexOf("\n", start);
    }
    const rest = buf.slice(start);
    if (rest.length > this.maxFrameChars) {
      throw new StreamError(
        "limit",
        `${this.who} response buffer exceeded ${this.maxFrameChars} code units without a line delimiter — aborting`
      );
    }
    this.rest = rest;
  }

  /** The unfinished remainder at end of input (already within the limit). */
  finish(): string {
    const rest = this.rest;
    this.rest = "";
    return rest;
  }
}

/** What a provider's frame parser reports for ONE frame. */
export interface FrameResult {
  /** Text to yield (already admitted by the OutputAccountant). */
  piece?: string;
  /** True when this frame is the provider's terminal signal. */
  done?: boolean;
}

export interface StreamRequest {
  /** Name used in messages: "Provider" (BYOK) or "Ollama". */
  who: string;
  /** Issue the request with the composed signal. */
  send(signal: AbortSignal): Promise<Response>;
  /** The caller's signal (user cancellation), if any. */
  userSignal: AbortSignal | undefined;
  /** Wall-clock limit for the whole request, milliseconds. */
  timeoutMs: number;
  /** Per-frame / unfinished-remainder limit, UTF-16 code units. */
  maxFrameChars: number;
  /** Total yielded output limit, UTF-8 bytes. */
  maxTotalOutputBytes: number;
  /**
   * Parse ONE frame (delimited or final residual). Must route content through
   * `acct.admit`, and throw StreamError("provider-error") for an error frame.
   */
  handleFrame(frame: string, acct: OutputAccountant): FrameResult;
}

function errorName(e: unknown): string {
  return e !== null && typeof e === "object"
    ? String((e as { name?: unknown }).name ?? "")
    : "";
}
function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/**
 * Run one streamed completion. Yields text as frames complete and returns
 * normally ONLY after the provider's terminal signal. Every other ending is a
 * StreamError: text yielded before it is partial output, never a finished
 * answer. The reader is cancelled AND released on every exit path.
 */
export async function* streamCompletion(req: StreamRequest): AsyncGenerator<string, void, undefined> {
  // Compose the caller's AbortSignal with a wall-clock timeout so a stalled
  // server (hangs after 200, never terminates the stream) cannot hold the
  // request open indefinitely.
  const timeout = AbortSignal.timeout(req.timeoutMs);
  const signal = req.userSignal ? AbortSignal.any([req.userSignal, timeout]) : timeout;
  let streaming = false;

  /** Map whatever the transport threw onto the one failure vocabulary. */
  const classify = (e: unknown): StreamError => {
    if (e instanceof StreamError) return e;
    if (req.userSignal?.aborted) {
      return new StreamError("cancelled", "Request cancelled");
    }
    if (timeout.aborted || errorName(e) === "TimeoutError") {
      return new StreamError(
        "timeout",
        `${req.who} did not finish within ${Math.round(req.timeoutMs / 1000)} seconds`
      );
    }
    if (errorName(e) === "AbortError") {
      return new StreamError("cancelled", "Request cancelled");
    }
    return streaming
      ? new StreamError(
          "interrupted",
          `${req.who} connection was lost before the response finished (${errorMessage(e)})`
        )
      : new StreamError("provider-error", `${req.who} request failed: ${errorMessage(e)}`);
  };

  let res: Response;
  try {
    res = await req.send(signal);
  } catch (e) {
    throw classify(e);
  }
  if (!res.ok || !res.body) {
    throw new StreamError("provider-error", `${req.who} request failed: ${res.status}`);
  }
  streaming = true;
  const reader = res.body.getReader();
  // A STREAMING decoder: a multibyte character split across reads is held
  // until its remaining bytes arrive instead of being decoded as U+FFFD.
  const decoder = new TextDecoder();
  const framer = new LineFramer(req.maxFrameChars, req.who);
  // ONE accountant shared by delimited frames AND the final frame.
  const acct = new OutputAccountant(req.maxTotalOutputBytes);
  // Always cancel and release the reader in all exit paths (terminal signal,
  // interruption, limit, abort, consumer early-exit) so the response body is
  // not held open. cancel() and releaseLock() are distinct per the Streams spec.
  try {
    for (;;) {
      const { value, done } = await reader.read();
      // At end of input, flush the decoder: bytes of a character that never
      // completed surface as U+FFFD in the remainder rather than vanishing.
      const text = done ? decoder.decode() : decoder.decode(value, { stream: true });
      for (const frame of framer.push(text)) {
        const r = req.handleFrame(frame, acct);
        if (r.piece) yield r.piece;
        if (r.done) return;
      }
      if (done) break;
    }
    // Final residual frame (no trailing delimiter): SAME parser + SAME
    // accountant, so a last frame — content, error or the terminal signal
    // itself — is validated and counted like any other.
    const tail = req.handleFrame(framer.finish(), acct);
    if (tail.piece) yield tail.piece;
    if (tail.done) return;
    // The body ended cleanly but the provider never said it was finished.
    throw new StreamError(
      "interrupted",
      `${req.who} connection closed before the response finished`
    );
  } catch (e) {
    throw classify(e);
  } finally {
    // cancel() signals the server; releaseLock() releases the reader's hold on
    // the stream. Both are needed: cancel() alone does not always release.
    reader.cancel().catch(() => undefined);
    try { reader.releaseLock(); } catch { /* already released */ }
  }
}
