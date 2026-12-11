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
  /** A local resource limit (frame size / total output / bytes read) was exceeded. */
  | "limit"
  /**
   * The body was not the protocol it claimed to be: a frame that should have
   * carried JSON did not parse, or was JSON of the wrong shape. Text yielded
   * before it is partial output. Never silently skipped: a dropped frame is a
   * dropped piece of the answer presented as if it were complete.
   */
  | "protocol";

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

/** A framer turns decoded text into complete frames, independent of read boundaries. */
export interface Framer {
  /** Feed decoded text; yields every frame it completes. */
  push(text: string): Generator<string, void, undefined>;
  /** Frames still held at end of input (an unterminated tail), already within limits. */
  finish(): string[];
}

/**
 * Incremental line framer for NDJSON. Text goes in exactly as the transport
 * delivered it; complete frames come out one at a time, so the result does not
 * depend on how the text was split.
 *
 * LINEAR time: the unfinished remainder is kept as a list of chunks and only
 * the NEW text is scanned for the delimiter, so a peer that dribbles one byte
 * per read cannot make the framer re-copy and re-scan everything it has held.
 *
 * Limits (UTF-16 code units == string.length), each with its own message:
 *   * one complete frame longer than `maxFrameChars`;
 *   * an unfinished remainder (no delimiter yet) longer than `maxFrameChars`.
 * Frames that precede an oversized one in the same read are still delivered.
 */
export class LineFramer implements Framer {
  private parts: string[] = [];
  private restLen = 0;

  constructor(
    private readonly maxFrameChars: number,
    private readonly who: string
  ) {}

  *push(text: string): Generator<string, void, undefined> {
    let start = 0;
    let nl = text.indexOf("\n", start);
    while (nl >= 0) {
      if (this.restLen + (nl - start) > this.maxFrameChars) {
        throw new StreamError(
          "limit",
          `${this.who} response frame exceeded ${this.maxFrameChars} code units — aborting`
        );
      }
      const head = text.slice(start, nl);
      const frame = this.parts.length === 0 ? head : this.parts.join("") + head;
      this.parts = [];
      this.restLen = 0;
      yield frame;
      start = nl + 1;
      nl = text.indexOf("\n", start);
    }
    if (start < text.length) {
      const tail = start === 0 ? text : text.slice(start);
      this.restLen += tail.length;
      if (this.restLen > this.maxFrameChars) {
        throw new StreamError(
          "limit",
          `${this.who} response buffer exceeded ${this.maxFrameChars} code units without a line delimiter — aborting`
        );
      }
      this.parts.push(tail);
    }
  }

  finish(): string[] {
    const rest = this.parts.join("");
    this.parts = [];
    this.restLen = 0;
    return rest === "" ? [] : [rest];
  }
}

/**
 * Server-Sent Events assembly (WHATWG HTML, "Server-sent events"), to the
 * extent a completion client needs it. Text in; one string per DISPATCHED EVENT
 * out — the event's `data` lines joined with "\n" — so a JSON payload split
 * across several `data:` lines is decoded as ONE document instead of as
 * fragments that each fail to parse.
 *
 *   * line endings: CRLF, LF and a lone CR are all terminators (a CR at the end
 *     of one read followed by LF at the start of the next is ONE terminator);
 *   * a leading BOM is ignored; a line starting with ":" is a comment
 *     (heartbeat) and ignored; `event`/`id`/`retry` and unknown fields are
 *     ignored; one leading space after the colon is dropped;
 *   * an event is dispatched at the empty line that ends it. An event with no
 *     `data` field is not dispatched.
 *
 * TWO documented tolerances beyond the spec, both for servers/proxies seen in
 * the wild and for this repo's own fixtures:
 *   * the moment the `data` gathered so far is a COMPLETE value (a JSON
 *     document or `[DONE]`) the event is dispatched without waiting for the
 *     blank line, so servers that omit the blank line between events (or stall
 *     before sending it) still stream; a payload that is not yet complete JSON
 *     keeps accumulating until its last line. (The completeness probe runs at
 *     most MAX_PROBES times per event, so it is bounded work.)
 *   * at end of input an undispatched event that holds data is dispatched
 *     rather than discarded, so a final frame without its blank line is parsed
 *     by the same path as every other frame.
 *
 * Linear time: the line under construction is a chunk list and only new text is
 * scanned. Limits are as in LineFramer, applied to a line and to an event.
 */
export class SseFramer implements Framer {
  private parts: string[] = [];
  private restLen = 0;
  private pendingCr = false;
  private bomChecked = false;
  private data: string[] = [];
  private dataLen = 0;
  private probes = 0;
  private static readonly MAX_PROBES = 16;
  private static readonly TERMINATOR = /[\r\n]/g;

  constructor(
    private readonly maxFrameChars: number,
    private readonly who: string
  ) {}

  private frameTooLong(): StreamError {
    return new StreamError(
      "limit",
      `${this.who} response frame exceeded ${this.maxFrameChars} code units — aborting`
    );
  }

  /** True when the data gathered so far is already a whole value (bounded work per event). */
  private looksComplete(): boolean {
    if (this.probes >= SseFramer.MAX_PROBES) return false;
    this.probes++;
    const joined = this.data.join("\n").trim();
    if (joined === "[DONE]") return true;
    try {
      JSON.parse(joined);
      return true;
    } catch {
      return false;
    }
  }

  private dispatch(): string | null {
    if (this.data.length === 0) return null;
    const out = this.data.join("\n");
    this.data = [];
    this.dataLen = 0;
    this.probes = 0;
    return out;
  }

  /** Process one complete line; returns a dispatched event, if any. */
  private line(line: string): string | null {
    if (line === "") return this.dispatch();
    if (line.charCodeAt(0) === 0x3a /* ":" */) return null; // comment / heartbeat
    const colon = line.indexOf(":");
    const field = colon < 0 ? line : line.slice(0, colon);
    if (field !== "data") return null;
    let value = colon < 0 ? "" : line.slice(colon + 1);
    if (value.charCodeAt(0) === 0x20) value = value.slice(1);
    this.dataLen += value.length + 1;
    if (this.dataLen > this.maxFrameChars) throw this.frameTooLong();
    this.data.push(value);
    return this.looksComplete() ? this.dispatch() : null;
  }

  *push(text: string): Generator<string, void, undefined> {
    let pos = 0;
    if (!this.bomChecked && text.length > 0) {
      this.bomChecked = true;
      if (text.charCodeAt(0) === 0xfeff) pos = 1;
    }
    if (this.pendingCr) {
      if (pos < text.length) {
        this.pendingCr = false;
        if (text.charCodeAt(pos) === 0x0a) pos++;
      }
    }
    const re = SseFramer.TERMINATOR;
    re.lastIndex = pos;
    for (;;) {
      const m = re.exec(text);
      if (m === null) break;
      const end = m.index;
      if (this.restLen + (end - pos) > this.maxFrameChars) throw this.frameTooLong();
      const head = text.slice(pos, end);
      const full = this.parts.length === 0 ? head : this.parts.join("") + head;
      this.parts = [];
      this.restLen = 0;
      const ev = this.line(full);
      if (ev !== null) yield ev;
      pos = end + 1;
      if (text.charCodeAt(end) === 0x0d) {
        // CR: swallow an immediately following LF (CRLF is one terminator).
        if (pos < text.length) {
          if (text.charCodeAt(pos) === 0x0a) pos++;
        } else {
          this.pendingCr = true;
        }
      }
      re.lastIndex = pos;
    }
    if (pos < text.length) {
      const tail = pos === 0 ? text : text.slice(pos);
      this.restLen += tail.length;
      if (this.restLen > this.maxFrameChars) {
        throw new StreamError(
          "limit",
          `${this.who} response buffer exceeded ${this.maxFrameChars} code units without a line delimiter — aborting`
        );
      }
      this.parts.push(tail);
    }
  }

  finish(): string[] {
    const out: string[] = [];
    const rest = this.parts.join("");
    this.parts = [];
    this.restLen = 0;
    if (rest !== "") {
      const ev = this.line(rest);
      if (ev !== null) out.push(ev);
    }
    const last = this.dispatch();
    if (last !== null) out.push(last);
    return out;
  }
}

/**
 * Make provider-supplied text safe to show in a status line: control characters
 * (including newlines and ANSI escapes) become spaces and the length is capped.
 * The text is still the SERVER's words, so callers prefix it as such.
 */
export function sanitizeServerText(text: string, max = 300): string {
  // eslint-disable-next-line no-control-regex
  const flat = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max)}…` : flat;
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
  /** How the body is cut into frames: SSE events or newline-delimited JSON. */
  framing: "sse" | "ndjson";
  /** Per-frame / unfinished-remainder limit, UTF-16 code units. */
  maxFrameChars: number;
  /**
   * Total bytes read from the body, whatever they carry. Output caps only count
   * CONTENT, so a peer streaming comments or empty frames would otherwise be
   * bounded by the wall clock alone. Default: 4x maxTotalOutputBytes.
   */
  maxTotalReadBytes?: number;
  /** Total yielded output limit, UTF-8 bytes. */
  maxTotalOutputBytes: number;
  /**
   * Parse ONE frame (delimited or final residual). Must route content through
   * `acct.admit`, and throw StreamError("provider-error") for an error frame.
   * `isTail` is true for the unterminated residual at end of input: a frame that
   * does not parse THERE was cut off by the end of the body (an interruption),
   * whereas the same text in a complete, delimited frame is a protocol error.
   */
  handleFrame(frame: string, acct: OutputAccountant, isTail: boolean): FrameResult;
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
  const framer: Framer =
    req.framing === "sse"
      ? new SseFramer(req.maxFrameChars, req.who)
      : new LineFramer(req.maxFrameChars, req.who);
  const maxRead = req.maxTotalReadBytes ?? req.maxTotalOutputBytes * 4;
  let bytesRead = 0;
  // ONE accountant shared by delimited frames AND the final frame.
  const acct = new OutputAccountant(req.maxTotalOutputBytes);
  // Always cancel and release the reader in all exit paths (terminal signal,
  // interruption, limit, abort, consumer early-exit) so the response body is
  // not held open. cancel() and releaseLock() are distinct per the Streams spec.
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (value) {
        bytesRead += value.byteLength;
        if (bytesRead > maxRead) {
          throw new StreamError(
            "limit",
            `${req.who} sent more than ${maxRead} bytes in total — aborting`
          );
        }
      }
      // At end of input, flush the decoder: bytes of a character that never
      // completed surface as U+FFFD in the remainder rather than vanishing.
      const text = done ? decoder.decode() : decoder.decode(value, { stream: true });
      for (const frame of framer.push(text)) {
        const r = req.handleFrame(frame, acct, false);
        if (r.piece) yield r.piece;
        if (r.done) return;
      }
      if (done) break;
    }
    // Final residual frame (no trailing delimiter): SAME parser + SAME
    // accountant, so a last frame — content, error or the terminal signal
    // itself — is validated and counted like any other.
    for (const frame of framer.finish()) {
      const tail = req.handleFrame(frame, acct, true);
      if (tail.piece) yield tail.piece;
      if (tail.done) return;
    }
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
