// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — shared streaming limits + output accounting (R4-06).
//
// Both providers must route the normal (delimited) frames AND the final,
// unterminated frame through ONE accounting path, and must label resource
// limits with an accurate unit. The audit found:
//   * Ollama's trailing-frame parser yielded content WITHOUT counting it toward
//     the total-output cap (a bounded overrun past the stated limit), and
//   * the limits were named/reported as bytes/MiB but measured string.length
//     (UTF-16 code units), so a multibyte (e.g. CJK) response far larger in
//     bytes slipped under a "4 MiB" cap.
//
// This module fixes both by defining the units explicitly:
//   * total OUTPUT is capped in UTF-8 BYTES (utf8ByteLength), counted the same
//     way for delimited and final frames via OutputAccountant.admit(), and
//   * the in-memory unparsed BUFFER is capped in UTF-16 code units (a direct
//     memory guard; string.length), and the message says so.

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
      throw new Error(
        `Total response exceeded ${this.maxTotalOutputBytes} bytes (UTF-8) — aborting`
      );
    }
    return piece;
  }

  get bytes(): number {
    return this.totalBytes;
  }
}

/** Guard the in-memory unparsed buffer (units: UTF-16 code units == string.length). */
export function assertBufferWithinLimit(
  buffer: string,
  maxChars: number,
  who: string
): void {
  if (buffer.length > maxChars) {
    throw new Error(
      `${who} response buffer exceeded ${maxChars} code units without a line delimiter — aborting`
    );
  }
}
