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

/** Exact UTF-8 byte length of a JS string, without allocating an encoded copy. */
export function utf8ByteLength(s: string): number {
  let bytes = 0;
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x80) {
      bytes += 1;
    } else if (code < 0x800) {
      bytes += 2;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      // high surrogate: a full code point is 4 UTF-8 bytes; consume the pair.
      bytes += 4;
      i++;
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
