// SPDX-License-Identifier: MPL-2.0
// Chunk-boundary independence. Where the network happens to split a response
// into reads is not part of the protocol, so the SAME bytes must produce the
// SAME output and the SAME completion status however they are delivered:
// all at once, one frame per read, cut inside a frame delimiter, or cut inside
// a multibyte UTF-8 character. Resource limits apply to what a frame IS (one
// frame, the unfinished remainder, the cumulative output), never to how many
// complete frames one read happened to carry.

import {
  byteFetch,
  makeProvider,
  drain,
  contentFrame,
  terminalFrame,
  delimiter,
  type Format,
  type Drained
} from './streamfixtures';

/**
 * Frames in the fixture. BYOK uses the reviewed case exactly: 1,000 frames of
 * 1,024 characters (1,024,000 characters of output). Ollama's limits are four
 * times larger, so its fixture is scaled to cross its own limit the same way.
 */
const FRAMES: Record<Format, number> = { byok: 1000, ollama: 4200 };
const CONTENT_CHARS = 1024;
/** Per-frame limit, UTF-16 code units (BYOK 1 MiB, Ollama 4 MiB). */
const FRAME_LIMIT: Record<Format, number> = { byok: 1_048_576, ollama: 4_194_304 };
/** Cumulative output limit, UTF-8 bytes (BYOK 4 MiB, Ollama 16 MiB). */
const OUTPUT_LIMIT: Record<Format, number> = { byok: 4_194_304, ollama: 16_777_216 };

interface Fixture {
  /** The whole response body, as text. */
  wire: string;
  /** The same body, as the bytes a server would send. */
  bytes: Uint8Array;
  /** Each frame WITH its delimiter (the terminal marker is the last one). */
  frames: string[];
  /** The text a correct parser yields. */
  expected: string;
}

/**
 * THE shared fixture: N content frames, each carrying exactly 1,024 UTF-16 code
 * units of text, followed by the format's terminal marker. With its framing
 * the whole body is LARGER than the per-frame limit, although no single frame
 * comes near it. The content mixes 1-, 2-, 3- and 4-byte UTF-8 characters so a
 * byte-level cut can land inside one.
 */
function makeFixture(format: Format, eol = '\n'): Fixture {
  const d = delimiter(format).replace(/\n/g, eol);
  const frames: string[] = [];
  let expected = '';
  for (let i = 0; i < FRAMES[format]; i++) {
    const head = `#${i} é中😀 `;
    const content = head + 'x'.repeat(CONTENT_CHARS - head.length);
    frames.push(contentFrame(format, content) + d);
    expected += content;
  }
  frames.push(terminalFrame(format) + d);
  const wire = frames.join('');
  return { wire, bytes: new TextEncoder().encode(wire), frames, expected };
}

/** Cut `bytes` at the given ascending offsets. */
function cutAt(bytes: Uint8Array, offsets: number[]): Uint8Array[] {
  const out: Uint8Array[] = [];
  let from = 0;
  for (const to of [...offsets, bytes.length]) {
    if (to > from) out.push(bytes.subarray(from, to));
    from = to;
  }
  return out;
}

function isContinuationByte(b: number): boolean {
  return (b & 0xc0) === 0x80;
}

async function run(format: Format, chunks: Uint8Array[]): Promise<Drained & { cancelled: number; released: number }> {
  const { fetch: f, rec } = byteFetch(chunks);
  const r = await drain(makeProvider(format, f));
  return { ...r, cancelled: rec.cancelled, released: rec.released };
}

describe.each<Format>(['byok', 'ollama'])('%s: chunk-boundary independence', (format) => {
  const fx = makeFixture(format);
  const enc = new TextEncoder();

  it('the fixture is N frames of 1,024 characters, and as a whole exceeds the frame limit', () => {
    expect(fx.frames).toHaveLength(FRAMES[format] + 1);
    expect(fx.expected.length).toBe(FRAMES[format] * 1024);
    if (format === 'byok') expect(fx.expected.length).toBe(1_024_000);
    expect(fx.wire.length).toBeGreaterThan(FRAME_LIMIT[format]);
    expect(Math.max(...fx.frames.map((f) => f.length))).toBeLessThan(2048);
  });

  it('one frame per read: complete, with the expected output', async () => {
    const r = await run(format, fx.frames.map((f) => enc.encode(f)));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe(fx.expected);
  });

  it('the IDENTICAL bytes in ONE read: complete, with the identical output', async () => {
    const r = await run(format, [fx.bytes]);
    expect(r.message).toBe('');
    expect(r.error).toBeUndefined();
    expect(r.text).toBe(fx.expected);
    expect(r.cancelled).toBe(1);
    expect(r.released).toBe(1);
  });

  it('split INSIDE every delimiter: identical output and status', async () => {
    // Cut one byte before the end of each frame, i.e. inside the SSE "\n\n"
    // (between its two newlines) or immediately before the NDJSON "\n".
    const offsets: number[] = [];
    let at = 0;
    for (const f of fx.frames) {
      at += enc.encode(f).length;
      offsets.push(at - 1);
    }
    const chunks = cutAt(fx.bytes, offsets);
    expect(chunks.length).toBe(fx.frames.length + 1);
    const r = await run(format, chunks);
    expect(r.error).toBeUndefined();
    expect(r.text).toBe(fx.expected);
  });

  it('split inside a CRLF delimiter: identical output and status', async () => {
    const crlf = makeFixture(format, '\r\n');
    const offsets: number[] = [];
    let at = 0;
    for (const f of crlf.frames) {
      at += enc.encode(f).length;
      offsets.push(at - 1); // between the final "\r" and "\n"
    }
    const r = await run(format, cutAt(crlf.bytes, offsets));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe(crlf.expected);
  });

  it('split INSIDE multibyte characters: identical output and status', async () => {
    // Cut inside the 2-byte, 3-byte and 4-byte character of every frame.
    const offsets: number[] = [];
    let at = 0;
    for (const f of fx.frames.slice(0, FRAMES[format])) {
      const prefix = (ch: string): number => enc.encode(f.slice(0, f.indexOf(ch))).length;
      offsets.push(at + prefix('é') + 1, at + prefix('中') + 2, at + prefix('😀') + 2);
      at += enc.encode(f).length;
    }
    for (const o of offsets) expect(isContinuationByte(fx.bytes[o])).toBe(true);
    const r = await run(format, cutAt(fx.bytes, offsets));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe(fx.expected);
    expect(r.text).not.toContain('�');
  });

  it('a fixed read size that ignores every boundary: identical output and status', async () => {
    const offsets: number[] = [];
    for (let o = 4093; o < fx.bytes.length; o += 4093) offsets.push(o);
    expect(offsets.some((o) => isContinuationByte(fx.bytes[o]))).toBe(true);
    const r = await run(format, cutAt(fx.bytes, offsets));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe(fx.expected);
  });

  it('a truncated multibyte character at the end of the body is not silently dropped', async () => {
    const body = enc.encode(contentFrame(format, 'ok') + delimiter(format));
    const euro = enc.encode('€'); // 3 bytes; send only 2 and disconnect
    const cutBody = new Uint8Array(body.length + 2);
    cutBody.set(body);
    cutBody.set(euro.subarray(0, 2), body.length);
    const r = await run(format, [cutBody]);
    expect(r.text).toBe('ok');
    expect(r.kind).toBe('interrupted');
  });
});

describe.each<Format>(['byok', 'ollama'])('%s: limits fail for the intended reason', (format) => {
  const d = delimiter(format);
  const enc = new TextEncoder();
  const limit = FRAME_LIMIT[format];

  it('an OVERSIZED FRAME is refused as a frame-size failure, even batched with valid frames', async () => {
    const ok = contentFrame(format, 'ok') + d;
    const huge = contentFrame(format, 'y'.repeat(limit)) + d; // complete, but over the limit
    const r = await run(format, [enc.encode(ok + huge + terminalFrame(format) + d)]);
    expect(r.text).toBe('ok');
    expect(r.kind).toBe('limit');
    expect(r.message).toMatch(/frame/i);
    expect(r.message).toContain(String(limit));
    expect(r.message).toMatch(/code units/);
    expect(r.message).not.toMatch(/Total response/);
    expect(r.cancelled).toBe(1);
    expect(r.released).toBe(1);
  });

  it('a frame exactly AT the limit is accepted', async () => {
    const overhead = contentFrame(format, '').length;
    const atLimit = contentFrame(format, 'y'.repeat(limit - overhead));
    expect(atLimit.length).toBe(limit);
    const r = await run(format, [enc.encode(atLimit + d + terminalFrame(format) + d)]);
    expect(r.error).toBeUndefined();
    expect(r.text.length).toBe(limit - overhead);
  });

  it('OVERSIZED UNFINISHED input is refused as an undelimited-input failure', async () => {
    // Valid frames, then an endless line that never reaches a delimiter,
    // arriving in reads that are each far below the limit.
    const ok = contentFrame(format, 'ok') + d;
    const piece = enc.encode('z'.repeat(65_536));
    const chunks = [enc.encode(ok)];
    for (let n = 0; n <= limit; n += 65_536) chunks.push(piece);
    const r = await run(format, chunks);
    expect(r.text).toBe('ok');
    expect(r.kind).toBe('limit');
    expect(r.message).toMatch(/without a (line )?delimiter/i);
    expect(r.message).toContain(String(limit));
    expect(r.message).not.toMatch(/Total response/);
    expect(r.cancelled).toBe(1);
    expect(r.released).toBe(1);
  });

  it('EXCESSIVE CUMULATIVE output is refused as a total-output failure (UTF-8 bytes)', async () => {
    // Every frame is far below the per-frame limit; only the running total
    // crosses the cap. Multibyte text: 3 UTF-8 bytes per code unit.
    const cap = OUTPUT_LIMIT[format];
    const content = '中'.repeat(100_000); // 100,000 code units = 300,000 bytes
    const frame = enc.encode(contentFrame(format, content) + d);
    const needed = Math.floor(cap / 300_000) + 1;
    const chunks: Uint8Array[] = [];
    for (let i = 0; i < needed; i++) chunks.push(frame);
    chunks.push(enc.encode(terminalFrame(format) + d));
    const r = await run(format, chunks);
    expect(r.kind).toBe('limit');
    expect(r.message).toMatch(/Total response exceeded/);
    expect(r.message).toContain(`${cap} bytes (UTF-8)`);
    expect(r.message).not.toMatch(/frame/i);
    // Everything admitted before the cap was delivered, and nothing past it.
    expect(r.pieces.length).toBe(needed - 1);
    expect(r.cancelled).toBe(1);
    expect(r.released).toBe(1);
  });

  it('the same cumulative overrun in ONE read fails for the same reason', async () => {
    const cap = OUTPUT_LIMIT[format];
    const content = '中'.repeat(100_000);
    const needed = Math.floor(cap / 300_000) + 1;
    const body = (contentFrame(format, content) + d).repeat(needed) + terminalFrame(format) + d;
    const r = await run(format, [enc.encode(body)]);
    expect(r.kind).toBe('limit');
    expect(r.message).toMatch(/Total response exceeded/);
    expect(r.pieces.length).toBe(needed - 1);
  });
});
