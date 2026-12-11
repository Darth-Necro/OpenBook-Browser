// SPDX-License-Identifier: MPL-2.0
// R4-06 tests: unified frame parsing + byte-accurate output accounting, the
// trailing-frame cap, multibyte units, and reader cleanup. Runs the REAL
// providers via node:test + type transform (deps-free).
import test from "node:test";
import assert from "node:assert/strict";
import { utf8ByteLength, OutputAccountant } from "../src/providers/streaming.js";
import { LocalOllamaProvider } from "../src/providers/ollama.js";
import { BringYourOwnKeyProvider } from "../src/providers/byok.js";

// --- utf8ByteLength ----------------------------------------------------------
test("utf8ByteLength counts real UTF-8 bytes", () => {
  assert.equal(utf8ByteLength("abc"), 3);
  assert.equal(utf8ByteLength("é"), 2); // U+00E9
  assert.equal(utf8ByteLength("€"), 3); // U+20AC
  assert.equal(utf8ByteLength("😀"), 4); // surrogate pair -> 4 bytes
  assert.equal(utf8ByteLength("中文"), 6); // 2 CJK * 3 bytes
});

test("utf8ByteLength matches TextEncoder incl. LONE surrogates (T2-18)", () => {
  const enc = new TextEncoder();
  const cases = [
    "", "a", "\ud800一" /* the audit case: lone high + CJK */,
    "\ud800" /* lone high */, "\udc00" /* stray low */,
    "😀" /* valid pair */, "abc€中😀\ud800x",
    "\ud800\ud800" /* two lone highs */, "\udfff\udc00",
  ];
  for (const s of cases) {
    assert.equal(utf8ByteLength(s), enc.encode(s).length, `mismatch for ${JSON.stringify(s)}`);
  }
  // Deterministic sweep over BMP + a few astral code points.
  for (let cp = 0; cp < 0x2000; cp += 7) {
    const s = String.fromCharCode(cp) + String.fromCharCode((cp * 13 + 5) & 0xffff);
    assert.equal(utf8ByteLength(s), enc.encode(s).length, `sweep mismatch cp=${cp}`);
  }
  for (const cp of [0x1f600, 0x10000, 0x10ffff, 0x1d11e]) {
    const s = String.fromCodePoint(cp);
    assert.equal(utf8ByteLength(s), enc.encode(s).length, `astral mismatch U+${cp.toString(16)}`);
  }
});

// --- OutputAccountant: exact 16,777,216 + tail boundary (R4-06) --------------
test("OutputAccountant admits up to the byte cap and rejects the +tail overrun", () => {
  const cap = 16_777_216;
  const acct = new OutputAccountant(cap);
  acct.admit("a".repeat(cap)); // exactly at the cap: allowed
  assert.equal(acct.bytes, cap);
  assert.throws(() => acct.admit("tail"), /exceeded 16777216 bytes/);
});

test("OutputAccountant counts UTF-8 bytes, not code units (CJK cannot slip a byte cap)", () => {
  const cap = 4_194_304; // 4 MiB in bytes
  const acct = new OutputAccountant(cap);
  // 1,500,000 CJK chars = 1.5M code units but 4.5M UTF-8 bytes -> must exceed.
  assert.throws(() => acct.admit("中".repeat(1_500_000)), /exceeded 4194304 bytes/);
});

// --- provider stream helpers -------------------------------------------------
function mockReaderResponse(chunks: string[]) {
  const enc = new TextEncoder();
  const byteChunks = chunks.map((c) => enc.encode(c));
  let i = 0;
  const rec = { cancelled: 0, released: 0 };
  const reader = {
    async read() {
      if (i < byteChunks.length) return { value: byteChunks[i++], done: false };
      return { value: undefined, done: true };
    },
    async cancel() { rec.cancelled++; },
    releaseLock() { rec.released++; }
  };
  const resp = { ok: true, body: { getReader: () => reader } };
  return { resp, rec };
}

async function collect(iter: AsyncIterable<string>): Promise<string[]> {
  const out: string[] = [];
  for await (const p of iter) out.push(p);
  return out;
}

/** Collect what a stream yields AND how it ended (undefined = returned normally). */
async function collectWithEnding(
  iter: AsyncIterable<string>
): Promise<{ pieces: string[]; kind: string | undefined }> {
  const pieces: string[] = [];
  try {
    for await (const p of iter) pieces.push(p);
  } catch (e) {
    return { pieces, kind: String((e as { kind?: unknown }).kind) };
  }
  return { pieces, kind: undefined };
}

// --- Ollama ------------------------------------------------------------------
test("ollama: normal streaming yields content in order", async () => {
  const { resp } = mockReaderResponse([
    '{"message":{"content":"Hel"}}\n',
    '{"message":{"content":"lo"}}\n',
    '{"done":true}\n'
  ]);
  const p = new LocalOllamaProvider("m", "http://localhost:11434", (async () => resp) as unknown as typeof fetch);
  assert.deepEqual(await collect(p.complete({ messages: [] })), ["Hel", "lo"]);
});

test("ollama: FINAL frame without trailing newline is parsed AND counted (tail unification)", async () => {
  // last frame has no "\n" and no done — the residual path must still yield it.
  const { resp } = mockReaderResponse([
    '{"message":{"content":"A"}}\n',
    '{"message":{"content":"B"}}' // no newline
  ]);
  const p = new LocalOllamaProvider("m", "http://localhost:11434", (async () => resp) as unknown as typeof fetch);
  const r = await collectWithEnding(p.complete({ messages: [] }));
  assert.deepEqual(r.pieces, ["A", "B"]);
  // ...and because the body ended without `"done": true`, the stream is
  // reported as interrupted instead of returning as if it had completed.
  assert.equal(r.kind, "interrupted");
});

test("ollama: a FINAL done frame without trailing newline completes the stream", async () => {
  const { resp } = mockReaderResponse([
    '{"message":{"content":"A"}}\n',
    '{"message":{"content":"B"},"done":true}' // no newline
  ]);
  const p = new LocalOllamaProvider("m", "http://localhost:11434", (async () => resp) as unknown as typeof fetch);
  const r = await collectWithEnding(p.complete({ messages: [] }));
  assert.deepEqual(r.pieces, ["A", "B"]);
  assert.equal(r.kind, undefined);
});

test("ollama: trailing error frame is surfaced (same path as delimited frames)", async () => {
  const { resp } = mockReaderResponse([
    '{"message":{"content":"A"}}\n',
    '{"error":"tail failure"}' // final frame, no newline
  ]);
  const p = new LocalOllamaProvider("m", "http://localhost:11434", (async () => resp) as unknown as typeof fetch);
  await assert.rejects(async () => { await collect(p.complete({ messages: [] })); }, /tail failure/);
});

test("ollama: malformed and non-object frames are an explicit PROTOCOL error, not silently skipped", async () => {
  // DELIBERATE CHANGE (Track C): this test used to assert that "not json", "null"
  // and "123" lines were skipped and the stream still finished with "ok". A
  // skipped frame is a dropped piece of the answer presented as complete, so
  // each is now a StreamError("protocol") and what was yielded before it stays
  // as labelled partial output. Blank lines (legitimate padding) are still fine.
  for (const bad of ["not json\n", "null\n", "123\n", "[1]\n"]) {
    const { resp } = mockReaderResponse([
      '{"message":{"content":"ok"}}\n',
      "\n",
      bad,
      '{"message":{"content":"never"}}\n',
      '{"done":true}\n'
    ]);
    const p = new LocalOllamaProvider("m", "http://localhost:11434", (async () => resp) as unknown as typeof fetch);
    const r = await collectWithEnding(p.complete({ messages: [] }));
    assert.deepEqual(r.pieces, ["ok"], `partial output before ${JSON.stringify(bad)} is kept, nothing after it`);
    assert.equal(r.kind, "protocol", `${JSON.stringify(bad)} must end the stream as a protocol error`);
  }
});

test("ollama: consumer early-exit cancels AND releases the reader", async () => {
  const { resp, rec } = mockReaderResponse([
    '{"message":{"content":"A"}}\n',
    '{"message":{"content":"B"}}\n'
  ]);
  const p = new LocalOllamaProvider("m", "http://localhost:11434", (async () => resp) as unknown as typeof fetch);
  for await (const _piece of p.complete({ messages: [] })) {
    break; // early exit after first chunk
  }
  assert.equal(rec.cancelled, 1, "reader.cancel() must run on early exit");
  assert.equal(rec.released, 1, "reader.releaseLock() must run on early exit");
});

// --- BYOK (SSE) --------------------------------------------------------------
test("byok: normal SSE streaming yields deltas, [DONE] ends", async () => {
  const { resp } = mockReaderResponse([
    'data: {"choices":[{"delta":{"content":"Hi"}}]}\n',
    'data: {"choices":[{"delta":{"content":"!"}}]}\n',
    "data: [DONE]\n"
  ]);
  const p = new BringYourOwnKeyProvider("https://api.example/v1", "k", "m", (async () => resp) as unknown as typeof fetch);
  assert.deepEqual(await collect(p.complete({ messages: [] })), ["Hi", "!"]);
});

test("byok: FINAL SSE frame without trailing newline is parsed (tail unification)", async () => {
  const { resp } = mockReaderResponse([
    'data: {"choices":[{"delta":{"content":"X"}}]}\n',
    'data: {"choices":[{"delta":{"content":"Y"}}]}' // no newline, no [DONE]
  ]);
  const p = new BringYourOwnKeyProvider("https://api.example/v1", "k", "m", (async () => resp) as unknown as typeof fetch);
  const r = await collectWithEnding(p.complete({ messages: [] }));
  assert.deepEqual(r.pieces, ["X", "Y"]);
  // ...and because the body ended without `data: [DONE]`, the stream is
  // reported as interrupted instead of returning as if it had completed.
  assert.equal(r.kind, "interrupted");
});

test("byok: a FINAL [DONE] without trailing newline completes the stream", async () => {
  const { resp } = mockReaderResponse([
    'data: {"choices":[{"delta":{"content":"X"}}]}\n',
    "data: [DONE]" // no newline
  ]);
  const p = new BringYourOwnKeyProvider("https://api.example/v1", "k", "m", (async () => resp) as unknown as typeof fetch);
  const r = await collectWithEnding(p.complete({ messages: [] }));
  assert.deepEqual(r.pieces, ["X"]);
  assert.equal(r.kind, undefined);
});

test("byok: null choice / null delta are skipped safely", async () => {
  const { resp } = mockReaderResponse([
    'data: {"choices":[null]}\n',
    'data: {"choices":[{"delta":null}]}\n',
    'data: {"choices":[{"delta":{"content":"ok"}}]}\n',
    "data: [DONE]\n"
  ]);
  const p = new BringYourOwnKeyProvider("https://api.example/v1", "k", "m", (async () => resp) as unknown as typeof fetch);
  assert.deepEqual(await collect(p.complete({ messages: [] })), ["ok"]);
});

test("byok: error frame is surfaced", async () => {
  const { resp } = mockReaderResponse([
    'data: {"error":{"message":"bad key"}}\n'
  ]);
  const p = new BringYourOwnKeyProvider("https://api.example/v1", "k", "m", (async () => resp) as unknown as typeof fetch);
  await assert.rejects(async () => { await collect(p.complete({ messages: [] })); }, /bad key/);
});

test("byok: consumer early-exit cancels AND releases the reader", async () => {
  const { resp, rec } = mockReaderResponse([
    'data: {"choices":[{"delta":{"content":"A"}}]}\n',
    'data: {"choices":[{"delta":{"content":"B"}}]}\n'
  ]);
  const p = new BringYourOwnKeyProvider("https://api.example/v1", "k", "m", (async () => resp) as unknown as typeof fetch);
  for await (const _piece of p.complete({ messages: [] })) break;
  assert.equal(rec.cancelled, 1);
  assert.equal(rec.released, 1);
});
