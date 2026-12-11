// SPDX-License-Identifier: MPL-2.0
// Streaming contract (item 5): the same logical stream must decode identically
// however the network cuts it, a malformed middle can never be followed by a
// successful completion, and every ending is classified. Driven through the
// production providers (SSE for BYOK, NDJSON for Ollama) with a fake body reader.
import test from "node:test";
import assert from "node:assert/strict";
import { LocalOllamaProvider } from "../src/providers/ollama.js";
import { BringYourOwnKeyProvider } from "../src/providers/byok.js";

const enc = new TextEncoder();
function body(chunks: Uint8Array[], opts: { hang?: boolean; onCancel?: () => void; signal?: AbortSignal } = {}) {
  let i = 0;
  let stopHang: (() => void) | undefined;
  const reader = {
    async read(): Promise<{ value?: Uint8Array; done: boolean }> {
      if (i < chunks.length) return { value: chunks[i++], done: false };
      // a real fetch body errors with AbortError when the request's signal fires
      if (opts.hang) await new Promise<void>((r, j) => { stopHang = r; if (opts.signal?.aborted) j(new DOMException("aborted", "AbortError")); opts.signal?.addEventListener("abort", () => j(new DOMException("aborted", "AbortError"))); });
      return { value: undefined, done: true };
    },
    async cancel() { opts.onCancel?.(); stopHang?.(); },
    releaseLock() {}
  };
  return { ok: true, status: 200, body: { getReader: () => reader } };
}
const byokOf = (chunks: Uint8Array[], signal?: AbortSignal, o = {}) =>
  new BringYourOwnKeyProvider("https://api.openai.com/v1", "k", "m", (async () => body(chunks, o)) as unknown as typeof fetch).complete({ messages: [], signal });
const ollamaOf = (chunks: Uint8Array[], signal?: AbortSignal, o = {}) =>
  new LocalOllamaProvider("m", "http://localhost:11434", (async () => body(chunks, o)) as unknown as typeof fetch).complete({ messages: [], signal });

async function run(iter: AsyncIterable<string>) {
  const pieces: string[] = [];
  try {
    for await (const p of iter) pieces.push(p);
    return { pieces, kind: undefined as string | undefined };
  } catch (e) {
    return { pieces, kind: (e as { kind?: string }).kind ?? "other:" + (e as Error).message };
  }
}
const sse = (t: string) => `data: ${JSON.stringify({ choices: [{ delta: { content: t } }] })}\n\n`;
const nd = (t: string) => JSON.stringify({ message: { content: t } }) + "\n";
const cut = (bytes: Uint8Array, at: number[]) => {
  const out: Uint8Array[] = [];
  let prev = 0;
  for (const p of [...at, bytes.length]) { if (p > prev) out.push(bytes.slice(prev, p)); prev = p; }
  return out;
};

const SSE_TEXT =
  ": keep-alive\r\n\r\n" +
  "event: message\r\nid: 1\r\n" + sse("héllo ") +
  `data: {"choices":[{"delta":\r\ndata: {"content":"wör"}}]}\r\n\r\n` + // multi-line data
  `data: ${JSON.stringify({ usage: { total_tokens: 3 }, choices: [] })}\r\n\r\n` + // usage event
  sse("ld \u{1F600}") + "data: [DONE]\r\n\r\n";
const SSE_EXPECT = ["héllo ", "wör", "ld \u{1F600}"];
const ND_TEXT = nd("héllo ") + nd("wör") + JSON.stringify({ message: { content: "ld \u{1F600}" } }) + "\n" +
  JSON.stringify({ done: true, eval_count: 3, total_duration: 1 }) + "\n";

test("every single split point (including inside a UTF-8 sequence and between CR and LF) decodes identically", async () => {
  for (const [name, text, mk, expect] of [
    ["sse", SSE_TEXT, byokOf, SSE_EXPECT],
    ["ndjson", ND_TEXT, ollamaOf, SSE_EXPECT]
  ] as const) {
    const bytes = enc.encode(text);
    const whole = await run(mk([bytes]));
    assert.deepEqual(whole, { pieces: expect, kind: undefined }, `${name} unsplit`);
    for (let i = 1; i < bytes.length; i++) {
      const r = await run(mk(cut(bytes, [i])));
      assert.deepEqual(r, whole, `${name} split at byte ${i}`);
    }
    // one byte per read
    assert.deepEqual(await run(mk(cut(bytes, [...Array(bytes.length).keys()]))), whole, `${name} byte-at-a-time`);
  }
});

test("several events (and a comment, usage and metadata event) in one chunk are all processed in order", async () => {
  const r = await run(byokOf([enc.encode(": hb\n\n" + sse("a") + "event: x\ndata: {\"usage\":{}}\n\n" + sse("b") + sse("c") + "data: [DONE]\n\n")]));
  assert.deepEqual(r, { pieces: ["a", "b", "c"], kind: undefined });
  const o = await run(ollamaOf([enc.encode(nd("a") + nd("b") + nd("c") + '{"done":true}\n')]));
  assert.deepEqual(o, { pieces: ["a", "b", "c"], kind: undefined });
});

test("malformed middle content followed by a terminal success is a protocol error with partial output, never Done", async () => {
  const sseR = await run(byokOf([enc.encode(sse("a") + "data: {oops\n\n" + sse("b") + "data: [DONE]\n\n")]));
  assert.deepEqual(sseR.pieces, ["a"]);
  assert.equal(sseR.kind, "protocol");
  const ndR = await run(ollamaOf([enc.encode(nd("a") + "{oops\n" + nd("b") + '{"done":true}\n')]));
  assert.deepEqual(ndR.pieces, ["a"]);
  assert.equal(ndR.kind, "protocol");
  // the same malformed frame split across chunks is no different
  const split = await run(byokOf(cut(enc.encode(sse("a") + "data: {oops\n\n" + "data: [DONE]\n\n"), [20, 30, 41])));
  assert.equal(split.kind, "protocol");
});

test("truncation: a body that ends before the terminal signal is an interruption, not a completion", async () => {
  const s = await run(byokOf([enc.encode(sse("a") + sse("b"))]));
  assert.deepEqual(s, { pieces: ["a", "b"], kind: "interrupted" });
  const o = await run(ollamaOf([enc.encode(nd("a") + nd("b"))]));
  assert.deepEqual(o, { pieces: ["a", "b"], kind: "interrupted" });
  const empty = await run(byokOf([]));
  assert.equal(empty.kind, "interrupted");
});

test("abort mid-stream is classified as cancelled, keeps the partial text and cancels the reader", async () => {
  for (const mk of [byokOf, ollamaOf]) {
    const ac = new AbortController();
    let cancelled = 0;
    const first = mk === byokOf ? sse("a") : nd("a");
    const it = mk([enc.encode(first)], ac.signal, { hang: true, signal: ac.signal, onCancel: () => cancelled++ });
    const pieces: string[] = [];
    let kind: string | undefined;
    try {
      for await (const p of it) { pieces.push(p); ac.abort(); }
    } catch (e) { kind = (e as { kind?: string }).kind; }
    assert.deepEqual(pieces, ["a"]);
    assert.equal(kind, "cancelled");
    assert.ok(cancelled > 0, "the reader was cancelled");
  }
});

test("size limits: an oversized single frame and runaway output are limit errors, not silent truncation", async () => {
  const huge = "x".repeat(2_000_000);
  const a = await run(byokOf([enc.encode("data: " + huge + "\n\n")]));
  assert.equal(a.kind, "limit");
  const b = await run(ollamaOf([enc.encode("x".repeat(5_000_000) + "\n")]));
  assert.equal(b.kind, "limit");
  const many = Array.from({ length: 500 }, () => enc.encode(sse("y".repeat(10_000))));
  const c = await run(byokOf(many));
  assert.equal(c.kind, "limit");
  assert.ok(c.pieces.length > 0 && c.pieces.length < 500, "output stopped at the cap with the partial text kept");
});

test("a superseded request's late chunks never reach the consumer of the current one", async () => {
  // Two independent streams from one provider factory: the first is held and released after the
  // second finished. Each iterator only ever yields ITS OWN body.
  let release!: () => void;
  const held = new Promise<void>((r) => (release = r));
  const mkBody = (text: string, wait?: Promise<void>) => {
    const bytes = enc.encode(text);
    let done = false;
    return { ok: true, status: 200, body: { getReader: () => ({
      async read() { if (wait) await wait; if (done) return { value: undefined, done: true }; done = true; return { value: bytes, done: false }; },
      async cancel() {}, releaseLock() {}
    }) } };
  };
  let n = 0;
  const p = new BringYourOwnKeyProvider("https://api.openai.com/v1", "k", "m", (async () => (n++ === 0 ? mkBody(sse("OLD") + "data: [DONE]\n\n", held) : mkBody(sse("NEW") + "data: [DONE]\n\n"))) as unknown as typeof fetch);
  const oldRun = run(p.complete({ messages: [] }));
  const newRun = await run(p.complete({ messages: [] }));
  release();
  const oldR = await oldRun;
  assert.deepEqual(newRun.pieces, ["NEW"]);
  assert.deepEqual(oldR.pieces, ["OLD"], "each stream carries only its own text");
});
