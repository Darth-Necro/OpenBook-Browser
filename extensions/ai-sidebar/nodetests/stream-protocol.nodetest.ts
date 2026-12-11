// SPDX-License-Identifier: MPL-2.0
// Track C / AI findings 4-7 (streaming): SSE events are ASSEMBLED per the WHATWG
// rules before JSON decoding (multi-line data, CR / CRLF / LF, comments), NDJSON
// stays line framed, malformed expected content is an explicit protocol error
// (never a silent skip), framing is linear time, total bytes READ are capped, and
// `"error": null` is not an error.
import test from "node:test";
import assert from "node:assert/strict";
import { LocalOllamaProvider } from "../src/providers/ollama.js";
import { BringYourOwnKeyProvider } from "../src/providers/byok.js";
import { LineFramer, streamCompletion } from "../src/providers/streaming.js";
import * as streaming from "../src/providers/streaming.js";
const SseFramer = (streaming as unknown as { SseFramer: new (max: number, who: string) => { push(t: string): Generator<string>; finish(): string[] } }).SseFramer;

function resp(chunks: Array<string | Uint8Array>) {
  const enc = new TextEncoder();
  const bytes = chunks.map((c) => (typeof c === "string" ? enc.encode(c) : c));
  let i = 0;
  const reader = {
    async read() {
      return i < bytes.length ? { value: bytes[i++], done: false } : { value: undefined, done: true };
    },
    async cancel() {},
    releaseLock() {}
  };
  return { ok: true, status: 200, body: { getReader: () => reader } };
}
const byok = (chunks: Array<string | Uint8Array>) =>
  new BringYourOwnKeyProvider("https://api.openai.com/v1", "k", "m", (async () => resp(chunks)) as unknown as typeof fetch)
    .complete({ messages: [] });
const ollama = (chunks: string[]) =>
  new LocalOllamaProvider("m", "http://localhost:11434", (async () => resp(chunks)) as unknown as typeof fetch)
    .complete({ messages: [] });

async function run(iter: AsyncIterable<string>): Promise<{ pieces: string[]; kind: string | undefined; message?: string }> {
  const pieces: string[] = [];
  try {
    for await (const p of iter) pieces.push(p);
  } catch (e) {
    return { pieces, kind: (e as { kind?: string }).kind, message: (e as Error).message };
  }
  return { pieces, kind: undefined };
}
const ev = (c: string) => `data: ${JSON.stringify({ choices: [{ delta: { content: c } }] })}`;

test("SSE: a JSON event split across several data: lines is decoded as ONE document", async () => {
  const split = '{"choices":\ndata: [{"delta":\ndata: {"content":"multi"}}]}';
  const r = await run(byok([`data: ${split}\n\n`, `${ev("!")}\n\n`, "data: [DONE]\n\n"]));
  assert.deepEqual(r.pieces, ["multi", "!"]);
  assert.equal(r.kind, undefined, "and the stream completes");
});

test("SSE: CR-only, CRLF and LF line endings all work, including a CRLF split across reads", async () => {
  for (const nl of ["\r", "\r\n", "\n"]) {
    const body = `${ev("a")}${nl}${nl}${ev("b")}${nl}${nl}data: [DONE]${nl}${nl}`;
    const r = await run(byok([body]));
    assert.deepEqual(r.pieces, ["a", "b"], JSON.stringify(nl));
    assert.equal(r.kind, undefined, JSON.stringify(nl));
  }
  // CR at the end of one read, LF at the start of the next: ONE terminator, not an empty line.
  const r = await run(byok([`${ev("a")}\r`, `\n\r\n${ev("b")}\r\n\r\ndata: [DONE]\r\n\r\n`]));
  assert.deepEqual(r.pieces, ["a", "b"]);
  assert.equal(r.kind, undefined);
  // Byte-at-a-time delivery gives the same result.
  const body = `${ev("é")}\r\n\r\n${ev("😀")}\r\n\r\ndata: [DONE]\r\n\r\n`;
  const bytes = new TextEncoder().encode(body);
  const r2 = await run(byok(Array.from(bytes, (b) => new Uint8Array([b]))));
  assert.deepEqual(r2.pieces, ["é", "😀"]);
  assert.equal(r2.kind, undefined);
});

test("SSE: BOM, comments / heartbeats, event: id: retry: fields and data-less events are accepted and ignored", async () => {
  const body =
    "﻿: keep-alive\n\n" +
    "event: ping\nid: 1\nretry: 100\n\n" +
    `event: message\nid: 2\n${ev("x")}\n\n` +
    ": another heartbeat\n\n" +
    "data: [DONE]\n\n";
  const r = await run(byok([body]));
  assert.deepEqual(r.pieces, ["x"]);
  assert.equal(r.kind, undefined);
});

test("SSE: events with no blank line between them (line per event) still stream", async () => {
  const r = await run(byok([`${ev("a")}\n${ev("b")}\ndata: [DONE]\n`]));
  assert.deepEqual(r.pieces, ["a", "b"]);
  assert.equal(r.kind, undefined);
});

test("SSE: a malformed expected event is a PROTOCOL error that keeps the partial text, never a silent skip", async () => {
  for (const bad of ["data: {not json}\n\n", "data: 42\n\n", 'data: ["x"]\n\n', "data: null\n\n"]) {
    const r = await run(byok([`${ev("kept")}\n\n`, bad, `${ev("dropped")}\n\n`, "data: [DONE]\n\n"]));
    assert.deepEqual(r.pieces, ["kept"], JSON.stringify(bad));
    assert.equal(r.kind, "protocol", JSON.stringify(bad));
  }
  // An unterminated FINAL frame that does not parse was cut off by the end of
  // the body: an interruption (partial output), not a protocol violation.
  const tail = await run(byok([`${ev("kept")}\n\n`, "data: {broken"]));
  assert.deepEqual(tail.pieces, ["kept"]);
  assert.equal(tail.kind, "interrupted");
  const tailO = await run(ollama(['{"message":{"content":"kept"}}\n', '{"message":{"cont']));
  assert.deepEqual(tailO.pieces, ["kept"]);
  assert.equal(tailO.kind, "interrupted");
});

test('"error": null is no error (and neither is ""); a real error still stops the stream', async () => {
  const chunk = (c: string, error: unknown) => `data: ${JSON.stringify({ error, choices: [{ delta: { content: c } }] })}\n\n`;
  const ok = await run(byok([chunk("a", null), chunk("b", ""), "data: [DONE]\n\n"]));
  assert.deepEqual(ok.pieces, ["a", "b"]);
  assert.equal(ok.kind, undefined);
  const bad = await run(byok([chunk("a", null), 'data: {"error":{"message":"overloaded"}}\n\n', "data: [DONE]\n\n"]));
  assert.deepEqual(bad.pieces, ["a"]);
  assert.equal(bad.kind, "provider-error");
  const o = await run(ollama(['{"error":null,"message":{"content":"a"}}\n', '{"message":{"content":"b"},"done":true}\n']));
  assert.deepEqual(o.pieces, ["a", "b"]);
  assert.equal(o.kind, undefined);
});

test("provider error text shown to the user is sanitised and capped", async () => {
  const msg = "line1\nline2\u001b[31m" + "x".repeat(2000);
  const r = await run(byok([`data: ${JSON.stringify({ error: { message: msg } })}\n\n`]));
  assert.equal(r.kind, "provider-error");
  assert.doesNotMatch(r.message!, /[\u0000-\u001f]/);
  assert.ok(r.message!.length < 400, `capped, got ${r.message!.length}`);
});

test("NDJSON stays line framed: no SSE assembly, CRLF tolerated, `data:` is not special", async () => {
  const r = await run(ollama(['{"message":{"content":"a"}}\r\n', '{"message":{"content":"b"}}\r\n', '{"done":true}\r\n']));
  assert.deepEqual(r.pieces, ["a", "b"]);
  assert.equal(r.kind, undefined);
  const sse = await run(ollama(['data: {"message":{"content":"a"}}\n', '{"done":true}\n']));
  assert.equal(sse.kind, "protocol", "an SSE line is not an NDJSON frame");
});

test("LineFramer is linear: 400k one-byte reads without a newline finish quickly", () => {
  const f = new LineFramer(1_000_000, "T");
  const t0 = Date.now();
  for (let i = 0; i < 400_000; i++) for (const _ of f.push("a")) void _;
  assert.equal((f.finish()[0] ?? "").length, 400_000);
  assert.ok(Date.now() - t0 < 2500, `took ${Date.now() - t0} ms (a quadratic framer takes many seconds here)`);
});

test("SseFramer is linear too, and its limits still fire", () => {
  const f = new SseFramer(1_000_000, "T");
  const t0 = Date.now();
  for (let i = 0; i < 400_000; i++) for (const _ of f.push("a")) void _;
  assert.ok(Date.now() - t0 < 2500, `took ${Date.now() - t0} ms`);
  assert.throws(() => { for (const _ of new SseFramer(10, "T").push("data: " + "x".repeat(50) + "\n")) void _; }, /exceeded 10 code units/);
  assert.throws(() => { for (const _ of new SseFramer(10, "T").push("x".repeat(50))) void _; }, /without a line delimiter/);
});

test("total bytes READ are capped even when no frame carries content", async () => {
  const comment = new Uint8Array(1 << 20).fill(0x61); // 1 MiB of ': aaaa' padding, never a content frame
  comment[0] = 0x3a; comment[1] = 0x20; comment[comment.length - 1] = 0x0a;
  let reads = 0;
  const reader = {
    async read() { reads++; return reads > 100 ? { value: undefined, done: true } : { value: comment, done: false }; },
    async cancel() {},
    releaseLock() {}
  };
  const it = streamCompletion({
    who: "T", framing: "sse", userSignal: undefined, timeoutMs: 60_000,
    maxFrameChars: 4_000_000, maxTotalOutputBytes: 1_000_000, maxTotalReadBytes: 8 << 20,
    handleFrame: () => ({}),
    send: async () => ({ ok: true, status: 200, body: { getReader: () => reader } }) as unknown as Response
  });
  const r = await run(it);
  assert.equal(r.kind, "limit");
  assert.match(r.message!, /more than \d+ bytes in total/);
  assert.ok(reads <= 10, `stopped after the cap, read ${reads} MiB`);
});

test("providers apply a default total-read cap (4x the output cap) without being told", async () => {
  const pad = new Uint8Array(1 << 20).fill(0x61);
  pad[0] = 0x3a;
  pad[1] = 0x20;
  pad[(1 << 20) - 1] = 0x0a;
  let n = 0;
  const reader = {
    async read() { n++; return n > 40 ? { value: undefined, done: true } : { value: pad, done: false }; },
    async cancel() {},
    releaseLock() {}
  };
  const p = new BringYourOwnKeyProvider("https://api.openai.com/v1", "k", "m", (async () => ({ ok: true, status: 200, body: { getReader: () => reader } })) as unknown as typeof fetch);
  const r = await run(p.complete({ messages: [] }));
  assert.equal(r.kind, "limit");
  assert.ok(n <= 18, `byok must stop near 16 MiB, read ${n}`);
});
