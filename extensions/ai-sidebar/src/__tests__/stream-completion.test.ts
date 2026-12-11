// SPDX-License-Identifier: MPL-2.0
// How a provider stream ENDS. A stream that stops before the provider's own
// terminal signal is an interruption, not a completed answer: the partial text
// must survive, and the consumer must be able to tell success, interruption,
// user cancellation, timeout and provider error apart.
//
// Terminal signals, per wire format:
//   * OpenAI-compatible SSE (BYOK): the `data: [DONE]` sentinel; before it, the
//     final content chunk carries a non-null `choices[0].finish_reason`.
//   * Ollama NDJSON: the final object carries `"done": true`.

import {
  byteFetch,
  textChunks,
  makeProvider,
  drain,
  contentFrame,
  terminalFrame,
  delimiter,
  type Format
} from './streamfixtures';

const FORMATS: Format[] = ['byok', 'ollama'];

describe.each(FORMATS)('%s: stream completion', (format) => {
  const d = delimiter(format);
  const hel = contentFrame(format, 'Hel') + d;
  const lo = contentFrame(format, 'lo') + d;

  it('a complete stream returns normally with all the text', async () => {
    const { fetch: f, rec } = byteFetch(textChunks([hel, lo, terminalFrame(format) + d]));
    const r = await drain(makeProvider(format, f));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe('Hello');
    expect(rec.cancelled).toBe(1);
    expect(rec.released).toBe(1);
  });

  it('a valid final marker WITHOUT a trailing newline still completes', async () => {
    const { fetch: f } = byteFetch(textChunks([hel, lo, terminalFrame(format)]));
    const r = await drain(makeProvider(format, f));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe('Hello');
  });

  it('a disconnect after partial text is an INTERRUPTION and keeps the text', async () => {
    // One valid text frame, then the body simply ends: no terminal marker.
    const { fetch: f, rec } = byteFetch(textChunks([hel]));
    const r = await drain(makeProvider(format, f));
    expect(r.text).toBe('Hel');
    expect(r.error).toBeDefined();
    expect(r.kind).toBe('interrupted');
    expect(rec.cancelled).toBe(1);
    expect(rec.released).toBe(1);
  });

  it('a partial FINAL frame (cut mid-frame) is an interruption, not a completion', async () => {
    const cut = contentFrame(format, 'never finished');
    const { fetch: f } = byteFetch(textChunks([hel, cut.slice(0, cut.length - 6)]));
    const r = await drain(makeProvider(format, f));
    expect(r.text).toBe('Hel');
    expect(r.kind).toBe('interrupted');
  });

  it('a connection that FAILS mid-stream is an interruption and keeps the text', async () => {
    const { fetch: f, rec } = byteFetch(textChunks([hel]), {
      failWith: new TypeError('network error')
    });
    const r = await drain(makeProvider(format, f));
    expect(r.text).toBe('Hel');
    expect(r.kind).toBe('interrupted');
    expect(rec.cancelled).toBe(1);
    expect(rec.released).toBe(1);
  });

  it('user cancellation is reported as CANCELLED and keeps the text', async () => {
    const { fetch: f, rec } = byteFetch(textChunks([hel]), { hang: true });
    const ctrl = new AbortController();
    const r = await drain(makeProvider(format, f), ctrl.signal, () => ctrl.abort());
    expect(r.text).toBe('Hel');
    expect(r.kind).toBe('cancelled');
    expect(rec.cancelled).toBe(1);
    expect(rec.released).toBe(1);
  });

  it('a stalled stream is reported as a TIMEOUT and keeps the text', async () => {
    const { fetch: f, rec } = byteFetch(textChunks([hel]), { hang: true });
    const r = await drain(makeProvider(format, f, 40));
    expect(r.text).toBe('Hel');
    expect(r.kind).toBe('timeout');
    expect(rec.cancelled).toBe(1);
    expect(rec.released).toBe(1);
  });

  it('a provider error frame after partial text is a PROVIDER ERROR and keeps the text', async () => {
    const err =
      format === 'ollama'
        ? JSON.stringify({ error: 'model crashed' })
        : `data: ${JSON.stringify({ error: { message: 'model crashed' } })}`;
    const { fetch: f } = byteFetch(textChunks([hel, err + d]));
    const r = await drain(makeProvider(format, f));
    expect(r.text).toBe('Hel');
    expect(r.kind).toBe('provider-error');
    expect(r.message).toMatch(/model crashed/);
  });

  it('a non-2xx response is a PROVIDER ERROR', async () => {
    const { fetch: f } = byteFetch([], { ok: false, status: 503 });
    const r = await drain(makeProvider(format, f));
    expect(r.pieces).toEqual([]);
    expect(r.kind).toBe('provider-error');
    expect(r.message).toMatch(/503/);
  });

  it('text after the terminal marker is never yielded', async () => {
    const { fetch: f } = byteFetch(
      textChunks([hel + terminalFrame(format) + d + contentFrame(format, 'LATE') + d])
    );
    const r = await drain(makeProvider(format, f));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe('Hel');
  });
});

describe('byok: finish_reason', () => {
  const frame = (content: string, finish: string | null): string =>
    `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content }, finish_reason: finish }] })}\n\n`;

  it('a null finish_reason is NOT a completion signal', async () => {
    const { fetch: f } = byteFetch(textChunks([frame('Hel', null)]));
    const r = await drain(makeProvider('byok', f));
    expect(r.text).toBe('Hel');
    expect(r.kind).toBe('interrupted');
  });

  it('finish_reason "stop" is NOT the terminal marker: without [DONE] it is an interruption', async () => {
    const { fetch: f } = byteFetch(textChunks([frame('Hel', null), frame('lo', 'stop')]));
    const r = await drain(makeProvider('byok', f));
    expect(r.text).toBe('Hello');
    expect(r.kind).toBe('interrupted');
  });
});

describe('ollama: done', () => {
  it('"done": false is not a completion signal', async () => {
    const { fetch: f } = byteFetch(
      textChunks(['{"message":{"content":"Hel"},"done":false}\n'])
    );
    const r = await drain(makeProvider('ollama', f));
    expect(r.text).toBe('Hel');
    expect(r.kind).toBe('interrupted');
  });

  it('the final done frame may itself carry content', async () => {
    const { fetch: f } = byteFetch(
      textChunks(['{"message":{"content":"Hel"}}\n{"message":{"content":"lo"},"done":true}'])
    );
    const r = await drain(makeProvider('ollama', f));
    expect(r.error).toBeUndefined();
    expect(r.text).toBe('Hello');
  });
});
