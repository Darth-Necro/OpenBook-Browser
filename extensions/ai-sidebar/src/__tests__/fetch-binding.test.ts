// SPDX-License-Identifier: MPL-2.0
// The platform `fetch` is a WebIDL operation of the global object: invoking it
// as a METHOD of any other object fails before a request is made (Chromium:
// "Failed to execute 'fetch' on 'Window': Illegal invocation"; Firefox: "'fetch'
// called on an object that does not implement interface Window"). A provider
// that stores fetch in a field must therefore call it detached, never as
// `this.fetchImpl(...)`.
//
// This fake reproduces exactly that receiver check, which a plain arrow-function
// fake cannot.

import { textChunks, makeProvider, drain, terminalFrame, contentFrame, delimiter, type Format } from './streamfixtures';

/** A fetch that, like the real one, refuses any receiver but the global object. */
function receiverCheckingFetch(format: Format): { fetch: typeof fetch; receivers: unknown[] } {
  const receivers: unknown[] = [];
  const chunks = textChunks([
    contentFrame(format, 'ok') + delimiter(format),
    terminalFrame(format) + delimiter(format)
  ]);
  const f = function (this: unknown): Promise<Response> {
    receivers.push(this);
    if (this !== undefined && this !== globalThis) {
      return Promise.reject(new TypeError("Failed to execute 'fetch' on 'Window': Illegal invocation"));
    }
    let i = 0;
    return Promise.resolve({
      ok: true,
      status: 200,
      body: {
        getReader: () => ({
          read: async () => (i < chunks.length ? { value: chunks[i++], done: false } : { value: undefined, done: true }),
          cancel: async () => undefined,
          releaseLock: () => undefined
        })
      }
    } as unknown as Response);
  } as unknown as typeof fetch;
  return { fetch: f, receivers };
}

describe.each<Format>(['byok', 'ollama'])('%s: fetch is invoked detached', (format) => {
  it('never calls fetch as a method of the provider', async () => {
    const { fetch: f, receivers } = receiverCheckingFetch(format);
    const provider = makeProvider(format, f);
    const r = await drain(provider);
    expect(receivers).toHaveLength(1);
    expect(receivers[0]).not.toBe(provider);
    expect(r.message).toBe('');
    expect(r.text).toBe('ok');
  });
});
