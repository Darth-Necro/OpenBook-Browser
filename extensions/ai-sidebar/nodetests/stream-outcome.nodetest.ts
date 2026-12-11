// SPDX-License-Identifier: MPL-2.0
// How a response ENDS, as the user sees it. Driven through the real sidebar
// controller (src/sidebar.ts), the real providers and the shipped sidebar.html
// element ids; only fetch is faked, and everything it serves is synthetic.
//
// The defect this pins: a stream that delivered text and then simply stopped,
// with no terminal marker from the provider, was labelled "Done." A response
// may be called done ONLY when the provider said so. Otherwise the text that
// did arrive stays on screen and the status says what really happened.
import test from "node:test";
import assert from "node:assert/strict";
import { openSidebarPage, streamingFetch, flush, type FakeDocument, type StreamFetch } from "./harness.js";

const KEY = "assistantSettings";
const OLLAMA = { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" };
const BYOK = { id: "byok", model: "gpt-4o-mini", baseUrl: "https://api.openai.com/v1", apiKey: "synthetic-key" };

type Kind = "byok" | "ollama";
const WIRE: Record<Kind, { text(c: string): string; done: string }> = {
  byok: {
    text: (c) => `data: ${JSON.stringify({ choices: [{ delta: { content: c } }] })}\n\n`,
    done: "data: [DONE]\n\n"
  },
  ollama: {
    text: (c) => JSON.stringify({ message: { content: c }, done: false }) + "\n",
    done: JSON.stringify({ message: { content: "" }, done: true }) + "\n"
  }
};

/** Open the sidebar, ask, and deliver one valid text frame. */
async function askWithPartial(kind: Kind): Promise<{ doc: FakeDocument; sf: StreamFetch }> {
  const sf = streamingFetch();
  const stored =
    kind === "byok"
      ? { [KEY]: { v: 2, enabled: true, provider: BYOK, acknowledgedEgress: true } }
      : { [KEY]: { v: 2, enabled: true, provider: OLLAMA, acknowledgedEgress: false } };
  const { doc } = await openSidebarPage({ fetch: sf.fetch, stored });
  doc.el("question").value = "summarise this";
  doc.el("ask").click();
  await flush();
  assert.equal(doc.el("status").getAttribute("data-state"), "streaming");
  sf.push(WIRE[kind].text("partial answer"));
  await flush();
  assert.equal(doc.el("output").textContent, "partial answer", "the stream is live");
  return { doc, sf };
}

function assertNotDone(doc: FakeDocument): void {
  const status = doc.el("status").textContent;
  assert.doesNotMatch(status, /\bDone\b/i, `an unfinished response must never be labelled done: "${status}"`);
  assert.notEqual(doc.el("status").getAttribute("data-state"), "complete");
  assert.equal(doc.el("copy-response").hidden, true, "no copy action is offered for an unfinished response");
  assert.equal(doc.el("stop").hidden, true, "nothing is in flight any more");
}

for (const kind of ["byok", "ollama"] as const) {
  test(`${kind}: a stream that DISCONNECTS after partial text stays visible and is labelled interrupted, never "Done."`, async () => {
    const { doc, sf } = await askWithPartial(kind);

    sf.end(); // the body ends; the provider never sent its terminal marker
    await flush();

    assert.equal(doc.el("output").textContent, "partial answer", "the partial text is preserved");
    assertNotDone(doc);
    assert.equal(doc.el("status").getAttribute("data-state"), "interrupted");
    assert.match(doc.el("status").textContent, /interrupted/i);
    assert.match(doc.el("status").textContent, /incomplete/i, "the visible text is called out as partial");
  });

  test(`${kind}: a connection that FAILS mid-stream stays visible and is labelled interrupted`, async () => {
    const { doc, sf } = await askWithPartial(kind);

    sf.fail(new TypeError("network error"));
    await flush();

    assert.equal(doc.el("output").textContent, "partial answer");
    assertNotDone(doc);
    assert.equal(doc.el("status").getAttribute("data-state"), "interrupted");
    assert.match(doc.el("status").textContent, /interrupted/i);
  });

  test(`${kind}: a stream that ends with the provider's terminal marker is "Done."`, async () => {
    const { doc, sf } = await askWithPartial(kind);

    sf.push(WIRE[kind].text(" and the rest"));
    sf.push(WIRE[kind].done);
    await flush();

    assert.equal(doc.el("output").textContent, "partial answer and the rest");
    assert.equal(doc.el("status").textContent, "Done.");
    assert.equal(doc.el("status").getAttribute("data-state"), "complete");
    assert.equal(doc.el("copy-response").hidden, false, "a finished response can be copied");
    assert.equal(doc.el("stop").hidden, true);
  });

  test(`${kind}: USER cancellation keeps the partial text and is labelled cancelled`, async () => {
    const { doc, sf } = await askWithPartial(kind);

    doc.el("stop").click();
    await flush();

    assert.ok(sf.cancelled() > 0, "the body reader was cancelled");
    assert.equal(doc.el("output").textContent, "partial answer", "stopping does not erase what arrived");
    assertNotDone(doc);
    assert.equal(doc.el("status").getAttribute("data-state"), "cancelled");
    assert.match(doc.el("status").textContent, /cancelled/i);
    assert.match(doc.el("status").textContent, /incomplete/i);
  });

  test(`${kind}: a TIMEOUT keeps the partial text and is labelled timed out`, async () => {
    const { doc, sf } = await askWithPartial(kind);

    // What a fetch body read rejects with when AbortSignal.timeout() fires.
    sf.fail(Object.assign(new Error("The operation timed out."), { name: "TimeoutError" }));
    await flush();

    assert.equal(doc.el("output").textContent, "partial answer");
    assertNotDone(doc);
    assert.equal(doc.el("status").getAttribute("data-state"), "timeout");
    assert.match(doc.el("status").textContent, /timed out/i);
  });

  test(`${kind}: a PROVIDER ERROR after partial text keeps it and is labelled failed`, async () => {
    const { doc, sf } = await askWithPartial(kind);

    sf.push(
      kind === "byok"
        ? `data: ${JSON.stringify({ error: { message: "synthetic overload" } })}\n\n`
        : JSON.stringify({ error: "synthetic overload" }) + "\n"
    );
    await flush();

    assert.equal(doc.el("output").textContent, "partial answer");
    assertNotDone(doc);
    assert.equal(doc.el("status").getAttribute("data-state"), "error");
    assert.match(doc.el("status").textContent, /Request failed: .*synthetic overload/);
    assert.match(doc.el("status").textContent, /incomplete/i);
  });
}

test("a stream that ends before ANY text is interrupted, with no claim about partial text", async () => {
  const sf = streamingFetch();
  const { doc } = await openSidebarPage({
    fetch: sf.fetch,
    stored: { [KEY]: { v: 2, enabled: true, provider: OLLAMA, acknowledgedEgress: false } }
  });
  doc.el("question").value = "hi";
  doc.el("ask").click();
  await flush();
  sf.end();
  await flush();

  assert.equal(doc.el("output").textContent, "");
  assert.equal(doc.el("status").getAttribute("data-state"), "interrupted");
  assert.doesNotMatch(doc.el("status").textContent, /\bDone\b|incomplete/i);
});

test("a new question after an interruption starts clean and can complete", async () => {
  const { doc, sf } = await askWithPartial("ollama");
  sf.end();
  await flush();
  assert.equal(doc.el("status").getAttribute("data-state"), "interrupted");

  // Error recovery: asking again is all it takes.
  doc.el("ask").click();
  await flush();
  assert.equal(doc.el("status").getAttribute("data-state"), "streaming");
  assert.equal(doc.el("output").textContent, "", "the interrupted text is not carried into the new answer");
  sf.push(WIRE.ollama.text("fresh answer"));
  sf.push(WIRE.ollama.done);
  await flush();
  assert.equal(doc.el("output").textContent, "fresh answer");
  assert.equal(doc.el("status").textContent, "Done.");
});
