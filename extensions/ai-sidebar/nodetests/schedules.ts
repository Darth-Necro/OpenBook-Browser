// SPDX-License-Identifier: MPL-2.0
// Shared drivers for the cross-context regression schedules. Every helper drives
// a PRODUCTION page controller through the shipped HTML ids; the "other window"
// is a second independent controller over its own document, sharing the fake
// browser's storage, permissions and owner.
import { FakeDocument, flush, terminatedBody } from "./harness.js";

export const OPENAI = "https://api.openai.com/v1";
export const GROQ = "https://api.groq.com/openai/v1";
export const OPENROUTER = "https://openrouter.ai/api/v1";
export const KEY_A = "fixture-key-A-0001-not-real";
export const KEY_B = "fixture-key-B-0002-not-real";
export const KEY_C = "fixture-key-C-0003-not-real";
export const SETTINGS = "assistantSettings";

export function fillByok(
  doc: FakeDocument,
  o: { baseUrl: string; key: string; remember?: boolean; enabled?: boolean; model?: string }
): void {
  doc.el("provider").value = "byok";
  doc.el("provider").dispatch("change");
  doc.el("model").value = o.model ?? "gpt-4o-mini";
  doc.el("base-url").value = o.baseUrl;
  doc.el("base-url").dispatch("input");
  doc.el("api-key").value = o.key;
  doc.el("api-key").dispatch("input");
  doc.el("key-storage-session").checked = !o.remember;
  doc.el("key-storage-remember").checked = !!o.remember;
  doc.el("enabled").checked = o.enabled ?? true;
  doc.el("ack-egress").checked = true;
  doc.el("ack-egress").dispatch("change");
}

export async function saveByok(
  doc: FakeDocument,
  o: { baseUrl: string; key: string; remember?: boolean; model?: string }
): Promise<void> {
  fillByok(doc, o);
  doc.el("save").click();
  await flush();
}

/** What a fetch recorded: where the request went and which credential it carried. */
export interface Sent {
  url: string;
  authorization: string | undefined;
  redirect: string | undefined;
}

/** A fake fetch that records the request and answers with a properly ended, empty stream. */
export function recordingFetch(): { fetch: typeof fetch; sent: Sent[] } {
  const sent: Sent[] = [];
  const f = (async (url: string, init: RequestInit) => {
    sent.push({
      url,
      authorization: (init.headers as Record<string, string> | undefined)?.["Authorization"],
      redirect: init.redirect
    });
    return { ok: true, status: 200, body: terminatedBody(url) } as unknown as Response;
  }) as unknown as typeof fetch;
  return { fetch: f, sent };
}

export async function ask(doc: FakeDocument, question = "what is this page?"): Promise<void> {
  doc.el("question").value = question;
  doc.el("ask").click();
  await flush();
}

/** A latch the test opens when it wants a held operation to continue. */
export function latch(): { wait: Promise<void>; open: () => void; opened: () => boolean } {
  let open!: () => void;
  let done = false;
  const wait = new Promise<void>((r) => {
    open = () => {
      done = true;
      r();
    };
  });
  return { wait, open, opened: () => done };
}

/** Everything the fake browser holds, as one string (to prove a secret is nowhere). */
export function everything(fb: { data: Record<string, unknown>; session: Record<string, unknown> }): string {
  return JSON.stringify([fb.data, fb.session]);
}
