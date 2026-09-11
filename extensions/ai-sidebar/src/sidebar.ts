// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — sidebar controller. Browser glue; pure logic imported.
//
// OFF BY DEFAULT: if getActiveProvider returns null, the sidebar shows the
// disabled state and makes NO network call. Page/selection context is treated
// as UNTRUSTED and wrapped by promptguard before being sent. Model output is
// rendered as text only and never executed.

import { getActiveProvider, type AssistantSettings } from "./registry.js";
import { guardedMessages } from "./promptguard.js";
import { loadSettings } from "./storage.js";
import { type CompletionRequest } from "./providers/provider.js";
import {
  performAction,
  type Action,
  type ActionRequest
} from "./actions.js";

function byId<T extends HTMLElement = HTMLElement>(id: string): T | null {
  return document.getElementById(id) as T | null;
}
function setText(id: string, text: string): void {
  const el = byId(id);
  if (el) el.textContent = text;
}
function show(id: string, visible: boolean): void {
  const el = byId(id);
  if (el) el.hidden = !visible;
}

// --- Action gate (CLAUDE.md invariant 5) ------------------------------------
// The copy-to-clipboard action is the first concrete action wired through the
// performAction gate. The gate enforces per-action human confirmation before any
// side effect runs. The model's output is NEVER auto-applied: requiresConfirmation
// is always true (enforced at the type level in actions.ts) and `domConfirm`
// creates a blocking overlay that the user must explicitly approve or cancel.

const copyToClipboardAction: Action<string> = {
  kind: "copy-to-clipboard",
  requiresConfirmation: true,
  async run(text: string): Promise<{ ok: boolean; message: string }> {
    try {
      await navigator.clipboard.writeText(text);
      return { ok: true, message: "Response copied to clipboard." };
    } catch (e) {
      return { ok: false, message: e instanceof Error ? e.message : String(e) };
    }
  }
};

function domConfirm(request: ActionRequest): Promise<boolean> {
  // Show an inline overlay requiring explicit approval before the action runs.
  // This is the per-action confirmation gate mandated by CLAUDE.md invariant 5.
  //
  // Pending-action lock: if a confirmation dialog is already visible, deny the
  // concurrent request immediately rather than stacking { once: true } listeners
  // on the same buttons. Without the lock, two concurrent callers would both
  // register listeners; a single click would resolve BOTH promises with the same
  // approval, executing two actions from one visible confirmation.
  return new Promise((resolve) => {
    if (actionPending) {
      resolve(false);
      return;
    }
    actionPending = true;
    const overlay = byId("action-confirm-overlay");
    const summary = byId("action-confirm-summary");
    if (!overlay || !summary) {
      // No overlay in the DOM — deny rather than silently auto-approve.
      actionPending = false;
      resolve(false);
      return;
    }
    summary.textContent = request.summary;
    overlay.hidden = false;
    const cleanup = (approved: boolean): void => {
      actionPending = false;
      overlay.hidden = true;
      summary.textContent = "";
      resolve(approved);
    };
    byId("action-approve")?.addEventListener("click", () => cleanup(true), { once: true });
    byId("action-deny")?.addEventListener("click", () => cleanup(false), { once: true });
  });
}

let settings: AssistantSettings;
let inFlight: AbortController | null = null;
/** True while the action-confirm overlay is visible; prevents concurrent confirmations. */
let actionPending = false;

async function consumeToOutput(
  ctrl: AbortController,
  out: AsyncIterable<string> | Promise<string>
): Promise<void> {
  const outputEl = byId("output");
  if (!outputEl) return;
  // Guard before clearing: if this controller was already superseded, do not
  // clobber the newer request's output.
  if (inFlight !== ctrl) return;
  outputEl.textContent = "";
  if (typeof (out as AsyncIterable<string>)[Symbol.asyncIterator] === "function") {
    for await (const piece of out as AsyncIterable<string>) {
      // Check ownership on every chunk: a late chunk delivered after abort must
      // not append to whatever the newer request has already written.
      if (inFlight !== ctrl) return;
      // textContent append => model output is never parsed as HTML/executed.
      outputEl.textContent += piece;
    }
  } else {
    const result = await (out as Promise<string>);
    if (inFlight === ctrl) {
      outputEl.textContent = result;
    }
  }
}

async function onAsk(): Promise<void> {
  const provider = getActiveProvider(settings);
  if (!provider) {
    // Off by default: refuse to call anything.
    setText("status", "Assistant is off. Enable it in settings to use it.");
    return;
  }
  const question = byId<HTMLTextAreaElement>("question")?.value.trim() ?? "";
  const context = byId<HTMLTextAreaElement>("context")?.value ?? "";
  if (!question) {
    setText("status", "Type a question first.");
    return;
  }
  setText("status", provider.sendsDataOffDevice ? "Sending to remote provider…" : "Asking local model…");
  show("copy-response", false);

  inFlight?.abort();
  // Capture the controller so the finally block can guard against clearing a
  // NEWER request's controller (race: A aborted by B, then A's finally runs
  // after B set inFlight — without the guard A's finally wipes B's controller
  // and makes B un-abortable).
  const ctrl = new AbortController();
  inFlight = ctrl;
  const req: CompletionRequest = {
    messages: guardedMessages(question, context),
    signal: ctrl.signal
  };
  try {
    await consumeToOutput(ctrl, provider.complete(req));
    // Guard: only update UI if we are still the current request. A newer onAsk()
    // call aborts us and sets inFlight to its own controller; our completion
    // arriving after that must not overwrite the newer request's output.
    if (inFlight === ctrl) {
      setText("status", "Done.");
      // Reveal the copy-response button so the user can copy output through the
      // confirmation gate (CLAUDE.md invariant 5: per-action confirmation required).
      show("copy-response", true);
    }
  } catch (e) {
    // Same ownership guard for the error path. Without this, request A's
    // AbortError catch (triggered when request B aborts A) runs AFTER B has
    // set inFlight to B's controller, and A's catch would overwrite B's status.
    if (inFlight !== ctrl) return;
    if ((e as { name?: string }).name === "AbortError") {
      setText("status", "Request cancelled.");
    } else {
      setText("status", `Request failed: ${e instanceof Error ? e.message : String(e)}`);
    }
  } finally {
    if (inFlight === ctrl) inFlight = null;
  }
}

function renderEnabledState(): void {
  const provider = getActiveProvider(settings);
  const enabled = provider !== null;
  show("composer", enabled);
  show("disabled-notice", !enabled);
  if (enabled && provider) {
    setText(
      "provider-label",
      provider.sendsDataOffDevice
        ? `${provider.label} — data leaves this device`
        : `${provider.label} — local only`
    );
  }
}

async function init(): Promise<void> {
  settings = await loadSettings();
  renderEnabledState();
  byId<HTMLButtonElement>("ask")?.addEventListener("click", () => {
    void onAsk();
  });
  byId<HTMLButtonElement>("open-settings")?.addEventListener("click", () => {
    void browser.runtime.openOptionsPage();
  });
  byId<HTMLButtonElement>("copy-response")?.addEventListener("click", () => {
    const text = byId("output")?.textContent ?? "";
    if (!text) return;
    const charCount = text.length;
    const req: ActionRequest = {
      kind: "copy-to-clipboard",
      summary: `Copy ${charCount} character${charCount === 1 ? "" : "s"} of assistant response to clipboard`,
      payload: text
    };
    void performAction(copyToClipboardAction, req, domConfirm).then((outcome) => {
      if (outcome.status === "executed") {
        setText("status", outcome.result.message);
      } else if (outcome.status === "declined") {
        setText("status", "Copy cancelled.");
      } else if (outcome.status === "error") {
        setText("status", `Copy failed: ${outcome.message}`);
      }
    });
  });
  // Re-read settings when they change (opt-in toggled in the settings page).
  browser.storage.onChanged.addListener((_changes, area) => {
    if (area === "local") {
      void loadSettings().then((s) => {
        settings = s;
        renderEnabledState();
        // If AI was just disabled, abort any in-flight request immediately so
        // the user is not surprised by a completion arriving after disabling.
        if (!getActiveProvider(s)) {
          inFlight?.abort();
          inFlight = null;
          // Cancel any confirmation dialog that is still visible: a stale
          // approval after the feature is disabled must not execute the pending
          // action. Trigger the deny button so the overlay cleanup path runs.
          if (actionPending) {
            byId("action-deny")?.click();
          }
        }
      });
    }
  });
}

document.addEventListener("DOMContentLoaded", () => {
  void init();
});
