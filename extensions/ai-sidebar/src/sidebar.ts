// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — sidebar controller. Browser glue; pure logic imported.
//
// OFF BY DEFAULT: if getActiveProvider returns null, the sidebar shows the
// disabled state and makes NO network call. Page/selection context is treated
// as UNTRUSTED and wrapped by promptguard before being sent. Model output is
// rendered as text only and never executed.

import {
  getActiveProvider,
  sameActiveProvider,
  DEFAULT_SETTINGS,
  type AssistantSettings,
  type SettingsLoad
} from "./registry.js";
import { guardedMessages } from "./promptguard.js";
import { loadSettingsResult } from "./storage.js";
import { type CompletionRequest } from "./providers/provider.js";
import { StreamError } from "./providers/streaming.js";
import {
  performAction,
  type Action,
  type ActionRequest
} from "./actions.js";
import { ConfirmationGate } from "./confirmgate.js";
import { applyI18n, t } from "./i18n.js";

export interface SidebarPage {
  init(): Promise<void>;
}

/**
 * The sidebar controller over a document (a factory so several independent
 * panels can run in one process, as the tests do; the module registers one for
 * its own document at DOMContentLoaded).
 */
export function createSidebarPage(doc: Document): SidebarPage {
  function byId<T extends HTMLElement = HTMLElement>(id: string): T | null {
    return doc.getElementById(id) as T | null;
  }
  function setText(id: string, text: string): void {
    const el = byId(id);
    if (el) el.textContent = text;
  }
  function show(id: string, visible: boolean): void {
    const el = byId(id);
    if (el) el.hidden = !visible;
  }

  // --- Request status ----------------------------------------------------------
  // How the LAST request stands. Mirrored onto #status as `data-state` so the
  // label can never be read apart from the state it describes; the text itself is
  // announced through the element's aria-live region.
  //   streaming   — a request is in flight
  //   complete    — the provider sent its terminal signal (the ONLY "Done.")
  //   interrupted — the stream ended before that signal; any text is partial
  //   cancelled   — the user (or a settings change) stopped it
  //   timeout     — the wall-clock limit elapsed
  //   error       — the provider refused, reported an error, or a limit was hit
  type RequestState = "streaming" | "complete" | "interrupted" | "cancelled" | "timeout" | "error";

  function setStatus(state: RequestState, text: string): void {
    const el = byId("status");
    if (!el) return;
    el.setAttribute("data-state", state);
    el.textContent = text;
  }

  /** Appended whenever a request ended early but left text in the response box. */
  function partialNote(): string {
    return (byId("output")?.textContent ?? "") !== ""
      ? t("sb_partial")
      : "";
  }

  /** Turn whatever a request failed with into a state + an honest label. */
  function describeFailure(e: unknown): { state: RequestState; text: string } {
    const kind = e instanceof StreamError ? e.kind : undefined;
    const message = e instanceof Error ? e.message : String(e);
    if (kind === "cancelled" || (e as { name?: string } | null)?.name === "AbortError") {
      return { state: "cancelled", text: `${t("sb_cancelled")}${partialNote()}` };
    }
    if (kind === "interrupted") {
      return {
        state: "interrupted",
        text: `${t("sb_interrupted")}${partialNote()}`
      };
    }
    if (kind === "timeout") {
      return {
        state: "timeout",
        text: `${t("sb_timeout")}${partialNote()}`
      };
    }
    return { state: "error", text: `${t("sb_failed", message)}${partialNote()}` };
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
        return { ok: true, message: t("sb_copied") };
      } catch (e) {
        return { ok: false, message: e instanceof Error ? e.message : String(e) };
      }
    }
  };

  /** The newest coherent snapshot this panel has adopted (and its revision). */
  let settings: AssistantSettings = { ...DEFAULT_SETTINGS };
  let blocked: string | undefined;
  let appliedRev = 0;
  /**
   * Bumped whenever a newer snapshot REPLACES what an Ask may act on (the
   * assistant turned off or reconfigured) and on every Ask. An Ask that is
   * waiting for its own read of the current configuration checks it afterwards:
   * a request is only started from a configuration that is still current.
   */
  let askSeq = 0;

  function activeProviderOf(s: AssistantSettings, isBlocked: string | undefined) {
    return isBlocked ? null : getActiveProvider(s);
  }

  /**
   * Adopt a snapshot unless a NEWER one is already adopted: a late reply (an
   * initial read held up behind a Disable, an older storage event) can never put
   * back an enabled UI or a credential the newer state removed.
   */
  function adopt(load: SettingsLoad): boolean {
    if (load.problem === "storage-error") {
      // The stored configuration could not be read at all. The baseline it
      // carries has no revision to compare, and "the newest thing I could read"
      // is NOT a safe fallback: it still holds the key and the consent. Fail
      // closed: switch to the off baseline, but leave the applied revision
      // alone so the next successful read (rev >= appliedRev) replaces it.
      settings = load.settings;
      blocked = undefined;
      return true;
    }
    if (load.rev < appliedRev) return false;
    appliedRev = load.rev;
    settings = load.settings;
    blocked = load.blocked;
    return true;
  }
  /**
   * Load generation. Settings are re-read on every storage change and the reads
   * are asynchronous, so two of them can finish out of order. Only the reply to
   * the MOST RECENT read may be applied: an older reply landing late would put
   * back a configuration (an enabled provider, a previous key) the user has
   * already replaced.
   */
  let loadGeneration = 0;
  let inFlight: AbortController | null = null;
  /**
   * The per-action confirmation gate (R4-07). Created lazily from the real DOM
   * overlay/buttons. Its lifecycle (immutable identity, settled state, symmetric
   * listener cleanup) lives in confirmgate.ts and is unit-tested there.
   */
  let gate: ConfirmationGate | null = null;

  /**
   * Single place that owns the in-flight controller, so the stop control can
   * never disagree with whether a request is actually running.
   */
  function setInFlight(ctrl: AbortController | null): void {
    inFlight = ctrl;
    const stop = byId("stop");
    // Hiding the focused Stop control would drop keyboard focus onto <body>,
    // leaving a keyboard user at the top of the page. Hand focus to Ask first.
    if (ctrl === null && stop && !stop.hidden && doc.activeElement === stop) {
      byId("ask")?.focus();
    }
    show("stop", ctrl !== null);
  }

  /**
   * Abort the in-flight request and TELL the user why. Clearing `inFlight` first
   * makes onAsk's ownership guard drop the abort quietly, so this message is the
   * one that survives — previously the request was aborted in silence and the
   * sidebar sat on "Asking local model…" forever.
   */
  function cancelInFlight(message: string): void {
    const ctrl = inFlight;
    if (!ctrl) return;
    setInFlight(null);
    ctrl.abort();
    setStatus("cancelled", `${message}${partialNote()}`);
  }

  function confirmationGate(): ConfirmationGate | null {
    if (gate) return gate;
    const overlay = byId("action-confirm-overlay");
    const summary = byId("action-confirm-summary");
    const approveBtn = byId("action-approve");
    const denyBtn = byId("action-deny");
    if (!overlay || !summary || !approveBtn || !denyBtn) return null;
    // Keyboard contract of a modal dialog: focus moves INTO it when it opens
    // (onto Cancel, the safe default), Tab cannot leave it while it is open,
    // Escape takes the deny path, and focus returns to the control that opened it.
    let returnFocusTo: HTMLElement | null = null;
    overlay.addEventListener("keydown", (ev: KeyboardEvent) => {
      if (overlay.hidden) return;
      if (ev.key === "Escape") {
        ev.preventDefault();
        gate?.cancel();
      } else if (ev.key === "Tab") {
        const active = doc.activeElement;
        if (ev.shiftKey && active === approveBtn) {
          ev.preventDefault();
          denyBtn.focus();
        } else if (!ev.shiftKey && active === denyBtn) {
          ev.preventDefault();
          approveBtn.focus();
        }
      }
    });
    gate = new ConfirmationGate(approveBtn, denyBtn, {
      show(text: string): void {
        returnFocusTo = doc.activeElement as HTMLElement | null;
        summary.textContent = text;
        overlay.hidden = false;
        denyBtn.focus();
      },
      hide(): void {
        overlay.hidden = true;
        summary.textContent = "";
        const target = returnFocusTo;
        returnFocusTo = null;
        // Do not strand focus on a control that has just been hidden.
        if (target && typeof target.focus === "function") target.focus();
      }
    });
    return gate;
  }

  function domConfirm(request: ActionRequest): Promise<boolean> {
    // Per-action confirmation gate (CLAUDE.md invariant 5). If the overlay is
    // missing, deny rather than silently auto-approve.
    const g = confirmationGate();
    if (!g) return Promise.resolve(false);
    return g.confirm(request.summary);
  }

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
        // Appended as a text node => model output is never parsed as HTML or
        // executed. APPENDED, not `textContent +=`: that replaces the whole text
        // node on every chunk, so the live region would present everything
        // received so far as new again each time instead of only the new piece.
        outputEl.append(piece);
      }
    } else {
      const result = await (out as Promise<string>);
      if (inFlight === ctrl) {
        outputEl.textContent = result;
      }
    }
  }

  async function onAsk(): Promise<void> {
    // The form is read NOW, at the click; the configuration is read afterwards.
    const question = byId<HTMLTextAreaElement>("question")?.value.trim() ?? "";
    const context = byId<HTMLTextAreaElement>("context")?.value ?? "";
    const seq = ++askSeq;
    // Never act on the cached copy: it may be older than a Disable or Forget
    // another window has already committed. Read the CURRENT configuration, and
    // check after the await that nothing newer has happened since.
    const load = await loadSettingsResult();
    if (seq !== askSeq) return;
    react(load);
    const provider = activeProviderOf(settings, blocked);
    if (!provider) {
      // Off by default: refuse to call anything.
      setText("status", t(load.problem === "storage-error" ? "sb_storage_error" : "sb_off_status"));
      return;
    }
    if (!question) {
      setText("status", t("sb_need_question"));
      return;
    }
    show("copy-response", false);

    inFlight?.abort();
    // Capture the controller so the finally block can guard against clearing a
    // NEWER request's controller (race: A aborted by B, then A's finally runs
    // after B set inFlight — without the guard A's finally wipes B's controller
    // and makes B un-abortable).
    const ctrl = new AbortController();
    setInFlight(ctrl);
    setStatus(
      "streaming",
      provider.sendsDataOffDevice
        ? t("sb_sending_remote")
        : t("sb_asking_unverified")
    );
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
        // Reached ONLY when the provider's stream returned normally, which the
        // providers do only after their terminal signal (streaming.ts). A stream
        // that merely stopped throws instead and is labelled in the catch below.
        setStatus("complete", t("sb_done"));
        // Reveal the copy-response button so the user can copy output through the
        // confirmation gate (CLAUDE.md invariant 5: per-action confirmation required).
        show("copy-response", true);
      }
    } catch (e) {
      // Same ownership guard for the error path. Without this, request A's
      // AbortError catch (triggered when request B aborts A) runs AFTER B has
      // set inFlight to B's controller, and A's catch would overwrite B's status.
      if (inFlight !== ctrl) return;
      // Whatever was streamed before the failure STAYS in the response box: it
      // is labelled as partial, never cleared and never presented as finished.
      const failure = describeFailure(e);
      setStatus(failure.state, failure.text);
    } finally {
      if (inFlight === ctrl) setInFlight(null);
    }
  }

  /**
   * Adopt a snapshot (if it is not older than what is shown) and make the UI,
   * the confirmation dialog and any request in flight follow it. The ONE place a
   * newer configuration takes effect, whether it arrived by a storage event or
   * was read by an Ask.
   */
  function react(load: SettingsLoad): void {
    const prev = settings;
    const wasActive = activeProviderOf(prev, blocked) !== null;
    if (!adopt(load)) return;
    renderEnabledState();
    const provider = activeProviderOf(settings, blocked);
    if (!provider) {
      if (wasActive || inFlight) {
        // Cancel any confirmation dialog that is still visible: a stale
        // approval after the feature is disabled must not execute the pending
        // action. cancel() runs the deny path AND removes both handlers
        // (symmetric cleanup) — no lingering listener survives teardown.
        gate?.cancel();
        show("copy-response", false);
        askSeq++;
        cancelInFlight(t(load.problem === "storage-error" ? "sb_cancel_storage" : "sb_cancel_off"));
      } else if (load.problem === "storage-error") {
        setText("status", t("sb_storage_error"));
      }
    } else if (!sameActiveProvider(prev, settings)) {
      // The provider, endpoint, model, consent or key changed. The in-flight
      // request belongs to the OLD configuration — finishing it (and rendering
      // its output) would be sending/showing data under settings the user has
      // already replaced.
      gate?.cancel();
      askSeq++;
      cancelInFlight(t("sb_cancel_changed"));
    }
  }

  function renderEnabledState(): void {
    const provider = activeProviderOf(settings, blocked);
    const enabled = provider !== null;
    // The section being hidden may hold keyboard focus (the assistant was turned
    // on or off from the settings page while this panel had it). Hiding it would
    // drop focus onto <body>; move it to the first control of the section that
    // replaces it. Focus that is elsewhere, or nowhere, is left alone.
    const leaving = byId(enabled ? "disabled-notice" : "composer");
    const active = doc.activeElement;
    const strand = !!leaving && !leaving.hidden && !!active && active !== leaving && leaving.contains(active);
    show("composer", enabled);
    show("disabled-notice", !enabled);
    if (strand) byId(enabled ? "question" : "open-settings")?.focus();
    if (enabled && provider) {
      setText(
        "provider-label",
        provider.sendsDataOffDevice
          ? t("sb_provider_remote", provider.label)
          : t("sb_provider_unverified", provider.label)
      );
    }
  }

  async function init(): Promise<void> {
    // The gate is bound to this document's dialog elements; build it afresh for
    // the document being initialised rather than reusing one bound to another.
    gate = null;
    applyI18n(doc);
    // Subscribe BEFORE the first read, so a change that lands while it is in
    // flight is not missed; reads are ordered by `loadGeneration` AND by
    // revision, so an older reply never replaces a newer state.
    browser.storage.onChanged.addListener((_changes, area) => {
      // "session": a session-only API key was set or cleared (storage.session).
      if (area === "local" || area === "session") {
        const gen = ++loadGeneration;
        void loadSettingsResult().then((load) => {
          if (gen !== loadGeneration) return; // a newer read superseded this one
          react(load);
        });
      }
    });
    const initialGen = ++loadGeneration;
    const initial = await loadSettingsResult();
    if (initialGen === loadGeneration) react(initial);
    renderEnabledState();
    show("stop", false);
    byId<HTMLButtonElement>("ask")?.addEventListener("click", () => {
      void onAsk();
    });
    byId<HTMLButtonElement>("stop")?.addEventListener("click", () => {
      cancelInFlight(t("sb_cancelled"));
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
        summary:
          charCount === 1 ? t("sb_copy_summary_one") : t("sb_copy_summary_many", String(charCount)),
        payload: text
      };
      void performAction(copyToClipboardAction, req, domConfirm).then((outcome) => {
        if (outcome.status === "executed") {
          setText("status", outcome.result.message);
        } else if (outcome.status === "declined") {
          setText("status", t("sb_copy_declined"));
        } else if (outcome.status === "error") {
          setText("status", t("sb_copy_failed", outcome.message));
        }
      });
    });
  }

  return { init };
}

document.addEventListener("DOMContentLoaded", () => {
  void createSidebarPage(document).init();
});
