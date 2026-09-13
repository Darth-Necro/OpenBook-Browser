// SPDX-License-Identifier: MPL-2.0
// OpenBook — first-run welcome page (T3-01/T3-02). This module is loaded by
// welcome.html as an ES module (<script type="module">) and BOOTSTRAPS itself:
// when it runs in a browser page it builds the real DOM + runtime adapters and
// calls wireWelcome — production does not rely on a test to invoke the wiring.
//
// Start Browsing sends the real {cmd:"chooseNormal"} command, shows a pending
// state, rejects duplicate submissions, and dismisses onboarding ONLY after a
// typed ok response whose persisted state actually reflects the normal choice.
// On !ok / rejection / unconfirmed persistence it keeps onboarding visible with
// an error and re-enables retry. A returning protected user is never silently
// switched to direct (chooseNormal is an explicit, user-initiated action).

/** The exact message the explicit "Start Browsing" action must send. */
export function startBrowsingMessage(): { cmd: "chooseNormal" } {
  return { cmd: "chooseNormal" };
}

/** Background response shape we rely on (subset of okResponse/errResponse). */
export interface ChooseNormalResponse {
  ok?: boolean;
  error?: string;
  state?: { connectionChoice?: string; killSwitch?: boolean };
}

export interface WelcomeDeps {
  sendMessage: (msg: { cmd: "chooseNormal" }) => Promise<ChooseNormalResponse>;
  openProxyConfig: () => void;
  done: () => void;
  onError: (message: string) => void;
  setPending: (pending: boolean) => void;
}

interface Clickable {
  addEventListener(type: "click", cb: () => void): void;
}
export interface WelcomeRoot {
  getButton(id: string): Clickable | null;
}

/** True only when the background confirms the normal choice was PERSISTED. */
export function isNormalConfirmed(res: ChooseNormalResponse | null | undefined): boolean {
  return (
    !!res &&
    res.ok === true &&
    !!res.state &&
    res.state.connectionChoice === "normal" &&
    res.state.killSwitch === false
  );
}

export function wireWelcome(root: WelcomeRoot, deps: WelcomeDeps): void {
  let inFlight = false;
  root.getButton("start-browsing")?.addEventListener("click", () => {
    if (inFlight) return; // reject duplicate submissions
    inFlight = true;
    deps.setPending(true);
    void Promise.resolve()
      .then(() => deps.sendMessage(startBrowsingMessage()))
      .then((res) => {
        if (isNormalConfirmed(res)) {
          deps.done(); // dismiss ONLY on confirmed, persisted ok
        } else {
          deps.onError(
            res && res.error ? String(res.error) : "Could not start normal browsing. Please try again."
          );
          deps.setPending(false);
          inFlight = false; // keep visible, allow retry
        }
      })
      .catch((e: unknown) => {
        deps.onError(e instanceof Error ? e.message : "Could not start normal browsing. Please try again.");
        deps.setPending(false);
        inFlight = false;
      });
  });
  root.getButton("configure-proxy")?.addEventListener("click", () => {
    deps.openProxyConfig();
  });
}

/** Build real adapters from a document + the WebExtension runtime and wire the page. */
export function bootstrap(doc: Document, runtime: {
  sendMessage: (m: unknown) => Promise<unknown>;
  openOptionsPage: () => Promise<void> | void;
}, win: { close: () => void }): void {
  const errEl = doc.getElementById("welcome-error");
  const startBtn = doc.getElementById("start-browsing") as HTMLButtonElement | null;
  const root: WelcomeRoot = { getButton: (id) => doc.getElementById(id) as Clickable | null };
  wireWelcome(root, {
    sendMessage: (m) => runtime.sendMessage(m) as Promise<ChooseNormalResponse>,
    openProxyConfig: () => { void runtime.openOptionsPage(); },
    done: () => win.close(),
    onError: (msg) => {
      if (errEl) {
        errEl.textContent = msg;
        (errEl as HTMLElement).hidden = false;
      }
    },
    setPending: (pending) => {
      if (startBtn) startBtn.disabled = pending;
    }
  });
}

// Auto-bootstrap in the real page ONLY (never under a unit-test import: node has
// no `document`, so this is skipped and tests drive wireWelcome/bootstrap
// explicitly).
declare const browser: {
  runtime: { sendMessage: (m: unknown) => Promise<unknown>; openOptionsPage: () => Promise<void> | void };
};
if (
  typeof document !== "undefined" &&
  typeof (globalThis as { browser?: unknown }).browser !== "undefined" &&
  document.getElementById("start-browsing")
) {
  bootstrap(document, browser.runtime, window);
}
