// SPDX-License-Identifier: MPL-2.0
// OpenBook — first-run welcome caller (T2-04). A REAL frontend that invokes the
// background `chooseNormal` command for the explicit "Start Browsing" action and
// opens proxy configuration for "Configure Proxy". This is the caller the audit
// found missing (a backend command + a paragraph is not a working button).
//
// The DOM wiring is factored out of the browser glue so the behavior — Start
// Browsing sends exactly {cmd:"chooseNormal"}; Configure Proxy opens options; a
// settled choice closes onboarding — is unit-testable without a real browser.
// The visual page (welcome.html) and its automatic first-run display in a built
// browser are a separate, BLOCKED acceptance item (needs a real build).

/** The exact message the explicit "Start Browsing" action must send. */
export function startBrowsingMessage(): { cmd: "chooseNormal" } {
  return { cmd: "chooseNormal" };
}

export interface WelcomeDeps {
  sendMessage: (msg: { cmd: "chooseNormal" }) => Promise<unknown>;
  openProxyConfig: () => void;
  done: () => void;
}

interface Clickable {
  addEventListener(type: "click", cb: () => void): void;
}
interface WelcomeRoot {
  getButton(id: string): Clickable | null;
}

/**
 * Wire the welcome surface. "Start Browsing" records the explicit normal/direct
 * choice via the background (which turns the kill switch off ONLY as a deliberate
 * user decision — a returning protected user is never silently downgraded).
 */
export function wireWelcome(root: WelcomeRoot, deps: WelcomeDeps): void {
  root.getButton("start-browsing")?.addEventListener("click", () => {
    void deps
      .sendMessage(startBrowsingMessage())
      .then(() => deps.done())
      .catch(() => deps.done());
  });
  root.getButton("configure-proxy")?.addEventListener("click", () => {
    deps.openProxyConfig();
  });
}
