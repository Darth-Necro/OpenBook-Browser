// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — settings controller.
//
// Implements the opt-in: enable toggle, provider pick, and the BYOK egress
// acknowledgement. Optional HOST permissions are requested ONLY here, only
// after the endpoint has been validated, and only when the user enables a
// provider that needs them. Until then the extension holds just "storage".
//
// Two rules this file exists to keep:
//   * it never claims something happened that did not. A rejected endpoint, a
//     denied permission and a failed storage write each produce their own
//     message, and "Assistant enabled." is printed only when the settings that
//     were actually persisted produce an active provider.
//   * `settings` always holds what is PERSISTED. A candidate is adopted only
//     after a successful write, so the form can be put back to the truth.

import {
  type AssistantSettings,
  type SettingsProblem,
  DEFAULT_SETTINGS,
  classifyEndpoint,
  type KeyStorage,
  getActiveProvider,
  originsFor
} from "./registry.js";
import {
  type RevokeOutcome,
  snapshotGrants,
  revokeAllExcept,
  revokeOrigins,
  isVerifiedClean,
  describeRevoke,
  originList
} from "./grants.js";
import { type ProviderConfig } from "./providers/provider.js";
import { DEFAULT_OLLAMA_BASE_URL, DEFAULT_OLLAMA_MODEL } from "./providers/ollama.js";
import {
  loadSettingsResult,
  saveSettings,
  forgetSettings,
  sessionStorageAvailable
} from "./storage.js";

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

/** Observed runtime state of a session-only key, from the last load. */
let sessionKeyState: "present" | "missing" | "unavailable" | null = null;

/** What is PERSISTED right now (not what the form currently shows). */
let settings: AssistantSettings = { ...DEFAULT_SETTINGS };

/** Safe, value-free explanations for an unreadable persisted record. */
const PROBLEM_TEXT: Record<SettingsProblem, string> = {
  "corrupt-record":
    "Your saved assistant settings were not in a recognised format, so the assistant stayed off. Re-enter them and save.",
  "unsupported-version":
    "Your saved assistant settings were written by a newer version of OpenBook, so the assistant stayed off.",
  "storage-error":
    "Saved assistant settings could not be read from browser storage, so the assistant stayed off."
};

/**
 * True when every requested origin is covered by a host pattern the manifest
 * actually declares in `optional_permissions`. Firefox only grants a runtime
 * `permissions.request()` for origins declared there, so a BYOK host outside
 * OpenBook's curated provider allowlist (see manifest.json) is not grantable —
 * we detect that up front and explain it, rather than surfacing an opaque
 * request rejection. The manifest deliberately declares NO blanket all-HTTPS
 * host pattern, so this is the least-privilege boundary, read straight from the
 * manifest so code and manifest can never drift.
 */
function originsAreDeclared(origins: string[]): boolean {
  const declared = (browser.runtime.getManifest().optional_permissions ?? []).filter((p) =>
    p.includes("://")
  );
  const declaredSet = new Set(declared);
  // classifyEndpoint emits canonical `proto://host/*` patterns, matched exactly
  // against the manifest's declared patterns.
  return origins.length > 0 && origins.every((o) => declaredSet.has(o));
}

/**
 * Origins the PERSISTED settings need right now: the one endpoint of an active
 * provider, nothing otherwise.
 */
function neededOrigins(s: AssistantSettings): string[] {
  if (getActiveProvider(s) === null || !s.provider) return [];
  return originsFor(s.provider.id, s.provider.baseUrl ?? "");
}

/**
 * Last grant list read from Firefox, or null when it could not be read. The
 * Save handler needs "what was granted before this attempt" at the moment the
 * click arrives, and `permissions.request()` must be the first asynchronous
 * call in that handler (Firefox only honours it inside a user-input handler),
 * so the answer has to already be in hand. Refreshed on page open, after every
 * grant change this page makes, and on permissions.onAdded/onRemoved.
 */
let grantCache: string[] | null = null;

async function refreshGrantCache(): Promise<void> {
  const snap = await snapshotGrants();
  grantCache = snap.ok ? snap.origins : null;
}

/**
 * Show or hide the "Retry revoking host access" control from a revoke outcome.
 * A retry never depends on the saved settings still existing: it recomputes
 * what the PERSISTED settings (possibly none) need and revokes the rest.
 */
function setRetry(outcome: RevokeOutcome | null): void {
  show("retry-revoke", outcome !== null && !isVerifiedClean(outcome));
}

async function onRetryRevoke(): Promise<void> {
  const outcome = await revokeAllExcept(neededOrigins(settings));
  await refreshGrantCache();
  setRetry(outcome);
  setText("status", describeRevoke(outcome));
}

function readForm(): { providerId: string; cfg: ProviderConfig } {
  const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
  const model = byId<HTMLInputElement>("model")?.value.trim() ?? "";
  const baseUrl = byId<HTMLInputElement>("base-url")?.value.trim() ?? "";
  const apiKey = byId<HTMLInputElement>("api-key")?.value ?? "";
  const isOllama = providerId === "ollama";
  const cfg: ProviderConfig = {
    id: providerId,
    model: model || (isOllama ? DEFAULT_OLLAMA_MODEL : "")
  };
  const chosenBase = baseUrl || (isOllama ? DEFAULT_OLLAMA_BASE_URL : "");
  if (chosenBase) cfg.baseUrl = chosenBase;
  // The key is only ever persisted for the provider that uses it.
  if (providerId === "byok" && apiKey) cfg.apiKey = apiKey;
  return { providerId, cfg };
}

/** The key-storage choice currently selected. Neither selected means "session": the safe default. */
function readKeyStorage(): KeyStorage {
  return byId<HTMLInputElement>("key-storage-remember")?.checked ? "remember" : "session";
}

function refreshProviderFields(): void {
  const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
  const isByok = providerId === "byok";
  show("byok-fields", isByok);
  show("egress-warning", isByok);
  // The local-only reassurance is shown for Ollama.
  show("local-note", providerId === "ollama");
  renderKeyState();
}

/**
 * Three different things are shown, never blended: the saved PREFERENCE (where
 * a key is to be kept), whether a key is currently HELD, and — on the status
 * line elsewhere — the observed runtime state of the assistant.
 */
function renderKeyState(): void {
  const el = byId("key-state");
  if (!el) return;
  const isByok = settings.provider?.id === "byok";
  if (!isByok) {
    el.textContent = "";
    return;
  }
  const hasKey = !!settings.provider?.apiKey;
  if (settings.keyStorage === "session") {
    el.textContent = !sessionStorageAvailable()
      ? "Saved preference: this session only — but this browser has no session storage, so no key can be held."
      : hasKey
        ? "Saved preference: this session only. A key is held in memory right now; it is discarded when the browser closes, when the extension is reloaded or disabled, when you disable the assistant, or on Forget."
        : "Saved preference: this session only. No key is held in memory right now (the browser was restarted or the extension reloaded) — enter it again to use the assistant.";
  } else {
    el.textContent = hasKey
      ? "Saved preference: remember. The key is saved in this profile's extension storage in plain text."
      : "Saved preference: remember. No key is saved.";
  }
}

/** Put the enable checkbox back to the value that is actually persisted. */
function syncEnabledCheckbox(): void {
  const el = byId<HTMLInputElement>("enabled");
  if (el) el.checked = settings.enabled;
}

/**
 * What the page holds after a successful commit. A session-only key survives a
 * commit only while the assistant is enabled (storage.ts discards it otherwise),
 * so the in-memory copy and the form follow what storage actually kept.
 */
function adoptCommitted(candidate: AssistantSettings): AssistantSettings {
  const adopted: AssistantSettings = { ...candidate };
  if (adopted.provider && adopted.keyStorage === "session" && !adopted.enabled) {
    adopted.provider = { ...adopted.provider };
    delete adopted.provider.apiKey;
    setValue("api-key", "");
  }
  sessionKeyState = adopted.keyStorage === "session" && adopted.provider?.apiKey ? "present" : sessionKeyState;
  return adopted;
}

/**
 * Tell the user whether the PREVIOUS configuration survived a failed attempt.
 * Only claims what was observed: the persisted record is `settings` (adopted
 * only after a successful write) and the host grant is re-read from Firefox.
 */
async function describePrevious(): Promise<string> {
  const provider = getActiveProvider(settings);
  if (!provider) return "Your previously saved settings are unchanged (assistant off).";
  const needed = neededOrigins(settings);
  const snap = await snapshotGrants();
  if (!snap.ok) {
    return `Your previously saved settings (${provider.label}) are unchanged, but its host access could not be checked.`;
  }
  const missing = needed.filter((o) => !snap.origins.includes(o));
  return missing.length === 0
    ? `Your previously saved settings (${provider.label}) are unchanged and its host access is still granted.`
    : `Your previously saved settings (${provider.label}) are unchanged, but its host access (${originList(missing)}) is no longer granted, so it will not work until you save again.`;
}

/**
 * Persist a configuration that turns the assistant OFF. Host access is
 * relinquished FIRST (fail closed — if the write then fails, the assistant has
 * no access rather than access with no record of why), then the record is
 * written, and the two outcomes are reported separately.
 */
async function saveDisabled(candidate: AssistantSettings, okMessage: string): Promise<void> {
  const outcome = await revokeAllExcept([]);
  await refreshGrantCache();
  setRetry(outcome);
  const host = describeRevoke(outcome) + (isVerifiedClean(outcome) ? "" : ' Use "Retry revoking host access".');
  const res = await saveSettings(candidate);
  if (!res.ok) {
    setText(
      "status",
      `Could not save settings: ${res.message}. The saved setting is unchanged${
        getActiveProvider(settings) ? " (still enabled)" : ""
      }. ${host}`
    );
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }
  settings = adoptCommitted(candidate);
  renderActiveLine();
  renderKeyState();
  const warn = res.warning ? ` Note: ${res.warning}.` : "";
  setText("status", (isVerifiedClean(outcome) ? okMessage : `${okMessage} ${host}`) + warn);
}

async function onEnableChange(): Promise<void> {
  const wanted = byId<HTMLInputElement>("enabled")?.checked ?? false;
  if (wanted) {
    // Enabling requires a valid provider + (for BYOK) egress ack + permissions.
    await onSave();
    return;
  }
  await saveDisabled(
    { ...settings, enabled: false },
    "Assistant disabled. No provider will be contacted."
  );
}

async function onSave(): Promise<void> {
  // NOTE: everything up to `permissions.request` below is synchronous. Firefox
  // only grants a request made inside a user-input handler; an `await` first
  // would forfeit the gesture.
  const enabledWanted = byId<HTMLInputElement>("enabled")?.checked ?? false;
  const acknowledgedEgress = byId<HTMLInputElement>("ack-egress")?.checked ?? false;
  const { providerId, cfg } = readForm();

  if (!providerId) {
    setText("status", "Pick a provider.");
    syncEnabledCheckbox();
    return;
  }

  // ONE canonical endpoint model (registry.classifyEndpoint) decides this, and
  // it decides it BEFORE any permission is requested: we never prompt for
  // access to an endpoint we would then refuse to use.
  const endpoint = classifyEndpoint(providerId, cfg.baseUrl ?? "");
  if (!endpoint.ok) {
    setText("status", endpoint.message);
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }

  if (providerId === "byok") {
    if (!cfg.apiKey || !cfg.model) {
      setText("status", "BYOK needs a base URL, API key, and model name.");
      syncEnabledCheckbox();
      return;
    }
    if (enabledWanted && !acknowledgedEgress) {
      setText(
        "status",
        "Acknowledge that your data will be sent to that endpoint before enabling."
      );
      syncEnabledCheckbox();
      return;
    }
  }

  const candidate: AssistantSettings = {
    enabled: enabledWanted,
    provider: cfg,
    acknowledgedEgress,
    keyStorage: readKeyStorage()
  };

  if (!enabledWanted) {
    await saveDisabled(candidate, "Saved. The assistant is off; no provider will be contacted.");
    return;
  }

  // ---- Switching to (or re-saving) an ENABLED provider -----------------------
  // Transaction order, so a failure at any step leaves the previous working
  // configuration (persisted record + the grant it needs) intact:
  //   1. request ONLY the new origin (adds a grant; removes nothing),
  //   2. commit the new settings,
  //   3. only then drop grants the committed settings no longer need.
  // A failure at 1 changes nothing. A failure at 2 releases only what step 1
  // acquired. A failure at 3 is reported and retryable; the commit stands.
  const origin = endpoint.origin;
  if (!originsAreDeclared([origin])) {
    setText(
      "status",
      "That host isn't in OpenBook's provider allowlist, so access can't be granted. Use a listed provider or run a local model via Ollama. Nothing was changed."
    );
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }

  const heldBefore = grantCache; // read now, synchronously
  let granted: boolean;
  try {
    // Request FIRST while the click's user-gesture is still fresh.
    granted = await browser.permissions.request({ origins: [origin] });
  } catch {
    setText("status", `Could not request host permission. Nothing was saved. ${await describePrevious()}`);
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }
  if (!granted) {
    setText(
      "status",
      `Host permission was denied; nothing was saved. ${await describePrevious()}`
    );
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }
  // Acquired by THIS attempt = granted now but not held before it. If the prior
  // state is unknown we cannot tell, and revoking something that may be the
  // previous provider's grant would break it, so we do not.
  const acquired = heldBefore !== null && !heldBefore.includes(origin) ? [origin] : [];

  const res = await saveSettings(candidate);
  if (!res.ok) {
    const parts = [`Could not save settings: ${res.message}.`];
    if (acquired.length > 0) {
      const rb = await revokeOrigins(acquired);
      setRetry(rb);
      parts.push(
        isVerifiedClean(rb)
          ? "The host access requested for this attempt was released again."
          : `${describeRevoke(rb)} Use "Retry revoking host access".`
      );
    } else if (heldBefore === null) {
      parts.push(
        "It could not be determined whether this host was already granted, so its host access was left in place."
      );
    }
    await refreshGrantCache();
    parts.push(await describePrevious());
    setText("status", parts.join(" "));
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }

  // Committed. Now, and only now, drop grants the new settings do not need.
  settings = adoptCommitted(candidate);
  renderActiveLine();
  renderKeyState();
  const outcome = await revokeAllExcept(neededOrigins(settings));
  await refreshGrantCache();
  setRetry(outcome);
  const keyNote = res.warning ? ` Note: ${res.warning}.` : "";
  const cleanup = isVerifiedClean(outcome)
    ? keyNote
    : ` Your new settings were saved, but ${describeRevoke(outcome)} Use "Retry revoking host access".${keyNote}`;
  if (getActiveProvider(settings) !== null) {
    // The only place this is printed, and only when it is true.
    setText("status", `Assistant enabled.${cleanup}`);
  } else {
    setText(
      "status",
      `Saved, but the assistant stays off: that configuration does not produce a usable provider.${cleanup}`
    );
  }
  syncEnabledCheckbox();
}

async function onForget(): Promise<void> {
  // The two halves are independent and reported independently: deleting the
  // record says nothing about whether Firefox still holds the grant, and a
  // revoked grant says nothing about the record.
  const outcome = await revokeAllExcept([]);
  const res = await forgetSettings();
  if (res.ok) {
    settings = { ...DEFAULT_SETTINGS };
    clearForm();
    refreshProviderFields();
    renderActiveLine();
  }
  await refreshGrantCache();
  setRetry(outcome);
  const record = res.ok
    ? "Saved settings removed, including any stored API key."
    : `Could not remove the saved settings: ${res.message}.`;
  const host = describeRevoke(outcome) + (isVerifiedClean(outcome) ? "" : ' Use "Retry revoking host access" — it works even though the saved settings are already gone.');
  setText("status", `${record} ${host}`);
}

function renderActiveLine(): void {
  const provider = getActiveProvider(settings);
  if (!provider) {
    const waitingForKey =
      settings.enabled &&
      settings.provider?.id === "byok" &&
      settings.keyStorage === "session" &&
      !settings.provider.apiKey;
    setText(
      "active-line",
      waitingForKey
        ? "Status: OFF — enabled in your saved settings, but no session key is held, so no provider is active and no network calls are made."
        : "Status: OFF — no provider active, no network calls."
    );
    return;
  }
  setText(
    "active-line",
    provider.sendsDataOffDevice
      ? `Status: ON — ${provider.label} (data leaves this device).`
      : `Status: ON — ${provider.label} (local only).`
  );
}

function setValue(id: string, value: string): void {
  const el = byId<HTMLInputElement>(id);
  if (el) el.value = value;
}
function setChecked(id: string, checked: boolean): void {
  const el = byId<HTMLInputElement>(id);
  if (el) el.checked = checked;
}

function clearForm(): void {
  setChecked("enabled", false);
  setChecked("ack-egress", false);
  setValue("provider", "");
  setValue("model", "");
  setValue("base-url", "");
  setValue("api-key", "");
  setChecked("key-storage-session", true);
  setChecked("key-storage-remember", false);
}

function fillForm(): void {
  setChecked("enabled", settings.enabled);
  setChecked("ack-egress", settings.acknowledgedEgress);
  setChecked("key-storage-session", settings.keyStorage === "session");
  setChecked("key-storage-remember", settings.keyStorage === "remember");
  const sessionRadio = byId<HTMLInputElement>("key-storage-session");
  if (sessionRadio) sessionRadio.disabled = !sessionStorageAvailable();
  if (settings.provider) {
    setValue("provider", settings.provider.id);
    setValue("model", settings.provider.model);
    setValue("base-url", settings.provider.baseUrl ?? "");
    setValue("api-key", settings.provider.apiKey ?? "");
  }
}

/**
 * On page open, compare Firefox's actual grants with what the saved settings
 * need, so a grant left behind by an earlier failure (or one that cannot be
 * read) is shown rather than assumed absent.
 */
async function auditGrants(keepStatus: boolean): Promise<void> {
  const snap = await snapshotGrants();
  grantCache = snap.ok ? snap.origins : null;
  if (!snap.ok) {
    setRetry({ kind: "unknown", detail: snap.detail });
    if (!keepStatus) setText("status", `Host access state is unknown: ${snap.detail}.`);
    return;
  }
  const needed = neededOrigins(settings);
  const stale = snap.origins.filter((o) => !needed.includes(o));
  if (stale.length === 0) {
    setRetry(null);
    return;
  }
  setRetry({ kind: "still-granted", remaining: stale, detail: "found on page open" });
  if (!keepStatus) {
    setText(
      "status",
      `Host access is still granted for ${originList(stale)}, which the saved settings do not use. Use "Retry revoking host access" to remove it.`
    );
  }
}

async function init(): Promise<void> {
  const loaded = await loadSettingsResult();
  settings = loaded.settings;
  sessionKeyState = loaded.sessionKey ?? null;
  fillForm();
  refreshProviderFields();
  renderActiveLine();
  if (loaded.problem) setText("status", PROBLEM_TEXT[loaded.problem]);
  else if (sessionKeyState === "missing" || sessionKeyState === "unavailable") {
    setText(
      "status",
      sessionKeyState === "unavailable"
        ? "Your saved preference is a session-only key, but this browser has no session storage, so the assistant stays off."
        : "Your saved preference is a session-only key and none is held (the browser was restarted or the extension was reloaded), so the assistant stays off until you enter the key again."
    );
  }
  await auditGrants(Boolean(loaded.problem) || sessionKeyState === "missing" || sessionKeyState === "unavailable");
  browser.permissions.onAdded?.addListener(() => void refreshGrantCache());
  browser.permissions.onRemoved?.addListener(() => void refreshGrantCache());
  byId<HTMLSelectElement>("provider")?.addEventListener("change", refreshProviderFields);
  byId<HTMLInputElement>("enabled")?.addEventListener("change", () => {
    void onEnableChange();
  });
  byId<HTMLButtonElement>("save")?.addEventListener("click", () => {
    void onSave();
  });
  byId<HTMLButtonElement>("forget")?.addEventListener("click", () => {
    void onForget();
  });
  byId<HTMLButtonElement>("retry-revoke")?.addEventListener("click", () => {
    void onRetryRevoke();
  });
}

document.addEventListener("DOMContentLoaded", () => {
  void init();
});
