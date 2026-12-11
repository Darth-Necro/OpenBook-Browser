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
import {
  DEFAULT_OLLAMA_BASE_URL,
  DEFAULT_OLLAMA_MODEL,
  ollamaModelMayRunOffDevice
} from "./providers/ollama.js";
import {
  type SaveResult,
  loadSettingsResult,
  saveSettings,
  forgetSettings,
  sessionStorageAvailable
} from "./storage.js";
import { t, applyI18n } from "./i18n.js";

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
let sessionKeyState: "present" | "missing" | "unavailable" | "mismatch" | null = null;

/** What is PERSISTED right now (not what the form currently shows). */
let settings: AssistantSettings = { ...DEFAULT_SETTINGS };

/** Safe, value-free explanations for an unreadable persisted record (message keys). */
const PROBLEM_KEY: Record<SettingsProblem, string> = {
  "corrupt-record": "problem_corrupt",
  "unsupported-version": "problem_unsupported",
  "storage-error": "problem_storage"
};

/** The reason text for a failed storage operation, localized; never contains a key. */
function failureReason(res: Extract<SaveResult, { ok: false }>): string {
  switch (res.code) {
    case "no-session-storage":
      return t("err_no_session_storage");
    case "session-set":
      return t("err_session_set", res.message);
    case "forget":
      return (res.parts ?? [])
        .map((p) => t(p.what === "record" ? "err_record_forget" : "err_session_forget", p.detail))
        .join("; ");
    default:
      return res.message;
  }
}

function warningText(res: SaveResult): string {
  return res.ok && res.warning ? ` ${t("key_note", t("warn_session_clear", res.warning.detail))}` : "";
}

/** Localized text for a refused endpoint (the registry's English `message` is the diagnostic form). */
function endpointText(providerId: string, rawUrl: string, reason: string, fallback: string): string {
  const local = providerId === "ollama";
  switch (reason) {
    case "provider":
      return t("ep_provider");
    case "empty":
      return t("ep_empty");
    case "unparseable":
      return local ? t("ep_unparse_local", DEFAULT_OLLAMA_BASE_URL) : t("ep_unparse_remote");
    case "credentials":
      return t("ep_credentials");
    case "scheme":
      return local ? t("ep_scheme_local") : t("ep_scheme_remote");
    case "host": {
      let host = "";
      try {
        host = new URL(rawUrl.trim()).hostname;
      } catch {
        /* unreachable: "host" is only returned for a parseable URL */
      }
      return t("ep_host_local", host);
    }
    default:
      return fallback;
  }
}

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

// --- Key / acknowledgement are bound to the endpoint they were given for -------
// A BYOK key and the egress acknowledgement are consent and a credential for ONE
// operator. When the endpoint changes, the key field and the acknowledgement are
// cleared and must be given again; they are never silently carried to the new
// host. `anchorOrigin` is the origin the form's current key/acknowledgement
// belong to; `keyTouched`/`ackTouched` record that the user has (re)entered them
// since it last changed.
let anchorOrigin: string | null = null;
let keyTouched = false;
let ackTouched = false;

/** Origin the form currently points at, or null while it is not a valid endpoint. */
function formOrigin(): string | null {
  const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
  if (!providerId) return null;
  const { cfg } = readForm();
  const r = classifyEndpoint(providerId, cfg.baseUrl ?? "");
  return r.ok ? r.origin : null;
}

/** Origin of the PERSISTED provider, or null when there is none / it is invalid. */
function persistedOrigin(): string | null {
  const p = settings.provider;
  if (!p) return null;
  const r = classifyEndpoint(p.id, p.baseUrl ?? "");
  return r.ok ? r.origin : null;
}

/** Called when the provider, base URL or model field changes. */
function onEndpointFieldChanged(): void {
  const o = formOrigin();
  if (o !== null) {
    if (anchorOrigin === null) {
      anchorOrigin = o;
    } else if (o !== anchorOrigin) {
      anchorOrigin = o;
      // New operator: the key typed for the old one must not travel, and the
      // acknowledgement given for the old one does not cover this one.
      const key = byId<HTMLInputElement>("api-key");
      if (key) key.value = "";
      const ack = byId<HTMLInputElement>("ack-egress");
      if (ack) ack.checked = false;
      keyTouched = false;
      ackTouched = false;
      setText("status", t("endpoint_changed_reenter"));
    }
  }
  refreshProviderFields();
}

/**
 * True when the provider or model the form describes can send data off this
 * device and so needs the acknowledgement: a BYOK endpoint, or an Ollama model
 * the daemon may hand to a hosting service.
 */
function formNeedsEgressAck(providerId: string, model: string): boolean {
  return providerId === "byok" || (providerId === "ollama" && ollamaModelMayRunOffDevice(model));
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
  show(
    "egress-warning",
    formNeedsEgressAck(providerId, byId<HTMLInputElement>("model")?.value.trim() ?? "")
  );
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
      ? t("keystate_session_unavailable")
      : hasKey
        ? t("keystate_session_held")
        : t("keystate_session_missing");
  } else {
    el.textContent = hasKey ? t("keystate_remember_saved") : t("keystate_remember_none");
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
  if (!provider) return t("prev_none");
  const label = providerLabel(provider.id, provider.label);
  const needed = neededOrigins(settings);
  const snap = await snapshotGrants();
  if (!snap.ok) return t("prev_unchecked", label);
  const missing = needed.filter((o) => !snap.origins.includes(o));
  return missing.length === 0 ? t("prev_ok", label) : t("prev_missing", [label, originList(missing)]);
}

/** Localized display name of a provider (falls back to the provider's own English label). */
function providerLabel(id: string, fallback: string): string {
  const key = `provider_label_${id}`;
  const msg = t(key);
  return msg === key ? fallback : msg;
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
  const host = describeRevoke(outcome) + (isVerifiedClean(outcome) ? "" : ` ${t("retry_hint")}`);
  const res = await saveSettings(candidate);
  if (!res.ok) {
    setText(
      "status",
      `${t("save_failed", failureReason(res))} ${t(
        getActiveProvider(settings) ? "unchanged_setting_enabled" : "unchanged_setting"
      )} ${host}`
    );
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }
  settings = adoptCommitted(candidate);
  renderActiveLine();
  renderKeyState();
  setText("status", (isVerifiedClean(outcome) ? okMessage : `${okMessage} ${host}`) + warningText(res));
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
    t("disabled_ok")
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
    setText("status", t("pick_provider"));
    syncEnabledCheckbox();
    return;
  }

  // ONE canonical endpoint model (registry.classifyEndpoint) decides this, and
  // it decides it BEFORE any permission is requested: we never prompt for
  // access to an endpoint we would then refuse to use.
  const endpoint = classifyEndpoint(providerId, cfg.baseUrl ?? "");
  if (!endpoint.ok) {
    setText("status", endpointText(providerId, cfg.baseUrl ?? "", endpoint.reason, endpoint.message));
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }

  if (providerId === "byok") {
    if (!cfg.apiKey || !cfg.model) {
      setText("status", t("byok_needs_fields"));
      syncEnabledCheckbox();
      return;
    }
  }
  const needsAck = formNeedsEgressAck(providerId, cfg.model);
  if (needsAck && enabledWanted && !acknowledgedEgress) {
    setText("status", t("ack_required"));
    syncEnabledCheckbox();
    return;
  }
  // Safety net behind the field handlers: a key or acknowledgement that was
  // given for ANOTHER endpoint and not given again for this one is refused,
  // whatever path put it in the form.
  const savedOrigin = persistedOrigin();
  if (needsAck && savedOrigin !== null && endpoint.origin !== savedOrigin) {
    const carriedKey =
      providerId === "byok" &&
      settings.provider?.id === "byok" &&
      !!cfg.apiKey &&
      cfg.apiKey === settings.provider.apiKey &&
      !keyTouched;
    const carriedAck =
      enabledWanted && acknowledgedEgress && settings.acknowledgedEgress && !ackTouched;
    if (carriedKey || carriedAck) {
      setText("status", t("endpoint_changed_reenter"));
      syncEnabledCheckbox();
      return;
    }
  }

  const candidate: AssistantSettings = {
    enabled: enabledWanted,
    provider: cfg,
    // An acknowledgement only means something where data can leave the device.
    acknowledgedEgress: needsAck && acknowledgedEgress,
    keyStorage: readKeyStorage()
  };
  if (needsAck && acknowledgedEgress) candidate.acknowledgedOrigin = endpoint.origin;

  if (!enabledWanted) {
    await saveDisabled(candidate, t("saved_off"));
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
    setText("status", t("host_not_allowlisted"));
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
    setText("status", t("perm_request_failed", await describePrevious()));
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }
  if (!granted) {
    setText("status", t("perm_denied", await describePrevious()));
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
    const parts = [t("save_failed", failureReason(res))];
    if (acquired.length > 0) {
      const rb = await revokeOrigins(acquired);
      setRetry(rb);
      parts.push(isVerifiedClean(rb) ? t("save_failed_released") : `${describeRevoke(rb)} ${t("retry_hint")}`);
    } else if (heldBefore === null) {
      parts.push(t("save_failed_unknown_before"));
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
  const keyNote = warningText(res);
  const cleanup = isVerifiedClean(outcome)
    ? keyNote
    : ` ${t("saved_cleanup_failed", [describeRevoke(outcome), keyNote])}`;
  if (getActiveProvider(settings) !== null) {
    // The only place this is printed, and only when it is true.
    setText("status", `${t("assistant_enabled")}${cleanup}`);
  } else {
    setText("status", `${t("saved_but_off")}${cleanup}`);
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
  const record = res.ok ? t("forget_record_ok") : t("forget_record_failed", failureReason(res));
  const host = describeRevoke(outcome) + (isVerifiedClean(outcome) ? "" : ` ${t("retry_hint_forget")}`);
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
    setText("active-line", t(waitingForKey ? "status_off_waiting_key" : "status_off"));
    return;
  }
  setText(
    "active-line",
    t(provider.sendsDataOffDevice ? "status_on_remote" : "status_on_local", providerLabel(provider.id, provider.label))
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
  anchorOrigin = null;
  keyTouched = false;
  ackTouched = false;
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
  anchorOrigin = persistedOrigin();
  keyTouched = false;
  ackTouched = false;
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
    if (!keepStatus) setText("status", t("audit_unknown", snap.detail));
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
    setText("status", t("audit_stale", originList(stale)));
  }
}

async function init(): Promise<void> {
  applyI18n();
  const loaded = await loadSettingsResult();
  settings = loaded.settings;
  sessionKeyState = loaded.sessionKey ?? null;
  fillForm();
  refreshProviderFields();
  renderActiveLine();
  if (loaded.problem) setText("status", t(PROBLEM_KEY[loaded.problem]));
  else if (sessionKeyState === "missing" || sessionKeyState === "mismatch" || sessionKeyState === "unavailable") {
    // A key bound to a different endpoint is as good as no key: say so the same way.
    setText("status", t(sessionKeyState === "unavailable" ? "sessionkey_unavailable_status" : "sessionkey_missing_status"));
  }
  await auditGrants(
    Boolean(loaded.problem) ||
      sessionKeyState === "missing" ||
      sessionKeyState === "mismatch" ||
      sessionKeyState === "unavailable"
  );
  browser.permissions.onAdded?.addListener(() => void refreshGrantCache());
  browser.permissions.onRemoved?.addListener(() => void refreshGrantCache());
  byId<HTMLSelectElement>("provider")?.addEventListener("change", onEndpointFieldChanged);
  for (const ev of ["input", "change"]) {
    byId<HTMLInputElement>("base-url")?.addEventListener(ev, onEndpointFieldChanged);
    byId<HTMLInputElement>("model")?.addEventListener(ev, onEndpointFieldChanged);
  }
  byId<HTMLInputElement>("api-key")?.addEventListener("input", () => {
    keyTouched = true;
  });
  byId<HTMLInputElement>("ack-egress")?.addEventListener("change", () => {
    ackTouched = true;
  });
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
