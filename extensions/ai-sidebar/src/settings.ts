// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — settings controller.
//
// Implements the opt-in: enable toggle, provider pick, and the egress
// acknowledgement. Optional HOST permissions are requested ONLY here, only
// after the endpoint has been validated, and only when the user enables a
// provider that needs them. Until then the extension holds just "storage".
//
// Rules this file exists to keep:
//   * it never claims something happened that did not. A rejected endpoint, a
//     denied permission and a failed storage write each produce their own
//     message, and "Assistant enabled." is printed only when the settings that
//     were actually committed produce an active provider.
//   * `settings` always holds what is COMMITTED (the last coherent snapshot),
//     never what the form shows.
//   * it never writes configuration, credentials or grants itself. Every
//     change is a command to the owner (owner.ts), which orders commands from
//     ALL open pages. This page's one privileged act is asking Firefox for the
//     optional permission, which Firefox only allows from the user's click.
//   * every reply is checked for CURRENCY before it changes the screen: a Save
//     that was overtaken by a later Forget/Disable/Save elsewhere is reported as
//     such, never as success.
//
// The controller is a factory over a document so several independent pages can
// run in one process (the tests do); the module registers ONE for its own
// document at DOMContentLoaded.

import {
  type AssistantSettings,
  type Locality,
  type SettingsLoad,
  type SettingsProblem,
  DEFAULT_SETTINGS,
  classifyEndpoint,
  type KeyStorage,
  getActiveProvider,
  identityOf,
  inferenceLocality,
  neededOrigins
} from "./registry.js";
import { checkEndpointContract } from "./contract.js";
import {
  type RevokeOutcome,
  snapshotGrants,
  isVerifiedClean,
  describeRevoke,
  originList
} from "./grants.js";
import { type ProviderConfig } from "./providers/provider.js";
import { DEFAULT_OLLAMA_BASE_URL, DEFAULT_OLLAMA_MODEL } from "./providers/ollama.js";
import { loadSettingsResult, sessionStorageAvailable } from "./storage.js";
import { type OwnerReply } from "./owner.js";
import { callOwner, newToken } from "./ownerclient.js";
import { t, applyI18n, plain, setMessage } from "./i18n.js";

/** Safe, value-free explanations for an unreadable persisted record (message keys). */
const PROBLEM_KEY: Record<SettingsProblem, string> = {
  "corrupt-record": "problem_corrupt",
  "unsupported-version": "problem_unsupported",
  "storage-error": "problem_storage"
};

/** The reason text for a failed owner command, localized; never contains a key. */
function failureReason(res: OwnerReply): string {
  switch (res.code) {
    case "no-session-storage":
      return t("err_no_session_storage");
    case "session-set":
      return t("err_session_set", res.message ?? "");
    case "permission-missing":
      return t("err_perm_missing");
    case "rollback-failed":
      return t("err_rollback_failed", res.message ?? "");
    case "unreachable":
      return t("err_unreachable", res.message ?? "");
    default:
      if (res.parts && res.parts.length > 0) {
        return res.parts
          .map((p) => t(p.what === "record" ? "err_record_forget" : "err_session_forget", p.detail))
          .join("; ");
      }
      return res.message ?? "";
  }
}

function warningText(res: OwnerReply): string {
  if (!res.ok || !res.warning) return "";
  const what = res.warning.code === "session-clear" ? "warn_session_clear" : "warn_stale_credential";
  return ` ${t("key_note", t(what, res.warning.detail))}`;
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
    case "port":
      return t("ep_port");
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

/** Localized display name of a provider (falls back to the provider's own English label). */
function providerLabel(id: string, fallback: string): string {
  const key = `provider_label_${id}`;
  const msg = t(key);
  return msg === key ? fallback : msg;
}

export interface SettingsPage {
  init(): Promise<void>;
}

export function createSettingsPage(doc: Document): SettingsPage {
  function byId<T extends HTMLElement = HTMLElement>(id: string): T | null {
    return doc.getElementById(id) as T | null;
  }
  function setText(id: string, text: string): void {
    const el = byId(id);
    if (el) el.textContent = text;
  }
  /** Text that may carry the two permitted tags; plain text where there is no DOM to build them in. */
  function setRich(id: string, text: string): void {
    const el = byId(id);
    if (!el) return;
    if (el.ownerDocument) setMessage(el, text);
    else el.textContent = plain(text);
  }
  function show(id: string, visible: boolean): void {
    const el = byId(id);
    if (el) el.hidden = !visible;
  }
  function setValue(id: string, value: string): void {
    const el = byId<HTMLInputElement>(id);
    if (el) el.value = value;
  }
  function setChecked(id: string, checked: boolean): void {
    const el = byId<HTMLInputElement>(id);
    if (el) el.checked = checked;
  }

  /** Observed runtime state of a session-only key, from the last load. */
  let sessionKeyState: "present" | "missing" | "unavailable" | "mismatch" | null = null;
  /** What is COMMITTED right now (not what the form currently shows). */
  let settings: AssistantSettings = { ...DEFAULT_SETTINGS };
  /** Revision of `settings`. A Save carries the revision its form was based on. */
  let viewRev = 0;
  let blocked: string | undefined;
  /** Commands this page has in flight (a refill from storage events waits for them). */
  let busy = 0;
  let viewGeneration = 0;
  let initialized = false;

  /**
   * Last grant list read from Firefox, or null when it could not be read. The
   * Save handler needs "what was granted before this attempt" at the moment the
   * click arrives, and `permissions.request()` must be the first asynchronous
   * call in that handler (Firefox only honours it inside a user-input handler),
   * so the answer has to already be in hand. Refreshed on page open, after every
   * grant change, and on permissions.onAdded/onRemoved.
   */
  let grantCache: string[] | null = null;

  async function refreshGrantCache(): Promise<void> {
    const snap = await snapshotGrants();
    grantCache = snap.ok ? snap.origins : null;
  }

  function activeNow(): ReturnType<typeof getActiveProvider> {
    return blocked ? null : getActiveProvider(settings);
  }

  /** Show or hide the "Retry revoking host access" control from a revoke outcome. */
  function setRetry(outcome: RevokeOutcome | null): void {
    show("retry-revoke", outcome !== null && !isVerifiedClean(outcome));
  }

  // --- Key / acknowledgement are bound to the endpoint they were given for -----
  // A BYOK key and the acknowledgement are credential and consent for ONE
  // destination (provider, scheme, host, port, base path). When the destination
  // changes, the key field and the acknowledgement are cleared and must be given
  // again; a change of inference locality clears the acknowledgement alone. They
  // are never silently carried over.
  let anchorIdentity: string | null = null;
  let anchorLocality: Locality | null = null;
  let keyTouched = false;
  let ackTouched = false;

  function formIdentity(): string | null {
    const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
    if (!providerId) return null;
    return identityOf(providerId, readForm().cfg.baseUrl);
  }
  function formLocality(): Locality | null {
    const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
    if (!providerId) return null;
    return inferenceLocality(providerId, readForm().cfg.model);
  }
  function committedIdentity(): string | null {
    const p = settings.provider;
    return p ? identityOf(p.id, p.baseUrl) : null;
  }

  /** Called when the provider, base URL or model field changes. */
  function onEndpointFieldChanged(): void {
    const id = formIdentity();
    const loc = formLocality();
    let message: string | null = null;
    if (id !== null) {
      if (anchorIdentity === null) {
        anchorIdentity = id;
      } else if (id !== anchorIdentity) {
        anchorIdentity = id;
        // New destination: the key typed for the old one must not travel, and
        // the acknowledgement given for the old one does not cover this one.
        setValue("api-key", "");
        setChecked("ack-egress", false);
        keyTouched = false;
        ackTouched = false;
        message = t("endpoint_changed_reenter");
      }
    }
    if (loc !== null) {
      if (anchorLocality === null) {
        anchorLocality = loc;
      } else if (loc !== anchorLocality) {
        anchorLocality = loc;
        if (message === null) {
          // Same destination, different disclosure ("unknown" <-> "cloud"):
          // the earlier acknowledgement was for the other statement.
          const ack = byId<HTMLInputElement>("ack-egress");
          if (ack?.checked) {
            ack.checked = false;
            ackTouched = false;
            message = t("locality_changed_reack");
          }
        }
      }
    }
    if (message !== null) setText("status", message);
    refreshProviderFields();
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
    // EVERY provider needs the acknowledgement: remote and cloud-named models
    // send data to an operator, and for any other Ollama model the browser can
    // only verify the connection, not where the model runs.
    show("egress-warning", providerId !== "");
    const locality = formLocality();
    const unverified = locality === "unknown";
    setRich("egress-text", unverified ? t("settings_egress_unknown") : t("settings_egress_warning"));
    setRich("ack-label", unverified ? t("settings_ack_label_unknown") : t("settings_ack_label"));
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

  /** Put the enable checkbox back to the value that is actually committed. */
  function syncEnabledCheckbox(): void {
    const el = byId<HTMLInputElement>("enabled");
    if (el) el.checked = settings.enabled && !blocked;
  }

  function fillForm(): void {
    setChecked("enabled", settings.enabled && !blocked);
    setChecked("ack-egress", settings.acknowledgedEgress);
    setChecked("key-storage-session", settings.keyStorage === "session");
    setChecked("key-storage-remember", settings.keyStorage === "remember");
    syncSessionRadio();
    anchorIdentity = committedIdentity();
    anchorLocality = settings.provider ? inferenceLocality(settings.provider.id, settings.provider.model) : null;
    keyTouched = false;
    ackTouched = false;
    if (settings.provider) {
      setValue("provider", settings.provider.id);
      setValue("model", settings.provider.model);
      setValue("base-url", settings.provider.baseUrl ?? "");
      setValue("api-key", settings.provider.apiKey ?? "");
    }
  }

  /** A session-only key needs storage.session; without it that option cannot be chosen. */
  function syncSessionRadio(): void {
    const sessionRadio = byId<HTMLInputElement>("key-storage-session");
    if (sessionRadio) sessionRadio.disabled = !sessionStorageAvailable();
  }

  function clearForm(): void {
    syncSessionRadio();
    anchorIdentity = null;
    anchorLocality = null;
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

  function renderActiveLine(): void {
    const provider = activeNow();
    if (!provider) {
      const waitingForKey =
        settings.enabled &&
        settings.provider?.id === "byok" &&
        settings.keyStorage === "session" &&
        !settings.provider.apiKey;
      setText(
        "active-line",
        t(blocked ? "status_off_blocked" : waitingForKey ? "status_off_waiting_key" : "status_off")
      );
      return;
    }
    // Only two localities exist ("cloud", "unknown"): the browser never claims
    // verified-local inference, so there is no third wording.
    const key = provider.inferenceLocality === "unknown" ? "status_on_unverified" : "status_on_remote";
    setText("active-line", t(key, providerLabel(provider.id, provider.label)));
  }

  /**
   * Adopt a coherent snapshot as the committed truth. Never goes BACKWARDS: an
   * older snapshot (a slow read, a late reply) is dropped, so a stale load can
   * not put back a configuration that a newer one replaced.
   */
  function applyLoad(load: SettingsLoad, opts: { refill: boolean }): boolean {
    const unreadable = load.problem === "storage-error";
    // An UNREADABLE store carries no revision to compare. It is never ignored
    // (that would leave the previously adopted enabled copy, key included, in
    // force) and never advances the view revision: the next good read replaces
    // it. The form the person is typing in is left alone.
    if (!unreadable && load.rev < viewRev) return false;
    settings = load.settings;
    if (!unreadable) viewRev = load.rev;
    blocked = load.blocked;
    sessionKeyState = load.sessionKey ?? null;
    if (opts.refill && !unreadable) {
      if (settings.provider === null && !settings.enabled) clearForm();
      else fillForm();
    }
    refreshProviderFields();
    renderActiveLine();
    syncEnabledCheckbox();
    return true;
  }

  /** Re-read the committed state (after a failure, or on a storage event). */
  async function refreshView(opts: { announce: boolean }): Promise<void> {
    const gen = ++viewGeneration;
    const load = await loadSettingsResult();
    if (gen !== viewGeneration) return; // a newer read superseded this one
    const refill = busy === 0 && (!initialized || load.rev !== viewRev);
    const changedElsewhere = load.rev !== viewRev && initialized;
    if (!applyLoad(load, { refill })) return;
    if (load.problem === "storage-error") {
      setText("status", t(PROBLEM_KEY["storage-error"]));
      return;
    }
    if (opts.announce && changedElsewhere && refill) setText("status", t("changed_elsewhere"));
  }

  /**
   * Tell the user whether the PREVIOUS configuration survived a failed attempt.
   * Only claims what was observed: `settings` is the committed snapshot and the
   * host grant is re-read from Firefox.
   */
  async function describePrevious(): Promise<string> {
    const provider = activeNow();
    if (!provider) return t("prev_none");
    const label = providerLabel(provider.id, provider.label);
    const needed = neededOrigins(settings, blocked);
    const snap = await snapshotGrants();
    if (!snap.ok) return t("prev_unchecked", label);
    const missing = needed.filter((o) => !snap.origins.includes(o));
    return missing.length === 0 ? t("prev_ok", label) : t("prev_missing", [label, originList(missing)]);
  }

  function hostSentence(outcome: RevokeOutcome | undefined, forgotten = false): string {
    if (!outcome) return "";
    const hint = forgotten ? t("retry_hint_forget") : t("retry_hint");
    return describeRevoke(outcome) + (isVerifiedClean(outcome) ? "" : ` ${hint}`);
  }

  async function onRetryRevoke(): Promise<void> {
    // The keep-set is derived by the owner from the CURRENT committed
    // configuration, never from this page's (possibly stale) copy.
    busy++;
    const res = await callOwner({ cmd: "reconcile" });
    busy--;
    if (res.load) applyLoad(res.load, { refill: false });
    await refreshGrantCache();
    if (!res.revoke) {
      setText("status", t("save_failed", failureReason(res)));
      return;
    }
    setRetry(res.revoke);
    setText("status", describeRevoke(res.revoke));
  }

  /** Turn the assistant off by commanding the owner to disable what is CURRENTLY committed. */
  async function disableNow(okMessage: string): Promise<void> {
    busy++;
    const res = await callOwner({ cmd: "disable" });
    busy--;
    if (res.load) applyLoad(res.load, { refill: false });
    await refreshGrantCache();
    setRetry(res.revoke ?? null);
    const host = hostSentence(res.revoke);
    if (!res.ok) {
      setText(
        "status",
        `${t("save_failed", failureReason(res))} ${t(
          activeNow() ? "unchanged_setting_enabled" : "unchanged_setting"
        )} ${host}`.trimEnd()
      );
      syncEnabledCheckbox();
      renderActiveLine();
      return;
    }
    if (!settings.provider?.apiKey && settings.keyStorage === "session") setValue("api-key", "");
    renderActiveLine();
    renderKeyState();
    syncEnabledCheckbox();
    const clean = !res.revoke || isVerifiedClean(res.revoke);
    setText("status", (clean ? okMessage : `${okMessage} ${host}`) + warningText(res));
  }

  async function onEnableChange(): Promise<void> {
    const wanted = byId<HTMLInputElement>("enabled")?.checked ?? false;
    if (wanted) {
      // Enabling requires a valid provider + acknowledgement + permissions.
      await onSave();
      return;
    }
    await disableNow(t("disabled_ok"));
  }

  async function onSave(): Promise<void> {
    // NOTE: everything up to `permissions.request` below is synchronous. Firefox
    // only grants a request made inside a user-input handler; an `await` first
    // would forfeit the gesture.
    const enabledWanted = byId<HTMLInputElement>("enabled")?.checked ?? false;
    const acknowledged = byId<HTMLInputElement>("ack-egress")?.checked ?? false;
    const { providerId, cfg } = readForm();
    // The revision this form is based on, captured NOW: a commit is refused if
    // anything has been committed since.
    const expectedRev = viewRev;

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
    if (enabledWanted && !acknowledged) {
      setText("status", t("ack_required"));
      syncEnabledCheckbox();
      return;
    }
    // Safety net behind the field handlers: a key or acknowledgement that was
    // given for ANOTHER destination (or another locality) and not given again is
    // refused, whatever path put it in the form.
    const savedIdentity = committedIdentity();
    if (savedIdentity !== null && endpoint.identity !== savedIdentity) {
      const carriedKey =
        providerId === "byok" &&
        settings.provider?.id === "byok" &&
        !!cfg.apiKey &&
        cfg.apiKey === settings.provider.apiKey &&
        !keyTouched;
      const carriedAck = enabledWanted && acknowledged && settings.acknowledgedEgress && !ackTouched;
      if (carriedKey || carriedAck) {
        setText("status", t("endpoint_changed_reenter"));
        syncEnabledCheckbox();
        return;
      }
    } else if (
      savedIdentity !== null &&
      settings.provider &&
      inferenceLocality(settings.provider.id, settings.provider.model) !== inferenceLocality(providerId, cfg.model) &&
      enabledWanted &&
      acknowledged &&
      settings.acknowledgedEgress &&
      !ackTouched
    ) {
      setText("status", t("locality_changed_reack"));
      syncEnabledCheckbox();
      return;
    }

    const candidate: AssistantSettings = {
      enabled: enabledWanted,
      provider: cfg,
      acknowledgedEgress: acknowledged,
      keyStorage: readKeyStorage()
    };

    if (!enabledWanted) {
      await commitDisabledSave(candidate, expectedRev);
      return;
    }

    // ---- Switching to (or re-saving) an ENABLED provider -----------------------
    // The endpoint, the URL the provider will request, the optional host
    // permission and the shipped CSP are ONE contract; a mismatch is refused
    // here, before any prompt (the owner re-checks it before committing).
    const contract = checkEndpointContract(providerId, cfg.baseUrl, browser.runtime.getManifest());
    if (!contract.ok) {
      setText(
        "status",
        contract.reason === "endpoint"
          ? endpointText(providerId, cfg.baseUrl ?? "", contract.endpointReason, contract.message)
          : contract.reason === "csp" || contract.reason === "request-url"
            ? t("err_unsupported_address")
            : t("host_not_allowlisted")
      );
      syncEnabledCheckbox();
      renderActiveLine();
      return;
    }

    // Transaction order, so a failure at any step leaves the previous working
    // configuration (committed record + the grant it needs) intact:
    //   1. register the attempt with the owner and request ONLY the new origin
    //      (adds a grant; removes nothing),
    //   2. the owner commits the new settings, ONLY if nothing else was
    //      committed since this form was loaded,
    //   3. the owner then drops grants the committed settings no longer need.
    // A failure at 1 changes nothing. A failure at 2 releases only what step 1
    // acquired, and only if the CURRENT configuration does not need it.
    const origin = contract.origin;
    const token = newToken();
    const heldBefore = grantCache; // read now, synchronously
    busy++;
    try {
      // Fire-and-forget until after the request: sendMessage is initiated
      // synchronously here, so `permissions.request` below is still the first
      // asynchronous call inside the click handler.
      const began = callOwner({ cmd: "begin", token, origin });
      let granted: boolean;
      try {
        // Request FIRST while the click's user-gesture is still fresh.
        granted = await browser.permissions.request({ origins: [origin] });
      } catch {
        await began;
        const end = await callOwner({ cmd: "end", token });
        if (end.load) applyLoad(end.load, { refill: false });
        setText("status", t("perm_request_failed", await describePrevious()));
        syncEnabledCheckbox();
        renderActiveLine();
        return;
      }
      await began;
      if (!granted) {
        // Nothing was acquired by this attempt (a denial adds no grant).
        const end = await callOwner({ cmd: "end", token });
        if (end.load) applyLoad(end.load, { refill: false });
        setText("status", t("perm_denied", await describePrevious()));
        syncEnabledCheckbox();
        renderActiveLine();
        return;
      }
      // Acquired by THIS attempt = granted now but not held before it. If the prior
      // state is unknown we cannot tell, and revoking something that may be the
      // previous provider's grant would break it, so we do not.
      const acquired = heldBefore !== null && !heldBefore.includes(origin) ? [origin] : [];

      const res = await callOwner({ cmd: "commit", token, expectedRev, candidate, acquired });
      await finishEnabledSave(res, { acquired, heldBefore });
    } finally {
      busy--;
    }
  }

  /** A Save that leaves the assistant OFF: committed by the owner, host access dropped by it. */
  async function commitDisabledSave(candidate: AssistantSettings, expectedRev: number): Promise<void> {
    busy++;
    let res: OwnerReply;
    try {
      res = await callOwner({ cmd: "commit", expectedRev, candidate });
    } finally {
      busy--;
    }
    await refreshGrantCache();
    if (res.load) applyLoad(res.load, { refill: !res.ok && (res.code === "stale" || res.code === "cancelled") });
    setRetry(res.revoke ?? null);
    const host = hostSentence(res.revoke);
    if (!res.ok) {
      if (res.code === "stale" || res.code === "cancelled") {
        setText("status", t("err_superseded"));
        return;
      }
      setText(
        "status",
        `${t("save_failed", failureReason(res))} ${t(
          activeNow() ? "unchanged_setting_enabled" : "unchanged_setting"
        )} ${host}`.trimEnd()
      );
      syncEnabledCheckbox();
      renderActiveLine();
      return;
    }
    if (!settings.provider?.apiKey && settings.keyStorage === "session") setValue("api-key", "");
    renderActiveLine();
    renderKeyState();
    const clean = !res.revoke || isVerifiedClean(res.revoke);
    setText("status", (clean ? t("saved_off") : `${t("saved_off")} ${host}`) + warningText(res));
  }

  async function finishEnabledSave(
    res: OwnerReply,
    ctx: { acquired: string[]; heldBefore: string[] | null }
  ): Promise<void> {
    if (!res.ok) {
      const superseded = res.code === "stale" || res.code === "cancelled";
      if (res.load) applyLoad(res.load, { refill: superseded });
      const interrupted = res.code === "restarted" || res.code === "expired";
      const parts = [
        superseded ? t("err_superseded") : interrupted ? t("err_restarted") : t("save_failed", failureReason(res))
      ];
      if (res.release) {
        setRetry(res.release);
        parts.push(
          isVerifiedClean(res.release) ? t("save_failed_released") : `${describeRevoke(res.release)} ${t("retry_hint")}`
        );
      } else if (ctx.acquired.length === 0 && ctx.heldBefore === null) {
        parts.push(t("save_failed_unknown_before"));
      }
      await refreshGrantCache();
      parts.push(await describePrevious());
      setText("status", parts.join(" "));
      syncEnabledCheckbox();
      renderActiveLine();
      return;
    }

    // Committed (and the owner has already dropped grants the new settings do
    // not need).
    if (res.load) applyLoad(res.load, { refill: false });
    renderKeyState();
    const outcome = res.revoke;
    await refreshGrantCache();
    setRetry(outcome ?? null);
    const keyNote = warningText(res);
    const cleanup =
      !outcome || isVerifiedClean(outcome)
        ? keyNote
        : ` ${t("saved_cleanup_failed", [describeRevoke(outcome), keyNote])}`;
    if (activeNow() !== null) {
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
    // revoked grant says nothing about the record. The owner removes whatever
    // is CURRENT, cancels Saves still waiting on a permission, and refuses any
    // that arrive later.
    busy++;
    const res = await callOwner({ cmd: "forget" });
    busy--;
    if (res.load) applyLoad(res.load, { refill: res.ok });
    await refreshGrantCache();
    setRetry(res.revoke ?? null);
    const record = res.ok ? t("forget_record_ok") : t("forget_record_failed", failureReason(res));
    const host = hostSentence(res.revoke, true);
    setText("status", `${record} ${host}`.trimEnd());
  }

  /**
   * On page open, compare Firefox's actual grants with what the committed
   * settings need, so a grant left behind by an earlier failure (or one that
   * cannot be read) is shown rather than assumed absent.
   */
  async function auditGrants(keepStatus: boolean): Promise<void> {
    const snap = await snapshotGrants();
    grantCache = snap.ok ? snap.origins : null;
    if (!snap.ok) {
      setRetry({ kind: "unknown", detail: snap.detail });
      if (!keepStatus) setText("status", t("audit_unknown", snap.detail));
      return;
    }
    const needed = neededOrigins(settings, blocked);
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
    applyI18n(doc);
    // Subscribe BEFORE the first read: a change that lands while it is in
    // flight starts a newer read, and only the newest read is applied.
    browser.storage.onChanged.addListener((_changes, area) => {
      if (area === "local" || area === "session") void refreshView({ announce: true });
    });
    const gen = ++viewGeneration;
    const loaded = await loadSettingsResult();
    if (gen === viewGeneration) {
      applyLoad(loaded, { refill: true });
      initialized = true;
    } else {
      initialized = true;
    }
    if (blocked) setText("status", t("blocked_status"));
    else if (loaded.problem) setText("status", t(PROBLEM_KEY[loaded.problem]));
    else if (loaded.consentReview) setText("status", t("legacy_consent_review"));
    else if (sessionKeyState === "missing" || sessionKeyState === "mismatch" || sessionKeyState === "unavailable") {
      // A key bound to a different endpoint is as good as no key: say so the same way.
      setText("status", t(sessionKeyState === "unavailable" ? "sessionkey_unavailable_status" : "sessionkey_missing_status"));
    }
    await auditGrants(
      Boolean(loaded.problem) ||
        Boolean(loaded.consentReview) ||
        Boolean(blocked) ||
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

  return { init };
}

document.addEventListener("DOMContentLoaded", () => {
  void createSettingsPage(document).init();
});
