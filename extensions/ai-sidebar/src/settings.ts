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
  getActiveProvider
} from "./registry.js";
import { type ProviderConfig } from "./providers/provider.js";
import { DEFAULT_OLLAMA_BASE_URL, DEFAULT_OLLAMA_MODEL } from "./providers/ollama.js";
import { loadSettingsResult, saveSettings, forgetSettings } from "./storage.js";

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
 * Remove every granted optional host origin that is NOT in `keep`. Used to
 * enforce least privilege: switching providers/endpoints, disabling the
 * assistant, or failing to persist a change must not leave a stale grant
 * (including a legacy broad all-https-hosts grant from an older build) in
 * place. Best-effort; a failure never widens access. Does not require a user
 * gesture (only permissions.request does).
 */
async function pruneStaleOrigins(keep: string[]): Promise<void> {
  try {
    const all = await browser.permissions.getAll();
    const granted = all.origins ?? [];
    const stale = granted.filter((o) => !keep.includes(o));
    if (stale.length > 0) {
      await browser.permissions.remove({ origins: stale });
    }
  } catch {
    /* best effort — never fail open */
  }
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

function refreshProviderFields(): void {
  const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
  const isByok = providerId === "byok";
  show("byok-fields", isByok);
  show("egress-warning", isByok);
  // The local-only reassurance is shown for Ollama.
  show("local-note", providerId === "ollama");
}

/** Put the enable checkbox back to the value that is actually persisted. */
function syncEnabledCheckbox(): void {
  const el = byId<HTMLInputElement>("enabled");
  if (el) el.checked = settings.enabled;
}

async function onEnableChange(): Promise<void> {
  const wanted = byId<HTMLInputElement>("enabled")?.checked ?? false;
  if (wanted) {
    // Enabling requires a valid provider + (for BYOK) egress ack + permissions.
    await onSave();
    return;
  }
  // Disabling: relinquish host access FIRST (fail closed — if the write then
  // fails, the assistant has no access rather than access with no record of
  // why), then persist.
  await pruneStaleOrigins([]);
  const candidate: AssistantSettings = { ...settings, enabled: false };
  const res = await saveSettings(candidate);
  if (!res.ok) {
    setText(
      "status",
      `Could not save settings: ${res.message}. Host access was revoked, but the saved setting is unchanged — try again.`
    );
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }
  settings = candidate;
  setText("status", "Assistant disabled. No provider will be contacted.");
  renderActiveLine();
}

async function onSave(): Promise<void> {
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
    acknowledgedEgress
  };
  // Set when a fail-closed branch has already explained itself, so the generic
  // "saved" message does not overwrite the reason.
  let explained = false;

  // Request the optional host permission only when actually enabling, and only
  // the ONE origin this endpoint needs.
  if (enabledWanted) {
    const origins = [endpoint.origin];
    if (!originsAreDeclared(origins)) {
      // A valid endpoint, but not in OpenBook's curated provider allowlist, so
      // it cannot be granted under least privilege. Fail closed with a clear
      // explanation instead of an opaque rejection.
      setText(
        "status",
        "That host isn't in OpenBook's provider allowlist, so access can't be granted. Use a listed provider or run a local model via Ollama."
      );
      candidate.enabled = false;
      explained = true;
    } else {
      try {
        // Request FIRST while the click's user-gesture is still fresh (Firefox
        // requires permissions.request inside a user input handler).
        const granted = await browser.permissions.request({ origins });
        if (!granted) {
          setText(
            "status",
            "Host permission was denied; the assistant stays off until it is granted."
          );
          candidate.enabled = false;
          explained = true;
        } else {
          // Least privilege: drop previously-granted origins we no longer need.
          await pruneStaleOrigins(origins);
        }
      } catch {
        candidate.enabled = false;
        explained = true;
        setText("status", "Could not request host permission; staying off.");
      }
    }
  }
  if (!candidate.enabled) {
    // Nothing should hold host access while the assistant is off.
    await pruneStaleOrigins([]);
  }

  const res = await saveSettings(candidate);
  if (!res.ok) {
    // NOTHING was persisted. Do not claim otherwise, and do not leave a grant
    // behind for a state that does not exist.
    await pruneStaleOrigins([]);
    setText("status", `Could not save settings: ${res.message}. Nothing was changed.`);
    syncEnabledCheckbox();
    renderActiveLine();
    return;
  }

  settings = candidate;
  renderActiveLine();
  if (getActiveProvider(settings) !== null) {
    // The only place this is printed, and only when it is true.
    setText("status", "Assistant enabled.");
  } else if (!explained) {
    setText(
      "status",
      enabledWanted
        ? "Saved, but the assistant stays off: that configuration does not produce a usable provider."
        : "Saved. The assistant is off; no provider will be contacted."
    );
  }
  syncEnabledCheckbox();
}

async function onForget(): Promise<void> {
  await pruneStaleOrigins([]);
  const res = await forgetSettings();
  if (!res.ok) {
    setText("status", `Could not remove the saved settings: ${res.message}.`);
    return;
  }
  settings = { ...DEFAULT_SETTINGS };
  clearForm();
  refreshProviderFields();
  renderActiveLine();
  setText(
    "status",
    "Saved settings removed, including any stored API key. Host access revoked."
  );
}

function renderActiveLine(): void {
  const provider = getActiveProvider(settings);
  if (!provider) {
    setText("active-line", "Status: OFF — no provider active, no network calls.");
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
}

function fillForm(): void {
  setChecked("enabled", settings.enabled);
  setChecked("ack-egress", settings.acknowledgedEgress);
  if (settings.provider) {
    setValue("provider", settings.provider.id);
    setValue("model", settings.provider.model);
    setValue("base-url", settings.provider.baseUrl ?? "");
    setValue("api-key", settings.provider.apiKey ?? "");
  }
}

async function init(): Promise<void> {
  const loaded = await loadSettingsResult();
  settings = loaded.settings;
  fillForm();
  refreshProviderFields();
  renderActiveLine();
  if (loaded.problem) setText("status", PROBLEM_TEXT[loaded.problem]);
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
}

document.addEventListener("DOMContentLoaded", () => {
  void init();
});
