// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — settings controller.
//
// Implements the opt-in: enable toggle, provider pick, and the BYOK egress
// acknowledgement. Optional HOST permissions are requested ONLY here, only when
// the user enables a provider that needs them. Until then the extension holds
// just "storage" and can make no network call.

import {
  type AssistantSettings,
  DEFAULT_SETTINGS,
  getActiveProvider,
  originsFor
} from "./registry.js";
import { type ProviderConfig } from "./providers/provider.js";
import { DEFAULT_OLLAMA_BASE_URL, DEFAULT_OLLAMA_MODEL } from "./providers/ollama.js";
import { loadSettings, saveSettings } from "./storage.js";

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

let settings: AssistantSettings = { ...DEFAULT_SETTINGS };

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
  const declared = (browser.runtime.getManifest().optional_permissions ?? [])
    .filter((p) => p.includes("://"));
  const declaredSet = new Set(declared);
  // originsFor() emits canonical `proto://host/*` patterns, matched exactly
  // against the manifest's declared patterns.
  return origins.length > 0 && origins.every((o) => declaredSet.has(o));
}

/**
 * Remove every granted optional host origin that is NOT in `keep`. Used to
 * enforce least privilege: switching providers/endpoints or disabling the
 * assistant must not leave a stale grant (including a legacy broad all-https-
 * hosts grant from an older build) in place. Best-effort; a failure never widens
 * access. Does not require a user gesture (only permissions.request does).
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

function readForm(): { providerId: string; cfg: ProviderConfig; baseUrl: string } {
  const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
  const model = byId<HTMLInputElement>("model")?.value.trim() ?? "";
  const baseUrl = byId<HTMLInputElement>("base-url")?.value.trim() ?? "";
  const apiKey = byId<HTMLInputElement>("api-key")?.value ?? "";
  const cfg: ProviderConfig = {
    id: providerId,
    model:
      model || (providerId === "ollama" ? DEFAULT_OLLAMA_MODEL : ""),
    baseUrl:
      baseUrl || (providerId === "ollama" ? DEFAULT_OLLAMA_BASE_URL : undefined),
    apiKey: providerId === "byok" ? apiKey : undefined
  };
  return { providerId, cfg, baseUrl: cfg.baseUrl ?? "" };
}

function refreshProviderFields(): void {
  const providerId = byId<HTMLSelectElement>("provider")?.value ?? "";
  const isByok = providerId === "byok";
  show("byok-fields", isByok);
  show("egress-warning", isByok);
  // The local-only reassurance is shown for Ollama.
  show("local-note", providerId === "ollama");
}

async function onEnableChange(): Promise<void> {
  const enabled = byId<HTMLInputElement>("enabled")?.checked ?? false;
  if (!enabled) {
    // Disabling: persist off-by-default-equivalent immediately. We keep the
    // chosen provider config but flip enabled=false so no calls happen.
    settings = { ...settings, enabled: false };
    await saveSettings(settings);
    // Least privilege: relinquish every optional host grant while off, so a
    // disabled assistant holds no residual access to any origin.
    await pruneStaleOrigins([]);
    setText("status", "Assistant disabled. No provider will be contacted.");
    renderActiveLine();
    return;
  }
  // Enabling requires a fully valid provider + (for BYOK) egress ack + perms.
  await onSave();
}

async function onSave(): Promise<void> {
  const enabled = byId<HTMLInputElement>("enabled")?.checked ?? false;
  const acknowledgedEgress = byId<HTMLInputElement>("ack-egress")?.checked ?? false;
  const { providerId, cfg, baseUrl } = readForm();

  if (!providerId) {
    setText("status", "Pick a provider.");
    return;
  }
  if (providerId === "byok") {
    if (!cfg.baseUrl || !cfg.apiKey || !cfg.model) {
      setText("status", "BYOK needs a base URL, API key, and model name.");
      return;
    }
    if (enabled && !acknowledgedEgress) {
      setText(
        "status",
        "Acknowledge that your data will be sent to that endpoint before enabling."
      );
      return;
    }
  }

  const candidate: AssistantSettings = {
    enabled,
    provider: cfg,
    acknowledgedEgress
  };

  // Request optional host permissions only when actually enabling.
  if (enabled) {
    const origins = originsFor(providerId, baseUrl);
    if (origins.length === 0) {
      // No valid host could be derived (e.g. a scheme-less or non-http(s) BYOK
      // URL). Fail closed: do not enable, and never request a broad grant.
      setText("status", "That base URL isn't a valid http(s) endpoint; fix it before enabling.");
      candidate.enabled = false;
    } else if (!originsAreDeclared(origins)) {
      // The derived host is a valid endpoint but is not in OpenBook's curated
      // provider allowlist, so it cannot be granted under least privilege.
      // Fail closed with a clear explanation instead of an opaque rejection.
      setText(
        "status",
        "That host isn't in OpenBook's provider allowlist, so access can't be granted. Use a listed provider or run a local model via Ollama."
      );
      candidate.enabled = false;
    } else {
      try {
        // Request FIRST while the click's user-gesture is still fresh (Firefox
        // requires permissions.request inside a user input handler).
        const granted = await browser.permissions.request({ origins });
        if (!granted) {
          setText(
            "status",
            "Host permission was denied; the assistant stays off until granted."
          );
          // Do not enable without the permission.
          candidate.enabled = false;
        } else {
          // Least privilege: drop any previously-granted origins we no longer
          // need (e.g. after switching providers or endpoints).
          await pruneStaleOrigins(origins);
        }
      } catch {
        candidate.enabled = false;
        setText("status", "Could not request host permission; staying off.");
      }
    }
  }

  settings = candidate;
  await saveSettings(settings);
  renderActiveLine();
  if (settings.enabled) {
    setText("status", "Assistant enabled.");
  }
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

function fillForm(): void {
  const enabled = byId<HTMLInputElement>("enabled");
  if (enabled) enabled.checked = settings.enabled;
  const ack = byId<HTMLInputElement>("ack-egress");
  if (ack) ack.checked = settings.acknowledgedEgress;
  if (settings.provider) {
    const sel = byId<HTMLSelectElement>("provider");
    if (sel) sel.value = settings.provider.id;
    const model = byId<HTMLInputElement>("model");
    if (model) model.value = settings.provider.model;
    const baseUrl = byId<HTMLInputElement>("base-url");
    if (baseUrl) baseUrl.value = settings.provider.baseUrl ?? "";
    const apiKey = byId<HTMLInputElement>("api-key");
    if (apiKey) apiKey.value = settings.provider.apiKey ?? "";
  }
}

async function init(): Promise<void> {
  settings = await loadSettings();
  fillForm();
  refreshProviderFields();
  renderActiveLine();
  byId<HTMLSelectElement>("provider")?.addEventListener("change", refreshProviderFields);
  byId<HTMLInputElement>("enabled")?.addEventListener("change", () => {
    void onEnableChange();
  });
  byId<HTMLButtonElement>("save")?.addEventListener("click", () => {
    void onSave();
  });
}

document.addEventListener("DOMContentLoaded", () => {
  void init();
});
