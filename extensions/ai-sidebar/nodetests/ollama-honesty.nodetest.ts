// SPDX-License-Identifier: MPL-2.0
// Track C / AI finding 1: "local" describes the CONNECTION to a service on this
// computer, not where the model runs. A cloud-named Ollama model is executed by
// Ollama's hosting service, so it is treated as off-device (and needs the egress
// acknowledgement), and no shipped string says "nothing is sent to a third
// party" / "local only" about the local provider.
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, openSidebarPage, flush, readPkgFile, installFakeBrowser, terminatedBody } from "./harness.js";
import { getActiveProvider, type AssistantSettings } from "../src/registry.js";
import { LocalOllamaProvider } from "../src/providers/ollama.js";
import * as ollamaMod from "../src/providers/ollama.js";
const ollamaModelMayRunOffDevice = (m: string): boolean =>
  (ollamaMod as unknown as { ollamaModelMayRunOffDevice: (m: string) => boolean }).ollamaModelMayRunOffDevice(m);

const KEY = "assistantSettings";
type Entry = { message: string };
const cat = (loc: string) => JSON.parse(readPkgFile(`_locales/${loc}/messages.json`)) as Record<string, Entry>;

const ollama = (model: string, ack = false): AssistantSettings => ({
  enabled: true,
  provider: { id: "ollama", model, baseUrl: "http://localhost:11434" },
  acknowledgedEgress: ack,
  keyStorage: "session"
});

test("cloud-named models may run off-device; ordinary names are not flagged", () => {
  for (const m of ["gpt-oss:120b-cloud", "glm-4.6:cloud", "qwen3-coder:480b-cloud", "Kimi-K2:1T-CLOUD", "deepseek-v3.1:671b-cloud"]) {
    assert.equal(ollamaModelMayRunOffDevice(m), true, m);
  }
  for (const m of ["llama3.1", "mistral:7b", "gemma3:27b", "nomic-embed-text", "cloudy-llama-ish", ""]) {
    assert.equal(ollamaModelMayRunOffDevice(m), false, m);
  }
});

test("a cloud-named model is off-device and is only active after the egress acknowledgement", () => {
  assert.equal(getActiveProvider(ollama("gpt-oss:120b-cloud", false)), null, "no acknowledgement -> not active");
  const p = getActiveProvider(ollama("gpt-oss:120b-cloud", true));
  assert.ok(p);
  assert.equal(p!.sendsDataOffDevice, true);
  const local = getActiveProvider(ollama("llama3.1", false));
  assert.ok(local, "an ordinary model needs no acknowledgement");
  assert.equal(local!.sendsDataOffDevice, false);
  assert.equal(new LocalOllamaProvider("x-cloud").sendsDataOffDevice, true);
});

test("no shipped string claims local-only / nothing sent to a third party (en + es)", () => {
  const bad = /nothing leaves your device|nothing is sent to any third party|local only|solo local|no se env[ií]a nada a terceros|nada sale de tu dispositivo/i;
  for (const loc of ["en", "es"]) {
    const c = cat(loc);
    for (const k of ["settings_provider_ollama_option", "settings_local_note", "provider_label_ollama", "status_on_local", "sb_provider_local", "sb_asking_local"]) {
      assert.doesNotMatch(c[k]!.message, bad, `${loc}/${k}: ${c[k]!.message}`);
    }
  }
  const src = readPkgFile("src/providers/ollama.ts") + readPkgFile("README.md");
  assert.doesNotMatch(src, /NOTHING\s+leaves the machine/i);
});

test("settings page: a cloud model shows the egress warning and cannot be enabled without acknowledging it", async () => {
  const p = await openSettingsPage({});
  p.doc.el("provider").value = "ollama";
  p.doc.el("provider").dispatch("change");
  p.doc.el("model").value = "llama3.1";
  p.doc.el("model").dispatch("input");
  assert.equal(p.doc.el("egress-warning").hidden, true, "an ordinary model shows no egress warning");
  p.doc.el("model").value = "gpt-oss:120b-cloud";
  p.doc.el("model").dispatch("input");
  assert.equal(p.doc.el("egress-warning").hidden, false, "a cloud-named model shows it");
  p.doc.el("enabled").checked = true;
  p.doc.el("save").click();
  await flush();
  assert.equal(p.fb.data[KEY], undefined, "nothing saved without the acknowledgement");
  assert.deepEqual(p.fb.requests, []);
  assert.match(p.doc.el("status").textContent, /acknowledge/i);
  p.doc.el("ack-egress").checked = true;
  p.doc.el("enabled").checked = true; // the refused save put the checkbox back to the saved value
  p.doc.el("save").click();
  await flush();
  const saved = p.fb.data[KEY] as { enabled: boolean; acknowledgedEgress: boolean; acknowledgedOrigin?: string };
  assert.equal(saved.enabled, true);
  assert.equal(saved.acknowledgedEgress, true);
  assert.equal(saved.acknowledgedOrigin, "http://localhost/*");
  assert.match(p.doc.el("active-line").textContent, /leaves this device/i);
});

test("sidebar: an active cloud-named model is labelled as leaving the device, not as local", async () => {
  const { doc } = await openSidebarPage({
    stored: { [KEY]: { v: 2, enabled: true, acknowledgedEgress: true, provider: { id: "ollama", model: "gpt-oss:120b-cloud", baseUrl: "http://localhost:11434" } } },
    fetch: (async (url: string) => ({ ok: true, status: 200, body: terminatedBody(url) })) as unknown as typeof fetch
  });
  assert.match(doc.el("provider-label").textContent, /leaves this device/i);
  void installFakeBrowser;
});
