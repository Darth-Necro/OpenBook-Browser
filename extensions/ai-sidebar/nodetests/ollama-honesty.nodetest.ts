// SPDX-License-Identifier: MPL-2.0
// Track C / AI finding 1: "local" describes the CONNECTION to a service on this
// computer, not where the model runs. A cloud-named Ollama model is executed by
// Ollama's hosting service, so it is treated as off-device (and needs the egress
// acknowledgement), and no shipped string says "nothing is sent to a third
// party" / "local only" about the local provider.
import test from "node:test";
import assert from "node:assert/strict";
import { openSettingsPage, openSidebarPage, flush, readPkgFile, installFakeBrowser, terminatedBody, consented } from "./harness.js";
import { getActiveProvider, identityOf, type AssistantSettings } from "../src/registry.js";
import { LocalOllamaProvider } from "../src/providers/ollama.js";
import * as ollamaMod from "../src/providers/ollama.js";
const ollamaModelMayRunOffDevice = (m: string): boolean =>
  (ollamaMod as unknown as { ollamaModelMayRunOffDevice: (m: string) => boolean }).ollamaModelMayRunOffDevice(m);

const KEY = "assistantSettings";
type Entry = { message: string };
const cat = (loc: string) => JSON.parse(readPkgFile(`_locales/${loc}/messages.json`)) as Record<string, Entry>;

const ollama = (model: string, ack = false): AssistantSettings => {
  const s: AssistantSettings = {
    enabled: true,
    provider: { id: "ollama", model, baseUrl: "http://localhost:11434" },
    acknowledgedEgress: false,
    keyStorage: "session"
  };
  return ack ? consented(s) : s;
};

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
  assert.equal(p!.inferenceLocality, "cloud");
  assert.equal(new LocalOllamaProvider("x-cloud").sendsDataOffDevice, true);
});

test("an ordinary Ollama model is NOT 'local': it needs an acknowledgement too, and is described as unverified", () => {
  // A name cannot prove locality (an alias of a hosted model, a compatible
  // daemon or a forwarder all look like "llama3.1"), so the loopback TRANSPORT
  // is not treated as local inference.
  assert.equal(getActiveProvider(ollama("llama3.1", false)), null, "no acknowledgement -> not active, whatever the name");
  const p = getActiveProvider(ollama("llama3.1", true));
  assert.ok(p);
  assert.equal(p!.inferenceLocality, "unknown", "never claimed to be local");
  assert.equal(p!.sendsDataOffDevice, false, "and not claimed to send data away either: it is simply not verified");
});

test("an acknowledgement does not carry to a materially different locality or destination", () => {
  // given for an ordinary (unverified) model ...
  const acked = ollama("llama3.1", true);
  // ... it does NOT authorise a cloud-named model on the same endpoint,
  const toCloud: AssistantSettings = { ...acked, provider: { ...acked.provider!, model: "gpt-oss:120b-cloud" } };
  assert.equal(getActiveProvider(toCloud), null, "unknown -> cloud needs a new acknowledgement");
  // nor the same model on another loopback destination.
  const toOther: AssistantSettings = { ...acked, provider: { ...acked.provider!, baseUrl: "http://127.0.0.1:11434" } };
  assert.equal(getActiveProvider(toOther), null, "another host (and another identity) needs a new acknowledgement");
  const toPort: AssistantSettings = { ...acked, provider: { ...acked.provider!, baseUrl: "http://localhost:9999" } };
  assert.equal(getActiveProvider(toPort), null, "another port is another destination");
});

test("no shipped string claims local-only / nothing sent to a third party (en + es)", () => {
  const bad = /nothing leaves your device|nothing is sent to any third party|local only|solo local|no se env[ií]a nada a terceros|nada sale de tu dispositivo/i;
  for (const loc of ["en", "es"]) {
    const c = cat(loc);
    for (const k of ["settings_provider_ollama_option", "settings_local_note", "provider_label_ollama", "status_on_local", "sb_provider_local", "sb_asking_local", "status_on_unverified", "sb_provider_unverified", "sb_asking_unverified", "settings_egress_unknown", "settings_ack_label_unknown"]) {
      assert.doesNotMatch(c[k]!.message, bad, `${loc}/${k}: ${c[k]!.message}`);
    }
  }
  const src = readPkgFile("src/providers/ollama.ts") + readPkgFile("README.md");
  assert.doesNotMatch(src, /NOTHING\s+leaves the machine/i);
});

test("settings page: every Ollama model needs the acknowledgement; the wording says what is (not) verified", async () => {
  const p = await openSettingsPage({});
  p.doc.el("provider").value = "ollama";
  p.doc.el("provider").dispatch("change");
  p.doc.el("model").value = "llama3.1";
  p.doc.el("model").dispatch("input");
  assert.equal(p.doc.el("egress-warning").hidden, false, "an ordinary model shows the notice too");
  assert.match(p.doc.el("egress-text").textContent, /not verified/i, "and says the location is not verified");
  assert.match(p.doc.el("ack-label").textContent, /cannot verify where this model runs/i);
  p.doc.el("model").value = "gpt-oss:120b-cloud";
  p.doc.el("model").dispatch("input");
  assert.equal(p.doc.el("egress-warning").hidden, false, "a cloud-named model shows it");
  assert.match(p.doc.el("egress-text").textContent, /Data egress/, "with the data-egress wording");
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
  const saved = p.fb.data[KEY] as { enabled: boolean; acknowledgedEgress: boolean; acknowledgedOrigin?: string; acknowledgedLocality?: string; acknowledgedIdentity?: string };
  assert.equal(saved.enabled, true);
  assert.equal(saved.acknowledgedEgress, true);
  assert.equal(saved.acknowledgedOrigin, "http://localhost/*");
  assert.equal(saved.acknowledgedLocality, "cloud", "the locality that was disclosed is what is recorded");
  assert.equal(saved.acknowledgedIdentity, identityOf("ollama", "http://localhost:11434"));
  assert.match(p.doc.el("active-line").textContent, /leaves this device/i);
});

test("settings page: changing the model so the kind of disclosure changes clears the acknowledgement", async () => {
  const p = await openSettingsPage({});
  p.doc.el("provider").value = "ollama";
  p.doc.el("provider").dispatch("change");
  p.doc.el("model").value = "llama3.1";
  p.doc.el("model").dispatch("input");
  p.doc.el("ack-egress").checked = true;
  p.doc.el("ack-egress").dispatch("change");
  p.doc.el("model").value = "gpt-oss:120b-cloud";
  p.doc.el("model").dispatch("input");
  assert.equal(p.doc.el("ack-egress").checked, false, "the acknowledgement for the other statement is not carried over");
  assert.match(p.doc.el("status").textContent, /acknowledge it again/i);
});

test("sidebar: an active cloud-named model is labelled as leaving the device, not as local", async () => {
  const { doc } = await openSidebarPage({
    stored: { [KEY]: { v: 2, enabled: true, acknowledgedEgress: true, provider: { id: "ollama", model: "gpt-oss:120b-cloud", baseUrl: "http://localhost:11434" } } },
    fetch: (async (url: string) => ({ ok: true, status: 200, body: terminatedBody(url) })) as unknown as typeof fetch
  });
  assert.match(doc.el("provider-label").textContent, /leaves this device/i);
  void installFakeBrowser;
});
