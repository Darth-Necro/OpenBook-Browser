// SPDX-License-Identifier: MPL-2.0
// R4-07 tests: endpoint acceptance <-> permission consistency (incl. IPv6),
// and off-by-default provider construction.
import test from "node:test";
import assert from "node:assert/strict";
import {
  isLoopbackBaseUrl,
  isRejectedLoopback,
  originsFor,
  getActiveProvider,
  DEFAULT_SETTINGS,
  type AssistantSettings
} from "../src/registry.js";

test("isLoopbackBaseUrl accepts localhost + 127.0.0.0/8, REJECTS [::1]", () => {
  assert.equal(isLoopbackBaseUrl("http://localhost:11434"), true);
  assert.equal(isLoopbackBaseUrl("http://127.0.0.1:11434"), true);
  assert.equal(isLoopbackBaseUrl("http://127.5.6.7"), true);
  assert.equal(isLoopbackBaseUrl("http://[::1]:11434"), false, "IPv6 loopback is not grantable");
  assert.equal(isLoopbackBaseUrl("http://example.com"), false);
  assert.equal(isLoopbackBaseUrl("ftp://localhost"), false);
});

test("isRejectedLoopback flags [::1] for an actionable UI message", () => {
  assert.equal(isRejectedLoopback("http://[::1]:11434"), true);
  assert.equal(isRejectedLoopback("http://localhost"), false);
  assert.equal(isRejectedLoopback("http://127.0.0.1"), false);
});

test("originsFor(ollama) matches exactly what isLoopbackBaseUrl accepts (no [::1])", () => {
  const origins = originsFor("ollama", "");
  assert.deepEqual(origins, ["http://localhost/*", "http://127.0.0.1/*"]);
  assert.ok(!origins.some((o) => o.includes("::1")), "no IPv6 origin is granted");
});

test("originsFor(byok) requests only the exact host, never a wildcard", () => {
  assert.deepEqual(originsFor("byok", "https://api.example.com/v1"), ["https://api.example.com/*"]);
  assert.deepEqual(originsFor("byok", "not a url"), [], "unparseable -> request nothing");
});

test("getActiveProvider is off by default (no provider, no network)", () => {
  assert.equal(getActiveProvider(DEFAULT_SETTINGS), null);
});

test("ollama with [::1] endpoint is REJECTED (acceptance matches missing permission)", () => {
  const s: AssistantSettings = {
    enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://[::1]:11434" },
    acknowledgedEgress: false
  };
  assert.equal(getActiveProvider(s), null, "IPv6 loopback ollama endpoint must not construct a provider");
});

test("ollama with localhost endpoint constructs a provider", () => {
  const s: AssistantSettings = {
    enabled: true,
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: false
  };
  assert.ok(getActiveProvider(s), "localhost ollama endpoint should construct a provider");
});

test("byok requires explicit egress acknowledgement + full config", () => {
  const base: AssistantSettings = {
    enabled: true,
    provider: { id: "byok", model: "gpt", baseUrl: "https://api.example.com/v1", apiKey: "k" },
    acknowledgedEgress: false
  };
  assert.equal(getActiveProvider(base), null, "no egress ack -> null");
  assert.ok(getActiveProvider({ ...base, acknowledgedEgress: true }), "ack + full config -> provider");
});
