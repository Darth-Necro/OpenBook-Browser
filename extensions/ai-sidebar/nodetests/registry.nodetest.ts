// SPDX-License-Identifier: MPL-2.0
// R4-07 tests: endpoint acceptance <-> permission consistency (incl. IPv6),
// and off-by-default provider construction.
//
// OB6-11: the first three tests used to exercise `isLoopbackBaseUrl` and
// `isRejectedLoopback`, a pair that encoded the WRONG rule (https://localhost
// and every 127.0.0.0/8 address were "accepted" although no host permission
// could cover them) and a dead export. Every behavioural claim they made is
// preserved below against the ONE canonical classifier. The exhaustive endpoint
// table lives in endpoint-model.nodetest.ts.
import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyEndpoint,
  originsFor,
  getActiveProvider,
  DEFAULT_SETTINGS,
  type AssistantSettings
} from "../src/registry.js";

const accepts = (u: string): boolean => classifyEndpoint("ollama", u).ok;

test("classifyEndpoint accepts ONLY http://localhost + http://127.0.0.1", () => {
  assert.equal(accepts("http://localhost:11434"), true);
  assert.equal(accepts("http://127.0.0.1:11434"), true);
  assert.equal(accepts("http://127.5.6.7"), false, "no match pattern names 127.5.6.7");
  assert.equal(accepts("https://localhost:11434"), false, "https on loopback is not grantable");
  assert.equal(accepts("http://[::1]:11434"), false, "IPv6 loopback is not grantable");
  assert.equal(accepts("http://example.com"), false);
  assert.equal(accepts("ftp://localhost"), false);
});

test("a rejected endpoint carries an actionable message for the UI", () => {
  const r = classifyEndpoint("ollama", "http://[::1]:11434");
  assert.equal(r.ok, false);
  assert.ok(!r.ok && /127\.0\.0\.1|localhost/.test(r.message), "names what to use instead");
  assert.equal(classifyEndpoint("ollama", "http://localhost").ok, true);
  assert.equal(classifyEndpoint("ollama", "http://127.0.0.1").ok, true);
});

test("originsFor(ollama) grants exactly what the configured endpoint needs", () => {
  assert.deepEqual(originsFor("ollama", ""), ["http://localhost/*"]);
  assert.deepEqual(originsFor("ollama", "http://127.0.0.1:11434"), ["http://127.0.0.1/*"]);
  assert.deepEqual(originsFor("ollama", "http://[::1]:11434"), [], "no IPv6 origin is granted");
});

test("originsFor(byok) requests only the exact host, never a wildcard", () => {
  assert.deepEqual(originsFor("byok", "https://api.example.com/v1"), ["https://api.example.com/*"]);
  assert.deepEqual(originsFor("byok", "not a url"), [], "unparseable -> request nothing");
  assert.deepEqual(originsFor("byok", "http://api.example.com/v1"), [], "cleartext -> request nothing");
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

// Review angle 8 survivor: `settings.enabled !== true` weakened to a truthiness test
// survived every existing case, because each used the literal `true` or `false`.
// Settings come straight from storage, so a stored string or number must NOT switch
// the assistant on: only the boolean `true` does (invariant 5, AI off by default).
test("only the literal boolean true enables the assistant (no truthiness)", () => {
  const base = {
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: false
  };
  for (const enabled of ["false", "true", "yes", "on", 1, 2, {}, [], "0", " "] as unknown[]) {
    assert.equal(
      getActiveProvider({ ...base, enabled } as unknown as AssistantSettings),
      null,
      `enabled=${JSON.stringify(enabled)} must not construct a provider`
    );
  }
  assert.ok(getActiveProvider({ ...base, enabled: true } as AssistantSettings), "control: boolean true does");
});

test("byok egress acknowledgement must be the literal boolean true", () => {
  const base = {
    enabled: true,
    provider: { id: "byok", model: "gpt", baseUrl: "https://api.example.com/v1", apiKey: "k" }
  };
  for (const acknowledgedEgress of ["true", 1, "yes", {}, []] as unknown[]) {
    assert.equal(
      getActiveProvider({ ...base, acknowledgedEgress } as unknown as AssistantSettings),
      null,
      `acknowledgedEgress=${JSON.stringify(acknowledgedEgress)} must not count as consent`
    );
  }
  assert.ok(getActiveProvider({ ...base, acknowledgedEgress: true } as AssistantSettings), "control: boolean true does");
});
