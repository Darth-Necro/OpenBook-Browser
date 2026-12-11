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
import { consented } from "./harness.js";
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
  assert.equal(getActiveProvider(s), null, "the connection is local but where the model runs is not verified: acknowledge first");
  assert.ok(getActiveProvider(consented(s)), "localhost ollama endpoint constructs a provider once acknowledged");
});

test("byok requires explicit egress acknowledgement + full config", () => {
  const base: AssistantSettings = {
    enabled: true,
    // The host is on the declared allowlist: getActiveProvider now enforces it at
    // runtime (Track C), so this fixture must name an allowlisted provider for the
    // egress-ack rule (the thing under test) to be what decides the outcome.
    provider: { id: "byok", model: "gpt", baseUrl: "https://api.openai.com/v1", apiKey: "k" },
    acknowledgedEgress: false
  };
  assert.equal(getActiveProvider(base), null, "no egress ack -> null");
  assert.ok(getActiveProvider(consented(base)), "ack + full config -> provider");
});

// Review angle 8 survivor: `settings.enabled !== true` weakened to a truthiness test
// survived every existing case, because each used the literal `true` or `false`.
// Settings come straight from storage, so a stored string or number must NOT switch
// the assistant on: only the boolean `true` does (invariant 5, AI off by default).
test("only the literal boolean true enables the assistant (no truthiness)", () => {
  // Merge note: the fixture is fully consented (harness `consented`, this branch's credential
  // identity + locality records), so the ONLY thing that can decide the outcome is the
  // truthiness of `enabled`; main's fixture predates those records and its control would
  // have been null for an unrelated reason.
  const base = consented({
    provider: { id: "ollama", model: "llama3.1", baseUrl: "http://localhost:11434" },
    acknowledgedEgress: false
  });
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
  const base = consented({
    enabled: true,
    // an allowlisted host: the runtime allowlist (Track C) must not be what refuses it
    provider: { id: "byok", model: "gpt", baseUrl: "https://api.openai.com/v1", apiKey: "k" },
    acknowledgedEgress: false
  });
  for (const acknowledgedEgress of ["true", 1, "yes", {}, []] as unknown[]) {
    assert.equal(
      getActiveProvider({ ...base, acknowledgedEgress } as unknown as AssistantSettings),
      null,
      `acknowledgedEgress=${JSON.stringify(acknowledgedEgress)} must not count as consent`
    );
  }
  assert.ok(getActiveProvider({ ...base, acknowledgedEgress: true } as AssistantSettings), "control: boolean true does");
});
