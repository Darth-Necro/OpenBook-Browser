// SPDX-License-Identifier: MPL-2.0
// OB6-11 regression: ONE canonical endpoint model for validation, UI and
// permissions.
//
// The audit finding: `isLoopbackBaseUrl` accepted `https://localhost` and ANY
// 127.0.0.0/8 address, while `originsFor("ollama")` only ever granted
// `http://localhost/*` + `http://127.0.0.1/*`. So an endpoint could be ACCEPTED
// (a provider object built, the UI claiming "local only") while the host
// permission that would let it actually connect could never be granted — and
// `originsFor` handed out BOTH loopback grants regardless of the configured
// endpoint, which is more access than the endpoint needs.
//
// The invariant tested here, at the production entry points
// (`getActiveProvider` + `originsFor` + the URL the provider really requests):
//
//   accepted  <=>  originsFor() yields exactly the grants the request needs
//                  AND every one of those grants is declared in manifest.json.
import test from "node:test";
import assert from "node:assert/strict";
import { readManifest, openSettingsPage, flush, terminatedBody, consented } from "./harness.js";
import {
  getActiveProvider,
  originsFor,
  type AssistantSettings
} from "../src/registry.js";

const declaredOptional = ((readManifest()["optional_permissions"] as string[]) ?? []).filter((p) =>
  p.includes("://")
);

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Does a WebExtension match pattern cover this URL? (no wildcard hosts here) */
function patternCovers(pattern: string, url: string): boolean {
  const m = pattern.match(/^([a-z]+):\/\/([^/]+)(\/.*)$/);
  if (!m) return false;
  const [, scheme, host, path] = m;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return false;
  }
  if (u.protocol !== `${scheme}:`) return false;
  if (u.hostname !== host) return false;
  const rx = new RegExp("^" + path.split("*").map(escapeRe).join(".*") + "$");
  return rx.test(u.pathname + u.search);
}

/** A fetch that records the URL and answers with an empty, properly ended stream. */
function recordingFetch(): { fetch: typeof fetch; urls: string[]; inits: RequestInit[] } {
  const urls: string[] = [];
  const inits: RequestInit[] = [];
  const f = (async (url: string, init: RequestInit) => {
    urls.push(url);
    inits.push(init);
    return {
      ok: true,
      status: 200,
      body: terminatedBody(url)
    } as unknown as Response;
  }) as unknown as typeof fetch;
  return { fetch: f, urls, inits };
}

function ollama(baseUrl: string): AssistantSettings {
  // Every Ollama model needs the acknowledgement now (locality is not verified).
  return consented({ enabled: true, provider: { id: "ollama", model: "llama3.1", baseUrl }, acknowledgedEgress: false });
}

interface Case {
  url: string;
  accept: boolean;
  why: string;
}

const LOCAL_CASES: Case[] = [
  { url: "http://localhost:11434", accept: true, why: "canonical local endpoint" },
  { url: "http://127.0.0.1:11434", accept: true, why: "canonical local endpoint" },
  { url: "http://localhost", accept: true, why: "default port is fine" },
  // --- the OB6-11 mismatches -------------------------------------------------
  {
    url: "https://localhost:11434",
    accept: false,
    why: "https://localhost is NOT in the grantable host list (only http:// loopback is)"
  },
  {
    url: "https://127.0.0.1:11434",
    accept: false,
    why: "https on the loopback IP is not grantable either"
  },
  { url: "http://127.0.0.2:11434", accept: false, why: "127/8 beyond 127.0.0.1 has no match pattern" },
  { url: "http://127.8.9.10:80", accept: false, why: "127/8 beyond 127.0.0.1 has no match pattern" },
  { url: "http://127.0.0.1.evil.example", accept: false, why: "suffix trick" },
  // --- always-invalid --------------------------------------------------------
  { url: "http://[::1]:11434", accept: false, why: "IPv6 literals are not expressible as match patterns" },
  { url: "http://user:pass@localhost:11434", accept: false, why: "embedded credentials" },
  { url: "http://:secret@127.0.0.1:11434", accept: false, why: "embedded password only" },
  { url: "http://localhost.evil.example:11434", accept: false, why: "not loopback" },
  { url: "http://192.168.1.10:11434", accept: false, why: "LAN, not loopback" },
  { url: "http://0.0.0.0:11434", accept: false, why: "not loopback" },
  { url: "ftp://localhost", accept: false, why: "non-http scheme" },
  { url: "file:///etc/passwd", accept: false, why: "non-http scheme" },
  { url: "not a url", accept: false, why: "unparseable" },
  { url: "//localhost:11434", accept: false, why: "scheme-less" },
  { url: "localhost:11434", accept: false, why: "scheme-less (parses as the localhost: scheme)" }
];

for (const c of LOCAL_CASES) {
  test(`OB6-11 local endpoint ${JSON.stringify(c.url)} -> ${c.accept ? "accepted" : "rejected"} (${c.why})`, async () => {
    const rec = recordingFetch();
    const p = getActiveProvider(ollama(c.url), rec.fetch);
    assert.equal(p !== null, c.accept, `acceptance mismatch: ${c.why}`);

    const origins = originsFor("ollama", c.url);
    if (!c.accept) {
      assert.deepEqual(origins, [], "a rejected endpoint must be granted NOTHING");
      return;
    }

    // Least privilege: exactly the grant this endpoint needs, nothing else.
    assert.equal(origins.length, 1, `exactly one grant for ${c.url}, got ${JSON.stringify(origins)}`);
    for (const o of origins) {
      assert.ok(
        declaredOptional.includes(o),
        `${o} must be declared in manifest.json optional_permissions (it is not: ${JSON.stringify(declaredOptional)})`
      );
    }
    // And the grant must actually cover the request the provider makes.
    for await (const _ of p!.complete({ messages: [] }) as AsyncIterable<string>) {
      /* drain */
    }
    assert.equal(rec.urls.length, 1, "the provider issued exactly one request");
    assert.ok(
      origins.some((o) => patternCovers(o, rec.urls[0])),
      `granted ${JSON.stringify(origins)} does not cover the requested ${rec.urls[0]}`
    );
  });
}

test("OB6-11: originsFor(ollama) no longer hands out BOTH loopback grants", () => {
  assert.deepEqual(originsFor("ollama", "http://127.0.0.1:11434"), ["http://127.0.0.1/*"]);
  assert.deepEqual(originsFor("ollama", "http://localhost:11434"), ["http://localhost/*"]);
  // An empty base URL means "the default endpoint" (http://localhost:11434),
  // which is exactly what getActiveProvider falls back to.
  assert.deepEqual(originsFor("ollama", ""), ["http://localhost/*"]);
});

const BYOK_CASES: Case[] = [
  { url: "https://api.openai.com/v1", accept: true, why: "allowlisted https endpoint" },
  { url: "https://api.openai.com:443/v1", accept: true, why: "an explicit default port normalises away" },
  {
    url: "https://api.openai.com:8443/v1",
    accept: false,
    why: "the shipped CSP names the host without a port (443 only) although a host permission would cover any port"
  },
  { url: "http://api.openai.com/v1", accept: false, why: "cleartext http would send the API key in the clear" },
  { url: "https://user:pass@api.openai.com/v1", accept: false, why: "embedded credentials" },
  { url: "api.openai.com/v1", accept: false, why: "scheme-less" },
  { url: "ftp://api.openai.com/", accept: false, why: "non-http scheme" },
  { url: "not a url", accept: false, why: "unparseable" }
];

for (const c of BYOK_CASES) {
  test(`OB6-11 byok endpoint ${JSON.stringify(c.url)} -> ${c.accept ? "accepted" : "rejected"} (${c.why})`, () => {
    const s: AssistantSettings = consented({
      enabled: true,
      provider: { id: "byok", model: "gpt-4o-mini", baseUrl: c.url, apiKey: "sk-x" },
      acknowledgedEgress: true
    });
    const p = getActiveProvider(s, (() => {}) as unknown as typeof fetch);
    assert.equal(p !== null, c.accept, `acceptance mismatch: ${c.why}`);
    const origins = originsFor("byok", c.url);
    assert.equal(origins.length, c.accept ? 1 : 0, "grants must track acceptance exactly");
    assert.equal(originsFor("byok", c.url).length, p !== null ? 1 : 0, "a provider exists exactly when a grant is requested");
  });
}

test("OB6-11: the endpoint classifier gives a REASON the UI can show", async () => {
  const registry = (await import("../src/registry.js")) as Record<string, unknown>;
  assert.equal(
    typeof registry["classifyEndpoint"],
    "function",
    "registry.ts must export the ONE canonical endpoint classifier"
  );
  const classify = registry["classifyEndpoint"] as (
    id: string,
    raw: string
  ) => { ok: boolean; origin?: string; reason?: string; message?: string };

  const ok = classify("ollama", "http://localhost:11434");
  assert.equal(ok.ok, true);
  assert.equal(ok.origin, "http://localhost/*");

  for (const [raw, needle] of [
    ["https://localhost:11434", /http:\/\//],
    ["http://127.0.0.2:11434", /127\.0\.0\.1|localhost/],
    ["http://[::1]:11434", /127\.0\.0\.1|localhost/],
    ["http://user:pass@localhost:11434", /credential/i]
  ] as Array<[string, RegExp]>) {
    const bad = classify("ollama", raw);
    assert.equal(bad.ok, false, `${raw} must be rejected`);
    assert.ok(typeof bad.message === "string" && bad.message.length > 0, `${raw} needs a message`);
    assert.match(bad.message!, needle, `${raw} message must be actionable: ${bad.message}`);
  }
});

// --- permission denial + revocation, driven through the real settings page ---

test("OB6-11: a DENIED host permission leaves the assistant off and grants nothing", async () => {
  const { doc, fb } = await openSettingsPage({ requestResult: false });

  doc.el("provider").value = "ollama";
  doc.el("base-url").value = "http://localhost:11434";
  doc.el("model").value = "llama3.1";
  doc.el("enabled").checked = true;
  doc.el("ack-egress").checked = true; // every Ollama model is acknowledged now
  doc.el("save").click();
  await flush();

  assert.deepEqual(fb.requests, [["http://localhost/*"]], "exactly the one needed grant was requested");
  assert.equal(fb.granted.size, 0, "a denied request grants nothing");
  assert.doesNotMatch(doc.el("status").textContent, /Assistant enabled/i, "must not claim it was enabled");
  assert.match(doc.el("status").textContent, /denied|permission/i, "the denial is explained");
  assert.match(doc.el("active-line").textContent, /OFF/i, "status line stays OFF");
});

test("OB6-11: disabling REVOKES every granted origin", async () => {
  const { doc, fb } = await openSettingsPage({
    granted: ["http://localhost/*", "https://api.openai.com/*", "https://*/*"]
  });

  doc.el("enabled").checked = false;
  doc.el("enabled").dispatch("change");
  await flush();

  assert.equal(fb.granted.size, 0, "no residual host grant survives disabling");
  assert.ok(
    fb.removals.some((r) => r.includes("https://*/*")),
    "a legacy broad grant is revoked too"
  );
});

test("OB6-11: switching endpoints revokes the grant the old endpoint needed", async () => {
  const { doc, fb } = await openSettingsPage({ granted: ["http://127.0.0.1/*"] });

  doc.el("provider").value = "ollama";
  doc.el("base-url").value = "http://localhost:11434";
  doc.el("model").value = "llama3.1";
  doc.el("enabled").checked = true;
  doc.el("ack-egress").checked = true; // every Ollama model is acknowledged now
  doc.el("save").click();
  await flush();

  assert.deepEqual([...fb.granted], ["http://localhost/*"], "only the new endpoint's grant remains");
});
