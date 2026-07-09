// SPDX-License-Identifier: MPL-2.0
// Regression guard for the least-privilege host-permission invariant:
// the AI sidebar must NEVER ship a blanket all-HTTPS (or all-URLs) optional
// host permission. The historical bug this catches: the runtime code was
// hardened to request only the exact BYOK host, but the manifest still declared
// `https://*/*` in optional_permissions — a shipped, grantable all-HTTPS
// capability a single about:addons toggle (or any future/compromised code path)
// could obtain. optional_permissions now declares only loopback + a curated
// provider allowlist.

import { readFileSync } from "fs";
import { join } from "path";

const PKG_ROOT = join(__dirname, "..", "..");
const manifest = JSON.parse(
  readFileSync(join(PKG_ROOT, "manifest.json"), "utf8")
) as { optional_permissions?: string[]; permissions?: string[] };

const optional: string[] = manifest.optional_permissions ?? [];

describe("ai-sidebar manifest declares least-privilege host permissions", () => {
  const BROAD = ["https://*/*", "http://*/*", "*://*/*", "<all_urls>", "https://*/"];

  it("declares NO blanket all-hosts optional host permission", () => {
    for (const bad of BROAD) {
      expect(optional).not.toContain(bad);
    }
  });

  it("declares no broad wildcard host pattern (host part is never a bare *)", () => {
    for (const p of optional) {
      if (!p.includes("://")) continue; // API permission, not a host pattern
      const host = p.split("://")[1]?.split("/")[0] ?? "";
      expect(host).not.toBe("*");
      expect(host.startsWith("*.")).toBe(false); // no wildcard subdomains either
    }
  });

  it("keeps the loopback endpoints for the local Ollama provider", () => {
    expect(optional).toEqual(
      expect.arrayContaining(["http://localhost/*", "http://127.0.0.1/*"])
    );
  });

  it("declares a curated set of known provider hosts (each a specific host)", () => {
    const httpsHosts = optional.filter((p) => p.startsWith("https://"));
    expect(httpsHosts.length).toBeGreaterThan(0);
    // Every https entry must name a concrete host (contains a dot, no wildcard).
    for (const p of httpsHosts) {
      const host = p.slice("https://".length).split("/")[0];
      expect(host).toMatch(/^[a-z0-9.-]+\.[a-z]{2,}$/);
      expect(host).not.toContain("*");
    }
  });

  it("holds no host permission in the non-optional 'permissions' key", () => {
    const perms: string[] = manifest.permissions ?? [];
    for (const p of perms) {
      expect(p.includes("://")).toBe(false);
    }
  });
});
