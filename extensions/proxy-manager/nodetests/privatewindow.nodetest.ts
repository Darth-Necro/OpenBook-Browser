// SPDX-License-Identifier: MPL-2.0
// Track C / proxy finding 7 (STATIC ONLY). If a fail-closed extension does not run
// in private windows, requests there bypass both the blocking gate and the proxy
// handler. The shipped configuration therefore (a) declares incognito "spanning"
// (the only value Firefox supports besides "not_allowed"; it is the default but
// the acceptance step in tests/acceptance/installed-extension-boundary.md checks
// the packaged manifest for it explicitly) and (b) grants private-window access
// through the enterprise policy (ExtensionSettings.private_browsing), because in
// Firefox the per-extension "Run in Private Windows" permission is a SEPARATE user
// grant that the manifest key alone does not give.
//
// THIS IS NOT INSTALLED-BROWSER EVIDENCE. Whether the grant takes effect in a
// built OpenBook install is still to be verified by Step 6 of
// tests/acceptance/installed-extension-boundary.md on a real install.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const read = (rel: string) => JSON.parse(readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8"));

test("proxy-manager manifest declares incognito: spanning", () => {
  assert.equal(read("../manifest.json").incognito, "spanning");
});

test("policies.json grants proxy-manager private-window access, and only it", () => {
  const ext = read("../../../config/policies/policies.json").policies.ExtensionSettings;
  assert.equal(ext["proxy-manager@openbook.browser"].private_browsing, true);
  assert.equal(ext["proxy-manager@openbook.browser"].installation_mode, "allowed");
  assert.equal(ext["ai-sidebar@openbook.browser"].private_browsing, undefined, "the AI sidebar is not granted private-window access");
  assert.equal(ext["*"].private_browsing, undefined, "no blanket private-window grant for third-party add-ons");
});
