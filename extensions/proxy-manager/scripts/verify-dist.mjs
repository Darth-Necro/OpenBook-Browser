// SPDX-License-Identifier: MPL-2.0
// Fails (exit 1) when the compiled dist/*.js is not exactly what the CURRENT
// src/ compiles to. dist/ is gitignored, and build/scripts/package-components.sh
// packages whatever dist/ exists, so a stale dist/ silently ships OLD code in
// the XPI: the first real-browser run of the built 162.0 candidate (repo
// 704446c) ran a pre-fix loader (no unloadableReason, killSwitch forced false
// under "normal") although src/ already had the fix.
// Usage: node scripts/verify-dist.mjs [--dist DIR]   (exit 77: tsc unavailable)
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const norm = (p) => readFileSync(p, "utf8").replace(/\n\/\/# sourceMappingURL=.*\s*$/, "\n");
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const argi = process.argv.indexOf("--dist");
const dist = argi > 0 ? resolve(process.argv[argi + 1]) : join(root, "dist");
const tsc = join(root, "node_modules", ".bin", "tsc");
if (!existsSync(tsc)) { console.error("verify-dist: tsc not installed (npm ci); BLOCKED"); process.exit(77); }
const out = mkdtempSync(join(tmpdir(), "pm-dist-"));
try {
  execFileSync(tsc, ["-p", join(root, "tsconfig.json"), "--outDir", out, "--sourceMap", "false"], { stdio: "inherit" });
  const js = (d) => (existsSync(d) ? readdirSync(d).filter((f) => f.endsWith(".js")).sort() : []);
  const want = js(out), have = js(dist);
  const bad = [];
  for (const f of want) {
    if (!have.includes(f)) bad.push(`missing in dist: ${f}`);
    else if (norm(join(out, f)) !== norm(join(dist, f))) bad.push(`STALE (differs from current src): ${f}`);
  }
  for (const f of have) if (!want.includes(f)) bad.push(`extra in dist (no source): ${f}`);
  if (bad.length) { console.error(`verify-dist: ${dist} is not the build of the current sources:\n  ` + bad.join("\n  ")); process.exit(1); }
  console.log(`verify-dist: OK (${want.length} files match the current sources)`);
} finally { rmSync(out, { recursive: true, force: true }); }
