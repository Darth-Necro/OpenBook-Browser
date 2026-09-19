// SPDX-License-Identifier: MPL-2.0
// Dev-only ESM resolution hook: map "./foo.js" specifiers to "./foo.ts" when the
// .ts exists. The extension sources use TypeScript's convention of writing .js
// in relative import specifiers (so tsc output resolves); Node's built-in type
// stripping does not rewrite the extension. This hook lets `node --test` run the
// real .ts sources directly, with NO npm dependencies — a corroborating,
// deps-free regression path alongside the locked Jest suite (which needs npm).
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

export async function resolve(specifier, context, next) {
  if ((specifier.startsWith("./") || specifier.startsWith("../")) && specifier.endsWith(".js")) {
    const tsSpec = specifier.slice(0, -3) + ".ts";
    try {
      const tsUrl = new URL(tsSpec, context.parentURL);
      if (existsSync(fileURLToPath(tsUrl))) {
        return next(tsSpec, context);
      }
    } catch {
      /* fall through to default resolution */
    }
  }
  return next(specifier, context);
}
