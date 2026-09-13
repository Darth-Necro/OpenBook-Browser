// SPDX-License-Identifier: MPL-2.0
// Register the .js->.ts resolution hook for `node --import`.
import { register } from "node:module";
register("./resolve-hook.mjs", import.meta.url);
