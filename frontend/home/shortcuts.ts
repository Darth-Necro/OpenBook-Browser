// SPDX-License-Identifier: MPL-2.0
// OpenBook local home — website-shortcut model (T2-19).
//
// The security-critical sanitizer/CRUD core now lives with the SHIPPING code in
// the proxy-manager extension (extensions/proxy-manager/src/shortcuts.ts), which
// is the single source of validation truth and the module that is actually
// packaged into the new-tab surface XPI. This file re-exports it verbatim so the
// existing frontend/home node:tests (and any front-end fork patch that references
// this path) keep resolving to exactly the same code — no second copy of the URL
// checks can drift out of sync.
export {
  type Shortcut,
  type AddResult,
  sanitizeTitle,
  sanitizeShortcutUrl,
  addShortcut,
  removeShortcut,
  renameShortcut,
  reorderShortcut,
  isOpenable
} from "../../extensions/proxy-manager/src/shortcuts.js";
