// SPDX-License-Identifier: MPL-2.0
// OpenBook local home / new-tab renderer (OBT4-08, T5-04/T5-05).
//
// The renderer + storage adapter now live with the SHIPPING code in the
// proxy-manager extension (extensions/proxy-manager/src/home.ts), which is
// compiled to dist/home.js and registered as the new-tab surface via
// chrome_url_overrides. This file re-exports it verbatim so the front-end fork
// patch and the existing frontend/home node:tests keep resolving to exactly the
// same, packaged code — there is no second renderer that could drift.
//
// See the source module for the full privacy + persistence contract
// (no-network-on-open, read-error/absent-API/conflict handling).
export {
  type HomeDoc,
  type HomeStorageAdapter,
  type HomeElements,
  type HomeCallbacks,
  type LoadResult,
  HOME_SCHEMA_VERSION,
  migrateHomeDoc,
  loadDoc,
  loadShortcuts,
  saveShortcuts,
  makeIdGen,
  tileInitial,
  HomeController,
  browserStorageAdapter,
  bootstrap
} from "../../extensions/proxy-manager/src/home.js";
