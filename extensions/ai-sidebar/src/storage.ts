// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — settings persistence. Browser glue only.
//
// TWO kinds of record, written ONLY by the owner (owner.ts):
//
//   configuration  storage.local "assistantSettings" — what the assistant is
//                  configured to do, schema 3, NEVER holding an API key. It
//                  carries a monotonic `rev` and a reference `credRev`.
//   credential     "assistantCred.<rev>" — an IMMUTABLE record {rev, identity,
//                  key}. Session-only keys live in storage.session, remembered
//                  keys in storage.local. A credential record is never updated
//                  in place: a new key is staged under a NEW revision and only
//                  becomes usable when the configuration that references that
//                  revision is committed.
//
// A reader therefore never combines an old endpoint with a newer key: the
// credential is used only when its revision is the one the configuration
// commits to AND its identity equals the identity of the configuration's
// endpoint. Readers publish ONE coherent snapshot, after every await, and only
// after re-reading the configuration to confirm it did not change underneath
// them.

import {
  type AssistantSettings,
  type SettingsLoad,
  DEFAULT_SETTINGS,
  identityOf,
  parseSettings
} from "./registry.js";

export const SETTINGS_KEY = "assistantSettings";
/** Highest revision ever issued. Survives Forget so a revision is never reused. */
export const REV_KEY = "assistantRevision";
export const CRED_PREFIX = "assistantCred.";
/** storage.session marker written when a failed rollback leaves a commit unverifiable. */
export const QUARANTINE_KEY = "assistantQuarantine";
/** Pre-identity session key record: never trusted, only removed (its destination is ambiguous). */
export const LEGACY_SESSION_KEY = "assistantSessionApiKey";

/** Where a credential is kept: the explicit user choice. */
export type CredWhere = "session" | "remember";

/** An immutable credential record. */
export interface CredentialRecord {
  v: 1;
  rev: number;
  /** Identity of the endpoint this key was entered for (registry.identityOf). */
  identity: string;
  key: string;
}

export function credStorageKey(rev: number): string {
  return `${CRED_PREFIX}${rev}`;
}

export function describe(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** True when this browser exposes storage.session (Firefox 115+; the manifest requires 145). */
export function sessionStorageAvailable(): boolean {
  const area = (browser.storage as { session?: browser.storage.StorageArea }).session;
  return !!area && typeof area.get === "function" && typeof area.set === "function";
}

function sessionArea(): browser.storage.StorageArea {
  return (browser.storage as unknown as { session: browser.storage.StorageArea }).session;
}

function areaFor(where: CredWhere): browser.storage.StorageArea {
  return where === "session" ? sessionArea() : browser.storage.local;
}

function parseCredential(raw: unknown, wantRev: number, wantIdentity: string | null): CredentialRecord | "mismatch" | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "object" || Array.isArray(raw)) return "mismatch";
  const r = raw as Record<string, unknown>;
  if (
    r["v"] !== 1 ||
    typeof r["rev"] !== "number" ||
    typeof r["identity"] !== "string" ||
    typeof r["key"] !== "string" ||
    r["key"] === ""
  ) {
    return "mismatch";
  }
  if (r["rev"] !== wantRev || wantIdentity === null || r["identity"] !== wantIdentity) return "mismatch";
  return { v: 1, rev: wantRev, identity: r["identity"], key: r["key"] };
}

function counterOf(raw: unknown): number {
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 0 ? raw : 0;
}

const MAX_READ_ATTEMPTS = 5;

/** The off-by-default baseline, used when storage cannot be read coherently. */
function storageError(): SettingsLoad {
  return { settings: { ...DEFAULT_SETTINGS }, problem: "storage-error", migrated: false, rev: 0 };
}

/**
 * Read + VALIDATE the persisted settings as ONE coherent snapshot. Whatever is
 * in storage is untrusted input: anything unreadable or unrecognised yields the
 * off-by-default baseline, so a corrupt record can never activate a provider.
 * The diagnostic is a code, never the offending value.
 *
 * The configuration and its credential are separate records read by separate
 * awaits, so the result is published only after the configuration is re-read
 * and found unchanged (same record, same revision). If it did change, the read
 * is repeated; after a few attempts the reader fails closed.
 */
export async function loadSettingsResult(): Promise<SettingsLoad> {
  for (let attempt = 0; attempt < MAX_READ_ATTEMPTS; attempt++) {
    let first: Record<string, unknown>;
    try {
      first = (await browser.storage.local.get([SETTINGS_KEY, REV_KEY])) as Record<string, unknown>;
    } catch {
      return storageError();
    }
    let load = parseSettings(first[SETTINGS_KEY]);
    const counter = counterOf(first[REV_KEY]);
    if (first[SETTINGS_KEY] !== undefined && load.rev < counter) {
      // A commit writes the record and the counter in ONE set, so they are
      // equal after every commit. A counter AHEAD of the record means a Forget
      // has superseded it (it bumps the counter before removing the record) and
      // this record is the forgotten configuration, still visible only because
      // the removal has not landed (or failed). It is never presented as the
      // committed state, so a reader in that window cannot act on, or Save over,
      // a configuration the person has already forgotten.
      load = { settings: { ...DEFAULT_SETTINGS }, problem: null, migrated: false, rev: counter };
    }
    load.rev = Math.max(load.rev, counter);
    const fingerprint = JSON.stringify([first[SETTINGS_KEY] ?? null, counterOf(first[REV_KEY])]);

    await attachCredential(load);
    await readQuarantine(load);

    let second: Record<string, unknown>;
    try {
      second = (await browser.storage.local.get([SETTINGS_KEY, REV_KEY])) as Record<string, unknown>;
    } catch {
      return storageError();
    }
    if (JSON.stringify([second[SETTINGS_KEY] ?? null, counterOf(second[REV_KEY])]) === fingerprint) return load;
  }
  return storageError();
}

/** Merge the credential the configuration commits to (when it is valid for it) into `load`. */
async function attachCredential(load: SettingsLoad): Promise<void> {
  const { settings } = load;
  const p = settings.provider;
  if (!p || p.id !== "byok") return;
  const byokSession = settings.keyStorage === "session";

  if (load.legacyInlineKey) {
    // Schema <3: key and endpoint were written in ONE record, so the key is
    // bound to this record's endpoint by construction.
    return;
  }

  const identity = identityOf(p.id, p.baseUrl);
  if (load.credRev === undefined) {
    if (byokSession) load.sessionKey = sessionStorageAvailable() ? "missing" : "unavailable";
    return;
  }
  const where: CredWhere = byokSession ? "session" : "remember";
  if (where === "session" && !sessionStorageAvailable()) {
    load.sessionKey = "unavailable";
    return;
  }
  let raw: unknown;
  try {
    const k = credStorageKey(load.credRev);
    const got = (await areaFor(where).get(k)) as Record<string, unknown>;
    raw = got[k];
  } catch {
    if (where === "session") load.sessionKey = "unavailable";
    return;
  }
  const cred = parseCredential(raw, load.credRev, identity);
  if (cred === null) {
    if (where === "session") load.sessionKey = "missing";
  } else if (cred === "mismatch") {
    // Present but not the credential THIS configuration committed to (wrong
    // revision or identity, or malformed): never paired with this endpoint.
    if (where === "session") load.sessionKey = "mismatch";
  } else {
    settings.provider = { ...p, apiKey: cred.key };
    if (where === "session") load.sessionKey = "present";
  }
}

async function readQuarantine(load: SettingsLoad): Promise<void> {
  if (!sessionStorageAvailable()) return;
  try {
    const got = (await sessionArea().get(QUARANTINE_KEY)) as Record<string, unknown>;
    const q = got[QUARANTINE_KEY];
    if (q !== null && typeof q === "object" && typeof (q as Record<string, unknown>)["upTo"] === "number") {
      if (load.rev <= ((q as Record<string, unknown>)["upTo"] as number)) load.blocked = "rollback-failed";
    }
  } catch {
    /* unreadable marker: the provider is not blocked by it, the record is coherent */
  }
}

/** Read the persisted settings, falling back to the off-by-default baseline. */
export async function loadSettings(): Promise<AssistantSettings> {
  return (await loadSettingsResult()).settings;
}

// --- owner-only writers -----------------------------------------------------

/** Stage an immutable credential record under a NEW revision. Throws on failure. */
export async function stageCredential(where: CredWhere, rev: number, identity: string, key: string): Promise<void> {
  const rec: CredentialRecord = { v: 1, rev, identity, key };
  await areaFor(where).set({ [credStorageKey(rev)]: rec });
}

/** Remove one staged credential. Throws on failure. */
export async function dropCredential(where: CredWhere, rev: number): Promise<void> {
  await areaFor(where).remove(credStorageKey(rev));
}

/** Every credential revision present in an area (throws when it cannot be listed). */
export async function listCredentialRevs(where: CredWhere): Promise<number[]> {
  if (where === "session" && !sessionStorageAvailable()) return [];
  const all = (await areaFor(where).get(null as unknown as string)) as Record<string, unknown>;
  const out: number[] = [];
  for (const k of Object.keys(all)) {
    if (!k.startsWith(CRED_PREFIX)) continue;
    const n = Number(k.slice(CRED_PREFIX.length));
    if (Number.isInteger(n) && n >= 1) out.push(n);
  }
  return out;
}

/**
 * Remove every credential record except `keep` (the one the CURRENT committed
 * configuration references), plus the pre-identity session key. Run by the
 * owner after a commit, so an abandoned staged record is cleaned and a
 * credential referenced by the newest configuration never is. Returns what
 * could not be removed.
 */
export async function dropCredentialsExcept(
  keep: { where: CredWhere; rev: number } | null
): Promise<Array<{ where: CredWhere; detail: string }>> {
  const failures: Array<{ where: CredWhere; detail: string }> = [];
  for (const where of ["session", "remember"] as CredWhere[]) {
    if (where === "session" && !sessionStorageAvailable()) continue;
    let revs: number[];
    try {
      revs = await listCredentialRevs(where);
    } catch (e) {
      failures.push({ where, detail: describe(e) });
      continue;
    }
    for (const rev of revs) {
      if (keep && keep.where === where && keep.rev === rev) continue;
      try {
        await dropCredential(where, rev);
      } catch (e) {
        failures.push({ where, detail: describe(e) });
      }
    }
  }
  if (sessionStorageAvailable()) {
    try {
      await sessionArea().remove(LEGACY_SESSION_KEY);
    } catch (e) {
      failures.push({ where: "session", detail: describe(e) });
    }
  }
  return failures;
}

export async function writeQuarantine(upTo: number): Promise<void> {
  if (!sessionStorageAvailable()) throw new Error("no session storage");
  await sessionArea().set({ [QUARANTINE_KEY]: { upTo } });
}

export async function clearQuarantine(): Promise<void> {
  if (!sessionStorageAvailable()) return;
  await sessionArea().remove(QUARANTINE_KEY);
}
