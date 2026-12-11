// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — the ONE owner of every change to the assistant's
// configuration, credential and host access.
//
// WHY ONE OWNER. The settings page, the sidebar and any number of open windows
// are independent JavaScript contexts. WebExtension storage has no
// compare-and-set, so no page can make "read, decide, write" atomic by itself,
// and a per-page lock or a disabled button orders nothing across contexts.
// Instead every mutation is a COMMAND sent by runtime messaging to the
// extension's background page, which executes commands strictly one at a time
// (`run`). That serialisation point is the single authority for the order of
// Save, Disable, Forget, provider change, credential removal and permission
// reconciliation. A page never writes configuration, credentials or grants
// itself; it only reads (storage.ts readers are coherent and revalidating) and
// acquires an optional permission, which Firefox only allows from a user-input
// handler in the page.
//
// OPTIMISTIC CONCURRENCY. Every committed change bumps a revision. A Save
// carries the revision its form was based on; if the current revision is
// different (any other Save, Disable or Forget happened) the commit is REFUSED
// with `stale` and nothing is written. Disable operates on the CURRENT
// committed configuration (it never writes a page's cached copy back), and
// Forget removes whatever is current and cancels in-flight Saves.
//
// COMMIT PROTOCOL (credentials are staged, never updated in place):
//   1. check revision, endpoint contract, consent, granted permission;
//   2. stage the credential as a NEW immutable record under revision N;
//   3. write the configuration (rev N, credRev N) and the revision counter in
//      ONE storage.set;
//   4. only then remove every other credential record.
// A failure at 2 or 3 leaves the previous configuration and its credential
// untouched. If the staged record cannot be removed after a failed write, the
// provider is BLOCKED (a quarantine marker) until the next successful commit or
// Forget, and the error says so; a usable half-committed pair is never kept.
//
// Nothing in this file stores or logs a credential outside the credential
// records, and no message returned by it contains one.

import {
  type AssistantSettings,
  type SettingsLoad,
  inferenceLocality,
  neededOrigins,
  toStoredSettings
} from "./registry.js";
import { checkEndpointContract, type ManifestLike } from "./contract.js";
import {
  type CredWhere,
  REV_KEY,
  SETTINGS_KEY,
  clearQuarantine,
  describe,
  dropCredential,
  dropCredentialsExcept,
  listCredentialRevs,
  loadSettingsResult,
  sessionStorageAvailable,
  stageCredential,
  writeQuarantine
} from "./storage.js";
import { type RevokeOutcome, revokeAllExcept, revokeOrigins } from "./grants.js";

export type OwnerCommand =
  /** A page is about to ask for a host permission (sent BEFORE the request, synchronously). */
  | { cmd: "begin"; token: string; origin: string }
  /** The page's request ended without a commit (denied, rejected, error). */
  | { cmd: "end"; token: string; acquired?: string[] }
  | {
      cmd: "commit";
      token?: string;
      /** The revision the page's form was based on. */
      expectedRev: number;
      candidate: AssistantSettings;
      /** Origins THIS attempt acquired; released on any failure. */
      acquired?: string[];
      /** Revoke every grant the committed configuration does not need (a save that leaves the assistant off). */
      revokeAfter?: boolean;
    }
  | { cmd: "disable" }
  | { cmd: "forget" }
  | { cmd: "reconcile" };

export type OwnerFailureCode =
  | "stale"
  | "cancelled"
  /** The owner has no record of this Save's permission request (the background restarted). */
  | "restarted"
  /** The permission request stayed open longer than PENDING_TTL_MS. */
  | "expired"
  | "invalid"
  | "ack-required"
  | "permission-missing"
  | "no-session-storage"
  | "session-set"
  | "write"
  | "rollback-failed"
  | "unreachable";

export interface OwnerReply {
  ok: boolean;
  code?: OwnerFailureCode;
  /** Raw diagnostic (never a key). */
  message?: string;
  /** The coherent state AFTER the command (read inside the same serialised step). */
  load?: SettingsLoad;
  /** Outcome of the host-access cleanup this command performed. */
  revoke?: RevokeOutcome;
  /** Outcome of releasing the origins a failed attempt had acquired. */
  release?: RevokeOutcome;
  warning?: { code: "session-clear" | "stale-credential"; detail: string };
  /** For forget: which removals failed. */
  parts?: Array<{ what: "record" | "session"; detail: string }>;
  /** For invalid: why (a contract/endpoint reason). */
  reason?: string;
}

interface Pending {
  origin: string;
  cancelled: boolean;
  at: number;
}

/** A pending acquisition with no end is forgotten after this long (page closed mid-prompt). */
const PENDING_TTL_MS = 30 * 60 * 1000;

function manifest(): ManifestLike {
  return browser.runtime.getManifest() as ManifestLike;
}

/** The origins the CURRENT committed configuration needs; none unless it can actually act. */
export function neededOriginsOf(load: SettingsLoad): string[] {
  return neededOrigins(load.settings, load.blocked);
}

export interface Owner {
  handle(msg: unknown, sender?: { id?: string }): Promise<OwnerReply>;
}

export function createOwner(): Owner {
  const pending = new Map<string, Pending>();
  let tail: Promise<unknown> = Promise.resolve();

  /** Execute `fn` after every earlier command has finished; never concurrently. */
  function run<T>(fn: () => Promise<T>): Promise<T> {
    const p = tail.then(fn, fn);
    tail = p.catch(() => undefined);
    return p;
  }

  function livePendingOrigins(except?: string): string[] {
    const now = Date.now();
    const out: string[] = [];
    for (const [tok, p] of pending) {
      if (now - p.at > PENDING_TTL_MS) {
        pending.delete(tok);
        continue;
      }
      if (tok !== except && !p.cancelled) out.push(p.origin);
    }
    return out;
  }

  function keepSet(load: SettingsLoad, exceptToken?: string): string[] {
    return [...neededOriginsOf(load), ...livePendingOrigins(exceptToken)];
  }

  /** Release origins a failed attempt acquired, unless the CURRENT state needs them. */
  async function releaseAcquired(acquired: string[] | undefined, token: string | undefined): Promise<RevokeOutcome | undefined> {
    if (token) pending.delete(token);
    if (!acquired || acquired.length === 0) return undefined;
    const cur = await loadSettingsResult();
    return revokeOrigins(acquired, keepSet(cur));
  }

  async function nextRevision(cur: SettingsLoad): Promise<number> {
    // Never reuse a revision for which a credential record already exists (an
    // abandoned staged record from an interrupted commit).
    let max = cur.rev;
    for (const where of ["session", "remember"] as CredWhere[]) {
      for (const r of await listCredentialRevs(where)) max = Math.max(max, r);
    }
    return max + 1;
  }

  function cancelAllPending(): void {
    for (const p of pending.values()) p.cancelled = true;
  }

  async function commitLocked(cmd: Extract<OwnerCommand, { cmd: "commit" }>, enforceRev: boolean): Promise<OwnerReply> {
    const cand = cmd.candidate;
    const fail = async (code: OwnerFailureCode, message: string, extra: Partial<OwnerReply> = {}): Promise<OwnerReply> => {
      const release = await releaseAcquired(cmd.acquired, cmd.token);
      // A save that was meant to turn the assistant OFF and could not be written
      // still drops host access: no access with no record of why, not access.
      let revoke: RevokeOutcome | undefined;
      if (!cand.enabled && (code === "write" || code === "session-set" || code === "rollback-failed")) {
        revoke = await revokeAllExcept(livePendingOrigins());
      }
      const load = await loadSettingsResult();
      return { ok: false, code, message, load, ...(release ? { release } : {}), ...(revoke ? { revoke } : {}), ...extra };
    };

    const cur = await loadSettingsResult();
    if (enforceRev && cur.rev !== cmd.expectedRev) {
      return fail("stale", "the settings changed since this form was loaded");
    }
    if (cmd.token !== undefined && cand.enabled) {
      const p = pending.get(cmd.token);
      if (!p) {
        // Not overtaken by anything: the owner never saw (or no longer holds)
        // this request, e.g. the background page restarted while the permission
        // prompt was open. The page says so instead of blaming another window.
        return fail("restarted", "the extension restarted while this save was waiting");
      }
      if (p.cancelled) return fail("cancelled", "this save was overtaken by a later change");
      // The same lifetime that livePendingOrigins applies to the keep-set holds
      // at commit, so a request that has aged out is refused whether or not an
      // earlier command happened to prune it.
      if (Date.now() - p.at > PENDING_TTL_MS) return fail("expired", "the permission request stayed open too long");
    }

    // --- validate the candidate against ONE contract -------------------------
    let identity: string | null = null;
    let origin: string | null = null;
    if (cand.provider) {
      const c = checkEndpointContract(cand.provider.id, cand.provider.baseUrl, manifest());
      if (c.ok) {
        identity = c.identity;
        origin = c.origin;
      } else if (cand.enabled) {
        return fail("invalid", c.message, { reason: c.reason === "endpoint" ? c.endpointReason : c.reason });
      }
    } else if (cand.enabled) {
      return fail("invalid", "no provider is configured", { reason: "provider" });
    }

    // Consent is derived HERE, from the validated endpoint: a page cannot
    // supply an identity or locality for a destination it did not validate.
    const settings: AssistantSettings = { ...cand };
    delete settings.acknowledgedOrigin;
    delete settings.acknowledgedIdentity;
    delete settings.acknowledgedLocality;
    if (cand.acknowledgedEgress && cand.provider && identity !== null && origin !== null) {
      settings.acknowledgedOrigin = origin;
      settings.acknowledgedIdentity = identity;
      settings.acknowledgedLocality = inferenceLocality(cand.provider.id, cand.provider.model);
    } else {
      settings.acknowledgedEgress = false;
    }
    if (cand.enabled && !settings.acknowledgedEgress) return fail("ack-required", "consent is required");

    if (cand.enabled && origin !== null) {
      let held = false;
      try {
        held = await browser.permissions.contains({ origins: [origin] });
      } catch {
        held = false;
      }
      if (!held) return fail("permission-missing", "host access is not granted for this endpoint");
    }

    const key = cand.provider?.id === "byok" ? cand.provider.apiKey : undefined;
    const where: CredWhere = cand.keyStorage === "remember" ? "remember" : "session";
    // A session-only key is kept only while the assistant is enabled; a
    // remembered key is the user's explicit choice and stays.
    const wantsKey = !!key && identity !== null && (where === "remember" || cand.enabled);
    if (wantsKey && where === "session" && !sessionStorageAvailable()) {
      return fail("no-session-storage", "no session storage");
    }

    let rev: number;
    try {
      rev = await nextRevision(cur);
    } catch (e) {
      return fail("write", describe(e));
    }

    // --- 2. stage the credential under the NEW revision ------------------------
    if (wantsKey) {
      try {
        await stageCredential(where, rev, identity!, key!);
      } catch (e) {
        try {
          await dropCredential(where, rev);
        } catch {
          /* nothing was readable under this revision anyway */
        }
        return fail(where === "session" ? "session-set" : "write", describe(e));
      }
    }

    // --- 3. commit the configuration and the counter in ONE write ---------------
    try {
      await browser.storage.local.set({
        [SETTINGS_KEY]: toStoredSettings(settings, wantsKey ? { rev, credRev: rev } : { rev }),
        [REV_KEY]: rev
      });
    } catch (e) {
      const why = describe(e);
      if (wantsKey) {
        let rolledBack = true;
        try {
          await dropCredential(where, rev);
        } catch {
          rolledBack = false;
        }
        if (!rolledBack) {
          // The staged record could not be removed and the write's outcome is
          // not known: do not leave a usable provider on an unverifiable pair.
          try {
            await writeQuarantine(rev);
          } catch {
            /* best effort: the marker lives in session storage */
          }
          return fail("rollback-failed", why);
        }
      }
      return fail("write", why);
    }

    // --- 4. committed: clean up everything the committed config does not reference
    let warning: OwnerReply["warning"];
    const leftovers = await dropCredentialsExcept(wantsKey ? { where, rev } : null);
    if (leftovers.length > 0) {
      const first = leftovers[0]!;
      warning = { code: first.where === "session" ? "session-clear" : "stale-credential", detail: first.detail };
    }
    try {
      await clearQuarantine();
    } catch {
      /* the marker only blocks revisions <= its own; this commit is newer */
    }
    if (cmd.token) pending.delete(cmd.token);

    const after = await loadSettingsResult();
    const reply: OwnerReply = { ok: true, load: after };
    if (warning) reply.warning = warning;
    const keep = keepSet(after);
    reply.revoke = await revokeAllExcept(keep);
    return reply;
  }

  async function handleLocked(m: OwnerCommand): Promise<OwnerReply> {
    switch (m.cmd) {
      case "begin":
        // Registered on arrival (see handle); re-registering here could undo a
        // cancellation by a Forget that ran in between.
        return { ok: true };
      case "end": {
        const release = await releaseAcquired(m.acquired, m.token);
        return { ok: true, ...(release ? { release } : {}), load: await loadSettingsResult() };
      }
      case "commit":
        return commitLocked(m, true);
      case "disable": {
        cancelAllPending();
        const cur = await loadSettingsResult();
        let res: OwnerReply;
        if (cur.settings.provider === null && !cur.settings.enabled) {
          // Nothing committed (e.g. already forgotten): never resurrect anything.
          res = { ok: true, load: cur };
        } else if (!cur.settings.enabled) {
          res = { ok: true, load: cur };
        } else {
          const candidate: AssistantSettings = { ...cur.settings, enabled: false };
          res = await commitLocked({ cmd: "commit", expectedRev: cur.rev, candidate }, true);
        }
        // Fail closed even when the write failed: no access without a record of why.
        const after = res.load ?? cur;
        const revoke = await revokeAllExcept(res.ok ? keepSet(after) : []);
        return { ...res, revoke };
      }
      case "forget": {
        cancelAllPending();
        const cur = await loadSettingsResult();
        if (cur.problem === "storage-error") {
          // The revision counter cannot be read, so it cannot be bumped safely
          // (a guess could move it BACKWARDS and re-admit stale writers).
          // Nothing is changed and the person is told.
          return {
            ok: false,
            code: "write",
            message: "the stored settings could not be read, so nothing was forgotten",
            parts: [{ what: "record", detail: "the stored settings could not be read" }],
            load: cur
          };
        }
        const parts: NonNullable<OwnerReply["parts"]> = [];
        // The revision is bumped even when the credential scan fails: a Forget
        // that could not bump would leave every stale page able to Save.
        let rev = cur.rev + 1;
        try {
          rev = await nextRevision(cur);
        } catch (e) {
          parts.push({ what: "record", detail: describe(e) });
        }
        try {
          // Stale writers are refused from here on, even if a later step fails.
          await browser.storage.local.set({ [REV_KEY]: rev });
          await browser.storage.local.remove(SETTINGS_KEY);
          // A page that read between the two steps above holds the OLD record at
          // revision `rev`. Bump once more now that the record is gone, so the
          // counter is strictly newer than anything such a page can have seen.
          await browser.storage.local.set({ [REV_KEY]: rev + 1 });
        } catch (e) {
          parts.push({ what: "record", detail: describe(e) });
        }
        for (const f of await dropCredentialsExcept(null)) {
          parts.push({ what: f.where === "session" ? "session" : "record", detail: f.detail });
        }
        try {
          await clearQuarantine();
        } catch (e) {
          parts.push({ what: "session", detail: describe(e) });
        }
        const revoke = await revokeAllExcept([]);
        const after = await loadSettingsResult();
        return parts.length === 0
          ? { ok: true, load: after, revoke }
          : { ok: false, code: "write", message: parts.map((p) => p.detail).join("; "), parts, load: after, revoke };
      }
      case "reconcile": {
        const cur = await loadSettingsResult();
        const revoke = await revokeAllExcept(keepSet(cur));
        return { ok: true, load: cur, revoke };
      }
    }
  }

  return {
    async handle(msg: unknown, sender?: { id?: string }): Promise<OwnerReply> {
      // Only this extension's own pages may command the owner.
      const myId = (browser.runtime as { id?: string }).id;
      if (sender?.id !== undefined && myId !== undefined && sender.id !== myId) {
        return { ok: false, code: "invalid", message: "unknown sender" };
      }
      const m = msg as OwnerCommand | null;
      if (m === null || typeof m !== "object" || typeof (m as { cmd?: unknown }).cmd !== "string") {
        return { ok: false, code: "invalid", message: "unknown command" };
      }
      // `begin` registers synchronously, on arrival, BEFORE any earlier command
      // that is still running could decide what to revoke; it is also recorded
      // in order by the queue so a later command observes it.
      if (m.cmd === "begin") {
        livePendingOrigins();
        pending.set(m.token, { origin: m.origin, cancelled: false, at: Date.now() });
      }
      return run(() => handleLocked(m));
    }
  };
}
