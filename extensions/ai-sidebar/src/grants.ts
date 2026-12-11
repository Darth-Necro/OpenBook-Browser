// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — optional host-permission bookkeeping. Browser glue only.
//
// Everything that adds or removes a host grant after the user's click goes
// through here, and every result is VERIFIED against `permissions.getAll()`
// rather than taken from the return value of `permissions.remove()`: that call
// resolves `false` when nothing was removed and can reject, and the old helper
// ignored both. A caller therefore receives one of four outcomes and can only
// say "revoked" for the one that was actually observed.

/** The effective grants right now, or why they could not be read. */
export type GrantSnapshot = { ok: true; origins: string[] } | { ok: false; detail: string };

/**
 * Result of trying to drop grants.
 *   revoked        — at least one grant was removed and a fresh getAll() shows
 *                    none of the targeted origins remain (VERIFIED).
 *   nothing        — a fresh getAll() showed nothing to remove (VERIFIED).
 *   still-granted  — a fresh getAll() shows some targeted origins remain.
 *   unknown        — the final grant state could not be read; revocation is
 *                    NOT verified and must never be reported as done.
 */
export type RevokeOutcome =
  | { kind: "revoked"; removed: string[] }
  | { kind: "nothing" }
  | { kind: "still-granted"; remaining: string[]; detail: string }
  | { kind: "unknown"; detail: string };

function describe(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Read the effective optional-origin grants. Never throws. */
export async function snapshotGrants(): Promise<GrantSnapshot> {
  try {
    const all = await browser.permissions.getAll();
    return { ok: true, origins: [...(all.origins ?? [])] };
  } catch (e) {
    return { ok: false, detail: `could not list granted permissions (${describe(e)})` };
  }
}

/** Origins the manifest allows to be granted at runtime. */
export function declaredOrigins(): string[] {
  return (browser.runtime.getManifest().optional_permissions ?? []).filter((p) => p.includes("://"));
}

/**
 * Try to remove `origins`; return a note for each way the call misbehaved. A
 * bulk failure is retried one origin at a time so a single un-removable entry
 * cannot shield the rest.
 */
async function attemptRemove(origins: string[]): Promise<string[]> {
  const notes: string[] = [];
  if (origins.length === 0) return notes;
  try {
    const ok = await browser.permissions.remove({ origins });
    if (ok) return notes;
    notes.push("permissions.remove returned false");
  } catch (e) {
    notes.push(`permissions.remove failed (${describe(e)})`);
  }
  for (const o of origins) {
    try {
      await browser.permissions.remove({ origins: [o] });
    } catch {
      /* verified below from the real grant state */
    }
  }
  return notes;
}

/**
 * Drop `targets` (or, when `targets` is null, EVERY granted origin not in
 * `keep`) and verify the result. Never throws.
 */
async function revoke(keep: string[], targets: string[] | null): Promise<RevokeOutcome> {
  const before = await snapshotGrants();
  let stale: string[];
  const notes: string[] = [];
  if (before.ok) {
    stale = (targets ?? before.origins).filter((o) => !keep.includes(o) && before.origins.includes(o));
    if (stale.length === 0) {
      return { kind: "nothing" };
    }
  } else {
    // Enumeration failed: remove blind, from the origins we could have granted,
    // then try to verify. Removing an origin that is not held is harmless.
    notes.push(before.detail);
    stale = (targets ?? declaredOrigins()).filter((o) => !keep.includes(o));
  }
  notes.push(...(await attemptRemove(stale)));

  const after = await snapshotGrants();
  if (!after.ok) {
    return { kind: "unknown", detail: [...notes, after.detail].join("; ") };
  }
  const remaining = stale.filter((o) => after.origins.includes(o));
  if (remaining.length > 0) {
    return { kind: "still-granted", remaining, detail: notes.join("; ") || "origin still granted after removal" };
  }
  // Verified from the final grant state, even if the starting state was unreadable.
  return { kind: "revoked", removed: stale };
}

/** Revoke every granted origin except `keep`; verified. */
export function revokeAllExcept(keep: string[]): Promise<RevokeOutcome> {
  return revoke(keep, null);
}

/** Revoke exactly these origins (e.g. ones acquired by a failed attempt); verified. */
export function revokeOrigins(origins: string[]): Promise<RevokeOutcome> {
  return revoke([], origins);
}

/** True only when the outcome PROVES no targeted grant remains. */
export function isVerifiedClean(o: RevokeOutcome): boolean {
  return o.kind === "revoked" || o.kind === "nothing";
}

/** Short origin list for messages (host part only, never a key or path). */
export function originList(origins: string[]): string {
  return origins.map((o) => o.replace(/^[a-z]+:\/\//, "").replace(/\/\*$/, "")).join(", ");
}

/** One value-free sentence describing a revoke outcome. */
export function describeRevoke(o: RevokeOutcome): string {
  switch (o.kind) {
    case "revoked":
      return `Host access revoked (verified: ${originList(o.removed)} no longer granted).`;
    case "nothing":
      return "No host access was granted (verified).";
    case "still-granted":
      return `Host access was NOT revoked: still granted for ${originList(o.remaining)} (${o.detail}).`;
    case "unknown":
      return `Host access may still be granted: it could not be verified (${o.detail}).`;
  }
}
