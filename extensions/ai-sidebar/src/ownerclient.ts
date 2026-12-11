// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — how a page talks to the owner (owner.ts, running in the
// extension's background page). Fails closed: if the owner cannot be reached
// the page is told so and changes nothing.

import { type OwnerCommand, type OwnerReply } from "./owner.js";

export async function callOwner(cmd: OwnerCommand): Promise<OwnerReply> {
  try {
    const reply = (await browser.runtime.sendMessage(cmd)) as OwnerReply | undefined;
    if (reply === undefined || reply === null || typeof reply !== "object" || typeof reply.ok !== "boolean") {
      return { ok: false, code: "unreachable", message: "no reply from the settings service" };
    }
    return reply;
  } catch (e) {
    return { ok: false, code: "unreachable", message: e instanceof Error ? e.message : String(e) };
  }
}

/** A fresh, unguessable token for one permission acquisition. */
export function newToken(): string {
  const c = (globalThis as { crypto?: { randomUUID?: () => string } }).crypto;
  return c?.randomUUID ? c.randomUUID() : `t${Date.now()}-${Math.random().toString(36).slice(2)}`;
}
