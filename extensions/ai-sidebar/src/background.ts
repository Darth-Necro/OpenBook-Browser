// SPDX-License-Identifier: MPL-2.0
// OpenBook Assistant — background entry point. Hosts the owner (owner.ts): the
// single serialisation point for every configuration, credential and host-access
// change. It makes no network request, opens no connection and runs no timer;
// as an event page it is started by a message and unloaded when idle.

import { createOwner } from "./owner.js";

const owner = createOwner();

browser.runtime.onMessage.addListener(((msg: unknown, sender: { id?: string }) =>
  owner.handle(msg, sender)) as Parameters<typeof browser.runtime.onMessage.addListener>[0]);
