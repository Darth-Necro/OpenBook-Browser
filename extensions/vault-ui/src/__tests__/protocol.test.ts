// SPDX-License-Identifier: MPL-2.0
// Unit tests for the vault native-messaging protocol + VaultClient.

import {
  VaultClient,
  defaultIdGenerator,
  evaluateSecretStrength,
  isVaultResponse,
  isErrorResponse,
  MIN_SOFTWARE_SECRET_LENGTH,
  MAX_SOFTWARE_SECRET_LENGTH,
  DEFAULT_MAX_ATTEMPTS,
  type PortLike,
  type VaultResponse,
  type VaultRequest
} from '../protocol';

/**
 * A fake native port that records outgoing messages and lets the test drive
 * inbound responses + disconnects, mirroring browser.runtime.Port.
 */
class FakePort implements PortLike {
  sent: VaultRequest[] = [];
  disconnected = false;
  private msgListeners = new Set<(m: unknown) => void>();
  private discListeners = new Set<(p?: unknown) => void>();

  postMessage(message: unknown): void {
    this.sent.push(message as VaultRequest);
  }
  onMessage = {
    addListener: (cb: (m: unknown) => void) => {
      this.msgListeners.add(cb);
    },
    removeListener: (cb: (m: unknown) => void) => {
      this.msgListeners.delete(cb);
    }
  };
  onDisconnect = {
    addListener: (cb: (p?: unknown) => void) => {
      this.discListeners.add(cb);
    },
    removeListener: (cb: (p?: unknown) => void) => {
      this.discListeners.delete(cb);
    }
  };
  disconnect(): void {
    this.disconnected = true;
    for (const cb of this.discListeners) cb();
  }
  /** Test helper: deliver a response frame to the client. */
  emit(message: unknown): void {
    for (const cb of this.msgListeners) cb(message);
  }
  /** Test helper: simulate the host process exiting. */
  drop(): void {
    for (const cb of this.discListeners) cb();
  }
  get lastSent(): VaultRequest {
    return this.sent[this.sent.length - 1];
  }
}

function makeClient(port: FakePort, opts: { seq?: () => number } = {}) {
  let n = 0;
  return new VaultClient({
    portFactory: () => port,
    idGenerator: opts.seq ?? (() => ++n),
    // 0 disables the per-request timer so tests that only inspect the outgoing
    // message (and never deliver a response) leave no pending real timeout.
    // The dedicated timeout test below constructs its own client.
    requestTimeoutMs: 0
  });
}

describe('isVaultResponse', () => {
  it('accepts a well-formed envelope', () => {
    expect(isVaultResponse({ id: 7, ok: true })).toBe(true);
    expect(isVaultResponse({ id: 7, ok: false, error: 'bad-secret' })).toBe(true);
  });
  it('rejects malformed values', () => {
    expect(isVaultResponse(null)).toBe(false);
    expect(isVaultResponse(undefined)).toBe(false);
    expect(isVaultResponse('nope')).toBe(false);
    expect(isVaultResponse({ id: 'req-1', ok: true })).toBe(false); // id not a number
    expect(isVaultResponse({ id: 1.5, ok: true })).toBe(false); // id not an integer
    expect(isVaultResponse({ id: 7 })).toBe(false); // missing ok
    expect(isVaultResponse({ ok: true })).toBe(false); // missing id
  });
});

describe('isErrorResponse', () => {
  it('discriminates on ok', () => {
    const ok: VaultResponse = { id: 1, ok: true, state: 'locked' };
    const err: VaultResponse = { id: 2, ok: false, error: 'bad-secret' };
    expect(isErrorResponse(ok)).toBe(false);
    expect(isErrorResponse(err)).toBe(true);
  });
});

describe('VaultClient request serialization', () => {
  it('serializes setup with acknowledgeNoRecovery and default maxAttempts', () => {
    const port = new FakePort();
    const client = makeClient(port);
    void client.setup({ secret: 'correct horse battery' });
    expect(port.lastSent).toMatchObject({
      type: 'setup',
      id: 1,
      secret: 'correct horse battery',
      maxAttempts: DEFAULT_MAX_ATTEMPTS,
      acknowledgeNoRecovery: true
    });
  });

  it('honors an explicit maxAttempts', () => {
    const port = new FakePort();
    const client = makeClient(port);
    void client.setup({ secret: 'correct horse battery', maxAttempts: 3 });
    expect(port.lastSent.type).toBe('setup');
    expect((port.lastSent as { maxAttempts: number }).maxAttempts).toBe(3);
  });

  it('serializes unlock / lock / erase / status', () => {
    const port = new FakePort();
    const client = makeClient(port);
    void client.status();
    expect(port.lastSent).toMatchObject({ type: 'status', id: 1 });
    void client.unlock('hunter2hunter2');
    expect(port.lastSent).toMatchObject({ type: 'unlock', secret: 'hunter2hunter2' });
    void client.lock();
    expect(port.lastSent).toMatchObject({ type: 'lock' });
    void client.erase();
    expect(port.lastSent).toMatchObject({ type: 'erase', confirm: true });
  });

  // Host wire contract (org.openbook.vault_host): `id` is an i64 and MUST be a
  // JSON number on the wire — the Rust host rejects string ids as
  // invalid-request, and its responses always carry numeric ids. This is the
  // regression test for the historical string-id mismatch that made every
  // vault request time out against the real host.
  it('emits a JSON-number id on the wire (host i64 contract)', () => {
    const port = new FakePort();
    const client = new VaultClient({ portFactory: () => port, requestTimeoutMs: 0 });
    void client.status();
    const wire = JSON.parse(JSON.stringify(port.lastSent)) as { id: unknown };
    expect(typeof wire.id).toBe('number');
    expect(Number.isSafeInteger(wire.id)).toBe(true);
  });

  it('default id generator yields increasing positive integers (0 is the host error-envelope id)', () => {
    const a = defaultIdGenerator();
    const b = defaultIdGenerator();
    expect(Number.isSafeInteger(a)).toBe(true);
    expect(a).toBeGreaterThan(0);
    expect(b).toBeGreaterThan(a);
  });
});

describe('VaultClient id-correlation', () => {
  it('resolves the matching request by id and ignores unrelated ids', async () => {
    const port = new FakePort();
    const client = makeClient(port);
    const p1 = client.status();
    const p2 = client.unlock('passphrase-long');
    expect(port.sent.map((m) => m.id)).toEqual([1, 2]);

    // Deliver an unrelated id first — must not resolve anything.
    port.emit({ id: 999, ok: true, state: 'unlocked' });
    // Resolve p2 (id-2) BEFORE p1 to prove correlation isn't FIFO.
    port.emit({ id: 2, ok: true, state: 'unlocked' });
    const r2 = await p2;
    expect(r2).toEqual({ id: 2, ok: true, state: 'unlocked' });

    port.emit({ id: 1, ok: true, state: 'locked', hardware: 'tpm2', maxAttempts: 6, attemptsRemaining: 6 });
    const r1 = await p1;
    expect(r1).toMatchObject({ id: 1, ok: true, state: 'locked', hardware: 'tpm2' });
  });

  it('surfaces a bad-secret error response with attemptsRemaining + delayMs', async () => {
    const port = new FakePort();
    const client = makeClient(port);
    const p = client.unlock('wrong-passphrase');
    port.emit({ id: 1, ok: false, error: 'bad-secret', attemptsRemaining: 3, delayMs: 2000 });
    const r = await p;
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error).toBe('bad-secret');
      expect(r.attemptsRemaining).toBe(3);
      expect(r.delayMs).toBe(2000);
    }
  });

  it('drops a malformed inbound frame without resolving', async () => {
    const port = new FakePort();
    const client = makeClient(port);
    const p = client.status();
    port.emit('garbage');
    port.emit({ not: 'a response' });
    // Now a valid one.
    port.emit({ id: 1, ok: true, state: 'locked', hardware: 'software', maxAttempts: 6, attemptsRemaining: 6 });
    const r = await p;
    expect(r.ok).toBe(true);
  });

  it('rejects in-flight requests on host disconnect (fail-safe)', async () => {
    const port = new FakePort();
    const client = makeClient(port);
    const p = client.status();
    port.drop();
    await expect(p).rejects.toThrow(/disconnected/);
    expect(client.connected).toBe(false);
  });

  it('fires onDisconnected handlers', () => {
    const port = new FakePort();
    const client = makeClient(port);
    const cb = jest.fn();
    client.onDisconnected(cb);
    client.connect();
    port.drop();
    expect(cb).toHaveBeenCalledTimes(1);
  });

  it('times out a request with no response', async () => {
    jest.useFakeTimers();
    const port = new FakePort();
    const client = new VaultClient({
      portFactory: () => port,
      idGenerator: () => 1,
      requestTimeoutMs: 1000
    });
    const p = client.status();
    const assertion = expect(p).rejects.toThrow(/timed out/);
    jest.advanceTimersByTime(1001);
    await assertion;
    jest.useRealTimers();
  });
});

describe('evaluateSecretStrength (software-mode weak-secret rule)', () => {
  it('passes any secret under hardware enforcement', () => {
    expect(evaluateSecretStrength('1234', 'tpm2').ok).toBe(true);
    expect(evaluateSecretStrength('1234', 'secure-enclave').ok).toBe(true);
  });

  it('rejects all-digit secrets in software mode', () => {
    const r = evaluateSecretStrength('1234567890123', 'software'); // 13 digits, long enough
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('all-digits');
  });

  it('rejects too-short secrets in software mode', () => {
    const r = evaluateSecretStrength('short-pass', 'software'); // 10 chars
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('too-short');
  });

  it('accepts a strong passphrase in software mode', () => {
    const r = evaluateSecretStrength('correct horse battery staple', 'software');
    expect(r.ok).toBe(true);
  });

  it('enforces the documented minimum length boundary', () => {
    const justUnder = 'a'.repeat(MIN_SOFTWARE_SECRET_LENGTH - 1);
    const exact = 'aB' + 'a'.repeat(MIN_SOFTWARE_SECRET_LENGTH - 2); // length === min, has letters
    expect(evaluateSecretStrength(justUnder, 'software').ok).toBe(false);
    expect(evaluateSecretStrength(exact, 'software').ok).toBe(true);
  });

  it('rejects a secret over the host-mirrored max length in software mode', () => {
    const tooLong = 'aB' + 'a'.repeat(MAX_SOFTWARE_SECRET_LENGTH); // over the cap, has letters
    const r = evaluateSecretStrength(tooLong, 'software');
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('too-long');
  });

  it('enforces the documented maximum length boundary, in UTF-8 bytes not UTF-16 code units', () => {
    const atLimit = 'aB' + 'a'.repeat(MAX_SOFTWARE_SECRET_LENGTH - 2); // exactly at the cap
    const overLimit = atLimit + 'a'; // one byte over
    expect(evaluateSecretStrength(atLimit, 'software').ok).toBe(true);
    expect(evaluateSecretStrength(overLimit, 'software').ok).toBe(false);
  });

  it('does not skip hardware modes over the max length either', () => {
    // Hardware modes are exempt from the whole software-mode rule, length cap
    // included - a long passphrase is still fine there.
    const huge = 'a'.repeat(MAX_SOFTWARE_SECRET_LENGTH + 1000);
    expect(evaluateSecretStrength(huge, 'tpm2').ok).toBe(true);
  });

  it('counts UTF-8 bytes, not JS UTF-16 string.length, for the max length', () => {
    // Each '\u{10000}' astral character is 2 UTF-16 code units (string.length
    // counts it as 2) but 4 UTF-8 bytes. A string whose JS .length is under
    // the byte cap can still exceed it in real UTF-8 bytes, which is exactly
    // what the host actually enforces (Rust `str::len()` is UTF-8 bytes).
    const astral = '\u{10000}'.repeat(129); // .length = 258, utf-8 bytes = 516
    expect(astral.length).toBeLessThan(MAX_SOFTWARE_SECRET_LENGTH);
    const r = evaluateSecretStrength(astral, 'software');
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('too-long');
  });
});
