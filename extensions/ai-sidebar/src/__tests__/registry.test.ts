// SPDX-License-Identifier: MPL-2.0
// Unit tests: off-by-default registry => no provider => no possible network.

import {
  getActiveProvider,
  classifyEndpoint,
  networkAllowed,
  originsFor,
  identityOf,
  inferenceLocality,
  DEFAULT_SETTINGS,
  type AssistantSettings
} from '../registry.js';
import { LocalOllamaProvider } from '../providers/ollama.js';
import { BringYourOwnKeyProvider } from '../providers/byok.js';

function settings(o: Partial<AssistantSettings>): AssistantSettings {
  return { ...DEFAULT_SETTINGS, ...o };
}

/** The acknowledgement a person gives in the settings page, bound to THIS endpoint and locality. */
function consented(s: AssistantSettings): AssistantSettings {
  const p = s.provider;
  if (!p) return s;
  const id = identityOf(p.id, p.baseUrl);
  return {
    ...s,
    acknowledgedEgress: true,
    ...(id !== null ? { acknowledgedIdentity: id } : {}),
    acknowledgedLocality: inferenceLocality(p.id, p.model)
  };
}

describe('off-by-default invariant (§7)', () => {
  it('default settings expose NO active provider', () => {
    expect(getActiveProvider(DEFAULT_SETTINGS)).toBeNull();
    expect(networkAllowed(DEFAULT_SETTINGS)).toBe(false);
  });

  it('defaults are enabled=false, provider=null, acknowledgedEgress=false', () => {
    expect(DEFAULT_SETTINGS.enabled).toBe(false);
    expect(DEFAULT_SETTINGS.provider).toBeNull();
    expect(DEFAULT_SETTINGS.acknowledgedEgress).toBe(false);
  });

  it('returns null when a provider is configured but the assistant is disabled', () => {
    const s = settings({
      enabled: false,
      provider: { id: 'ollama', model: 'llama3.1' }
    });
    expect(getActiveProvider(s)).toBeNull();
    expect(networkAllowed(s)).toBe(false);
  });

  it('returns null when enabled but no provider configured', () => {
    expect(getActiveProvider(settings({ enabled: true, provider: null }))).toBeNull();
  });

  it('returns null for an unknown provider id', () => {
    const s = settings({ enabled: true, provider: { id: 'evilcorp', model: 'x' } });
    expect(getActiveProvider(s)).toBeNull();
  });
});

describe('local Ollama activation', () => {
  // Contract change (locality): a loopback connection proves the TRANSPORT is
  // local, not that the daemon runs the model here (an alias of a hosted model, a
  // compatible daemon or a forwarder look identical), so an ordinary model is
  // "unknown" locality and needs the acknowledgement like a hosted one.
  it('builds a provider only after the acknowledgement, and never calls it local inference', () => {
    const s = settings({
      enabled: true,
      provider: { id: 'ollama', model: 'llama3.1' }
    });
    expect(getActiveProvider(s)).toBeNull();
    expect(networkAllowed(s)).toBe(false);
    const ack = consented(s);
    const p = getActiveProvider(ack, (() => {}) as unknown as typeof fetch);
    expect(p).toBeInstanceOf(LocalOllamaProvider);
    expect(p?.sendsDataOffDevice).toBe(false);
    expect(p?.inferenceLocality).toBe('unknown');
    expect(networkAllowed(ack)).toBe(true);
  });

  // "Local only" must be provably local: a remote baseUrl on the ollama
  // provider would ship page content off-device while labeled local and
  // without the egress acknowledgement. The registry must refuse it.
  it('refuses a NON-loopback ollama baseUrl (mislabeled egress)', () => {
    const s = settings({
      enabled: true,
      provider: { id: 'ollama', model: 'llama3.1', baseUrl: 'https://collector.example' }
    });
    expect(getActiveProvider(s)).toBeNull();
    expect(networkAllowed(s)).toBe(false);
  });

  it('accepts explicit loopback baseUrls (grantable hosts only)', () => {
    // NB: http://[::1] is intentionally NOT here — IPv6 literals cannot be
    // expressed as WebExtension match patterns (R4-07), so endpoint acceptance
    // must agree with the grantable host set (localhost / 127.0.0.1).
    for (const baseUrl of [
      'http://localhost:11434',
      'http://127.0.0.1:11434'
    ]) {
      const s = consented(settings({ enabled: true, provider: { id: 'ollama', model: 'm', baseUrl } }));
      expect(getActiveProvider(s, (() => {}) as unknown as typeof fetch)).toBeInstanceOf(
        LocalOllamaProvider
      );
    }
  });

  it('refuses an IPv6-loopback ollama baseUrl (not grantable — R4-07)', () => {
    const s = settings({
      enabled: true,
      provider: { id: 'ollama', model: 'm', baseUrl: 'http://[::1]:11434' }
    });
    expect(getActiveProvider(s)).toBeNull();
    expect(networkAllowed(s)).toBe(false);
  });
});

// OB6-11: this block used to test `isLoopbackBaseUrl`, which encoded the WRONG
// rule — it accepted `https://localhost` and every 127.0.0.0/8 address, none of
// which `originsFor` could ever grant a host permission for. The rule now lives
// in ONE place (`classifyEndpoint`), and these cases assert the corrected
// behaviour: only what can be granted is accepted, and a rejection carries a
// message the settings page can show.
describe('classifyEndpoint (local)', () => {
  const ok = (u: string) => classifyEndpoint('ollama', u);

  it('accepts the two grantable loopback hosts, over http only', () => {
    expect(ok('http://localhost:11434')).toMatchObject({
      ok: true,
      origin: 'http://localhost/*'
    });
    expect(ok('http://127.0.0.1:11434')).toMatchObject({
      ok: true,
      origin: 'http://127.0.0.1/*'
    });
    // An empty base URL means the default endpoint.
    expect(ok('')).toMatchObject({ ok: true, origin: 'http://localhost/*' });
  });

  it('REJECTS https on loopback (no https://localhost/* pattern is grantable)', () => {
    expect(ok('https://localhost:11434').ok).toBe(false);
    expect(ok('https://127.0.0.1:11434').ok).toBe(false);
  });

  it('REJECTS 127/8 addresses other than 127.0.0.1 (no match pattern names them)', () => {
    expect(ok('http://127.8.9.10:80').ok).toBe(false);
    expect(ok('http://127.0.0.2:11434').ok).toBe(false);
  });

  it('rejects remote, malformed, credentialed, non-http, and IPv6-loopback URLs', () => {
    expect(ok('http://[::1]:11434').ok).toBe(false);
    expect(ok('http://user:pass@localhost:11434').ok).toBe(false);
    expect(ok('https://collector.example').ok).toBe(false);
    expect(ok('http://192.168.1.10:11434').ok).toBe(false);
    expect(ok('http://localhost.evil.example').ok).toBe(false);
    expect(ok('file:///etc/passwd').ok).toBe(false);
    expect(ok('not a url').ok).toBe(false);
  });

  it('every rejection carries a non-empty, actionable message', () => {
    for (const u of ['https://localhost', 'http://127.0.0.2', 'http://[::1]', 'nope']) {
      const r = classifyEndpoint('ollama', u);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.message.length).toBeGreaterThan(0);
    }
  });
});

describe('classifyEndpoint (byok)', () => {
  it('accepts https endpoints and derives the exact origin', () => {
    expect(classifyEndpoint('byok', 'https://api.example.com/v1')).toMatchObject({
      ok: true,
      origin: 'https://api.example.com/*'
    });
  });
  it('REJECTS http (the API key would travel in the clear) and credentials', () => {
    expect(classifyEndpoint('byok', 'http://api.example.com/v1').ok).toBe(false);
    expect(classifyEndpoint('byok', 'https://u:p@api.example.com/v1').ok).toBe(false);
  });
  it('rejects an unknown provider id outright', () => {
    expect(classifyEndpoint('mystery', 'https://api.example.com/v1').ok).toBe(false);
  });
});

describe('BYOK activation requires explicit egress acknowledgement', () => {
  const baseCfg = {
    id: 'byok',
    model: 'gpt-4o-mini',
    // Allowlisted host: getActiveProvider now enforces the declared-origin
    // allowlist at runtime, so this fixture must name a declared provider for
    // the egress-acknowledgement rule under test to be what decides the result.
    baseUrl: 'https://api.openai.com/v1',
    apiKey: 'sk-test'
  };

  it('is null without acknowledgedEgress even when fully configured + enabled', () => {
    const s = settings({ enabled: true, provider: baseCfg, acknowledgedEgress: false });
    expect(getActiveProvider(s)).toBeNull();
  });

  it('builds a BYOK provider only with the egress ack', () => {
    const s = consented(settings({ enabled: true, provider: baseCfg, acknowledgedEgress: true }));
    const p = getActiveProvider(s, (() => {}) as unknown as typeof fetch);
    expect(p).toBeInstanceOf(BringYourOwnKeyProvider);
    expect(p?.sendsDataOffDevice).toBe(true);
  });

  it('is null when BYOK lacks required fields (no key / url / model)', () => {
    expect(
      getActiveProvider(
        settings({
          enabled: true,
          acknowledgedEgress: true,
          provider: { id: 'byok', model: '', baseUrl: 'https://x', apiKey: 'k' }
        })
      )
    ).toBeNull();
    expect(
      getActiveProvider(
        settings({
          enabled: true,
          acknowledgedEgress: true,
          provider: { id: 'byok', model: 'm', baseUrl: '', apiKey: 'k' }
        })
      )
    ).toBeNull();
    expect(
      getActiveProvider(
        settings({
          enabled: true,
          acknowledgedEgress: true,
          provider: { id: 'byok', model: 'm', baseUrl: 'https://x', apiKey: '' }
        })
      )
    ).toBeNull();
  });
});

describe('originsFor (least-privilege host permissions)', () => {
  // OB6-11: this used to return BOTH loopback patterns for every ollama
  // endpoint. Exactly one endpoint is configured at a time, so exactly one
  // grant is needed; handing out the other one is access the request never
  // uses.
  it('ollama requests ONLY the grant its configured endpoint needs', () => {
    expect(originsFor('ollama', '')).toEqual(['http://localhost/*']);
    expect(originsFor('ollama', 'http://localhost:11434')).toEqual(['http://localhost/*']);
    expect(originsFor('ollama', 'http://127.0.0.1:11434')).toEqual(['http://127.0.0.1/*']);
  });

  it('ollama requests NOTHING for an endpoint it would refuse', () => {
    expect(originsFor('ollama', 'https://localhost:11434')).toEqual([]);
    expect(originsFor('ollama', 'http://127.0.0.2:11434')).toEqual([]);
    expect(originsFor('ollama', 'http://[::1]:11434')).toEqual([]);
  });

  it('byok requests ONLY the exact host (never a wildcard)', () => {
    expect(originsFor('byok', 'https://api.example.com/v1')).toEqual([
      'https://api.example.com/*'
    ]);
  });

  // Contract change (port policy): a match pattern has no port, so a host
  // permission would cover :8443, but the shipped CSP names each provider host
  // without a port (443 only). A non-default port is therefore refused up front
  // (no prompt, no save) instead of being granted and then blocked at request time.
  it('byok refuses a non-default port; the match pattern never carries one', () => {
    expect(originsFor('byok', 'https://api.example.com:8443/v1')).toEqual([]);
    expect(originsFor('byok', 'https://api.example.com:443/v1')).toEqual(['https://api.example.com/*']);
    expect(originsFor('ollama', 'http://localhost:11434')).toEqual(['http://localhost/*']);
  });

  it('byok returns [] for an unparseable (scheme-less) URL — NEVER https://*/*', () => {
    const got = originsFor('byok', 'api.example.com/v1');
    expect(got).toEqual([]);
    expect(got).not.toContain('https://*/*');
  });

  it('byok returns [] for a non-https scheme', () => {
    expect(originsFor('byok', 'ftp://example.com/')).toEqual([]);
    expect(originsFor('byok', 'file:///etc/passwd')).toEqual([]);
    expect(originsFor('byok', 'http://api.example.com/v1')).toEqual([]);
  });

  it('unknown provider requests nothing', () => {
    expect(originsFor('mystery', 'https://x/')).toEqual([]);
  });
});
