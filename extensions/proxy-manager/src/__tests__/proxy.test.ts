// SPDX-License-Identifier: MPL-2.0
// Unit tests for resolveProxyInfo — the proxy.onRequest return value.
//
// The security-critical property (invariant 2): a request that fail-closed
// would cancel must NEVER be answered with { type: "direct" }. Browser-
// initiated traffic (OCSP/cert fetches) can reach proxy.onRequest without
// passing through the webRequest blocking listener, so "direct" here is a real
// IP leak. It must be routed to a dead-end proxy instead.

import { resolveProxyInfo, BLACKHOLE_PROXY, type RoutingView } from '../proxy';
import { type ProxyManagerState, type ProxyConfig, DEFAULT_STATE } from '../types';
import { decideRequest } from '../failclosed';

const proxy: ProxyConfig = {
  type: 'socks',
  host: '10.0.0.2',
  port: 1080,
  proxyDNS: true
};

function state(overrides: Partial<ProxyManagerState>): ProxyManagerState {
  return { ...DEFAULT_STATE, ...overrides };
}

/**
 * OB6-03: resolveProxyInfo no longer decides anything — it is handed the ONE
 * effective decision background.ts also applies in webRequest.onBeforeRequest.
 * These unit tests therefore compose the decision explicitly. The end-to-end
 * proof that the two REGISTERED callbacks agree lives in
 * nodetests/routingdecision.nodetest.ts, which drives the real callbacks.
 */
function view(overrides: Partial<ProxyManagerState>): RoutingView {
  const s = state(overrides);
  return { cancel: decideRequest(s).cancel, proxy: s.proxy, proxyEnabled: s.proxyEnabled };
}

describe('resolveProxyInfo (fail-closed proxy answer)', () => {
  it('routes a blocked request to the blackhole proxy, never direct', () => {
    // kill-switch on, proxy enabled but unhealthy => decideRequest cancels.
    const info = resolveProxyInfo(view({ proxyEnabled: true, proxy, health: 'failing' }));
    expect(info).toEqual(BLACKHOLE_PROXY);
    expect(info.type).not.toBe('direct');
    expect(info.proxyDNS).toBe(true); // DNS cannot leak to the OS resolver
  });

  it('blocks (blackhole, not direct) when kill-switch on and no proxy configured', () => {
    const info = resolveProxyInfo(view({ killSwitch: true, proxyEnabled: false, proxy: null }));
    expect(info).toEqual(BLACKHOLE_PROXY);
    expect(info.type).not.toBe('direct');
  });

  it('blocks (blackhole) on unknown health with the kill-switch engaged', () => {
    const info = resolveProxyInfo(view({ proxyEnabled: true, proxy, health: 'unknown' }));
    expect(info).toEqual(BLACKHOLE_PROXY);
  });

  it('routes through the configured proxy when enabled + healthy', () => {
    const info = resolveProxyInfo(view({ proxyEnabled: true, proxy, health: 'healthy' }));
    expect(info.type).toBe('socks');
    expect(info.host).toBe('10.0.0.2');
    expect(info.port).toBe(1080);
    expect(info.proxyDNS).toBe(true);
  });

  it('only returns direct for intentional plain browsing (nothing engaged)', () => {
    const info = resolveProxyInfo(view({ killSwitch: false, proxyEnabled: false, proxy: null }));
    expect(info.type).toBe('direct');
  });

  it('routes the health probe through the configured proxy even while unhealthy', () => {
    const info = resolveProxyInfo(
      view({ proxyEnabled: true, proxy, health: 'unknown' }),
      { isProbe: true }
    );
    expect(info.type).toBe('socks');
    expect(info.host).toBe('10.0.0.2');
  });

  it('the blackhole is a dead loopback SOCKS endpoint with remote DNS', () => {
    expect(BLACKHOLE_PROXY.type).toBe('socks');
    expect(BLACKHOLE_PROXY.host).toBe('127.0.0.1');
    expect(BLACKHOLE_PROXY.proxyDNS).toBe(true);
    // The port MUST be the discard port (9): the whole fail-closed backstop for
    // browser-initiated traffic (OCSP/cert fetches that reach proxy.onRequest
    // but not webRequest) depends on the endpoint being dead. A live local port
    // here would forward instead of dropping.
    expect(BLACKHOLE_PROXY.port).toBe(9);
  });
});
