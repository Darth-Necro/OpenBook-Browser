// SPDX-License-Identifier: MPL-2.0
// Unit tests for the pure leak-control helpers (WebRTC, IPv6) and proxy info.

import { resolveProxyInfo, BLACKHOLE_PROXY, type RoutingView } from '../proxy';
import { webrtcPolicyFor, ipv6WarningFor } from '../leakcontrols';
import { decideRequest } from '../failclosed';
import { type ProxyManagerState, type ProxyConfig, DEFAULT_STATE } from '../types';

const socks: ProxyConfig = { type: 'socks', host: '127.0.0.1', port: 1080, proxyDNS: true };
const http: ProxyConfig = { type: 'http', host: 'p.example', port: 3128, proxyDNS: false };

function state(o: Partial<ProxyManagerState>): ProxyManagerState {
  return { ...DEFAULT_STATE, ...o };
}

/**
 * OB6-03: resolveProxyInfo is handed the ONE effective decision background.ts
 * also applies in webRequest.onBeforeRequest, instead of deciding for itself.
 * These unit tests compose that decision explicitly; the proof that the two
 * REGISTERED callbacks agree lives in nodetests/routingdecision.nodetest.ts.
 */
function view(o: Partial<ProxyManagerState>): RoutingView {
  const s = state(o);
  return { cancel: decideRequest(s).cancel, proxy: s.proxy, proxyEnabled: s.proxyEnabled };
}

describe('resolveProxyInfo (DNS leak control)', () => {
  it('returns proxyDNS:true for an enabled+healthy SOCKS proxy', () => {
    const info = resolveProxyInfo(
      view({ proxyEnabled: true, proxy: socks, health: 'healthy' })
    );
    expect(info.type).toBe('socks');
    expect(info.host).toBe('127.0.0.1');
    expect(info.port).toBe(1080);
    expect(info.proxyDNS).toBe(true);
  });

  it('does not set proxyDNS for HTTP proxies', () => {
    const info = resolveProxyInfo(
      view({ proxyEnabled: true, proxy: http, health: 'healthy' })
    );
    expect(info.type).toBe('http');
    expect(info.proxyDNS).toBeUndefined();
  });

  it('routes to the blackhole proxy (NEVER direct) when fail-closed would block', () => {
    // proxy enabled but failing => decideRequest cancels. Returning "direct"
    // here would leak browser-initiated traffic that bypasses webRequest, so
    // the answer must be the dead-end proxy instead.
    const info = resolveProxyInfo(
      view({ proxyEnabled: true, proxy: socks, health: 'failing' })
    );
    expect(info).toEqual(BLACKHOLE_PROXY);
    expect(info.type).not.toBe('direct');
  });

  it('returns direct when proxy disabled and kill-switch off', () => {
    const info = resolveProxyInfo(view({ proxyEnabled: false, killSwitch: false }));
    expect(info.type).toBe('direct');
  });

  // The health probe must MEASURE the proxy path: it is routed through the
  // configured proxy even while health is unproven (otherwise the probe tests
  // the direct path and health is meaningless), and it can never go direct.
  it('routes the active probe THROUGH the proxy even when health is failing', () => {
    const info = resolveProxyInfo(
      view({ proxyEnabled: true, proxy: socks, health: 'failing' }),
      { isProbe: true }
    );
    expect(info.type).toBe('socks');
    expect(info.host).toBe('127.0.0.1');
    expect(info.proxyDNS).toBe(true);
  });

  it('probe flag changes nothing when no proxy is configured (blackhole, no direct leak)', () => {
    // isProbe only routes through a configured proxy; with none, the kill-switch
    // still blocks, so the answer is the blackhole (not direct).
    const info = resolveProxyInfo(
      view({ proxyEnabled: false, killSwitch: true, proxy: null }),
      { isProbe: true }
    );
    expect(info).toEqual(BLACKHOLE_PROXY);
    expect(info.type).not.toBe('direct');
  });
});

describe('webrtcPolicyFor (WebRTC leak control)', () => {
  it('disables peer connections when a proxy is active', () => {
    const p = webrtcPolicyFor(state({ proxyEnabled: true, proxy: socks, health: 'healthy' }));
    expect(p.peerConnectionEnabled).toBe(false);
    expect(p.webRTCIPHandlingPolicy).toBe('disable_non_proxied_udp');
  });

  it('disables peer connections when the kill-switch is on even without a proxy', () => {
    const p = webrtcPolicyFor(state({ killSwitch: true, proxyEnabled: false }));
    expect(p.peerConnectionEnabled).toBe(false);
  });

  it('leaves WebRTC at default when nothing is engaged', () => {
    const p = webrtcPolicyFor(state({ killSwitch: false, proxyEnabled: false }));
    expect(p.peerConnectionEnabled).toBe(true);
    expect(p.webRTCIPHandlingPolicy).toBe('default');
  });

  it('disables peer connections whenever traffic is blocked, even with proxy=null', () => {
    // Regression: this state blocks all ordinary traffic (decideRequest cancels)
    // but the old policy keyed on `proxy !== null` left WebRTC ENABLED, so ICE
    // could leak the real IP while the UI showed "blocked". WebRTC must track the
    // block decision, not the presence of a proxy object.
    const s = state({ proxyEnabled: true, proxy: null, killSwitch: false });
    const p = webrtcPolicyFor(s);
    expect(p.peerConnectionEnabled).toBe(false);
    expect(p.webRTCIPHandlingPolicy).toBe('disable_non_proxied_udp');
  });

  it('disables peer connections when a configured proxy is unhealthy (blocked)', () => {
    const p = webrtcPolicyFor(state({ proxyEnabled: true, proxy: socks, health: 'failing' }));
    expect(p.peerConnectionEnabled).toBe(false);
  });
});

describe('ipv6WarningFor (IPv6 leak control)', () => {
  it('warns when a proxy is active but the tunnel is v4-only', () => {
    const w = ipv6WarningFor(state({ proxyEnabled: true, proxy: socks, health: 'healthy' }), false);
    expect(w.warn).toBe(true);
    expect(w.message).toMatch(/IPv6/);
  });

  it('does not warn when the tunnel covers IPv6', () => {
    const w = ipv6WarningFor(state({ proxyEnabled: true, proxy: socks }), true);
    expect(w.warn).toBe(false);
  });

  it('does not warn when no proxy is active', () => {
    const w = ipv6WarningFor(state({ proxyEnabled: false }), false);
    expect(w.warn).toBe(false);
  });
});
