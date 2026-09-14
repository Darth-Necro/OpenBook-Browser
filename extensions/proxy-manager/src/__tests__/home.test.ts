// SPDX-License-Identifier: MPL-2.0
// T5-04 / T5-05 (jest gate): the shipping home / new-tab persistence contract.
// The exhaustive DOM-driven coverage lives in ../../nodetests/home.nodetest.ts;
// this locked-toolchain suite pins the security-critical persistence invariants:
// a read error must not overwrite unknown saved data, a missing storage API is
// an explicit failure (no silent no-op), concurrent windows merge, and a write
// failure returns not-success.
import {
  HomeController, loadDoc, migrateHomeDoc,
  type HomeStorageAdapter, type HomeElements
} from '../home.js';
import type { Shortcut } from '../shortcuts.js';

class El {
  children: El[] = [];
  attrs: Record<string, string> = {};
  className = '';
  private _text = '';
  hidden = false;
  value = '';
  listeners: Record<string, Array<(ev: unknown) => void>> = {};
  constructor(public tag: string) {}
  get firstChild(): El | null { return this.children[0] ?? null; }
  appendChild(c: El): void { this.children.push(c); }
  removeChild(c: El): void { this.children = this.children.filter((x) => x !== c); }
  setAttribute(k: string, v: string): void { this.attrs[k] = v; }
  getAttribute(k: string): string | null { return this.attrs[k] ?? null; }
  addEventListener(t: string, cb: (ev: unknown) => void): void { (this.listeners[t] ??= []).push(cb); }
  set textContent(v: string) { this._text = v; }
  get textContent(): string { return this._text; }
}
const fakeDoc = (): Document => ({ createElement: (t: string) => new El(t) } as unknown as Document);
const makeEls = () => {
  const grid = new El('section'), titleInput = new El('input'), urlInput = new El('input');
  const addButton = new El('button'), error = new El('p');
  return { els: { grid, titleInput, urlInput, addButton, error } as unknown as HomeElements, grid, error };
};
let idn = 0;
const idGen = () => `id${++idn}`;

describe('home persistence (T5-05)', () => {
  test('a read error does NOT authorize overwriting the unknown saved record', async () => {
    const disk = { data: { openbookHomeShortcuts: { version: 1, rev: 2, shortcuts: [
      { id: 'keep', title: 'Saved', url: 'https://saved.test/' }
    ] } } };
    const store: HomeStorageAdapter = {
      supported: true,
      get: async () => { throw new Error('unreadable'); },
      set: async (k, v) => { disk.data[k as 'openbookHomeShortcuts'] = v as never; }
    };
    const { els } = makeEls();
    const ctl = new HomeController(fakeDoc(), els, store, { openUrl: () => {} }, idGen);
    await ctl.init();
    expect(ctl.canMutate()).toBe(false);
    expect(await ctl.add('Injected', 'https://evil.test')).toBe(false);
    expect((disk.data.openbookHomeShortcuts as { shortcuts: Shortcut[] }).shortcuts[0].url)
      .toBe('https://saved.test/');
  });

  test('a missing storage API is an explicit failure (no silent no-op)', async () => {
    let sets = 0;
    const store: HomeStorageAdapter = {
      supported: false,
      get: async () => undefined,
      set: async () => { sets++; }
    };
    const { els, error } = makeEls();
    const ctl = new HomeController(fakeDoc(), els, store, { openUrl: () => {} }, idGen);
    await ctl.init();
    expect(ctl.canMutate()).toBe(false);
    expect(await ctl.add('X', 'https://x.test')).toBe(false);
    expect(sets).toBe(0);
    expect((error as unknown as El).textContent).toMatch(/unavailable/i);
  });

  test('two windows over one profile do not lose an entry (conflict-aware CAS)', async () => {
    const disk: Record<string, unknown> = {};
    const mk = (): HomeStorageAdapter => ({
      supported: true,
      get: async (k) => disk[k],
      set: async (k, v) => { disk[k] = v; }
    });
    const a = new HomeController(fakeDoc(), makeEls().els, mk(), { openUrl: () => {} }, () => `A${++idn}`);
    const b = new HomeController(fakeDoc(), makeEls().els, mk(), { openUrl: () => {} }, () => `B${++idn}`);
    await a.init();
    await b.init();
    expect(await a.add('A', 'https://a.win/')).toBe(true);
    expect(await b.add('B', 'https://b.win/')).toBe(true);
    const urls = (disk.openbookHomeShortcuts as { shortcuts: Shortcut[] }).shortcuts.map((s) => s.url).sort();
    expect(urls).toEqual(['https://a.win/', 'https://b.win/']);
  });

  test('a write failure returns not-success', async () => {
    let fail = true;
    const store: HomeStorageAdapter = {
      supported: true,
      get: async () => undefined,
      set: async () => { if (fail) { fail = false; throw new Error('write failed'); } }
    };
    const { els } = makeEls();
    const ctl = new HomeController(fakeDoc(), els, store, { openUrl: () => {} }, idGen);
    await ctl.init();
    expect(await ctl.add('Z', 'https://z.test')).toBe(false);
    expect(ctl.getList().length).toBe(0);
  });

  test('loadDoc distinguishes ok / unreadable / unsupported', async () => {
    expect((await loadDoc({ supported: true, get: async () => undefined, set: async () => {} })).status).toBe('ok');
    expect((await loadDoc({ supported: true, get: async () => { throw new Error('x'); }, set: async () => {} })).status).toBe('unreadable');
    expect((await loadDoc({ supported: false, get: async () => undefined, set: async () => {} })).status).toBe('unsupported');
  });

  test('migrateHomeDoc preserves rev and drops non-http(s) tiles', () => {
    const d = migrateHomeDoc({ version: 1, rev: 5, shortcuts: [
      { id: 'a', title: 'Good', url: 'https://good.test/' },
      { id: 'b', title: 'Evil', url: 'javascript:alert(1)' }
    ] });
    expect(d.rev).toBe(5);
    expect(d.shortcuts.map((s) => s.url)).toEqual(['https://good.test/']);
  });
});
