// SPDX-License-Identifier: MPL-2.0
// Shared helpers for the provider streaming tests. NOT a test file (jest only
// picks up *.test.ts). Everything here is synthetic: a fake fetch whose body
// reader hands out exactly the byte chunks a test chose, so a test controls
// where every read boundary falls. No network, no real provider.

import { LocalOllamaProvider } from '../providers/ollama.js';
import { BringYourOwnKeyProvider } from '../providers/byok.js';
import { type Provider } from '../providers/provider.js';

export type Format = 'byok' | 'ollama';

export interface ReaderRecord {
  cancelled: number;
  released: number;
  reads: number;
}

export interface ByteFetchOptions {
  /** After the chunks: reject the next read with this (a dropped connection). */
  failWith?: unknown;
  /** After the chunks: never resolve; reject only when the signal aborts. */
  hang?: boolean;
  ok?: boolean;
  status?: number;
}

function abortReason(signal: AbortSignal): unknown {
  return (
    signal.reason ??
    Object.assign(new Error('The operation was aborted.'), { name: 'AbortError' })
  );
}

/** A fetch whose body delivers `chunks`, one per read, then ends as configured. */
export function byteFetch(
  chunks: Uint8Array[],
  opts: ByteFetchOptions = {}
): { fetch: typeof fetch; rec: ReaderRecord } {
  const rec: ReaderRecord = { cancelled: 0, released: 0, reads: 0 };
  const f = (async (_url: string, init: RequestInit) => {
    const signal = init.signal as AbortSignal | undefined;
    let i = 0;
    const reader = {
      read(): Promise<{ value?: Uint8Array; done: boolean }> {
        rec.reads++;
        if (signal?.aborted) return Promise.reject(abortReason(signal));
        if (i < chunks.length) return Promise.resolve({ value: chunks[i++], done: false });
        if (opts.failWith !== undefined) return Promise.reject(opts.failWith);
        if (opts.hang) {
          return new Promise((_resolve, reject) => {
            signal?.addEventListener('abort', () => reject(abortReason(signal)));
          });
        }
        return Promise.resolve({ value: undefined, done: true });
      },
      cancel(): Promise<void> {
        rec.cancelled++;
        return Promise.resolve();
      },
      releaseLock(): void {
        rec.released++;
      }
    };
    return {
      ok: opts.ok ?? true,
      status: opts.status ?? 200,
      body: { getReader: () => reader }
    } as unknown as Response;
  }) as unknown as typeof fetch;
  return { fetch: f, rec };
}

export function textChunks(parts: string[]): Uint8Array[] {
  const enc = new TextEncoder();
  return parts.map((p) => enc.encode(p));
}

export function makeProvider(format: Format, f: typeof fetch, timeoutMs?: number): Provider {
  return format === 'ollama'
    ? new LocalOllamaProvider('m', 'http://localhost:11434', f, timeoutMs)
    : new BringYourOwnKeyProvider('https://api.openai.com/v1', 'synthetic-key', 'm', f, timeoutMs);
}

export interface Drained {
  /** Every piece the provider yielded before it finished or failed. */
  pieces: string[];
  text: string;
  /** What the stream ended with: undefined means it returned normally. */
  error: unknown;
  /** `error.kind`, when the failure carries one. */
  kind: string | undefined;
  message: string;
}

/** Consume a provider stream to its end, keeping partial output AND the failure. */
export async function drain(
  provider: Provider,
  signal?: AbortSignal,
  onPiece?: (piece: string, index: number) => void
): Promise<Drained> {
  const pieces: string[] = [];
  let error: unknown;
  try {
    const out = provider.complete({ messages: [{ role: 'user', content: 'hi' }], signal });
    for await (const piece of out as AsyncIterable<string>) {
      pieces.push(piece);
      onPiece?.(piece, pieces.length - 1);
    }
  } catch (e) {
    error = e;
  }
  const kind =
    error !== null && typeof error === 'object'
      ? ((error as { kind?: unknown }).kind as string | undefined)
      : undefined;
  return {
    pieces,
    text: pieces.join(''),
    error,
    kind,
    message: error instanceof Error ? error.message : error === undefined ? '' : String(error)
  };
}

/** One content frame in a provider's wire format, WITHOUT its delimiter. */
export function contentFrame(format: Format, content: string): string {
  return format === 'ollama'
    ? JSON.stringify({ message: { role: 'assistant', content }, done: false })
    : `data: ${JSON.stringify({ choices: [{ index: 0, delta: { content } }] })}`;
}

/** The frame delimiter each format uses on the wire. */
export function delimiter(format: Format): string {
  return format === 'ollama' ? '\n' : '\n\n';
}

/** The terminal marker each format defines, WITHOUT its delimiter. */
export function terminalFrame(format: Format): string {
  return format === 'ollama'
    ? JSON.stringify({ message: { role: 'assistant', content: '' }, done: true, done_reason: 'stop' })
    : 'data: [DONE]';
}
