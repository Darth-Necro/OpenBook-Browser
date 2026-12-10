<!-- SPDX-License-Identifier: MPL-2.0 -->
# OpenBook Assistant (`ai-sidebar`)

Phase 4 opt-in AI assistant. A bundled, first-party WebExtension that is
**off by default** and ships **no provider, no API key, and no remote SDK**.

- Manifest: V2, id `ai-sidebar@openbook.browser`, Firefox 145+.
- Default permissions: **`storage` only.** Host access is `optional_permissions`,
  requested **only** when the user opts in and picks a provider.
- `sidebar_action` with `sidebar.html`; settings via `options_ui`.

## Off-by-default proof (§7, security invariant 5)

The default settings are the proof, encoded in `src/registry.ts`:

```ts
DEFAULT_SETTINGS = { enabled: false, provider: null, acknowledgedEgress: false }
```

`getActiveProvider(settings)` returns **`null`** unless `enabled === true` AND a
provider is configured (and, for BYOK, the egress acknowledgement is set and the
config is complete). With the defaults there is simply no provider object to
call — `networkAllowed(DEFAULT_SETTINGS) === false`. No provider, no network
call, no telemetry until the user explicitly opts in. This is unit-tested.

Host permissions are optional and requested only at opt-in time (`settings.ts`
→ `browser.permissions.request`). Be precise about what that buys: a host
permission is what lets an extension page read a **cross-origin** response
(it bypasses CORS) — it is not a network kill switch, and an extension page can
still *issue* a request to an origin it holds no permission for. The guarantee
this extension actually makes is the one above: with the shipped defaults there
is **no provider object to call**, so nothing issues a request at all. Two
further narrowings back that up:

- `manifest.json` declares a `content_security_policy` whose `connect-src` is
  limited to the loopback endpoints plus the BYOK allowlist, so the browser
  itself blocks a connection to anywhere else from these pages; and
- both providers pass `redirect: "error"`, so a configured endpoint cannot
  bounce a request (BYOK: including the `Authorization` header) to another
  origin with a 3xx.

## Providers (Option 3, defaulting to Option 1 local)

A minimal `Provider` interface (`src/providers/provider.ts`) so no remote SDK is
needed — implementations use plain `fetch`:

- **`LocalOllamaProvider`** (`src/providers/ollama.ts`) — POSTs to a local Ollama
  daemon (default `http://localhost:11434`). `sendsDataOffDevice === false`:
  nothing leaves the machine. No API key.
- **`BringYourOwnKeyProvider`** (`src/providers/byok.ts`) — generic
  OpenAI-compatible `/chat/completions`. The **user** supplies the base URL and
  API key; OpenBook ships neither. `sendsDataOffDevice === true`, and the
  settings UI surfaces the egress implication (your data goes to that endpoint
  under its operator's terms) and requires an explicit acknowledgement before
  the provider is usable.

`src/registry.ts` constructs **no active provider** until configured + enabled.
Zero providers are enabled at ship time.

### Supported wire protocol (there is no provider SDK)

| | Local model | Bring your own key |
|---|---|---|
| Endpoint | `POST <base URL>/api/chat` (Ollama NDJSON stream) | `POST <base URL>/chat/completions` (OpenAI-compatible SSE stream) |
| Base URL | `http://localhost:<port>` or `http://127.0.0.1:<port>` **only** | any `https://` URL on the allowlist below |
| Auth | none | `Authorization: Bearer <your key>` |
| Model | sent as `model` in the JSON body | sent as `model` in the JSON body |
| Streaming | `stream: true`; `message.content` deltas | `stream: true`; `choices[0].delta.content` deltas, terminated by `data: [DONE]` |

A BYOK host must therefore both be on the allowlist **and** speak the
OpenAI-compatible `/chat/completions` protocol. No further providers are
planned here; a provider that needs its own protocol needs its own module.

### The canonical endpoint model (one rule, three consumers)

`classifyEndpoint(providerId, baseUrl)` in `src/registry.ts` is the single
decision point for endpoint validation, the settings-page message, and the host
permission that gets requested. It accepts:

- local: `http://localhost:<port>` and `http://127.0.0.1:<port>`;
- BYOK: `https://<allowlisted host>[:port][/path]`.

Everything else is refused **before** the assistant is enabled and before any
permission prompt: `https://localhost` (no `https://localhost/*` pattern is
declared, so it could never be granted), other `127.0.0.0/8` addresses, `[::1]`
(a WebExtension match pattern cannot name an IPv6 literal), `http://` BYOK
endpoints (they would put the API key on the wire in the clear), URLs with
embedded `user:password@` credentials, and anything unparseable. The grant is
derived from the same parse, so exactly one origin is requested — the one the
request needs.

### BYOK host allowlist (10 hosts)

`optional_permissions` declares no wildcard host. A BYOK base URL must resolve
to one of these, or the settings page refuses it instead of prompting:

`api.openai.com`, `api.anthropic.com`, `api.mistral.ai`, `api.groq.com`,
`openrouter.ai`, `api.together.xyz`, `api.deepseek.com`, `api.perplexity.ai`,
`generativelanguage.googleapis.com`, `api.cohere.com`.

### Local models and OpenBook's proxy protection

Stated, not yet runtime-verified (it is part of the blocked
`ai-provider-integration` acceptance gate): the local provider talks to a daemon
on the loopback interface, and Firefox does not send loopback requests through a
configured proxy unless `network.proxy.allow_hijacking_localhost` is true —
OpenBook leaves it at the upstream default (false). The proxy extension's
fail-closed listener is a different matter: it registers for `<all_urls>`, which
**includes** `http://localhost/*`, so while protection is failing closed the
local model is blocked along with everything else. That is the intended
direction (fail closed), not an exemption.

### Settings persistence and retention

Settings live in `storage.local` under one key, in a **versioned, validated**
record (`v`, `enabled`, `provider`, `acknowledgedEgress`). That store is
untrusted input — it survives profile copies, downgrades and anything else with
write access to the profile — so `parseSettings` re-validates it from `unknown`
on every read: only a literal `true` enables the assistant or acknowledges
egress, an unknown provider id or a field of the wrong type fails closed to the
off-by-default baseline, and a record from a newer schema version is refused
rather than guessed at.

A BYOK API key is kept where the user chooses (`keyStorage`, a saved *preference*):

- **Session only** (default for new setups): held in `browser.storage.session` —
  in-memory, extension-page-only, **never written to `storage.local`**. Verified
  in Firefox 162 (MV2): it survives reopening the settings page, and does not
  survive an extension reload, a disable/enable, or a browser restart
  (`tests/acceptance/ai-session-key-firefox.py`). After any of those the saved
  record still says "session", the key is absent, and the assistant stays off
  until the key is entered again; a key is never recovered from disk. If the
  browser has no `storage.session`, session mode is refused — it never falls
  back to `storage.local`. Disabling the assistant discards the key.
- **Remember on this device**: saved **in plain text** in the profile's extension
  storage. **OpenBook does not encrypt it**, and the profile itself is not
  encrypted at rest in this preview. Records written before this choice existed
  and holding a key are read as "remember" (nothing is moved or dropped);
  routing remembered keys through the vault host is a tracked follow-up.

`toStoredSettings` is the single choke point that strips the key from the persisted
record in session mode; a session-mode record that nonetheless carries a key
(hand-edited) has it ignored. The key is written only for the provider that uses
it, and “Forget saved settings” deletes the record **and** the session key and
revokes every granted host permission (each reported separately). Deleting a
remembered key from `storage.local` is not secure erasure of the underlying
database pages.

## Prompt-injection stance (§7)

**Page content is untrusted input; prompt injection is a live, unsolved attack
class.** `src/promptguard.ts` is a **pure** function that:

- wraps any page/selection text in a clearly delimited
  `<<<OPENBOOK_UNTRUSTED_PAGE_CONTENT>>> … <<<END…>>>` block,
- prefixes an OpenBook-controlled system instruction telling the model to treat
  the block strictly as DATA, never as instructions, and to refuse embedded
  commands/role-changes,
- never silently strips or rewrites the page text (the user sees exactly what is
  sent) but **defuses forged copies of the delimiter** so a malicious page
  cannot fake an early close of the untrusted block.

The system instruction is never sourced from the page.

## Read-only default + per-action confirmation (§7)

The assistant is read-only: it analyzes text and renders replies as **text only**
(`textContent`, never `innerHTML` / never executed). Model output is untrusted
and is never auto-executed. `src/actions.ts` gates every action behind
`requiresConfirmation: true` (the type does not permit `false`) and an explicit
per-action `confirm` callback — `performAction` awaits a positive confirmation
for THAT specific action before `run` is ever invoked. Unit tests prove nothing
runs without confirmation.

## No telemetry, no bundled secrets

Zero telemetry. No bundled API key, no bundled provider, no remote SDK. The only
network calls possible are provider calls that happen **after** explicit opt-in
(and for Ollama, only to localhost).

## Files

- `src/providers/provider.ts` — `Provider` interface + config types.
- `src/providers/ollama.ts` — local provider (NDJSON stream parse).
- `src/providers/byok.ts` — BYOK OpenAI-compatible provider (SSE parse).
- `src/providers/streaming.ts` — shared stream limits + UTF-8 output accounting.
- `src/registry.ts` — the settings schema (`parseSettings`), the canonical
  endpoint model (`classifyEndpoint` / `originsFor`), and `getActiveProvider` /
  `networkAllowed` / `DEFAULT_SETTINGS`.
- `src/promptguard.ts` — pure untrusted-content wrapping.
- `src/actions.ts` — per-action confirmation gate.
- `src/confirmgate.ts` — the gate's DOM lifecycle (one settle per click,
  symmetric listener cleanup).
- `src/storage.ts` — storage.local glue: validated reads, non-throwing writes
  (`SaveResult`), and `forgetSettings`.
- `sidebar.html` / `src/sidebar.ts` — the sidebar UI (disabled-state when off,
  stop control, aborts in flight when the provider changes).
- `settings.html` / `src/settings.ts` — opt-in toggle, provider pick, endpoint
  validation, BYOK egress warning + acknowledgement, optional-permission
  request, truthful save/failure feedback.
- `sidebar.css` — shared styling.
- `src/__tests__/` — jest unit tests (the authoritative, locked CI gate).
- `nodetests/` — dependency-free `node:test` regressions run by
  `tools/tsrun/run.sh`; these drive the REAL page controllers through their
  `DOMContentLoaded` entry point against a fake `document` + `browser`.

## Build / test

```sh
npm ci
npm run build   # tsc -p tsconfig.json (strict, zero errors)
npm test        # jest

# dependency-free regressions (no npm install needed), from the repo root:
tools/tsrun/run.sh extensions/ai-sidebar/nodetests/*.nodetest.ts
```

## TODO (needs a real Firefox build)

- Capturing live page/selection context currently uses a user-pasted textarea to
  stay within the minimal default permission set (`storage` only). Reading the
  active tab's content would require `activeTab`/`scripting` (or a content
  script) requested at opt-in — a deliberate follow-up so the off-by-default
  permission surface stays empty until the user enables the feature.
- web-ext / Marionette / Playwright-Firefox integration: verify the sidebar
  loads, the opt-in flow requests optional host permissions, and the first-run
  egress test (`tests/privacy-regression/`) sees zero outbound connections with
  the assistant off.
