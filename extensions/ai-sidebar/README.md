<!-- SPDX-License-Identifier: MPL-2.0 -->
# OpenBook Assistant (`ai-sidebar`)

Phase 4 opt-in AI assistant. A bundled, first-party WebExtension that is
**off by default** and ships **no provider, no API key, and no remote SDK**.

- Manifest: V2, id `ai-sidebar@openbook.browser`, Firefox 145+.
- Default permissions: **`storage` only.** Host access is `optional_permissions`,
  requested **only** when the user opts in and picks a provider.
- `sidebar_action` with `sidebar.html`; settings via `options_ui`. The panel is
  declared with `open_at_install: false`: Firefox opens a sidebar at install by
  default, so without it the assistant panel would be showing on a user's first
  start even though the assistant is off (`tests/acceptance/ai_provider_gate.py`
  `starts-off` observes this on the installed candidate).

## Off-by-default proof (§7, security invariant 5)

The default settings are the proof, encoded in `src/registry.ts`:

```ts
DEFAULT_SETTINGS = { enabled: false, provider: null, acknowledgedEgress: false, keyStorage: "session" }
```

`getActiveProvider(settings)` returns **`null`** unless `enabled === true` AND a
provider is configured and the acknowledgement is set for the CURRENT destination and
locality (every provider, including Ollama, needs it) and the config is complete. With the defaults there is simply no provider object to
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

- **`LocalOllamaProvider`** (`src/providers/ollama.ts`) — POSTs to an Ollama
  daemon on this computer (default `http://localhost:11434`). The connection is
  to this machine; where the MODEL runs is Ollama's decision and OpenBook does
  not verify it (`/api/show` is not probed; the `-cloud` suffix rule is a name
  heuristic that could not be checked against Ollama's documentation). A model
  with a `cloud` name segment (e.g. `gpt-oss:120b-cloud`) is labelled cloud; any
  other model is labelled unverified, not local. EVERY Ollama model needs the
  egress acknowledgement, bound to the destination and locality. No API key.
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

### How a response can end

A response is called finished only when the provider said so. Each format has
exactly one terminal signal, and the sidebar prints “Done.” only after it:

| | Terminal signal | Not a terminal signal |
|---|---|---|
| Local model (Ollama NDJSON) | the final object's `"done": true` | `"done": false`, or the body simply ending |
| Bring your own key (SSE) | the `data: [DONE]` line | `finish_reason` (why the *model* stopped; more chunks may follow), or the body simply ending |

The terminal signal counts with or without a trailing newline. Every other
ending is reported by the provider as a `StreamError` whose `kind` the sidebar
turns into a status (also exposed as `data-state` on `#status`):

| `kind` | When | Status shown |
|---|---|---|
| — (returns normally) | terminal signal seen | `complete` — “Done.” |
| `interrupted` | the body ended, or the connection failed, before the terminal signal | `interrupted` |
| `cancelled` | the user pressed Stop, or the settings changed mid-request | `cancelled` |
| `timeout` | the wall-clock limit elapsed (BYOK 2 minutes, local 5 minutes) | `timeout` |
| `provider-error` | non-2xx response, a request that could not be sent, or an error frame in the stream | `error` |
| `limit` | a local resource limit below was exceeded | `error` |

Text that arrived before an early ending **stays in the response box** and the
status says it is incomplete; the copy action is offered only for a finished
response.

### Stream limits (and their units)

| | Local model | Bring your own key | Unit |
|---|---|---|---|
| One frame, or the unfinished remainder after the last delimiter | 4,194,304 | 1,048,576 | UTF-16 code units |
| Total text yielded | 16,777,216 | 4,194,304 | UTF-8 bytes |

Parsing is independent of how the transport splits the body into reads:
complete frames are consumed as they are found, so the per-frame limit applies
to a *frame*, never to how many complete frames one read carried, and a
delimiter or a multibyte UTF-8 character split across reads is reassembled. An
endless stream of frames that carry no text is bounded by the wall-clock limit.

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
record (schema v3: `v`, `rev`, `enabled`, `provider`, endpoint settings, `acknowledgedEgress`
with its locality, `credRev`, `identity`; the API key is a separate `assistantCred.<rev>` record,
see "Credential identity" below). That store is
untrusted input — it survives profile copies, downgrades and anything else with
write access to the profile — so `parseSettings` re-validates it from `unknown`
on every read: only a literal `true` enables the assistant or acknowledges
egress, an unknown provider id or a field of the wrong type fails closed to the
off-by-default baseline, and a record from a newer schema version is refused
rather than guessed at.

A BYOK API key is kept where the user chooses (`keyStorage`, a saved *preference*):

- **Session only** (default for new setups): held in `browser.storage.session` —
  in-memory, extension-page-only, **never written to `storage.local`**. This was
  verified on stock Firefox 162 (MV2) by `tests/acceptance/ai-session-key-firefox.py`
  BEFORE the credential-shape change (B2); it has not been re-run since and has never
  been run in an OpenBook build. The intended behaviour: it survives reopening the
  settings page, and does not survive an extension reload, a disable/enable, or a
  browser restart. After any of those the saved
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

### Credential identity, ordering and consent (B2)

- **Credential binding.** A credential is a separate, immutable record
  (`assistantCred.<rev>`: key plus the normalised endpoint identity: provider id,
  scheme, host, effective port, path). The configuration record (schema v3) holds
  no key, only `rev`, `credRev` and `identity`. A key is used only when
  `cred.rev === credRev` and both identities match the configured endpoint; any
  mismatch means "no key", never a guess. Legacy records whose destination is
  ambiguous (a bare session key) require re-entry. A pre-v3 acknowledgement was
  one global checkbox, not consent for a destination and locality, so it is
  NOT carried over: a migrated record keeps its configuration and key but the
  assistant stays off, and the settings page asks the person to review and
  confirm.
- **One writer.** Every mutation (Save, Disable, Forget, permission
  reconciliation) is a message to the owner in the background page, run one at a
  time. A Save carries the revision it was based on and is refused as stale if
  the configuration moved. Forget and Disable act on the CURRENT committed
  record and cancel pending Saves, including ones suspended in a permission
  prompt. Views and the sidebar re-read after every await and never apply an
  older revision than one already shown. A storage read that FAILS is not an
  "older" snapshot to be ignored: the sidebar and the settings page switch to the
  off baseline (and say the settings could not be read) until a read succeeds, and
  Ask sends nothing. A Forget that is in progress is visible to readers as no
  configuration (the counter is ahead of the record) and ends with the counter
  two ahead, so a page that loaded the forgotten settings can never Save them
  back.
- **Failed writes.** A rejected write rolls the staged credential back. If that
  rollback also fails, the provider is blocked (the status says so) until the
  next successful Save or Forget.
- **Locality.** OpenBook cannot verify where a model runs. A local address proves
  only the local transport. Every provider needs the acknowledgement, which is
  bound to destination and locality and does not carry over when either changes.
  Ollama models with a cloud suffix are labelled cloud; all others are labelled
  unverified. Ollama documents a setting to disable cloud models; OpenBook does
  not verify that it is set.
- **Ports.** BYOK accepts the standard HTTPS port only (the CSP and optional
  permissions are fixed per host); other ports are refused before any permission
  prompt. The local provider accepts any loopback HTTP port. Requests use
  `redirect: "error"`.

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

No telemetry. No bundled API key, no bundled provider, no remote SDK. The only
network calls this extension can make are provider calls that happen **after**
explicit opt-in (for an Ollama model, to the Ollama service on this computer, which may
itself forward the request to Ollama's online service; a `cloud`-named model is run
off-device by that hosting service, as described above). This is a
statement about the extension, not about the browser: the browser itself still makes
the approved security-service connections in `release/egress-policy.json`.

**Private windows.** The enterprise policy grants private-window access to
`proxy-manager` only. This extension declares no `incognito` key and is not granted
private-window access by policy, so it is expected to be unavailable there; that is
unverified in an installed browser. This extension makes no routing or privacy gate
claim, so private-window behavior is not part of its safety contract.

## Files

- `src/providers/provider.ts` — `Provider` interface + config types.
- `src/providers/ollama.ts` — local provider (NDJSON stream parse).
- `src/providers/byok.ts` — BYOK OpenAI-compatible provider (SSE parse).
- `src/providers/streaming.ts` — the one streaming path both providers use:
  incremental framing, limits, UTF-8 output accounting, and `StreamError`
  (how a stream is allowed to end).
- `src/registry.ts` — the settings schema (`parseSettings`), the canonical
  endpoint model (`classifyEndpoint` / `originsFor`), and `getActiveProvider` /
  `networkAllowed` / `DEFAULT_SETTINGS`.
- `src/promptguard.ts` — pure untrusted-content wrapping.
- `src/actions.ts` — per-action confirmation gate.
- `src/confirmgate.ts` — the gate's DOM lifecycle (one settle per click,
  symmetric listener cleanup).
- `src/storage.ts` — the coherent reader (`loadSettingsResult`: record, revision,
  credential and quarantine marker, re-validated after every await) and the
  staged-credential primitives the owner uses. Pages never write configuration.
- `src/owner.ts` — the ONE writer: commands (`begin`, `commit`, `disable`,
  `forget`, `reconcile`) executed strictly serially.
- `background.html` / `src/background.ts` — hosts the owner in the extension's background page.
- `src/ownerclient.ts` — how pages call the owner (fails closed if unreachable).
- `src/contract.ts` — `checkEndpointContract`: endpoint, allowlist, manifest
  permission, the appended request URL and the shipped CSP as one contract.
- `src/providers/urls.ts` — the single place the request path is appended.
- `src/grants.ts` — optional host-permission bookkeeping (revoke / keep-set).
- `sidebar.html` / `src/sidebar.ts` — the sidebar UI (disabled-state when off,
  stop control, aborts in flight when the provider changes, request status,
  keyboard handling of the confirmation dialog).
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

## Accessibility

What is implemented and regression-tested against the page controllers
(`nodetests/sidebar-a11y.nodetest.ts`, `nodetests/stream-outcome.nodetest.ts`):

- every request state is written to `#status`, a polite live region;
- the confirmation dialog has an accessible name and description, takes focus
  when it opens (on Cancel), keeps Tab inside it, treats Escape as Cancel, and
  returns focus to the control that opened it;
- hiding the Stop control never drops keyboard focus (it moves to Ask);
- when the assistant is turned on or off while focus is inside the section that
  disappears, focus moves to the first control of the section that replaces it;
- keyboard focus draws a solid ring in the text colour, set off from the
  control (`sidebar.css`, `:focus-visible`);
- streamed text is appended to the response box as new text nodes, so only the
  new piece is new to that live region.

A keyboard-only run against a built candidate (ADR-0072) drove the settings page
and this panel with a local mock provider: opt-in, a completed answer, a stream
that ended early, Stop, a provider error and a retry all worked without a
pointer, with every state change written to a live region. That run opened
`sidebar.html` in a tab; in the docked sidebar only opening it and reaching its
first control were driven. No screen reader was used: how verbosely the response
box is announced while a long answer streams has still not been measured.

## TODO (needs a real Firefox build)

- Capturing live page/selection context currently uses a user-pasted textarea to
  stay within the minimal default permission set (`storage` only). Reading the
  active tab's content would require `activeTab`/`scripting` (or a content
  script) requested at opt-in — a deliberate follow-up so the off-by-default
  permission surface stays empty until the user enables the feature.
- web-ext / Marionette / Playwright-Firefox integration: verify the sidebar
  loads, the opt-in flow requests optional host permissions, and the first-run
  egress test (`tests/privacy-regression/`) sees no connection outside the typed egress
  policy (`release/egress-policy.json`) with the assistant off.
