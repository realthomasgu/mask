# Mask: build plan

Mask is a proxy on your machine that sits between your AI tools and cloud models. It swaps private values for realistic fakes before a prompt leaves, then puts the real values back in the reply. The model does the work. It learns nothing about you.

Target: public repo, tagged `v0.1.0`, working installers, by end of day 2026-12-22.

---

## 0. Session protocol for future chats

1. Read this file top to bottom. Sections 1 to 8 are settled decisions. Do not reopen them unless a gate fails and section 12 names a fallback.
2. Find the first phase in section 9 with unchecked boxes. Do that phase and nothing past its gate.
3. Run the gate commands. A phase is done once its gate passes. Paste real output into your report.
4. Tick the boxes, add one entry to the progress log in section 13, and commit with the message `phase N: <summary>`.
5. If a fact in section 3 looks stale, check the linked source before building on it.
6. Ask Thomas before two actions: making the repo public, and publishing a release. Both sit in Phase 8.

Prose in the README and docs follows the Stop Slop rules in `/Users/thomas/CLAUDE.md`.

---

## 1. Product

**User.** A developer or knowledge worker who pastes customer emails, credentials, medical notes, and contracts into cloud AI tools.

**Promise.** Run your usual tool through Mask. The provider receives fakes. You see real values in the answer, in files the agent writes, and in commands it runs.

**Hero command.**

```
mask run claude
```

**Five things that set Mask apart.** Competitors (PasteGuard, deeCtx, PrivAiTe, VeilLLM) ship placeholder tokens like `[EMAIL_1]`, Docker images, and vault databases. Mask ships:

1. **Realistic surrogates.** `sarah.chen@acme-corp.com` goes out as `nora.whitfield@bluefin-labs.com`. A fake AWS key keeps its `AKIA` prefix and length. Code still parses, schemas still validate, and the model reasons about a believable world.
2. **Agent-grade rehydration.** Mask restores real values inside streamed text and inside tool-call arguments, so Claude Code edits the real file and runs the real command.
3. **No vault.** A 32-byte key derives each fake from its real value with HMAC. Mask stores no real value on disk. Each request carries its own map in memory and drops it at the end of the response.
4. **Fail closed.** A verifier scans each outbound body for the real values Mask found. A hit blocks the request. A detector crash blocks the request.
5. **One static binary.** No Docker, no Python, no account, no telemetry.

**Out of scope for v0.1.** Browser extension for claude.ai and chatgpt.com. Image and PDF content. TLS interception for desktop apps. Windows builds. Section 9, Phase 9 lists these as roadmap.

---

## 2. Decisions

| Area | Decision | Reason |
|---|---|---|
| Brand | **Mask** | Thomas's working title. Self-explanatory. |
| Binary | `mask` | `mask run claude` reads well. |
| Package id | `maskd` on crates.io and the Homebrew tap | `mask` belongs to jacobdeichert's task runner on both registries. `maskd` is free on crates.io, Homebrew, and npm as of 2026-12-21. The installer warns if another `mask` sits on PATH. Clean-namespace alternates, free on crates.io and Homebrew on the same date: `cutout`, `masq`. A rename costs one line in `Cargo.toml` until Phase 8. |
| Repo | `github.com/realthomasgu/mask`, private until the Phase 8 gate | The `gh` token belongs to `realthomasgu`. `gh auth status` still prints the old handle `officialthomasguthrie`, which returns 404 on GitHub (checked 2026-12-21). |
| License | Apache-2.0 | Patent grant. Matches the model licenses. |
| Language | Rust, stable toolchain (1.98 on this machine) | Static binary, memory safety, fast streaming, ONNX inference in-process. |
| Async and HTTP | `tokio`, `axum` for the listener, `reqwest` with `rustls` for upstream | Mature, HTTP/2, streaming bodies. |
| JSON | `serde_json` with `preserve_order` | Key order must survive the round trip. |
| SSE | Hand-written parser, about 100 lines, with property tests | Full control over buffering and pings. |
| Matching | `aho-corasick` for dictionaries and rehydration, `regex` for patterns | Linear time. No backtracking. |
| Local model | GLiNER PII via `gline-rs` and `ort`. Default `knowledgator/gliner-pii-small-v1.0`, quint8 ONNX, 83 MB, Apache-2.0 | Zero-shot labels, CPU speed, small download. |
| Model fallback | `onnx-community/gliner_small-v2.1`, int8, 183 MB | The reference model in the `gline-rs` docs. |
| Heavy tier (roadmap) | `openai/privacy-filter`, q4f16 ONNX, 809 MB, Apache-2.0 | Separates private persons from public ones. Too large for the default. |
| Pin cache | `redb` file at `~/.cache/mask/pins.redb` | Embedded, pure Rust. Holds keyed hashes and masked text, no real values. |
| Config | `~/.config/mask/config.toml`, plus `.mask.toml` found by walking up from the working directory | XDG paths on macOS and Linux. |
| Key | 32 random bytes at `~/.config/mask/key`, mode 0600 | Drives surrogate derivation and cache keys. `mask rotate` replaces it. |
| Default port | 6275 for `mask serve` (M-A-S-K on a phone keypad). `mask run` picks a free port. | No clashes between sessions. |
| CLI | `clap` derive | Standard. |
| TUI | `ratatui` and `crossterm` | `mask watch` live view. |
| Tests | `proptest`, `insta`, an in-repo spy upstream built on `axum` | Round-trip properties and leak assertions. |
| Release | `dist` (cargo-dist) for macOS arm64, macOS x64, Linux x64, Linux arm64. Check which fork is maintained before use. Fallback: a hand-written GitHub Actions matrix with `gh release upload`. | Installers and a Homebrew tap from one config. |
| Platforms | macOS and Linux | Windows waits for v0.2. |

---

## 3. Verified facts (checked 2026-12-21)

**Claude Code.** Source: <https://code.claude.com/docs/en/llm-gateway-protocol>, <https://code.claude.com/docs/en/llm-gateway>

- `ANTHROPIC_BASE_URL` alone routes requests through a proxy while the claude.ai subscription login stays active. The proxy must forward `Authorization` and `anthropic-beta` untouched, or requests fail with 401.
- Inference posts to `/v1/messages?beta=true`. Match on path. Optional: `/v1/messages/count_tokens`, `GET /v1/models`. Startup sends `HEAD /api/hello`, safe to forward or reject.
- Forward all `anthropic-*` and `x-claude-code-*` headers and all body fields as open lists. Stripping a field breaks its paired beta header and returns 400.
- Forward response headers `retry-after`, `x-should-retry`, `anthropic-ratelimit-unified-*`, and error bodies unmodified. Claude Code matches on upstream error wording to recover.
- Claude Code stalls if the proxy buffers a stream. It aborts on an idle stream, so pass upstream `ping` events through and emit pings during any proxy-side buffering.
- The first `system` block is an attribution block. Forward the `system` array as blocks with that block first and unchanged.
- Fine-grained tool streaming is off by default behind a custom base URL.
- The fast-mode check and the WebFetch domain safety check call `api.anthropic.com` direct and bypass the base URL.

**Claude Code capture.** Source: `mask run --tap` on Claude Code 2.1.353 with an OAuth login, 2026-12-21. Scrubbed copies sit in `fixtures/claude-code/`.

- Paths seen in print mode and in an interactive session: `HEAD /api/hello`, `GET /api/claude_cli/bootstrap?entrypoint=<e>&model=<m>`, `POST /v1/messages?beta=true`. No session called `count_tokens` or `/v1/models`. `mask run` sets the base URL to `/anthropic`, so each of those paths forwards.
- Each Messages request sets `stream: true`. The captures hold no non-streamed Messages reply.
- Attribution block: `system[0]` is a text block with no `cache_control`. Its text matches `^x-anthropic-billing-header: cc_version=\d+\.\d+\.\d+\.[0-9a-f]{3}; cc_entrypoint=[a-z-]+;$`. The entrypoint is `sdk-cli` in print mode and `cli` in an interactive session. The three hex digits differ between requests.
- `system[1]` is one sentence and `system[2]` is the prompt (about 12 KB). Both carry `cache_control`.
- SSE event types: `message_start`, `content_block_start`, `ping`, `content_block_delta`, `content_block_stop`, `message_delta`, `message_stop`. Delta types: `text_delta`, `input_json_delta`, `thinking_delta`, `signature_delta`. Block types: `text`, `tool_use`, `thinking`.
- The upstream pads `data:` lines with spaces before the closing brace, and writes ping as `{"type": "ping"}` with a space. A pass-through event must keep those bytes.
- Top-level request keys: `model`, `messages`, `system`, `tools`, `metadata`, `max_tokens`, `thinking`, `context_management`, `safeguards`, `output_config`, `stream`.
- `thinking` is `{"type":"adaptive","display":"omitted"}`. The thinking block streams an empty `thinking_delta` and one `signature_delta`.
- Section 7 has no rule yet for four shapes. Phase 3 picks one for each before it walks them:
  - `messages[]` holds entries with `role: "system"`. Content is a string in one request and a text-block array in another. One entry runs to 50 KB and lists the working directory, tools, and skills.
  - `safeguards[].classifier_context` holds `home_dir`, `user_identity` (the OS username), `live_cwd`, settings paths, and the user's auto mode rules.
  - A message can carry its own `output_config`.
  - A `tool_use` block carries `caller` and can carry `cache_control`. A `tool_result` can carry `content` as a string.
- `metadata.user_id` is a JSON string with `device_id`, `account_uuid`, `session_id`, and `cc_entrypoint`.
- Request headers: `authorization`, `anthropic-beta`, `anthropic-version`, `anthropic-workspace-id`, `anthropic-dangerous-direct-browser-access`, `x-app`, `x-claude-code-session-id`, eight `x-stainless-*`, `user-agent`, `accept`, `content-type`.
- Rate-limit headers on this login: `anthropic-ratelimit-{requests,tokens,input-tokens,output-tokens}-{limit,remaining,reset}`. No `unified` header came back.

**Preserved thinking.** Source: <https://platform.claude.com/docs/en/build-with-claude/preserved-thinking>

- On Fable 5.x, Mythos 5.x, Opus 5.5, Sonnet 5.5, and Haiku 5.5, a thinking block is tied to `system`, `tools`, and each earlier message. A change to any of them fails the prefix check and can return 400 `bound to a different conversation`.
- Claude Code recovers from that 400 by dropping earlier thinking and retrying. Recovery works but costs the model its earlier reasoning.
- Consequence for Mask: the upstream must see a stable conversation. Masking must be a pure function of content, and each assistant turn must go back upstream byte for byte as the model emitted it. Section 4.3 covers the pin cache that guarantees this.

**Codex CLI.** Source: <https://learn.chatgpt.com/docs/config-file/config-advanced.md>, <https://pasteguard.com/docs/use-cases/coding-tools>

- API-key mode: top-level `openai_base_url` in `~/.codex/config.toml`, or `-c openai_base_url="..."` on the command line.
- ChatGPT-login mode: a custom provider with `base_url`, `wire_api = "responses"`, `requires_openai_auth = true`, `supports_websockets = false`. Pass each key with `-c model_providers.mask.<key>=...` and `-c model_provider="mask"`.
- Project-level `.codex/config.toml` cannot set provider keys. Use `-c` flags from `mask run`.
- The upstream for ChatGPT login is unconfirmed (expected `https://chatgpt.com/backend-api/codex`). Phase 4 confirms it from a capture.

**Models.** Source: Hugging Face API.

- `knowledgator/gliner-pii-small-v1.0`: Apache-2.0, `onnx/model_quint8.onnx` 82.7 MB, `onnx/model_fp16.onnx` 163.9 MB.
- `knowledgator/gliner-pii-base-v1.0`: Apache-2.0, quint8 196.8 MB.
- `openai/privacy-filter`: Apache-2.0, 1.5B parameters, 8 labels (person, address, email, phone, URL, date, account number, secret), 128k context, BIOES with Viterbi decoding, q4f16 ONNX 809 MB.
- `gline-rs` 1.0.1 pins `ort`. Use 1.0.x. Whether it loads the knowledgator export is unconfirmed. Phase 5 opens with a spike.

**This machine.** Apple Silicon, 10 cores, 16 GB. Installed: rustc 1.98.1, cargo, node 26, python 3.12, gh, git, brew, docker. Missing: go, bun.

---

## 4. Architecture

```
  your tool (Claude Code, Codex, SDK, curl)
        |  real data, plain HTTP on 127.0.0.1
        v
  +-------------------- mask ---------------------+
  |  listener -> dialect adapter -> request walker |
  |      detectors -> resolver -> surrogates       |
  |      pin cache (keyed hash -> masked text)     |
  |      egress verifier (blocks on any leak)      |
  +------------------------------------------------+
        |  fakes, HTTPS                 ^  fakes
        v                               |
  cloud model API  ---------------------+
        
  response path: SSE parser -> rehydrator -> your tool sees real values
```

### 4.1 Workspace

```
Cargo.toml                 workspace
crates/mask-core/          detection, surrogates, mapping, rehydration. No I/O.
crates/mask-ner/           GLiNER engine, model download, chunking.
crates/mask-proxy/         listener, routing, dialect adapters, SSE, pin cache, verifier.
crates/maskd/              the `mask` binary: CLI, launcher, TUI.
fixtures/                  captured and synthetic API traffic, scrubbed.
bench/                     leak corpus, harness, latency benchmarks.
tests/e2e/                 spy upstream and canary tests.
docs/                      THREAT_MODEL.md, ARCHITECTURE.md, INTEGRATIONS.md
```

`mask-core` compiles without `ort`, so its tests run in seconds.

### 4.2 Request path

1. The listener accepts a request on 127.0.0.1 and checks the `Host` header.
2. The router picks an upstream and a dialect from the path prefix.
3. The walker visits string values according to the dialect rules in section 7. It splits content into blocks.
4. For each block, the walker computes `HMAC(key, policy_version || role || text)` and looks it up in the pin cache. A hit returns the masked text. A miss runs the detectors.
5. Detectors emit spans. The resolver settles overlaps: secrets beat dictionary terms, dictionary beats structured PII, structured PII beats the model, and the longer span wins a tie.
6. The surrogate generator derives a fake for each span and records `fake -> real` in the request map, with variants.
7. The verifier scans the serialized outbound body for each real value in the request map and each dictionary term. One hit blocks the request with HTTP 400 and a JSON error of type `mask_blocked`.
8. Mask forwards the body. If no span fired anywhere, Mask forwards the original bytes untouched.

### 4.3 The pin cache

The upstream must see the same bytes for old content on each turn. Two mechanisms give that guarantee.

- **Request blocks.** Mask caches `keyed hash of real block -> masked block`. Later turns reuse the cached result, so a config change or a model quirk cannot alter history that the provider has already seen. Cost per turn drops to the new content.
- **Assistant turns.** At the end of a response, Mask stores `keyed hash of rehydrated block -> the block as the model emitted it`. For tool calls it stores the same pair keyed by tool-use id. On the next request the walker restores the model's own bytes. Model-invented text that looks like PII comes back unchanged, and the prefix check passes.

The cache holds keyed hashes and masked text. Both are safe on disk: the provider already holds the masked text, and the hash needs the key to test a guess. The cache persists across restarts and evicts by age (30 days) and size (256 MB).

Thinking blocks pass through untouched in both directions. Users see fakes inside thinking summaries in v0.1.

### 4.4 Response path

1. Non-streamed JSON: the dialect adapter rehydrates text blocks and each string leaf of tool-call arguments.
2. Streamed text: a per-block rehydrator appends each delta to a buffer, replaces complete fakes, and holds back the longest suffix that could begin a fake. It flushes the remainder as one extra delta before the block's stop event.
3. Streamed tool-call arguments: Mask buffers the argument JSON for the block, emits a `ping` every 5 seconds while it waits, then parses, rehydrates each string leaf, and emits one delta. Parsing gives correct JSON escaping for free.
4. Unknown events, pings, usage, ids, signatures, and error bodies pass through byte for byte.

### 4.5 Invariants (each one has a test)

- **I1 Round trip.** `rehydrate(mask(x)) == x` for any text and any detector output.
- **I2 Chunk independence.** Streaming rehydration gives the same bytes as whole-text rehydration for any split of the stream, including splits inside a multi-byte character.
- **I3 Determinism.** The same key, config, and block give the same masked block across processes.
- **I4 No egress.** No real value from the request map appears in the outbound body.
- **I5 Assistant fidelity.** `mask(rehydrate(a)) == a` for any assistant block the proxy has seen.
- **I6 Structure.** Mask changes string values and nothing else: no key added, removed, or reordered.
- **I7 No real value on disk.** A test greps the cache, logs, and config directory for canaries after a full run.

---

## 5. Detection

Four tiers. Tier 1 to 3 run on all text. Tier 4 runs on user text and tool results.

**Tier 1: secrets.** Pattern rules with validation.

- Provider keys by prefix: Anthropic `sk-ant-`, OpenAI `sk-` and `sk-proj-`, AWS `AKIA`/`ASIA` plus the 40-char secret near it, GitHub `ghp_ gho_ ghs_ ghu_ github_pat_`, GitLab `glpat-`, Slack `xox[abprs]-`, Stripe `sk_live_ rk_live_ whsec_`, Google `AIza`, Hugging Face `hf_`, npm `npm_`, SendGrid `SG.`, Twilio `SK`/`AC` + 32 hex, Vercel, Supabase, Linear, Notion, OpenRouter `sk-or-`, Groq `gsk_`, xAI `xai-`. Port the rule ids from the gitleaks default config and cover each with a test.
- PEM private key blocks. JWTs. `Authorization: Bearer` values. Basic-auth and connection-string credentials in URLs (`scheme://user:pass@host`).
- Assignments with secret-looking keys (`password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `private_key`, `client_secret`, `auth`) in env, YAML, JSON, TOML, and shell syntax. Require length 8 or more and reject obvious placeholders (`changeme`, `xxx`, `<your-key>`, `${VAR}`).
- High-entropy strings (Shannon entropy above 4.0, length 24 or more) inside an assignment or quoted value. Skip git SHAs, UUIDs, and hashes preceded by `sha256:` or `integrity`.

**Tier 2: structured PII.** Email. Phone (international and national formats, validated by digit count and context). Payment card with Luhn. US SSN. IBAN with mod-97. Public IPv4 and IPv6 (private, loopback, and link-local ranges stay). Home-directory usernames in `/Users/<name>/`, `/home/<name>/`, and `C:\Users\<name>\`.

**Tier 3: dictionary.** Case-insensitive whole-word matching over three sources:

- User terms from `mask add "Project Falcon"`, with an optional chosen replacement.
- Environment terms gathered at startup: OS username, full name, hostname, `git config user.name`, `git config user.email`. Terms shorter than 4 characters match inside paths and emails, not in free text.
- Learned terms: each name token, email domain, and custom term that any detector finds joins an in-memory set and applies to later blocks. A bundled list of 10,000 common English words keeps tokens like "Will" and "Mark" out of the set.

**Tier 4: model.** GLiNER with labels `person`, `street address`, `username`, `password`, `date of birth`, `medical record number`, `passport number`, `driver license number`, `bank account number`. Threshold 0.5, tunable. Text splits into windows of about 300 words with 50 words of overlap. A prefilter skips windows with no capitalized word and no digit run.

**Off by default.** Organizations, cities, countries, dates, public URLs. Masking them costs the model too much context. Users add their own company and client names with `mask add`.

**Allowlist.** `mask allow "Linus Torvalds"` exempts a value. Mask ships a short list of placeholders that never count as PII: `example.com`, `user@example.com`, `John Doe`, `Jane Doe`, `localhost`, `0.0.0.0`.

**Profiles.** `secrets` (tier 1 and dictionary), `standard` (all tiers, the default), `strict` (adds organizations and locations, blocks images and documents).

---

## 6. Surrogates

Each fake comes from `HMAC-SHA256(key, kind || normalized_real)`. The bytes of the digest drive each choice below. If two real values in one process land on the same fake, the later one re-derives with a counter.

| Kind | Rule |
|---|---|
| Person | Map each name token on its own: `John -> Marcus`, `Smith -> Okafor`. Then `John Smith`, `Smith`, and `Mr. Smith` stay consistent with no context. Keep the case style. Draw from curated lists (about 2,000 given names, 5,000 surnames) with common English words removed. |
| Email | Map the local part token by token with the person rule, keeping separators and digits in place. Map the domain per real domain to a two-word fake with the original TLD. Keep freemail domains (`gmail.com`, `outlook.com`, `icloud.com`, `yahoo.com`, `proton.me`). |
| Phone | Keep the country code, grouping, and separators. Replace national digits. |
| Card | Keep the first digit and length. Replace the rest. Recompute the Luhn digit. |
| SSN | Keep the format. Area number from 900 to 999, which the SSA does not issue. |
| IBAN | Keep the country. Replace the account digits. Recompute the check digits. |
| IP | IPv4 into `198.18.0.0/15`. IPv6 into `2001:db8::/32`. |
| Secret with a known prefix | Keep the prefix and length. Replace each remaining character with one of the same class (upper, lower, digit, symbol). |
| JWT | Keep the header segment. Replace payload and signature with base64url of the same length. |
| PEM key | Keep the `BEGIN` and `END` lines and line lengths. Replace the body. |
| Password, generic secret | Same length, same character classes. |
| Street address | Replace the house number and street name from a list. Keep the suffix. Replace postal-code digits. |
| Username in a path | Lowercase fake given name. |
| Custom term | The user's chosen replacement, or a generated two-word codename with the same case style. |

**Variants.** For rehydration, the request map also holds: lowercase, uppercase, and title case of each fake; digits-only and E.164 forms of phones; the bare fake domain of each email; the URL-encoded form of emails.

**Reverse matching.** Leftmost-longest over all fakes. Name tokens need word boundaries. Other kinds match as raw substrings.

---

## 7. Protocol handling

**Routing.** The path prefix picks the upstream.

| Prefix | Upstream | Dialect |
|---|---|---|
| `/anthropic` and bare `/v1/messages` | `https://api.anthropic.com`, or the user's existing `ANTHROPIC_BASE_URL` | anthropic |
| `/openai` and bare `/v1/chat/completions`, `/v1/responses` | `https://api.openai.com` | openai |
| `/codex` | ChatGPT backend, confirmed in Phase 4 | openai responses |
| `/openrouter` | `https://openrouter.ai/api` | openai |
| `/gemini` | `https://generativelanguage.googleapis.com` (OpenAI-compatible path) | openai |
| `/u/<name>` | `[upstream.<name>]` in config | set in config |

Mask talks to configured upstream hosts and no others.

**Headers.** Forward each request header except `host`, `content-length`, `accept-encoding`, and hop-by-hop headers. Ask the upstream for an identity or gzip encoding and decode it before rewriting. Forward each response header except `content-length` and `content-encoding`.

**Anthropic request rules.**

| Field | Treatment |
|---|---|
| `system` blocks | Tier 1 to 3. First block passes untouched if it matches the attribution pattern recorded in Phase 1. Keep the block array shape. |
| `messages[].content` text, role user | All tiers. |
| `messages[].content` text, role assistant | Pin lookup, then all tiers on a miss. |
| `tool_use.input` | Pin lookup by id, then all tiers on each string leaf. |
| `tool_result.content` | All tiers on text. |
| `thinking`, `redacted_thinking` | Untouched. The verifier still scans the text. |
| `image`, `document` with base64 | Policy `attachments`: `allow` (default, counted and warned once), or `block`. Text-source documents get all tiers. |
| `tools[].description`, schema descriptions, enums, defaults | Tier 1 to 3. |
| `model`, `metadata`, ids, `type`, `role`, tool `name`, `cache_control`, `signature`, `encrypted_*`, `thinking` config, `output_config` | Untouched. |
| Unknown fields | Walk string leaves with tier 1 to 3, minus the entropy rule. Skip keys named `id`, `*_id`, `type`, `signature`, `data`, `encrypted_*`. |

`/v1/messages/count_tokens` gets the same treatment, so counts match what the model sees.

**Anthropic response rules.** `text_delta` goes through the streaming rehydrator. `input_json_delta` goes through the tool-argument buffer. `thinking_delta`, `signature_delta`, `ping`, `message_start`, `message_delta`, `message_stop`, and `error` pass through. Non-streamed bodies get the same per-block treatment.

**OpenAI Chat Completions.** Request: `messages[].content` (string or parts), `tool_calls[].function.arguments` (a JSON string: parse, walk, re-serialize), `tools[].function.description`. Response: `choices[].delta.content` through the streaming rehydrator, `delta.tool_calls[].function.arguments` buffered per index and flushed at the finish chunk.

**OpenAI Responses.** Request: `instructions`, each `input[]` item (`message` content parts, `function_call.arguments`, `function_call_output.output`), `tools[].description`. `reasoning` items and `encrypted_content` pass untouched. Response events: `response.output_text.delta` through the streaming rehydrator, `response.function_call_arguments.delta` buffered, and each `.done`, `response.output_item.done`, and `response.completed` payload rehydrated as whole JSON. A process-wide fallback map covers `previous_response_id` chains, where a reply may cite fakes from an earlier request.

**Any other JSON endpoint.** Request: walk string leaves with tier 1 to 3. Response: rehydrate string leaves. Non-JSON bodies on a model route follow the `attachments` policy.

---

## 8. Security rules

- Bind 127.0.0.1. Reject a `Host` header that names anything but `127.0.0.1` or `localhost`. Reject requests that carry an `Origin` header. These two checks stop DNS rebinding and drive-by web pages.
- Hold no credentials. API keys and OAuth tokens pass through in the client's headers.
- Expose no mask or unmask endpoint over HTTP. The control channel for `mask watch` is a Unix socket with mode 0600.
- Log counts and kinds. Log no values. `--tap <file>` records outbound bodies, which hold fakes, for tests and audits.
- Fail closed on: unparsable JSON on a model route, a detector error, a model timeout, a verifier hit. `fail = "open"` exists in config and prints a warning at startup.
- Verify the model file against a pinned SHA-256 before loading. Download over HTTPS from Hugging Face. Support `mask setup --model-dir <path>` for air-gapped installs.
- Wipe request maps on drop with `zeroize`.
- No telemetry, no update check, no network call except the configured upstreams and the one-time model download.
- CI runs `cargo deny`, `cargo audit`, and `clippy -D warnings`. Releases carry GitHub artifact attestations.

`docs/THREAT_MODEL.md` states the limits in plain words: Mask does not protect against malware on your machine, context that identifies a person without naming them, values no detector catches, pixels in images, text inside PDFs, or provider-side tools that act on fakes. Rehydrated tool calls hand real values to your own tools by design, so a prompt-injected agent can still misuse them, the same as without Mask.

---

## 9. Phases

Time budgets assume one focused chat per phase.

### Phase 0: bootstrap (30 min)

- [x] `git init`, Cargo workspace with the four crates, `rust-toolchain.toml`, `.gitignore`, `LICENSE` (Apache-2.0), `SECURITY.md`.
- [x] Project `CLAUDE.md` holds build and test commands as they come into existence.
- [x] `.github/workflows/ci.yml`: fmt, clippy, test, `cargo deny`, on macOS and Linux.
- [x] Create the private repo `realthomasgu/mask` and push.

**Gate:** `cargo build --workspace && cargo test --workspace` passes. CI is green.

### Phase 1: transparent proxy and capture (1.5 h)

- [x] `mask-proxy`: listener, prefix router, header rules from section 7, streaming pass-through with no buffering, upstream allowlist, `Host` and `Origin` checks.
- [x] `mask run [--] <cmd>`: start the proxy in-process on a free port, set `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, and `OPENAI_API_BASE`, spawn the child with the terminal attached, forward signals, return the child's exit code. If `ANTHROPIC_BASE_URL` already holds a value, chain to it as the upstream.
- [x] `mask serve --port 6275`.
- [x] `--tap <file>`: append each outbound request body and each inbound response body as JSONL.
- [x] Capture real sessions into `fixtures/`: Claude Code print mode, one with a tool call, one with thinking, one streamed. Scrub tokens from the captures by hand before committing.
- [x] Record in section 3: the attribution block pattern, each path Claude Code calls, and each SSE event type seen.

**Gate:**
```
mask run -- claude -p "Reply with exactly: ok"            # prints ok, on a subscription login
mask run -- claude -p "Read Cargo.toml and name the first workspace member"   # tool use works
```
An interactive `mask run claude` session streams with no visible lag.

### Phase 2: core engine (3 h, runs in parallel with Phase 1)

- [ ] `Span`, `Kind`, `Detector` trait, resolver.
- [ ] Tier 1, 2, and 3 detectors from section 5, each with positive and negative tests.
- [ ] Surrogate generators from section 6. Embed the name and word lists with `include_str!`.
- [ ] `RequestMap` with variants. Whole-text rehydrator.
- [ ] Streaming rehydrator with holdback.
- [ ] Property tests for I1, I2, and I3. Target 10,000 cases each.
- [ ] `mask redact` and `mask check <file>`: read text, print the masked version, or a colored table of findings.

**Gate:** `cargo test -p mask-core` passes with the property tests. `mask check` on a sample `.env` and a sample customer email finds each planted value.

### Phase 3: Anthropic dialect (2.5 h)

- [ ] Request walker with the rules in section 7.
- [ ] Pin cache on `redb`, keyed by HMAC, with eviction.
- [ ] Egress verifier and the `mask_blocked` error.
- [ ] SSE parser, text rehydration, tool-argument buffering with pings, assistant-turn pinning.
- [ ] Non-streamed responses and `count_tokens`.
- [ ] Replay each Phase 1 fixture through the proxy against the spy upstream. Assert I4, I5, and I6.
- [ ] Canary test script `tests/e2e/claude_canary.sh`.

**Gate:**
```
cd /tmp/canary    # holds contacts.txt and .env with planted canaries of each kind
mask run --tap /tmp/tap.jsonl -- claude -p "Read contacts.txt. Reply with the email address in it and nothing else."
```
The reply shows the real email. `grep` finds zero canaries in the request lines of `/tmp/tap.jsonl`, and zero hits for the output of `whoami`. A second prompt has Claude Code write the planted API key into a new file, and the file on disk holds the real key. A ten-turn session with thinking on returns no `bound to a different conversation` error.

### Phase 4: OpenAI dialects (2 h, parallel with Phase 5 and 6)

- [ ] Chat Completions request and response rules, streamed and non-streamed.
- [ ] Responses API rules, including `.done` and `response.completed` payloads.
- [ ] `/codex` route. Capture a Codex session with ChatGPT login to confirm the upstream host and headers. `mask run codex` injects the `-c` flags from section 3 and picks the route from the credential type.
- [ ] Fixtures and spy-upstream tests for both dialects.

**Gate:** The canary test passes through the OpenAI Python SDK against the spy upstream for both APIs. If Codex is installed and logged in, `mask run -- codex exec "Reply with exactly: ok"` passes and the canary test passes. If Codex is absent, record "tested against fixtures" in the integration matrix.

### Phase 5: local model (2.5 h, parallel with Phase 4 and 6)

- [ ] **Spike, 90 minutes max.** Load `knowledgator/gliner-pii-small-v1.0` quint8 with `gline-rs` and extract a person and an address from a test sentence. On failure, switch to `onnx-community/gliner_small-v2.1`. On a second failure, take the cut line in section 12.
- [ ] `mask-ner`: engine behind the `Detector` trait, windowing, prefilter, batch inference on a blocking thread pool.
- [ ] `mask setup`: download with a progress bar, SHA-256 check, `--model-dir` for offline installs. `mask run` triggers the download on first use and says so in one line.
- [ ] Person and address surrogates, learned-term propagation, the common-word guard, the allowlist.
- [ ] Measure tokens per second on this machine and record it in section 13.

**Gate:** A prompt holding a customer email with two full names and a street address goes out with fakes for all three, and the reply comes back with the real ones. A warm turn with 2,000 new tokens adds under 500 ms.

### Phase 6: CLI and live view (2 h, parallel with Phase 4 and 5)

- [ ] `mask add`, `mask allow`, `mask config`, `mask rotate`, `mask doctor` (checks key, model, port, upstream reachability, and name clashes on PATH).
- [ ] Exit summary for `mask run`: requests, values shielded by kind, added latency.
- [ ] `mask watch`: TUI over the control socket. Left pane shows your text, right pane shows the provider's view, with fakes highlighted. Real values stay hidden until you press `r`.
- [ ] `mask hook install`: writes shell functions so `claude` and `codex` run through Mask with no change in habit. `mask hook uninstall` removes them.
- [ ] `mask demo`: runs a scripted exchange against a built-in echo upstream, no API key needed.
- [ ] Stretch: `mask copy` and `mask paste` for web chat. `mask copy` masks the clipboard and keeps the map in the running process.

**Gate:** A fresh shell with the hook installed runs `claude` through Mask. `mask watch` shows a live request with highlighted fakes. `mask demo` runs offline.

### Phase 7: proof (2 h)

- [ ] `bench/corpus`: a seeded generator builds 500 documents across six shapes (customer email, medical note, contract clause, `.env` file, server log, source file with credentials) with ground-truth labels. Add 50 hand-written hard cases.
- [ ] `mask bench leaks`: recall and precision per kind, as a markdown table.
- [ ] `mask bench latency`: overhead at p50 and p95 for a 150 KB request, cold and warm.
- [ ] CI gates: secret recall 99.5% or better, structured PII 99% or better. Set the person gate from the measured baseline.
- [ ] Fix each leak the benchmark finds, or list it in the threat model.
- [ ] Test for I7. Fuzz target for the SSE parser, run for 10 minutes.
- [ ] `cargo deny` and `cargo audit` clean.

**Gate:** The benchmark table exists with real numbers and the CI gates pass.

### Phase 8: ship (2 h)

- [ ] `README.md`: one-line pitch, a terminal recording (made with `vhs`) of `mask run claude` beside `mask watch`, install, quick start, the benchmark table, the integration matrix, how it works in five steps, limits, comparison with placeholder-based tools.
- [ ] `docs/THREAT_MODEL.md`, `docs/ARCHITECTURE.md`, `docs/INTEGRATIONS.md` (Claude Code, Codex, Anthropic and OpenAI SDKs, aider, opencode, Continue, Cline, Zed, OpenRouter; mark each row "tested" or "documented").
- [ ] Release pipeline with `dist`: tarballs for four targets, `install.sh`, Homebrew tap `realthomasgu/homebrew-tap`, checksums, attestations.
- [ ] Ask Thomas, then make the repo public, tag `v0.1.0`, and publish `maskd` to crates.io.
- [ ] Install from the public release in a clean `ubuntu` Docker container and on this Mac from the tap. Run `mask demo` and `mask doctor` in both.
- [ ] Repo polish: description, topics, issue templates, `CONTRIBUTING.md`.

**Gate:** A stranger can run one install command and `mask run claude` on macOS or Linux. Both install paths pass in a clean environment.

### Phase 9: roadmap after v0.1

- Browser extension for claude.ai, chatgpt.com, and gemini.google.com.
- `openai/privacy-filter` as a `--model max` tier.
- Text extraction for PDFs and OCR for images.
- Gemini native API and Bedrock dialects.
- Per-project key scopes to stop linking across projects.
- OS keychain for the key.
- Rehydrated thinking summaries.
- Windows.

---

## 10. Schedule

| Slot | Work |
|---|---|
| Dec 21, afternoon | Phase 0, then Phase 1 and Phase 2 in two chats side by side (use git worktrees). |
| Dec 21, evening | Phase 3. |
| Dec 22, morning | Phase 4, Phase 5, and Phase 6 in three chats side by side. |
| Dec 22, afternoon | Phase 7, then Phase 8. |

Kickoff prompt for each chat: `Read PLAN.md and execute Phase N. Stop at the gate and report with real output.`

For parallel phases, start each chat in its own worktree and merge at the gate. Phase 1 touches `mask-proxy` and `maskd`. Phase 2 touches `mask-core`. Phase 4 touches the OpenAI adapter files. Phase 5 touches `mask-ner`. Phase 6 touches `maskd`.

---

## 11. Definition of done for v0.1.0

- `mask run claude` works on a subscription login and on an API key, with streaming, tool use, thinking, and prompt caching intact.
- The Claude Code canary test passes: real values in answers and files, zero canaries in the tap.
- OpenAI Chat Completions and Responses pass the canary test against the spy upstream.
- The leak benchmark meets its gates and the README shows the table.
- Property tests cover I1 to I6. The disk test covers I7.
- One-command install works on macOS arm64 and Linux x64 from the public release.
- The threat model lists each known limit.
- CI is green on the tagged commit.

---

## 12. Risks and cut lines

| Risk | Signal | Response |
|---|---|---|
| `gline-rs` cannot load the chosen model | Phase 5 spike fails twice | Ship v0.1 with tier 1 to 3 plus a capitalized-bigram name heuristic gated by the common-word list. Mark the model as "experimental, off by default". Say so in the README. |
| Thinking prefix check fails behind Mask | 400 `bound to a different conversation` in the Phase 3 gate | Diff two consecutive tap entries to find the unstable block. Fix the pin path. Claude Code's own retry keeps sessions alive in the meantime. |
| Claude Code idle timeout during tool-argument buffering | Aborted streams on large `Write` calls | Shorten the ping interval. If aborts persist, stream arguments through an escape-aware rehydrator. |
| Attribution block or a new field trips a detector | 400 from upstream after masking | Add the field to the untouched list. Add the capture as a fixture. |
| Codex ChatGPT-login traffic differs from the notes | Phase 4 capture disagrees with section 3 | Ship Codex support for API keys. Mark ChatGPT login "experimental". |
| The model slows large tool results | Warm-turn gate fails | Raise the prefilter bar, cap model input per block at 32 KB with tier 1 to 3 over the rest, and state the cap in the threat model. |
| `dist` is unmaintained or broken | Release workflow fails | Hand-written Actions matrix plus `gh release upload` and a 40-line `install.sh`. |
| Time runs short | Phase 7 has not started by 14:00 on Dec 22 | Cut in this order: `mask copy`/`paste`, `mask hook`, Codex ChatGPT login, the TUI reveal toggle, Linux arm64. Keep the benchmark, the threat model, and the canary tests. |

---

## 13. Progress log

Add one entry per finished phase: date, phase, gate output summary, deviations from this plan.

- 2026-12-21: plan written. No code yet.
- 2026-12-21: Phase 0 done. Gate: `cargo build --workspace && cargo test --workspace` passes locally (2 tests, both in `crates/maskd/tests/cli.rs`). CI run 50686099602 passed fmt, clippy, test, and `cargo deny check` on `ubuntu-latest` and `macos-latest`. Deviations:
  - The repo lives at `realthomasgu/mask`. GitHub returns 404 for `officialthomasguthrie`, and the `gh` token belongs to `realthomasgu`. Section 2 and the Phase 8 tap name now use the new handle.
  - `rust-toolchain.toml` tracks `stable`. This machine runs 1.98.1 and CI ran 1.100.1, so CI can raise a clippy lint that a local run misses. A pin to 1.98.1 failed here because the disk had 1.5 GB free.
  - Free disk space before Phase 1. A build with `tokio`, `axum`, and `reqwest` needs more than 1.5 GB in `target/`.
  - `SECURITY.md` sends reports to GitHub private advisories. GitHub offers that feature on public repos, so turn it on in Phase 8.
  - `brew install cargo-deny` added cargo-deny 0.22.3 to this machine. `deny.toml` allows eight permissive licenses and targets the four release platforms.
- 2026-12-21: Phase 1 done. Gate: `mask run -- claude -p "Reply with exactly: ok"` printed `ok`. `mask run -- claude -p "Read Cargo.toml and name the first workspace member"` named `crates/mask-core` after one Read call. An interactive `mask run claude` session, driven through a pseudo-terminal, answered a prompt and left with exit code 0. A 300-event SSE stream through `mask serve` arrived with a median delay of 0.39 ms per event, against 0.16 ms direct (debug build). `cargo test --workspace`: 51 tests pass. CI run 50689231103 passed fmt, clippy, test, and `cargo deny check` on `ubuntu-latest` and `macos-latest`. Deviations:
  - `claude auth status` reports `authMethod: oauth_token`. The gate ran inside a Claude Code session, which hands its own token to child processes. Thomas should run the first gate command once from his own terminal to confirm the claude.ai subscription login.
  - No human watched the interactive session. The streaming test and the delay figures stand in for "no visible lag".
  - TLS runs on `rustls` with `aws-lc-rs`, the `reqwest` 0.13 default. `ring` builds too, and `rustls` 0.23.49 marks its `ring` provider deprecated for lacking post-quantum key exchange.
  - `mask run` and `mask serve` print a one-line warning that this build forwards requests unmasked. Phase 3 removes it.
  - The tap writes credential headers as `<redacted>` and creates its file with mode 0600. Until Phase 3 a tap holds real request text.
  - Committed fixtures replace the system prompt, tool descriptions, ids, and signatures with stand-ins (`fixtures/README.md`). Raw taps stay in `fixtures/raw/`, which git ignores. Phase 3 can replay the raw files on this machine.
  - `/codex` and `/u/<name>` have no route yet. Phase 4 and the config file add them.
  - The router rejects a path that a URL parser would rewrite (dot segments, backslashes) with 400 `mask_bad_path`, so a later dialect rule sees the path the upstream sees.
  - `[profile.dev]` drops debug info for dependencies. The purge of the npm, pip, and Homebrew download caches freed 1.5 GB. The disk holds 1.6 GB free, so Phase 2 needs more room first.
