# llm-relay

[Português (Brasil)](README.pt-BR.md)

An OpenAI-compatible LLM gateway in Rust: one `/v1/chat/completions` endpoint in front of many providers, with failover, hedging, per-tenant budgets, caching, PII redaction and an audit trail. Ships with a deterministic mock provider, so everything runs with no API key.

[![ci](https://github.com/FrancisWorld/llm-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/FrancisWorld/llm-relay/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **Honesty note.** Real hosted providers were **not** exercised while building this. The OpenAI-compatible adapter is tested against wiremock servers that mimic the protocol; everything else runs against the built-in mock. Nothing here has been deployed or used by anyone. Treat it as a carefully tested reference implementation, not battle-tested infrastructure.

## Why it exists / what is hard

A gateway looks trivial until you care about the edges. The parts this project spends its effort on:

- **Streaming that respects the client.** A bounded channel couples the upstream read to the client socket: a slow reader stalls the provider instead of growing memory, and a disconnect cancels the upstream request and settles billing for the tokens actually produced.
- **Failure handling that does not amplify outages.** Full-jitter backoff, `Retry-After` honoured as a floor, a circuit breaker with half-open probes, failover down an ordered chain, and optional hedging that races the next route when the first is slow. Client-fault errors (400/404/413/422) are never retried or failed over.
- **Budgets that cannot be overdrawn.** Reserve-then-settle accounting under one lock, so concurrent requests cannot collectively exceed a tenant's allowance; refunds on failure; usage re-seeded from the audit log after a restart.
- **Redaction that survives chunk boundaries.** An e-mail or card number split across SSE chunks is still caught. A property test asserts streaming redaction equals whole-text redaction for arbitrary chunkings.
- **Hot reload without amnesia.** Config swaps atomically, but usage counters, bucket levels, breaker state and the cache are reconciled, not reset.

## Architecture

```mermaid
flowchart LR
    C[Client] -->|Bearer key| A[axum API]
    A --> AU[auth: sha256 key lookup]
    AU --> RL[rate limit]
    RL --> G[injection heuristics]
    G --> R[PII redaction]
    R --> CA{cache}
    CA -- hit --> A
    CA -- miss --> B[token budget reserve]
    B --> X[router: retry / breaker / failover / hedge]
    X --> P1[provider: mock]
    X --> P2[provider: OpenAI-compatible]
    X --> P3[provider: your adapter]
    P1 & P2 & P3 --> S[stream pump / completion]
    S --> RR[response redaction]
    RR --> A
    S -.-> L[(SQLite audit log)]
    S -.-> M[Prometheus + OpenTelemetry]
    F[config + price files] -.->|hot reload| A
```

## Features

| Feature | Where |
| --- | --- |
| OpenAI-style chat completions, SSE streaming, `stream_options.include_usage` | `src/types.rs`, `src/api/chat.rs`, `src/api/stream.rs` |
| Provider trait + deterministic mock + OpenAI-compatible adapter | `src/provider/` |
| Retry with full jitter, circuit breaker, failover, hedging | `src/retry.rs`, `src/breaker.rs`, `src/router.rs` |
| Per-tenant token budgets and token-bucket rate limits | `src/limits.rs` |
| Exact + lexical "semantic-ish" cache, tenant-partitioned | `src/cache.rs` |
| PII redaction (e-mail, phone, card/Luhn, CPF, SSN, IPv4), stream-safe | `src/redact.rs` |
| Prompt-injection heuristics (with documented limits) | `src/guard.rs` |
| Cost accounting from a user-supplied price file (integer micro-USD) | `src/pricing.rs` |
| Tracing, OTLP export, W3C `traceparent` in and out | `src/telemetry.rs` |
| Prometheus metrics | `src/metrics.rs` |
| Hot reload (poll, `SIGHUP`, `POST /admin/reload`) | `src/reload.rs`, `src/gateway.rs` |
| Request audit log in SQLite (no prompt text stored) | `src/audit.rs` |

## Quickstart

Requires a recent stable Rust toolchain (tested with 1.98).

```bash
cargo build --release
export RELAY_KEY_PEPPER=relay-demo-pepper-not-secret   # demo value; see below
cd config
../target/release/llm-relay check-config --config relay.example.toml
../target/release/llm-relay serve --config relay.example.toml
```

Demo credentials from the example config: tenant key `relay-demo-key`, admin key `relay-demo-admin`, key pepper `relay-demo-pepper-not-secret`. They are public. For real use, choose your own secret `RELAY_KEY_PEPPER` (16+ bytes), generate keys with `llm-relay new-key`, and keep only the printed HMAC in the config.

Or with Docker (the image bundles the example config):

```bash
docker compose up --build        # http://localhost:8080  (RELAY_PORT to change)
```

Try it. The `resilient` model's first route always fails with 503, so this request exercises retry and failover; note the PII never reaches the "provider":

```console
$ curl -si localhost:8080/v1/chat/completions \
    -H 'authorization: Bearer relay-demo-key' -H 'content-type: application/json' \
    -d '{"model":"resilient","messages":[{"role":"user","content":"Email me at ana@example.com about card 4111 1111 1111 1111"}]}'
HTTP/1.1 200 OK
x-relay-cache: bypass
x-relay-provider: mock
x-relay-cost-usd: 0.000028

{"id":"chatcmpl-req-63530ebf...","object":"chat.completion","model":"resilient","choices":[{"index":0,"message":{"role":"assistant","content":"[mock-echo] You said: Email me at [REDACTED:EMAIL] about card [REDACTED:CARD] (fingerprint dee7ebe3)"},"finish_reason":"stop"}],"usage":{"prompt_tokens":20,"completion_tokens":12,"total_tokens":32}}
```

Streaming (`"stream": true`) emits standard `chat.completion.chunk` events and ends with `data: [DONE]`. The audit log and metrics reflect what happened:

```console
$ curl -s 'localhost:8080/admin/audit?limit=1' -H 'authorization: Bearer relay-demo-admin'
{"data":[{"id":2,"outcome":"client_cancelled","http_status":499,"model":"hedged","provider":"mock", ... "latency_ms":310,"prompt_tokens":9,"completion_tokens":7,"cost_micro_usd":16, ...}]}

$ curl -s localhost:8080/metrics | grep -E 'failovers|hedges'
llm_relay_failovers_total{model="resilient"} 1
llm_relay_hedges_total{model="hedged"} 1
```

(That `client_cancelled` row is real: the demo piped the stream through `head`, which hung up early. The gateway cancelled upstream and billed only the tokens produced.)

### Endpoints

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `POST /v1/chat/completions` | tenant key | chat completions, optionally streamed |
| `GET /v1/models` | tenant key | models this tenant may use |
| `GET /healthz`, `GET /readyz` | none | liveness / readiness |
| `GET /metrics` | none | Prometheus exposition |
| `GET /admin/audit?tenant=&limit=` | admin key | recent audit records |
| `GET /admin/usage` | admin key | per-tenant budget usage |
| `POST /admin/reload` | admin key | re-read config now |

Response headers: `x-request-id`, `x-relay-provider`, `x-relay-cache` (`miss`/`exact`/`semantic`/`bypass`), `x-relay-injection-score`, `x-relay-cost-usd`.

### Mock provider behaviour

The route's upstream model name picks the behaviour: `mock-echo` (default, echoes the last user message), `mock-error` (503), `mock-ratelimited` (429 + `Retry-After`), `mock-bad-request` (400), `mock-slow` (extra latency). One word is one token, so usage and `max_tokens` truncation are exact.

## Design decisions and trade-offs

- **Keys are keyed-hashed, not stored.** The config holds `HMAC-SHA256(pepper, key)`; the pepper is a server-side secret read from `RELAY_KEY_PEPPER` and never written to the config, so a leaked config cannot be brute-forced offline and a plain SHA-256 of a key is not accepted. Verification recomputes the HMAC and compares it with every tenant's digest using a constant-time comparison (no early exit, no hash-map lookup keyed by the secret). Trade-offs: rotating the pepper invalidates every digest at once, and there is no per-key expiry or rotation metadata. The check is a fast MAC, not a password KDF: it assumes API keys are long random strings (as `new-key` generates), not human-chosen passwords.
- **Reserve, then settle.** Worst case (`prompt estimate + max_tokens`) is reserved up front, then corrected to real usage. The gateway always sets an effective `max_tokens` (default 1024) so a compliant provider cannot overshoot. Cost: a request near the end of a budget can be rejected even though its real usage would have fit.
- **Hedge losers are not billed.** Only the winner's usage is recorded. A cancelled hedge may still have cost real money upstream; the gateway cannot know.
- **Streaming commits at the first event.** Failover is possible until the first upstream event arrives; after that, tokens have reached the client and a failure is surfaced as an in-stream error event, not a silent splice to another provider.
- **Atomic reload.** A reload builds the complete next snapshot first (providers, limits, cache, breakers, budgets seeded from the audit log) and publishes it with one pointer swap, so a request sees either the old configuration or the new one, never a mix. Live state (token usage, bucket levels, breaker state, cached entries) is shared between snapshots while each snapshot carries its own immutable settings. Reloads are serialised.
- **Polling reload.** Content digests are polled instead of using inotify, which behaves the same on bind mounts and symlink-swapped ConfigMaps. `listen`, `max_body_bytes` and `audit.path` need a restart.
- **Audit never blocks traffic.** A bounded queue feeds a writer thread; if it fills, the record is dropped and counted (`audit_records_dropped_total`). Prompt and completion text are never stored, only a hash of the redacted request. Upstream error *bodies* are never captured at all (they can echo prompts): errors carry only a status code or a fixed label, in the audit log, metrics, logs and client responses.
- **Upstream SSRF boundary.** Provider base URLs must not point at loopback, private, link-local (including `169.254.169.254`), CGNAT or internal names, checked at config load and again on every DNS resolution (so a public name pointing inward is refused). Redirects are never followed. A provider can opt out with `allow_private_upstreams = true` (needed for local servers, wiremock tests).
- **Token sums cannot overflow SQLite.** Usage is summed as `u128` on the Rust side and saturates at `u64::MAX`; values above `i64::MAX` are clamped on insert.
- **Cache is conservative.** By default only `temperature: 0` requests are cached, per tenant, keyed on the *redacted* request. The semantic layer is word-shingle Jaccard similarity, not embeddings, and requires identical numbers in both messages.
- **Redaction is context-free by design.** Each PII shape depends only on its own characters, which is what makes chunk-safe streaming provable. The price is one word of output lag while a possible match is held back, and fail-closed false positives (e.g. a 16-digit order number can look like a phone number).
- **Token counts are estimates when upstream reports none:** about 4 characters per token. There is no model-specific tokenizer.

## Testing strategy

`cargo test` runs 159 tests (unit, property, integration over a real socket, and a spawned binary):

- **Streaming:** slow-consumer backpressure (upstream production stays bounded while the client stalls), client-disconnect cancellation (upstream stream dropped, budget settled, `client_cancelled` audited), idle-timeout cut-off, graceful shutdown (in-flight stream completes, listener refuses new connections), shutdown grace expiry. `tests/streaming.rs`
- **Failover with wiremock:** retries then failover, `Retry-After` floor, no retry on 400, breaker open / half-open / recovery, all-routes-open 503, hedge wins / hedge not sent / failing hedge, streaming failover before first event, mid-stream death, `traceparent` propagation, upstream timeout. `tests/failover.rs`
- **Budget races:** 5,000 concurrent reservations admit exactly the number that fit; settle/refund storm balances; 50 concurrent HTTP requests against a budget sized for 10 admit exactly 10; usage survives restart. `tests/budget_races.rs`
- **Property tests:** streaming redaction equals batch redaction for arbitrary chunkings, including byte-at-a-time. `tests/redaction_props.rs`
- **Reload:** new tenants and models, invalid file rejected, usage retained, price changes, poller, and a hammer test that sends requests while 40 reloads swap the config and checks every snapshot is self-consistent and no usage is lost. `tests/reload.rs`
- **Security:** upstream error bodies and malformed-chunk text never reach the audit log, metrics or clients (`tests/failover.rs`); private upstreams are refused and redirects not followed (`tests/ssrf.rs`); a foreign pepper or plain SHA-256 digest does not authenticate (`tests/chat_api.rs`); token sums near integer bounds (`src/audit.rs`).
- **CLI/process:** key helpers, config validation, real `serve` + `SIGTERM` clean exit. `tests/cli.rs`

Line coverage measured once with LLVM source-based coverage on an Apple Silicon laptop (8 GB): 96.6% lines, 95.3% regions across `src/`; every module is above 85% by region.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Limitations

- **Real providers were not exercised.** No OpenAI, Anthropic or other hosted endpoint was called. Expect protocol differences when you point it at one.
- Only text chat completions: no tools/function calling, images, `n > 1`, or embeddings.
- Prompt-injection detection is a keyword/pattern tripwire; paraphrase, translation and encoding evade it (see `src/guard.rs`).
- Rate-limit buckets, breakers and the cache are per process. Running several replicas gives each its own state; budgets are re-seeded from a local SQLite file, so they are not shared across replicas either.
- The cache has no request coalescing: concurrent identical misses all go upstream.
- OTLP export is plain HTTP (no TLS feature compiled in); use a local collector.
- No benchmarks were run, so no performance claims are made.

## License

MIT, see [LICENSE](LICENSE).

---
Built by [Chico Oliveira](https://github.com/FrancisWorld)
