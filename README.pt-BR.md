# llm-relay

[English](README.md)

Um gateway de LLM compatível com a API da OpenAI, escrito em Rust: um único endpoint `/v1/chat/completions` na frente de vários provedores, com failover, hedging, orçamentos por tenant, cache, redação de PII e trilha de auditoria. Inclui um provedor mock determinístico, então tudo roda sem chave de API.

[![ci](https://github.com/FrancisWorld/llm-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/FrancisWorld/llm-relay/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **Nota de honestidade.** Provedores reais hospedados **não** foram exercitados durante o desenvolvimento. O adaptador compatível com OpenAI é testado contra servidores wiremock que imitam o protocolo; todo o resto roda contra o mock embutido. Nada disso foi implantado nem usado por ninguém. Trate como uma implementação de referência bem testada, não como infraestrutura validada em produção.

## Por que existe / o que é difícil

Um gateway parece trivial até você se importar com as bordas. Onde este projeto concentra esforço:

- **Streaming que respeita o cliente.** Um canal limitado acopla a leitura do upstream ao socket do cliente: um leitor lento segura o provedor em vez de crescer memória, e uma desconexão cancela a requisição upstream e cobra apenas os tokens realmente produzidos.
- **Tratamento de falhas que não amplifica incidentes.** Backoff com full jitter, `Retry-After` como piso, circuit breaker com sondas half-open, failover por uma cadeia ordenada e hedging opcional que dispara a próxima rota quando a primeira está lenta. Erros de culpa do cliente (400/404/413/422) nunca são repetidos nem encaminhados a outro provedor.
- **Orçamentos que não estouram.** Contabilidade de reservar-e-liquidar sob um único lock: requisições concorrentes não conseguem, juntas, passar do limite do tenant; estorno em caso de falha; uso reconstruído a partir do log de auditoria após reinício.
- **Redação que sobrevive a limites de chunk.** Um e-mail ou número de cartão dividido entre chunks SSE ainda é detectado. Um teste de propriedade garante que a redação em streaming é igual à redação do texto inteiro para qualquer fatiamento.
- **Hot reload sem amnésia.** A configuração troca de forma atômica, mas contadores de uso, nível dos buckets, estado dos breakers e o cache são reconciliados, não zerados.

## Arquitetura

```mermaid
flowchart LR
    C[Cliente] -->|Bearer key| A[API axum]
    A --> AU[auth: busca por sha256 da chave]
    AU --> RL[rate limit]
    RL --> G[heurísticas de injection]
    G --> R[redação de PII]
    R --> CA{cache}
    CA -- hit --> A
    CA -- miss --> B[reserva de orçamento]
    B --> X[roteador: retry / breaker / failover / hedge]
    X --> P1[provedor: mock]
    X --> P2[provedor: compatível OpenAI]
    X --> P3[seu adaptador]
    P1 & P2 & P3 --> S[pump de stream / completion]
    S --> RR[redação da resposta]
    RR --> A
    S -.-> L[(log de auditoria SQLite)]
    S -.-> M[Prometheus + OpenTelemetry]
    F[config + arquivo de preços] -.->|hot reload| A
```

## Funcionalidades

| Funcionalidade | Onde |
| --- | --- |
| Chat completions estilo OpenAI, streaming SSE, `stream_options.include_usage` | `src/types.rs`, `src/api/chat.rs`, `src/api/stream.rs` |
| Trait de provedor + mock determinístico + adaptador compatível com OpenAI | `src/provider/` |
| Retry com full jitter, circuit breaker, failover, hedging | `src/retry.rs`, `src/breaker.rs`, `src/router.rs` |
| Orçamento de tokens e rate limit (token bucket) por tenant | `src/limits.rs` |
| Cache exato + "quase semântico" lexical, particionado por tenant | `src/cache.rs` |
| Redação de PII (e-mail, telefone, cartão/Luhn, CPF, SSN, IPv4), segura para streaming | `src/redact.rs` |
| Heurísticas de prompt injection (com limites documentados) | `src/guard.rs` |
| Custo a partir de arquivo de preços fornecido pelo usuário (micro-USD inteiros) | `src/pricing.rs` |
| Tracing, exportação OTLP, `traceparent` W3C na entrada e na saída | `src/telemetry.rs` |
| Métricas Prometheus | `src/metrics.rs` |
| Hot reload (polling, `SIGHUP`, `POST /admin/reload`) | `src/reload.rs`, `src/gateway.rs` |
| Log de auditoria em SQLite (sem armazenar o texto dos prompts) | `src/audit.rs` |

## Início rápido

Requer uma toolchain Rust estável recente (testado com 1.98).

```bash
cargo build --release
export RELAY_KEY_PEPPER=relay-demo-pepper-not-secret   # valor de demonstração; veja abaixo
cd config
../target/release/llm-relay check-config --config relay.example.toml
../target/release/llm-relay serve --config relay.example.toml
```

Credenciais de demonstração do exemplo: chave de tenant `relay-demo-key`, chave de admin `relay-demo-admin`, pepper `relay-demo-pepper-not-secret`. São públicas. Para uso real, escolha seu próprio segredo `RELAY_KEY_PEPPER` (16+ bytes), gere chaves com `llm-relay new-key` e guarde na configuração apenas o HMAC impresso.

Ou com Docker (a imagem já inclui a configuração de exemplo):

```bash
docker compose up --build        # http://localhost:8080  (RELAY_PORT para mudar)
```

Experimente. A primeira rota do modelo `resilient` sempre falha com 503, então esta requisição exercita retry e failover; repare que a PII nunca chega ao "provedor":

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

Com `"stream": true` saem eventos `chat.completion.chunk` padrão, terminando em `data: [DONE]`. O log de auditoria e as métricas refletem o que aconteceu:

```console
$ curl -s 'localhost:8080/admin/audit?limit=1' -H 'authorization: Bearer relay-demo-admin'
{"data":[{"id":2,"outcome":"client_cancelled","http_status":499,"model":"hedged","provider":"mock", ... "latency_ms":310,"prompt_tokens":9,"completion_tokens":7,"cost_micro_usd":16, ...}]}

$ curl -s localhost:8080/metrics | grep -E 'failovers|hedges'
llm_relay_failovers_total{model="resilient"} 1
llm_relay_hedges_total{model="hedged"} 1
```

(Essa linha `client_cancelled` é real: a demonstração passou o stream por `head`, que desligou cedo. O gateway cancelou o upstream e cobrou só os tokens produzidos.)

### Endpoints

| Endpoint | Auth | Função |
| --- | --- | --- |
| `POST /v1/chat/completions` | chave do tenant | chat completions, opcionalmente em stream |
| `GET /v1/models` | chave do tenant | modelos que o tenant pode usar |
| `GET /healthz`, `GET /readyz` | nenhuma | liveness / readiness |
| `GET /metrics` | nenhuma | exposição Prometheus |
| `GET /admin/audit?tenant=&limit=` | chave admin | registros de auditoria recentes |
| `GET /admin/usage` | chave admin | uso de orçamento por tenant |
| `POST /admin/reload` | chave admin | relê a configuração agora |

Cabeçalhos de resposta: `x-request-id`, `x-relay-provider`, `x-relay-cache` (`miss`/`exact`/`semantic`/`bypass`), `x-relay-injection-score`, `x-relay-cost-usd`.

### Comportamento do provedor mock

O nome do modelo upstream da rota escolhe o comportamento: `mock-echo` (padrão, ecoa a última mensagem do usuário), `mock-error` (503), `mock-ratelimited` (429 + `Retry-After`), `mock-bad-request` (400), `mock-slow` (latência extra). Uma palavra é um token, então o uso e o truncamento por `max_tokens` são exatos.

## Decisões de projeto e trade-offs

- **Chaves são guardadas com hash chaveado.** A configuração tem `HMAC-SHA256(pepper, chave)`; o pepper é um segredo do servidor lido de `RELAY_KEY_PEPPER` e nunca escrito na configuração, então uma configuração vazada não pode sofrer força bruta offline e um SHA-256 simples da chave não é aceito. A verificação recalcula o HMAC e compara com o digest de todos os tenants em tempo constante (sem saída antecipada, sem busca em hash map pela chave). Trade-offs: trocar o pepper invalida todos os digests de uma vez, e não há expiração ou metadados de rotação por chave. A verificação é um MAC rápido, não um KDF de senhas: assume chaves longas e aleatórias (como as geradas por `new-key`), não senhas escolhidas por pessoas.
- **Reservar, depois liquidar.** O pior caso (`estimativa do prompt + max_tokens`) é reservado antes e depois corrigido para o uso real. O gateway sempre define um `max_tokens` efetivo (padrão 1024), então um provedor que o respeita não ultrapassa a reserva. Custo: uma requisição perto do fim do orçamento pode ser rejeitada mesmo que o uso real coubesse.
- **Perdedores do hedge não são cobrados.** Só o uso do vencedor é registrado. Um hedge cancelado pode ter custado dinheiro de verdade no upstream; o gateway não tem como saber.
- **O streaming se compromete no primeiro evento.** Há failover até o primeiro evento upstream chegar; depois disso os tokens já chegaram ao cliente e uma falha vira um evento de erro no stream, não uma troca silenciosa de provedor.
- **Reload atômico.** Um reload monta primeiro o próximo snapshot completo (provedores, limites, cache, breakers, orçamentos reconstruídos da auditoria) e o publica com uma única troca de ponteiro: uma requisição vê a configuração antiga ou a nova, nunca uma mistura. O estado vivo (uso de tokens, buckets, breakers, entradas de cache) é compartilhado entre snapshots, e cada snapshot carrega suas próprias configurações imutáveis. Reloads são serializados.
- **Reload por polling.** Digests de conteúdo são consultados em vez de usar inotify, que se comporta igual em bind mounts e ConfigMaps com troca de symlink. `listen`, `max_body_bytes` e `audit.path` exigem reinício.
- **A auditoria nunca bloqueia o tráfego.** Uma fila limitada alimenta uma thread de escrita; se encher, o registro é descartado e contado (`audit_records_dropped_total`). O texto de prompts e respostas nunca é guardado, só o hash da requisição já redigida. Corpos de erro do upstream nunca são capturados (podem ecoar prompts): erros carregam só um código de status ou um rótulo fixo, no log de auditoria, nas métricas, nos logs e nas respostas ao cliente.
- **Fronteira SSRF para upstreams.** URLs base de provedores não podem apontar para loopback, redes privadas, link-local (inclusive `169.254.169.254`), CGNAT ou nomes internos; a checagem ocorre ao carregar a config e a cada resolução de DNS (um nome público que aponta para dentro é recusado). Redirecionamentos nunca são seguidos. Um provedor pode optar por sair com `allow_private_upstreams = true` (necessário para servidores locais e testes com wiremock).
- **Somas de tokens não estouram o SQLite.** O uso é somado em `u128` no lado Rust e satura em `u64::MAX`; valores acima de `i64::MAX` são limitados na inserção.
- **Cache conservador.** Por padrão só requisições com `temperature: 0` entram no cache, por tenant, com chave sobre a requisição *já redigida*. A camada semântica usa similaridade de Jaccard sobre shingles de palavras, não embeddings, e exige números idênticos nas duas mensagens.
- **A redação é livre de contexto por construção.** Cada formato de PII depende só dos próprios caracteres, o que torna demonstrável o streaming seguro. O preço é uma palavra de atraso na saída enquanto um possível match é retido, e falsos positivos por segurança (um número de pedido de 16 dígitos pode parecer telefone).
- **Contagem de tokens é estimativa quando o upstream não informa:** cerca de 4 caracteres por token. Não há tokenizador específico de modelo.

## Estratégia de testes

`cargo test` executa 159 testes (unitários, de propriedade, de integração sobre socket real e com o binário em processo separado):

- **Streaming:** backpressure com consumidor lento (a produção upstream fica limitada enquanto o cliente trava), cancelamento por desconexão (stream upstream descartado, orçamento liquidado, `client_cancelled` auditado), corte por ociosidade, shutdown gracioso (stream em andamento termina, listener recusa novas conexões), expiração do período de graça. `tests/streaming.rs`
- **Failover com wiremock:** retry e depois failover, piso de `Retry-After`, sem retry em 400, breaker aberto / half-open / recuperação, 503 com todos os breakers abertos, hedge vencendo / não enviado / hedge falhando, failover de streaming antes do primeiro evento, morte no meio do stream, propagação de `traceparent`, timeout upstream. `tests/failover.rs`
- **Corridas de orçamento:** 5.000 reservas concorrentes admitem exatamente o que cabe; tempestade de liquidações/estornos fecha a conta; 50 requisições HTTP concorrentes contra um orçamento para 10 admitem exatamente 10; uso sobrevive a reinício. `tests/budget_races.rs`
- **Testes de propriedade:** redação em streaming igual à redação em lote para qualquer fatiamento, inclusive byte a byte. `tests/redaction_props.rs`
- **Reload:** novos tenants e modelos, arquivo inválido rejeitado, uso preservado, mudança de preços, poller, e um teste de martelada que envia requisições enquanto 40 reloads trocam a config, verificando que todo snapshot é consistente e nenhum uso se perde. `tests/reload.rs`
- **Segurança:** corpos de erro do upstream e texto de chunks malformados nunca chegam à auditoria, às métricas nem aos clientes (`tests/failover.rs`); upstreams privados são recusados e redirecionamentos não seguidos (`tests/ssrf.rs`); pepper estranho ou digest SHA-256 simples não autentica (`tests/chat_api.rs`); somas de tokens perto dos limites inteiros (`src/audit.rs`).
- **CLI/processo:** utilitários de chave, validação de config, `serve` real + `SIGTERM` com saída limpa. `tests/cli.rs`

Cobertura medida uma vez com cobertura baseada em fonte do LLVM em um laptop Apple Silicon (8 GB): 96,6% das linhas, 95,3% das regiões em `src/`; todos os módulos acima de 85% por região.

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Limitações

- **Provedores reais não foram exercitados.** Nenhum endpoint hospedado (OpenAI, Anthropic etc.) foi chamado. Espere diferenças de protocolo ao apontar para um.
- Apenas chat completions de texto: sem tools/function calling, imagens, `n > 1` ou embeddings.
- A detecção de prompt injection é um alarme por padrões; paráfrase, tradução e codificação a contornam (veja `src/guard.rs`).
- Buckets de rate limit, breakers e cache são por processo. Várias réplicas têm estado próprio; os orçamentos são reconstruídos de um SQLite local, então também não são compartilhados entre réplicas.
- O cache não faz coalescência de requisições: misses idênticos concorrentes vão todos ao upstream.
- A exportação OTLP é HTTP simples (sem TLS compilado); use um coletor local.
- Nenhum benchmark foi executado, portanto não há afirmações de desempenho.

## Licença

MIT, veja [LICENSE](LICENSE).

---
Built by [Chico Oliveira](https://github.com/FrancisWorld)
