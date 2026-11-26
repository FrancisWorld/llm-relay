# syntax=docker/dockerfile:1

# Any glibc-based Debian bookworm image works; override to reuse a local one.
ARG RUNTIME_IMAGE=debian:bookworm-slim

# ---- build stage -------------------------------------------------------------
FROM rust:1-slim-bookworm AS build
WORKDIR /src

# Compile dependencies first so source edits do not invalidate that layer.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked -j 2 \
    && rm -rf src target/release/deps/llm_relay* target/release/llm-relay* target/release/.fingerprint/llm-relay-*

COPY src src
# COPY keeps old mtimes; touch so cargo rebuilds the crate instead of reusing the stub.
RUN touch src/main.rs src/lib.rs && cargo build --release --locked -j 2

# ---- runtime stage -----------------------------------------------------------
FROM ${RUNTIME_IMAGE}

RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin relay \
    && mkdir -p /data /etc/llm-relay && chown relay /data
COPY --from=build /src/target/release/llm-relay /usr/local/bin/llm-relay
COPY config/ /etc/llm-relay/

USER relay
WORKDIR /data
EXPOSE 8080
ENV RELAY_LISTEN=0.0.0.0:8080
HEALTHCHECK --interval=10s --timeout=4s --start-period=5s --retries=3 \
    CMD ["llm-relay", "healthcheck"]
ENTRYPOINT ["llm-relay"]
CMD ["serve", "--config", "/etc/llm-relay/relay.example.toml", "--json-logs"]
