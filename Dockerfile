# syntax=docker/dockerfile:1

FROM rust:bookworm AS builder

WORKDIR /app
ENV SQLX_OFFLINE=true

RUN rustup target add wasm32-unknown-unknown \
    && cargo install --locked wasm-bindgen-cli --version 0.2.131 \
    && curl -fsSL -o /usr/local/bin/tailwindcss \
        https://github.com/tailwindlabs/tailwindcss/releases/download/v3.4.17/tailwindcss-linux-x64 \
    && echo "7d24f7fa191d2193b78cd5f5a42a6093e14409521908529f42d80b11fde1f1d4  /usr/local/bin/tailwindcss" \
        | sha256sum -c - \
    && chmod +x /usr/local/bin/tailwindcss

COPY Cargo.toml Cargo.lock tailwind.config.js ./
COPY crates ./crates

RUN tailwindcss -c tailwind.config.js \
        -i crates/adapters/http/assets/tailwind.css \
        -o crates/adapters/http/assets/app.css \
        --minify \
    && cargo build --release --locked -p kagivault-server --bin kagivault-server \
    && cargo build --release --locked -p kagivault-web-wasm --target wasm32-unknown-unknown \
    && mkdir -p /app/web-assets \
    && wasm-bindgen --target web --out-dir /app/web-assets /app/target/wasm32-unknown-unknown/release/kagivault_web_wasm.wasm

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 kagivault \
    && mkdir -p /var/lib/kagivault/attachments /usr/local/share/kagivault/assets \
    && chown -R kagivault:kagivault /var/lib/kagivault

COPY --from=builder /app/target/release/kagivault-server /usr/local/bin/kagivault-server
COPY --from=builder /app/web-assets/kagivault_web_wasm.js /usr/local/share/kagivault/assets/
COPY --from=builder /app/web-assets/kagivault_web_wasm_bg.wasm /usr/local/share/kagivault/assets/

USER kagivault
WORKDIR /var/lib/kagivault

ENV KAGIVAULT_WEB_ASSETS_DIR=/usr/local/share/kagivault/assets

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8080/api/v1/version || exit 1

ENTRYPOINT ["/usr/local/bin/kagivault-server"]
