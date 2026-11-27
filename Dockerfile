FROM rust:1.95.0-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY vendor vendor
COPY migrations migrations
COPY templates templates
COPY src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked && cp target/release/kid_phone_server /usr/local/bin/

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates apksigner default-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -o 10001 -g 10001 /app/data
WORKDIR /app
COPY --from=build /usr/local/bin/kid_phone_server /usr/local/bin/
COPY static static
ENV BIND_ADDR=0.0.0.0:3100 CONTAINER_DEPLOYMENT=true
USER 10001:10001
EXPOSE 3100
ENTRYPOINT ["/usr/local/bin/kid_phone_server"]
