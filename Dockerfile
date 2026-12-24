# syntax=docker/dockerfile:1
FROM rust:1-slim-bookworm AS toolchain
RUN apt-get update && apt-get install -y --no-install-recommends perl make && apt-get clean

FROM toolchain AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src/ src/
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/build/target \
    cargo build --release --locked && cp target/release/gate152 /gate152

FROM debian:bookworm-slim
RUN mkdir /state && chown 10001:10001 /state
COPY --from=build /gate152 /usr/local/bin/gate152
USER 10001:10001
ENTRYPOINT ["gate152"]
