FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock* build.rs ./
COPY proto ./proto
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
COPY --from=build /src/target/release/ghost-gateway /usr/local/bin/ghost-gateway
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/ghost-gateway"]
