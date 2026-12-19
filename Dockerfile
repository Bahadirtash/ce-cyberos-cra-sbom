FROM rust:1.83-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/ce-cyberos-cra-sbom /usr/local/bin/ce-cyberos-cra-sbom
ENTRYPOINT ["ce-cyberos-cra-sbom", "serve"]
