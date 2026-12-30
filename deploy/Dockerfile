# Build context is the repository root (see docker-compose.yml).
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY tools ./tools
RUN cargo build --release -p lans-server

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin lans \
    && mkdir -p /data \
    && chown lans:lans /data
COPY --from=build /src/target/release/lans-server /usr/local/bin/lans-server
USER lans
EXPOSE 8080/tcp
EXPOSE 40000/udp
ENTRYPOINT ["lans-server"]
