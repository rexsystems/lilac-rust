FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /data lilac
COPY --from=build /src/target/release/lilac /usr/local/bin/lilac
USER lilac
WORKDIR /data
VOLUME /data
EXPOSE 25577
ENTRYPOINT ["lilac", "--config", "/data/lilac.yml", "--data", "/data/lilac"]
