FROM rust:1.101-trixie@sha256:5acc77a1b13f4770295cabb9bec92ad15fea1f773af2e468a26af954b2fb31be AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked --package horon-network

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
LABEL org.opencontainers.image.source="https://github.com/horon-ai/network" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates curl tini \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --user-group --home-dir /data --no-create-home horon \
    && install --directory --owner horon --group horon --mode 0700 /data
COPY --from=build /src/target/release/horon-network /usr/local/bin/horon-network
COPY LICENSE /usr/share/licenses/horon-network/LICENSE
USER 10001:10001
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=3s --start-period=30s --start-interval=1s \
    CMD ["curl", "--fail", "--silent", "--show-error", "--output", "/dev/null", "http://127.0.0.1:8787/health"]
# Initialize the volume once before the first start:
#   docker run --rm -v horon:/data <image> --home /data setup --no-start
ENTRYPOINT ["tini", "--", "horon-network"]
CMD ["--home", "/data", "serve", "--bind", "0.0.0.0:8787"]
