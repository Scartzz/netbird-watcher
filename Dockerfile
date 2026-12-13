# syntax=docker/dockerfile:1
FROM rust:1.93.0-alpine AS build

RUN apk add --no-cache build-base cmake perl pkgconf python3
WORKDIR /workspace
COPY Cargo.toml Cargo.lock ./
COPY TRAEFIK-COMPATIBILITY.md NETBIRD-LABELS-AGENT.md ./
COPY src/ src/
COPY packaging/collect-rust-notices.py packaging/
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    cargo build --locked --release \
    && host="$(rustc -vV | sed -n 's/^host: //p')" \
    && cargo metadata --locked --format-version 1 --filter-platform "$host" > /tmp/cargo-metadata.json \
    && python3 packaging/collect-rust-notices.py /tmp/cargo-metadata.json /notices/rust

# The upstream UBI variant publishes the license notices for the same client binary.
FROM netbirdio/netbird:0.84.1-rootless-ubi AS agent_notices

FROM netbirdio/netbird:0.84.1-rootless

LABEL org.opencontainers.image.title="NetBird Watcher" \
      org.opencontainers.image.description="Docker Compose routing for the NetBird Reverse Proxy" \
      org.opencontainers.image.licenses="Apache-2.0" \
      io.netbird-watcher.instance="true"

USER 0:0
RUN apk add --no-cache tini \
    && install -d -m 0750 -o 0 -g 0 /var/lib/netbird-watcher \
    && chown 0:0 /var/lib/netbird \
    && chmod 0750 /var/lib/netbird
COPY --from=build /workspace/target/release/netbird-watcher /usr/local/bin/netbird-watcher
COPY --from=build /notices /usr/share/licenses/netbird-watcher
COPY --from=agent_notices /licenses/ /usr/share/licenses/netbird-watcher/netbird/
COPY LICENSE /usr/share/licenses/netbird-watcher/LICENSE
RUN apk info --license $(apk info) > /usr/share/licenses/netbird-watcher/alpine-packages.txt

STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
    CMD ["/usr/local/bin/netbird-watcher", "status"]
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/netbird-watcher"]
CMD ["run"]
