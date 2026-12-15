# Mr Hydra v1.0.0 container (Phase 9.4, PRD \u00a75).
#
# The daemon is loopback-only over plaintext HTTP by design (\u00a74.11):
# publish the port on the host loopback only, or put the container
# behind a TLS reverse proxy / VPN \u2014 never expose it directly.
#
#   docker build -f deploy/Dockerfile -t hydra:1.0.0 .
#   docker volume create hydra-data
#   docker run -d --name hydra \
#     -p 127.0.0.1:18080:8080 -v hydra-data:/data hydra:1.0.0 \
#     sh -c 'hydra init --dir /data && hydra serve'
#
# `init` is idempotent-safe to re-run only on a fresh dir; stop the
# container before re-init. One writer lock per data dir (\u00a74.8):
# run exactly one container per volume.

FROM rust:1.81-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p hydra-cli && \
    strip target/release/hydra

FROM debian:bookworm-slim
RUN groupadd --system hydra && useradd --system --gid hydra \
      --home-dir /data --shell /usr/sbin/nologin hydra && \
    mkdir -p /data && chown hydra:hydra /data
COPY --from=build /src/target/release/hydra /usr/local/bin/hydra
WORKDIR /data
USER hydra
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["hydra"]
CMD ["serve"]
