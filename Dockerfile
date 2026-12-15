# syntax=docker/dockerfile:1
# Stage 1: build the rdockr binary.
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY vendor vendor
COPY src src
RUN cargo build --release --locked

# Stage 2: runtime with the tools rdockr shells out to.
FROM debian:stable-slim
LABEL org.opencontainers.image.source="https://github.com/arumes31/rdockr" \
      org.opencontainers.image.description="Self-hosted web UI and API for Docker, Swarm and Kubernetes" \
      org.opencontainers.image.licenses="MIT"
# docker CLI + compose plugin for stacks (static binaries).
COPY --from=docker:cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:cli /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
# kubectl for the Kubernetes describe, manifest dry run and node drain routes.
COPY --from=registry.k8s.io/kubectl:v1.35.9 /bin/kubectl /usr/local/bin/kubectl
# git for GitOps stacks; ca-certificates for https remotes and templates; curl for HEALTHCHECK.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/rdockr --shell /usr/sbin/nologin rdockr \
 && mkdir /data && chown rdockr:rdockr /data
COPY --from=build /src/target/release/rdockr /usr/local/bin/rdockr
# Web UI (static ES modules, no build step).
COPY ui /public
ENV RDOCKR_DATA=/data RDOCKR_PUBLIC=/public HOME=/home/rdockr
# Non-root: grant Docker socket access with group_add / --group-add <socket gid>.
USER 10001:10001
VOLUME /data
EXPOSE 9000 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:9000/api/status || exit 1
CMD ["rdockr"]
