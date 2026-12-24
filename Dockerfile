# syntax=docker/dockerfile:1
# Stage 1: build the rdockr binary.
FROM rust:1-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY vendor vendor
# Dependencies first, against a stub main: this layer stays cached until Cargo.lock changes.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked
COPY src src
# touch: the stub's build is newer than the real main.rs, so force cargo to rebuild it.
RUN touch src/main.rs && cargo build --release --locked

# Stage 2: runtime with the tools rdockr shells out to.
FROM debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab
LABEL org.opencontainers.image.source="https://github.com/arumes31/rdockr" \
      org.opencontainers.image.description="Self-hosted web UI and API for Docker, Swarm and Kubernetes" \
      org.opencontainers.image.licenses="MIT"
# docker CLI + compose plugin for stacks (static binaries).
COPY --from=docker:29.10.2-cli@sha256:7033d6e9290fd5ef08d3844decb87257ec87670a62865d5be57f8fa10bbb3a08 /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker:29.10.2-cli@sha256:7033d6e9290fd5ef08d3844decb87257ec87670a62865d5be57f8fa10bbb3a08 /usr/local/libexec/docker/cli-plugins/docker-compose /usr/local/libexec/docker/cli-plugins/docker-compose
# kubectl for the Kubernetes describe, manifest dry run and node drain routes.
COPY --from=registry.k8s.io/kubectl:v1.35.12@sha256:6c5c828dd5bfeb75788e968820ce2048b625729e1f806ef8c6c24f711f562734 /bin/kubectl /usr/local/bin/kubectl
# git for GitOps stacks; ca-certificates for https remotes and templates; curl for HEALTHCHECK.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates curl \
 && apt-get install -y --no-install-recommends --only-upgrade \
         libc-bin libc6 libzstd1 login.defs passwd \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge '2.41-12+deb13u6' \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc-bin)" ge '2.41-12+deb13u6' \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge '1.5.7+dfsg-1+deb13u1' \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' login.defs)" ge '1:4.17.5-0+deb13u1' \
 && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' passwd)" ge '1:4.17.5-0+deb13u1' \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 10001 --create-home --home-dir /home/rdockr --shell /usr/sbin/nologin rdockr \
 && mkdir -m 0700 /data && chown rdockr:rdockr /data
COPY --from=build /src/target/release/rdockr /usr/local/bin/rdockr
# Web UI (static ES modules, no build step).
COPY ui /public
COPY --chmod=0755 healthcheck.sh /usr/local/bin/rdockr-healthcheck
ENV RDOCKR_DATA=/data RDOCKR_PUBLIC=/public HOME=/home/rdockr
# Non-root: grant Docker socket access with group_add / --group-add <socket gid>.
USER 10001:10001
VOLUME /data
EXPOSE 9000 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["rdockr-healthcheck"]
CMD ["rdockr"]
