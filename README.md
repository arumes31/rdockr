<a name="readme-top"></a>

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img alt="rdockr: Docker, Swarm and Kubernetes. One small Rust container." src=".github/assets/banner-light.svg" width="100%">
</picture>

**Manage Docker, Swarm and Kubernetes from one small Rust container.**

[Docs](docs/index.md) · [Changelog](CHANGELOG.md) · [Discussions](https://github.com/arumes31/rdockr/discussions)

[![Release][release-badge]][release] [![CI][ci-badge]][ci] [![License][license-badge]](LICENSE) [![GHCR][ghcr-badge]][ghcr] [![Stars][stars-badge]][stars]

<!-- Demo video: replace with the uploaded demo.mp4 URL, e.g. https://github.com/user-attachments/assets/<id> -->
<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset=".github/assets/screenshots/dashboard.png">
  <img alt="Walkthrough: first login, dashboard, containers, a container's details, images, environments and users (dark theme)" src=".github/assets/demo.webp" width="100%">
</picture>

</div>

<details>
<summary><b>Contents</b></summary>

- [Features](#features)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Community and support](#community-and-support)
- [Star history](#star-history)
- [License](#license)

</details>

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img alt="Containers and stacks, GitOps, Edge agents, Swarm and Kubernetes, access control, console and logs" src=".github/assets/features-light.svg" width="100%">
</picture>

| | |
| --- | --- |
| <img alt="Dashboard with environment summary (dark theme)" src=".github/assets/screenshots/dashboard.png"><br>**Dashboard.** Running, stopped and unhealthy counts per environment. | <img alt="Containers list grouped by stack with status, ports and filters (dark theme)" src=".github/assets/screenshots/containers.png"><br>**Containers.** Filter, group, start, stop and create in bulk. |
| <img alt="Container details page (dark theme)" src=".github/assets/screenshots/container.png"><br>**Container details.** Inspect, logs, live stats and a browser console. | <img alt="Images list (dark theme)" src=".github/assets/screenshots/images.png"><br>**Images.** Pull with registry credentials, see usage, clean up. |
| <img alt="Environments list (dark theme)" src=".github/assets/screenshots/environments.png"><br>**Environments.** Local socket, TCP/TLS, Edge agents and Kubernetes. | <img alt="Users list (dark theme)" src=".github/assets/screenshots/users.png"><br>**Users and teams.** Roles, per-resource access, LDAP and OAuth. |

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img alt="Run one container, add environments, deploy, operate" src=".github/assets/how-it-works-light.svg" width="100%">
</picture>

rdockr is one Rust binary that serves the web UI and API on port 9000 and stores everything in SQLite on one volume.
It talks to Docker through the socket or TCP/TLS, to Kubernetes through its API, and to remote hosts through Edge agents that dial in on port 8000.
Stacks deploy from a compose file or a git repository, and every change lands in the activity log.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg">
  <img alt="" src=".github/assets/divider-light.svg" width="100%">
</picture>

## Quick start

Run this in a fresh directory with Docker Engine and Compose installed. The setup
mounts the local Docker socket; only give access to administrators you trust.

```sh
curl -fsSLO https://raw.githubusercontent.com/arumes31/rdockr/main/docker-compose.yml
gid=$(docker run --rm -v /var/run/docker.sock:/s alpine stat -c %g /s) && printf 'DOCKER_GID=%s\n' "$gid" > .env
docker compose up -d --wait && docker logs rdockr 2>&1 | grep setup_token
```

Open <http://localhost:9000>, paste the setup token and create the first administrator.

## Installation

<details open>
<summary><b>Docker (GHCR)</b></summary>

`docker-compose.yml`:

```yaml
services:
  rdockr:
    image: ghcr.io/arumes31/rdockr:latest
    container_name: rdockr
    ports:
      - "9000:9000"   # web UI and API
      - "8000:8000"   # Edge agent tunnel; drop it if you use no Edge agents
    volumes:
      - rdockr-data:/data                            # database, TLS files, stack files
      - /var/run/docker.sock:/var/run/docker.sock    # manage the local Docker engine
    group_add:
      - "${DOCKER_GID:-0}"   # group of docker.sock, so the non-root user can use it
    env_file:
      - path: .env
        required: false      # start even without a .env file
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:9000/api/status"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s

volumes:
  rdockr-data:
```

Or with `docker run`:

```sh
docker run -d --name rdockr --restart unless-stopped \
  -p 9000:9000 -p 8000:8000 \
  -v rdockr-data:/data -v /var/run/docker.sock:/var/run/docker.sock \
  --group-add "$(docker run --rm -v /var/run/docker.sock:/s alpine stat -c %g /s)" \
  ghcr.io/arumes31/rdockr:latest
```

| Tag | Meaning |
| --- | --- |
| `latest` | Newest release |
| `X.Y.Z` | Exact release, e.g. `0.1.0` |
| `X.Y` | Newest patch of a minor release |
| `edge` | Latest commit on `main` |
| `sha-<short>` | One specific commit |

Architectures: `linux/amd64`, `linux/arm64`.

**Update.** Back up first (**Settings > Backup & restore**, or copy the `rdockr-data` volume), then run
`docker compose pull && docker compose up -d`.

<details>
<summary>Troubleshooting</summary>

- **`denied` when pulling:** the package is public; run `docker logout ghcr.io` and pull again.
- **`permission denied` on `/var/run/docker.sock`:** the image runs as UID 10001. Set `DOCKER_GID` to the
  output of `docker run --rm -v /var/run/docker.sock:/s alpine stat -c %g /s` (this reads the group as Docker sees it, also on Docker Desktop). If your platform cannot add groups, set `user: "0:0"`;
  the process then runs as root inside the container.
- **Apple Silicon:** the image is multi-arch, so `linux/arm64` is pulled automatically. On Docker Desktop
  the socket group is usually `0`, the default.
- **Volume permissions:** a bind-mounted data directory must be writable by UID 10001:
  `sudo chown -R 10001:10001 ./data`.
- **Logs:** `docker logs -f rdockr`.

</details>
</details>

<details>
<summary><b>Build from source</b></summary>

```sh
git clone https://github.com/arumes31/rdockr && cd rdockr
docker build -t rdockr:local .
```

Then use `rdockr:local` as the image above. Development setup: [docs/development.md](docs/development.md).

</details>

## Configuration

All settings are optional environment variables, set in `.env`.

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `DOCKER_GID` | `0` | no | Compose only: group id of the Docker socket. |
| `RDOCKR_ADDR` | `0.0.0.0:9000` | no | Listen address of the UI and API. |
| `RDOCKR_DATA` | `/data` | no | Data directory. |
| `RDOCKR_PUBLIC` | `/public` | no | Web UI files. |
| `RDOCKR_TEMPLATES_URL` | built-in list | no | App templates JSON URL; the `TemplatesURL` setting wins. |
| `RDOCKR_KUBECONFIG` | unset | no | Kubeconfig for the local Kubernetes environment. |
| `RDOCKR_KUBECTL` | `kubectl` | no | kubectl binary (bundled). |
| `KUBECTL_SHELL_IMAGE` | built-in | no | Image of the browser kubectl shell pod. |

Agent mode (`rdockr agent`) reads `AGENT_LISTEN`, `AGENT_ALLOW`, `AGENT_SAN` and `AGENT_MASTER_FINGERPRINT` from the agent container's own `environment:`, not from the server's `.env`; see [docs/agent.md](docs/agent.md). The Edge tunnel always listens on port 8000. Details: [docs/configuration.md](docs/configuration.md).

## Documentation

- [Installation](docs/installation.md)
- [Configuration](docs/configuration.md)
- [Agent (mutual TLS, master lock)](docs/agent.md)
- [Edge agents](docs/edge-agents.md)
- [Kubernetes](docs/kubernetes.md)
- [GitOps](docs/gitops.md)
- [Security and permissions](docs/security.md)
- [Development](docs/development.md)

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md), then pick a
[good first issue](https://github.com/arumes31/rdockr/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).

<a href="https://github.com/arumes31/rdockr/graphs/contributors"><img alt="Contributors" src="https://contrib.rocks/image?repo=arumes31/rdockr"></a>

## Community and support

- Questions and ideas: [GitHub Discussions](https://github.com/arumes31/rdockr/discussions)
- Bugs: [issues](https://github.com/arumes31/rdockr/issues/new/choose)
- Security: report privately, see [SECURITY.md](SECURITY.md)

## Star history

<a href="https://star-history.com/#arumes31/rdockr&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=arumes31/rdockr&type=Date&theme=dark">
    <img alt="Star history chart" src="https://api.star-history.com/svg?repos=arumes31/rdockr&type=Date" width="100%">
  </picture>
</a>

## License

[MIT](LICENSE) © arumes31.

Bundled third-party code keeps its own licence:
[`vendor/russh`](vendor/russh) (Apache-2.0),
[`ui/vendor/xterm`](ui/vendor/xterm) (MIT) and the fonts in [`ui/vendor/fonts`](ui/vendor/fonts) (SIL OFL 1.1).

<p align="right"><a href="#readme-top">Back to top</a></p>

[release-badge]: https://img.shields.io/github/v/release/arumes31/rdockr?style=flat-square&labelColor=black
[release]: https://github.com/arumes31/rdockr/releases
[ci-badge]: https://img.shields.io/github/actions/workflow/status/arumes31/rdockr/ci.yml?branch=main&style=flat-square&labelColor=black&label=CI
[ci]: https://github.com/arumes31/rdockr/actions/workflows/ci.yml
[license-badge]: https://img.shields.io/github/license/arumes31/rdockr?style=flat-square&labelColor=black
[ghcr-badge]: https://img.shields.io/badge/ghcr.io-arumes31%2Frdockr-1f6f43?style=flat-square&labelColor=black&logo=docker
[ghcr]: https://github.com/arumes31/rdockr/pkgs/container/rdockr
[stars-badge]: https://img.shields.io/github/stars/arumes31/rdockr?style=flat-square&labelColor=black
[stars]: https://github.com/arumes31/rdockr/stargazers
