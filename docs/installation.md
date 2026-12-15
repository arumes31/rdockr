# Installation

rdockr ships as one image: `ghcr.io/arumes31/rdockr` for `linux/amd64` and `linux/arm64`.

## Docker Compose

```sh
curl -fsSLO https://raw.githubusercontent.com/arumes31/rdockr/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/arumes31/rdockr/main/.env.example -o .env
docker compose up -d
```

Open `http://<host>:9000`. On first start rdockr prints a one-time setup token:

```sh
docker logs rdockr | grep setup_token
```

Enter it on the setup page with the first administrator's name and password (at least 12 characters).

## Docker socket group

The image runs as UID 10001, not root. It reaches the Docker socket through the socket's group.
`docker-compose.yml` reads that group id from `DOCKER_GID` in `.env`. Find it with:

```sh
docker run --rm -v /var/run/docker.sock:/s alpine stat -c %g /s
```

## Image tags

| Tag | Meaning |
| --- | --- |
| `latest` | Newest release |
| `X.Y.Z` | Exact release |
| `X.Y` | Newest patch of a minor release |
| `edge` | Latest commit on `main` |
| `sha-<short>` | One specific commit |

## Update

Back up first: **Settings > Backup & restore**, or copy the `rdockr-data` volume. Then:

```sh
docker compose pull && docker compose up -d
```

## Build from source

```sh
git clone https://github.com/arumes31/rdockr && cd rdockr
docker build -t rdockr:local .
```
