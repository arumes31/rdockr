# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- New logo: a Tarasque, the lion-faced, spike-shelled beast of legend, on the login page, in the
  sidebar, as the browser icon and in the README.
- `RDOCKR_KUBE_AGENT_CA_FILE`: a CA bundle that direct Kubernetes agents must chain to. Without it,
  their certificates stay pinned as before.

### Changed

- The image healthcheck now follows the mode: `rdockr agent` containers check their listener and
  the Docker socket instead of the server's `/api/status`, so agents no longer report unhealthy.
- **Breaking:** Edge agents must send a per-environment credential, issued by an administrator with
  `POST /api/endpoints/{id}/edge/credential`. Agents without it can no longer check in, new Edge
  environments need an `https://` URL, and a device can be trusted only after it has checked in.
  See [docs/edge-agents.md](docs/edge-agents.md).

### Security

- Image updates: kubectl 1.35.12 and patched Debian runtime packages. Both platform images are
  scanned before any public tag points to them.

### Fixed

- A slow but working engine is no longer shown as down: the status snapshot waits up to three
  minutes instead of one and sends its requests together.

## [0.3.0] - 2026-12-17

### Added

- Quick-filter chips on the container list (All, Running, Stopped, Unhealthy) with counts.
- Breadcrumbs above every page heading.
- The agent warns at startup when no `AGENT_MASTER_FINGERPRINT` is set and it will pin the first
  client that connects.

### Changed

- New UI layout: sidebar sections with nested submenus, stack group header rows, outlined state
  pills, near-black dark surface, blue accent, IBM Plex Sans.
- Remote `tcp://` environment addresses are parsed strictly: an invalid port is an error instead of
  falling back to the default port. IPv6 addresses go in brackets (`tcp://[fd00::1]:2376`).

### Fixed

- Bulk actions and select-all only reach the rows that the chips, column filters and search show.
- The agent falls back to IPv4 on hosts without IPv6, and backs off after accept errors instead of
  spinning.
- An environment named "Administration" or "Environments" no longer reorders the sidebar.

## [0.2.0] - 2026-12-16

### Added

- `rdockr agent`: serves a host's Docker socket over mutual TLS, only to Tailscale and private
  addresses, locked to the first (or a pre-set) master certificate. See docs/agent.md.
- Compose stacks, the container console and status snapshots on remote `tcp://` environments.

## [0.1.0] - 2026-12-15

### Added

- Single-container server written in Rust: web UI and API on port 9000, Edge tunnel on port 8000,
  SQLite storage in one data volume.
- Docker: containers (create, inspect, logs, stats, browser console), images (pull with registry
  credentials), volumes, networks, events.
- Compose stacks from an editor or file, and GitOps stacks from git repositories with redeploy webhooks.
- Docker Swarm: services, nodes, configs, secrets.
- Kubernetes: namespaces, applications, nodes and drain, manifest dry runs, `kubectl describe`,
  browser kubectl shell.
- Environments: local socket, remote Docker over TCP/TLS, Edge agents over a reverse SSH tunnel,
  Kubernetes; groups and tags.
- Users, teams, roles and per-resource access control; LDAP and OAuth login; activity log.
- Registries, app templates (built-in list or a custom URL) and custom templates.
- Backup and restore of the data directory.
- Dependency-free ES-module web UI with a dark theme and self-hosted fonts.
- Multi-arch image `ghcr.io/arumes31/rdockr` (amd64, arm64), non-root, with healthcheck.

[Unreleased]: https://github.com/arumes31/rdockr/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/arumes31/rdockr/releases/tag/v0.3.0
[0.2.0]: https://github.com/arumes31/rdockr/releases/tag/v0.2.0
[0.1.0]: https://github.com/arumes31/rdockr/releases/tag/v0.1.0
