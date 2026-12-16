# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/arumes31/rdockr/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/arumes31/rdockr/releases/tag/v0.2.0
[0.1.0]: https://github.com/arumes31/rdockr/releases/tag/v0.1.0
