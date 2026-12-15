# Contributing to rdockr

Thanks for helping. Small, focused pull requests get merged fastest.

## Before you start

- Bugs and features: open an issue first, or pick one labelled
  [good first issue](https://github.com/arumes31/rdockr/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22).
- Questions: use [Discussions](https://github.com/arumes31/rdockr/discussions).
- Security problems: follow [SECURITY.md](SECURITY.md), not the issue tracker.

## Workflow

1. Fork, then branch from `main`.
2. Build and test in Docker (see [docs/development.md](docs/development.md)):
   `cargo fmt`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
3. Add a test for every new handler with logic.
4. Never return secrets (password hashes, registry passwords, TLS keys) from the API.
5. Update the docs and `CHANGELOG.md` (section `Unreleased`) when behaviour changes.
6. Open a pull request and fill in the template.

## Style

- Rust: `rustfmt` defaults; clippy clean.
- UI: plain ES modules, no build step, no CDN. Vendor third-party code with its licence.
- Commits: short imperative subject, e.g. `Add volume prune route`.

By contributing you agree that your work is licensed under the [MIT License](LICENSE) and that you follow
the [Code of Conduct](CODE_OF_CONDUCT.md).
