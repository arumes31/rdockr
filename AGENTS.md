# rdockr — rules for contributors and agents

- Goal: a Docker, Swarm and Kubernetes management server in Rust with its own web UI (`ui/`).
  API errors are JSON `{"message","details"}` bodies with a matching HTTP status. Keep JSON field
  names stable: the UI and existing data depend on them.
- Storage: `src/db.rs` JSON buckets (`get/list/insert/put/delete`), one bucket per object kind
  (`users`, `endpoints`, `teams`, ...). Objects are stored with their API field names.
- One module per API area in `src/api/<area>.rs` exposing `pub fn routes() -> Router<AppState>`,
  merged in `src/api/mod.rs` (`open` = no login, `authed` = behind `require_auth`).
- Never return secrets (password hashes, registry passwords, TLS keys) in API responses.
- Each new handler with logic gets a test using `src/api/testutil.rs`.
- Build/test only in Docker:
  `MSYS_NO_PATHCONV=1 docker run --rm -v "<repo>:/src" -v rdockr-cargo:/usr/local/cargo/registry -v rdockr-target-<name>:/tmp/t -w /src -e CARGO_TARGET_DIR=/tmp/t rust:1-slim sh -c "rustup component add clippy rustfmt; cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test"`
- UI tests: `docker run --rm -v "<repo>/ui:/ui" -w /ui node:22-alpine node --test test/*.test.mjs`
- Never commit to `main`; work on a branch. Update PLAN.md checkboxes for finished tasks.
