# Development

Build and test in Docker; no local Rust toolchain needed.

```sh
docker run --rm -v "$PWD:/src" -w /src rust:1-slim sh -c \
  "rustup component add clippy rustfmt; cargo fmt && cargo clippy --all-targets -- -D warnings && cargo test"
```

UI helper tests:

```sh
docker run --rm -v "$PWD/ui:/ui" -w /ui node:22-alpine node --test test/*.test.mjs
```

## Layout

- `src/main.rs`: startup, listeners on 9000 and 8000.
- `src/api/<area>.rs`: one module per API area, merged in `src/api/mod.rs`.
- `src/db.rs`: SQLite storage in JSON buckets.
- `src/tunnel.rs`: Edge reverse tunnel.
- `ui/`: web UI, plain ES modules, no build step. Look and feel live in `ui/theme.css`.

To work on the UI, bind-mount `ui/` over `/public` of a running container and reload the page.

README visuals: see [.github/assets/README.md](../.github/assets/README.md).
