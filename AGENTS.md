- Chat responses to the user must be in Polish, regardless of the language the user writes in. Code, code comments, commits, and documentation must be in English.
- Use strict Conventional Commits (<type>[scope]: <description>) with standard types (feat, fix, chore, etc.). The title must be <72 chars, in imperative mood, start lowercase, and have no trailing period. Always include a body with a bulleted list of all changes (Do not insert blank lines between bullet points).
- Always run `cargo fmt` to format the codebase before creating a git commit.
- Do not execute a `git push` command and do not ask me to push changes after commiting.
- Maintain a `CHANGELOG.md` file at the project root, formatted according to Keep a Changelog (https://keepachangelog.com/en/1.1.0/). Update this file ONLY when I explicitly ask you to create a new "release"; at that time, review all relevant changes since the previous release and add only notable changes not already documented in the changelog. Do not modify it during regular code updates.
- Critical application behavior must be covered by integration tests located in the `tests/` directory.
- Store all temporary scripts (created for debugging, troubleshooting, or quick prototyping) inside a dedicated scratch/ directory to keep the project root and source code clean.
- Use command `git ls-files` to get a clean, flat list of all tracked files.
- Use command `lsd --tree -I target -I .git -I fixtures --icon never --color never` (LSDeluxe) to visualize the project structure as a tree while filtering out build artifacts.
- Use command `rg --color=never` (ripgrep) to search for text or code patterns instead of `grep` or `grep_search`.
- Use command `fd` instead of `find` for locating files by name or pattern.
- Use command `jq` for JSON parsing. Use `-r` flag only for extracting a single scalar into shell; omit it when the output must stay valid JSON (piping, files, nested structures).

## Project: yp

`yp` is a Rust CLI that retrieves the public IPv4/IPv6 address by querying many sources in parallel and requiring `ensure` agreeing answers. It is a feature-complete port of the gip 4.4.0 CLI; keep behavioral parity unless a change is deliberate and documented in the README.

Layout:

- `src/main.rs` — the whole binary: CLI parsing, sources (HTTP/DNS/STUN/local IPv6), consensus runner, disk cache, UPnP CGNAT detection, unit tests.
- `src/services.rs` — built-in HTTP echo lists, synchronized with `src/services.mjs` of the original gip project (73 IPv4, 48 IPv6) plus the single STUN server.
- `tests/cli.rs` — black-box integration tests running the compiled binary against local mocks.

Commands:

- `cargo test` — unit + integration tests, all offline (local mocks only).
- `cargo fmt --all -- --check` and `cargo clippy --all-targets -- -D warnings` — CI gates.
- `npm`/JS tooling does not exist here; never add runtime dependencies without a reason (current: `rand`, `reqwest` (rustls), `tokio`).

Invariants — do not break:

- Error codes `ERR_GIP_*` stay stable even after the rename to `yp`: they are the published JSON contract. Messages are human-readable; branch on `code`, not text.
- Voting is per source (one source = one vote), like gip; do not reintroduce per-operator grouping.
- Every source must answer with a bare IP as plain text. Responses are capped at 128 bytes; at most 5 redirects are followed.
- No `User-Agent` header and no environment proxy use (`no_proxy()`): some services answer unknown agents with HTML, and the original ignores proxy env vars.
- Address-family forcing is load-bearing: per-family clients bind `0.0.0.0`/`[::]` so dual-stack hostnames are queried over the requested family only; custom services use the unforced client in `automatic` mode.
- Defaults mirror gip: `ensure` 3, `timeout` 10000 ms, unlimited concurrency, retries 0; `--fanout`, `-4`/`--ipv4`, `-6`/`--ipv6` are backward-compatible aliases only.
- The local IPv6 source reads `/proc/net/if_inet6` (Linux only) and skips loopback, link-local `fe80::/10`, unique-local `fc00::/7`, and non-global scopes.
- Do not run `--diagnose` against the real service lists casually during development of unrelated changes; each run fires 100+ requests at third-party services.
