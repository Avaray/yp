# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-23

### Added

- Initial release as a standalone Rust project, renamed from `gip-rs` to `yp`; feature-complete port of the gip 4.4.0 CLI.
- Built-in HTTP echo lists synchronized with gip: 73 IPv4 and 48 IPv6 services.
- Non-HTTP sources voting alongside HTTP: OpenDNS DNS echo, STUN binding (`stun.l.google.com`), and the first global local IPv6 address (Linux).
- `--diagnose` report mode and `--both` labelled IPv4+IPv6 output, plus `--json` structured output with stable `ERR_YP_*` error codes and machine-readable details.
- `--only-custom-services` and `--exclude` for controlling which services are queried.
- `--concurrency` and `--retries` querying options, `--no-cache` cache busting, `--timeout` and `--help`.
- Persistent disk cache (`--cache`, `--cache-file`, `--cache-ttl`) with TTL fallback to the last successful result.
- CGNAT detection via the router UPnP WAN address (`--detect-cgnat`).
- Shell completion scripts via `--completion <bash|zsh|fish>`.
- Black-box CLI integration tests in `tests/cli.rs`, GitHub Actions CI/release workflows, and crates.io-ready packaging.

### Changed

- Voting now follows the original per-source rule (one vote per source, subdomains of one operator vote separately) instead of the former per-operator grouping.
- Defaults aligned with gip: `ensure` 3, `timeout` 10000 ms, unlimited concurrency.
- `-v` now prints the version (as in gip) instead of enabling verbose mode; `--verbose` shows technical error details.
- The disk cache moved to `~/.cache/yp/last-ip.json`.
- Backward-compatible aliases kept: `--fanout`, `-4`/`--ipv4`, `-6`/`--ipv6`.
- HTTP client rebuilt on hyper with the ring TLS provider (instead of reqwest/aws-lc-rs); the Linux binary shrank from 4.9 MB to 1.8 MB.

### Fixed

- IPv6 answers are normalized to compressed canonical form, so different spellings of the same address vote together.
- Responses are capped at 128 bytes and redirects are followed up to 5 times, so oversized or redirecting services cannot hang or flood resolution.
- The process exits promptly after printing the result: aborted sources are drained briefly and the runtime shuts down in the background. With `--detect-cgnat`, a successful answer is no longer delayed by seconds waiting for the router (300 ms grace period after success).
