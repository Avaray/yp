# yp — agent guide

## What yp is

`yp` is a Rust command-line tool that retrieves your real public IPv4 or
IPv6 address — the address the internet sees when you connect. Instead of
trusting a single echo service, it queries many sources in parallel and
returns the first address that several independent sources agree on, so one
broken or slow service does not decide the result.

`yp` is a feature-complete port of the `gip` 4.4.0 CLI
(https://github.com/Avaray/gip) and aims to be a drop-in replacement,
including backward-compatible aliases listed below. It ships as a single
self-contained binary (Linux/macOS/Windows, x86_64 and ARM64).

## Install

- Download a ready binary from GitHub Releases (`yp-linux-amd64`,
  `yp-linux-arm64`, `yp-macos-arm64`, `yp-macos-amd64`,
  `yp-windows-amd64.exe`, `yp-windows-arm64.exe`), `chmod +x` on
  Linux/macOS, and run it.
- Or install from source: `cargo install yp`.

## Basic usage

```sh
yp                                      # print your public IP (auto family)
yp --type ipv6                          # IPv6 only (aliases: -6, --ipv6)
yp --type ipv4                          # IPv4 only (aliases: -4, --ipv4)
yp --both                               # IPv4 and IPv6 results, labelled
yp --json                               # machine-readable output
yp --diagnose                           # per-source report: who answered, how fast
yp --ensure 5                           # require 5 agreeing sources (default: 3)
yp --timeout 3000                       # global budget in ms (default: 10000)
yp --services https://api.ipify.org --only-custom-services --ensure 1
yp --exclude icanhazip.com              # skip a service domain and its subdomains
yp --cache                              # remember the result on disk as a fallback
yp --detect-cgnat --verbose             # ask the router whether you are behind CGNAT
yp --completion bash                    # print a shell completion script (changes nothing)
yp --version                            # print version and exit
yp --help                               # full option list
```

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--ensure`, `-e <n>` | `3` | Agreeing sources required before returning |
| `--type`, `-t <ipv4\|ipv6\|automatic>` | `automatic` | Address family to retrieve |
| `--timeout <ms>` | `10000` | Global timeout for the whole operation |
| `--services`, `-s <url...>` | — | Add service URLs (merged with built-ins by default; `https` assumed when the scheme is missing) |
| `--only-custom-services` | off | Use only `--services`; skips built-in HTTP lists and their DNS/STUN/local extras. Requires at least one service |
| `--exclude <domain...>` | — | Drop services whose host is the domain or a subdomain of it. Filters services, not returned addresses |
| `--no-cache`, `--nocache`, `-n` | off | Append a cache-busting `_=<timestamp>` query parameter to every request, and disable the disk cache |
| `--json` | off | Machine-readable output; structured errors on stderr |
| `--verbose` | off | Show technical error details under the plain-language summary; also enables CGNAT notes |
| `--diagnose` | off | Wait for every source and print a per-source report (answer, latency, failures), then exit |
| `--both` | off | Print labelled IPv4 and IPv6 results. Cannot be combined with `--type` |
| `--concurrency <n>` | unlimited | Query at most `<n>` sources at the same time (alias: `--fanout <n>`, where `0` means unlimited) |
| `--retries <n>` | `0` | Retry each failing source up to `<n>` times with a small backoff |
| `--detect-cgnat` | off | Ask the router (UPnP) for its WAN address; classification shown with `--verbose` or `--diagnose` |
| `--cache` | off | Persist the last successful result and fall back to it when every source fails |
| `--cache-file <path>` | — | Cache file path (implies `--cache`) |
| `--cache-ttl <ms>` | `86400000` | How long a cached result stays usable |
| `--version`, `-v` | — | Print version and exit |
| `--completion <bash\|zsh\|fish>` | — | Print a completion script for the shell and exit. `yp` never modifies shell configuration itself; the user saves the script where their shell loads completions from |
| `--help`, `-h` | — | Print usage and exit |

## Output and exit codes

- Plain mode prints just the address on stdout. Exit code is `0` on success
  and `1` on any failure (usage errors included).
- `--json` success: `{"ip":"89.73.198.131","type":"ipv4"}` on stdout. When
  the result came from the disk cache fallback, the object also carries
  `"cached":true`. With `--both --json` the shape is
  `{"ipv4":"...","ipv6":"..."}` with `null` for a family that failed.
- `--json` failure: one JSON object on stderr,
  `{"error":"...","code":"ERR_YP_..."}`, plus machine-readable details
  where relevant (for example `found` vote counts for `ERR_YP_NOT_ENOUGH`).
- Without `--json`, failures print a short plain-language explanation with
  a remedy on stderr; `--verbose` adds the technical message after it.
- `--diagnose` exits `0` when at least one family produced an answer,
  otherwise `1`. `--both` exits `1` when either family failed.

## Error codes

Branch on `code`, not on the message text. Codes use the `ERR_YP_*` prefix.

| Code | Meaning |
| --- | --- |
| `ERR_YP_USAGE` | Invalid command-line arguments |
| `ERR_YP_INVALID_ENSURE` | `--ensure` is not a positive integer |
| `ERR_YP_INVALID_TIMEOUT` | `--timeout` is not a positive number |
| `ERR_YP_INVALID_CONCURRENCY` | `--concurrency`/`--fanout` is not a positive integer (or negative where `0` means unlimited) |
| `ERR_YP_INVALID_CACHE_TTL` | `--cache-ttl` is not a positive number |
| `ERR_YP_NO_CUSTOM_SERVICES` | `--only-custom-services` was given without any `--services` |
| `ERR_YP_NO_SERVICES_LEFT` | `--exclude` removed every remaining service |
| `ERR_YP_ENSURE_TOO_LARGE` | `--ensure` exceeds the number of available sources |
| `ERR_YP_NOT_ENOUGH` | Some sources answered, but no address reached the required agreement count; details carry the vote counts |
| `ERR_YP_TIMEOUT` | No valid address was found within `--timeout` |
| `ERR_YP_NO_VALID_IP` | Every source failed or answered with something that is not a bare IP |
| `ERR_YP_ERROR` | Unexpected internal failure |

## How answers are obtained

- Each requested family gets its built-in HTTP echo list (`src/services.rs`,
  synchronized with `gip`'s `src/services.mjs`: 73 IPv4 and 48 IPv6 URLs),
  an OpenDNS DNS echo lookup (`myip.opendns.com`), and a STUN binding
  request (`stun.l.google.com`). IPv6 additionally reads the first global
  address from the local network interfaces (Linux `/proc/net/if_inet6`;
  loopback, link-local `fe80::/10`, unique-local `fc00::/7`, and non-global
  scopes are skipped). One source casts one vote.
- In `automatic` mode the first family to reach `--ensure` agreeing sources
  wins and the remaining queries are cancelled. `--diagnose` instead waits
  for every source and tallies answers per family, so slow, dead, or
  disagreeing services are visible.
- Responses must be a bare IP as plain text (capped at 128 bytes; at most 5
  redirects are followed). IPv6 answers are normalized to compressed
  canonical form so different spellings of one address vote together.
- No `User-Agent` header is sent and environment proxies are ignored: some
  services answer unknown agents with HTML pages instead of a bare IP.
- The address family is forced at the connection level, so even dual-stack
  service hostnames are queried over the requested family only. Custom
  services in `automatic` mode are not family-forced.
- Privacy: by default every run queries dozens of third-party services that
  can see your public address. `--exclude` and `--only-custom-services`
  limit where your address is sent.

## Disk cache

With `--cache` (or `--cache-file <path>`, which implies it), every
successful result is written as `{ip, type, ts}` to the cache file —
`~/.cache/yp/last-ip.json` by default (XDG-aware; `--cache-file` overrides
the path). When every source fails, a cache entry younger than
`--cache-ttl` (default 86400000 ms, 24h) is returned instead of an error,
with a note on stderr in plain mode. `--no-cache` disables the disk cache
entirely. Cache failures never break a lookup.

## CGNAT detection

`--detect-cgnat` asks the LAN router over UPnP (SSDP discovery, device
description, `GetExternalIPAddress`) for its WAN address and classifies it
as `public`, `cgnat` (100.64.0.0/10 shared address space), `private`
(router itself behind another NAT), or `unavailable` when the router does
not answer. The classification is shown with `--verbose` (a note on
stderr) or `--diagnose` (a `Router WAN:` line). Detection runs in parallel
and never fails the lookup itself. After a successful answer in normal
runs it waits at most 300 ms more (then reports `unavailable`); failure
and `--diagnose` runs wait for the full router answer.

## Development

- `src/main.rs` — the whole binary: CLI parsing, sources (HTTP/DNS/STUN/
  local IPv6), the consensus runner, disk cache, UPnP CGNAT detection, and
  unit tests.
- `src/services.rs` — built-in HTTP echo lists plus the STUN server.
- `tests/cli.rs` — black-box integration tests running the compiled binary
  against local mocks.
- Commands: `cargo test` (unit + integration tests, all offline),
  `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`.
- Dependencies are intentionally minimal: `rand`, `hyper` +
  `hyper-util` + `hyper-rustls` (ring TLS provider, native roots),
  `http`/`http-body-util`, `rustls`, `tokio`. There is no JS tooling in
  this project.
- Do not run `--diagnose` against the real service lists casually during
  unrelated work: each run fires 100+ requests at third-party services.
