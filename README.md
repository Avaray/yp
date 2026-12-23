# 🌐 yp

**yp** is a fast [command-line tool](https://en.wikipedia.org/wiki/Command-line_interface) written in [Rust](https://www.rust-lang.org/) that retrieves your real public [IPv4](https://en.wikipedia.org/wiki/IPv4) or [IPv6](https://en.wikipedia.org/wiki/IPv6) address.

Instead of trusting a single echo service, `yp` queries well over a hundred sources at once — HTTP IP-echo services, an OpenDNS echo lookup, a STUN binding request, and your own global IPv6 address — and returns the first address that `ensure` independent sources agree on. It is a Rust port of the feature set of [gip](https://github.com/Avaray/gip) 4.4.0, including its `--diagnose` and `--both` modes, structured JSON errors, disk cache fallback, and CGNAT detection via the router.

- **Fast consensus:** all sources race in parallel; answering stops at the first agreement, and the rest is cancelled.
- **Many source kinds:** 73 built-in IPv4 and 48 IPv6 HTTP echo services, OpenDNS DNS echo, STUN, and the local global IPv6 address vote together.
- **Script-friendly:** `--json` prints a structured result on success and structured errors with stable `ERR_GIP_*` codes on failure; exit codes are `0` on success and `1` on any failure.
- **Private by switches:** `--exclude <domain>` drops services by domain and `--only-custom-services` limits queries to your own list, so your address is not sent everywhere by default.
- **Resilient:** optional disk cache (`--cache`) remembers the last success and falls back to it when every source fails; `--retries` and `--concurrency` shape the querying.

## 📦 Install

Download a ready binary from [GitHub Releases](https://github.com/Avaray/yp/releases) (`yp-linux-amd64`, `yp-linux-arm64`, `yp-macos-arm64`, `yp-macos-amd64`, `yp-windows-amd64.exe`, `yp-windows-arm64.exe`), `chmod +x` on Linux/macOS, run — or install from source:

```sh
cargo install yp
```

## 🚀 Usage

```
$ yp
89.73.198.131

$ yp --type ipv6
$ yp --both
IPv4: 89.73.198.131
IPv6: unavailable

$ yp --diagnose
yp diagnose
IPV4: 89.73.198.131 (64 sources)
IPV6: unavailable

http   https://api.ipify.org -> 89.73.198.131 [42ms]
stun   stun.l.google.com (STUN) -> 89.73.198.131 [864ms]
...

64/126 sources answered
```

```sh
yp --ensure 5                       # require 5 agreeing sources (default: 3)
yp --type ipv4 --timeout 3000       # IPv4 only, 3s budget (default: 10000)
yp --json                           # {"ip":"89.73.198.131","type":"ipv4"}
yp --services https://api.ipify.org --only-custom-services --ensure 1
yp --exclude icanhazip.com          # skip a domain and its subdomains
yp --cache                          # remember on disk, fall back to it on failure
yp --detect-cgnat --verbose         # ask the router (UPnP) whether you are behind CGNAT
yp --completion bash                # print a shell completion script
```

| Option | Default | Description |
| --- | --- | --- |
| `--ensure`, `-e <n>` | `3` | Agreeing sources required before returning |
| `--type`, `-t <ipv4\|ipv6\|automatic>` | `automatic` | Address family to retrieve |
| `--timeout <ms>` | `10000` | Global timeout |
| `--services`, `-s <url...>` | — | Add service URLs (https is assumed when the scheme is missing) |
| `--only-custom-services` | off | Use only `--services`, skip built-ins and their DNS/STUN/local extras |
| `--exclude <domain...>` | — | Skip services whose host matches a domain (subdomains included) |
| `--no-cache`, `--nocache`, `-n` | off | Append a cache-busting `_=<timestamp>` parameter to every request |
| `--json` | off | Machine-readable output; structured errors on stderr |
| `--verbose` | off | Show technical error details under the plain-language summary |
| `--diagnose` | off | Report every source: answer, latency, failures; then exit |
| `--both` | off | Print labelled IPv4 and IPv6 results (cannot combine with `--type`) |
| `--concurrency <n>` | unlimited | Query at most `<n>` sources at the same time |
| `--retries <n>` | `0` | Retry each failing source up to `<n>` times |
| `--detect-cgnat` | off | Ask the router (UPnP) for its WAN address; classification shown with `--verbose`/`--diagnose` |
| `--cache` | off | Remember the last result in `~/.cache/yp/last-ip.json` (XDG-aware) and reuse it when all sources fail |
| `--cache-file <path>` | — | Cache file path (implies `--cache`) |
| `--cache-ttl <ms>` | `86400000` | How long a cached result stays usable |
| `--version`, `-v` | — | Print version and exit |
| `--completion <bash\|zsh\|fish>` | — | Print a completion script and exit (nothing is modified for you) |
| `--help`, `-h` | — | Print usage and exit |

Backward-compatible aliases from the predecessor project: `--fanout <n>` (same as `--concurrency`, `0` = unlimited), `-4`/`--ipv4`, `-6`/`--ipv6`.

## 🔎 How it works

- Every requested family gets its HTTP echo list plus an OpenDNS DNS echo (`myip.opendns.com`) and a STUN binding request (`stun.l.google.com`); IPv6 additionally reads the first global address from the local network interfaces (Linux). `--only-custom-services` disables all built-in sources together.
- The address family is forced at the connection level, so even dual-stack service hostnames are queried over the requested family only.
- Responses must be a bare IP as plain text (capped at 128 bytes; at most 5 redirects are followed), and IPv6 answers are normalized to compressed canonical form so different spellings of one address vote together. No `User-Agent` is sent and environment proxies are ignored, matching the original tool's semantics.
- The first family to reach `ensure` agreeing sources wins in `automatic` mode; the rest of the queries are cancelled.
- `--diagnose` waits for every source and tallies answers per family, so you can see which services are slow, dead, or disagreeing.
- Errors carry stable codes (`ERR_GIP_INVALID_ENSURE`, `ERR_GIP_NOT_ENOUGH`, `ERR_GIP_TIMEOUT`, `ERR_GIP_NO_VALID_IP`, …) with machine-readable details under `--json`; humans get a short plain-language explanation with a remedy, and `--verbose` adds the technical line.

> Privacy note: by default every run queries dozens of third-party echo services that can see your public address. Use `--exclude` or `--only-custom-services` to limit where your address is sent.

## 🌍 Supported platforms

Release binaries are single portable files: download, `chmod +x` (Linux/macOS), run.

| OS | Status |
| --- | --- |
| Linux (x86_64, ARM64) | supported |
| macOS (arm64, x86_64) | supported |
| Windows 10/11 (x86_64, ARM64) | supported |

## 🛠 Development

```sh
cargo test                          # unit tests + black-box CLI tests (tests/cli.rs), all offline
cargo fmt --all -- --check          # formatting (rustfmt.toml)
cargo clippy --all-targets -- -D warnings
```

The built-in service lists live in [src/services.rs](src/services.rs) and are synchronized with the original gip project's `src/services.mjs`; editing them requires a rebuild.

## 📄 License

MIT — see [LICENSE](LICENSE).
