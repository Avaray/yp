//! yp: get your public IP address, ported from the gip 4.4.0 CLI.
//!
//! Like the original, we query many sources at once and return an address
//! once `ensure` of them agree on it. Sources are HTTP echo services
//! (lists in services.rs), OpenDNS echo, STUN, and -- for IPv6 -- the first
//! global local-interface address. Every source casts one vote (as in gip);
//! an earlier gip-rs rule counted votes per operator instead.
//!
//! Backward-compatible extensions (not present in gip):
//! `--fanout` (alias of `--concurrency`, 0 = unlimited), `-4`/`--ipv4`,
//! `-6`/`--ipv6`.

mod services;

use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::{
    net::UdpSocket,
    task::JoinSet,
    time::{Instant, timeout, timeout_at},
};

const MAX_RESPONSE_LENGTH: usize = 128;
const MAX_REDIRECTS: usize = 5;
const DEFAULT_CACHE_TTL_MS: f64 = 86_400_000.0;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    V4,
    V6,
    Auto,
}

impl Family {
    fn unspecified(self) -> IpAddr {
        match self {
            Family::V6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        }
    }
    fn matches(self, ip: &IpAddr) -> bool {
        matches!((self, ip), (Family::V4, IpAddr::V4(_)) | (Family::V6, IpAddr::V6(_)))
    }
    /// Whether an address of this family is acceptable for the requested family.
    fn accepts(self, ip: &IpAddr) -> bool {
        match self {
            Family::Auto => true,
            _ => self.matches(ip),
        }
    }
    fn num(self) -> u8 {
        match self {
            Family::V4 => 4,
            Family::V6 => 6,
            Family::Auto => 0,
        }
    }
}

/// Family of the address stored in a result (like `IPv6_regex.test(ip) ? "ipv6" : "ipv4"`).
fn family_of(ip: &IpAddr) -> Family {
    if ip.is_ipv6() { Family::V6 } else { Family::V4 }
}

#[derive(Clone, Debug, PartialEq)]
pub enum CacheSpec {
    DefaultPath,
    Path(PathBuf),
}

#[derive(Clone)]
pub struct Config {
    pub family: Family,
    /// How many agreeing answers are required before returning an address (like `ensure` in gip).
    pub ensure: usize,
    /// Global timeout (like `timeout` in gip).
    pub timeout: Duration,
    /// Raw timeout value in ms (for messages; the CLI accepts fractions).
    pub timeout_ms: f64,
    /// Max simultaneous sources; None = unlimited (like `concurrency` in gip).
    pub concurrency: Option<usize>,
    /// Retries of a failing source (like `retries` in gip).
    pub retries: usize,
    /// Logging per-source errors to stderr
    /// (always false in the CLI, as in cli.mjs; --verbose only shows error details).
    pub verbose: bool,
    pub detailed: bool,
    pub collect_all: bool,
    /// Cache-busting `_=<ts>` parameter in HTTP requests (like `noCache` in gip).
    pub no_cache: bool,
    /// User's own services (like `services` in gip; formatted when tasks are built).
    pub custom: Vec<String>,
    pub only_custom: bool,
    /// Domains to exclude (like `exclude` in gip; exact or parent-domain match).
    pub exclude: Vec<String>,
    pub http_v4: Vec<String>,
    pub http_v6: Vec<String>,
    /// STUN servers "host:port"; one by default, as in the original.
    pub stun: Vec<String>,
    /// OpenDNS echo source, only together with the built-in lists.
    pub dns_echo: bool,
    /// Local IPv6 address source, only together with the built-in lists.
    pub local_ipv6_source: bool,
    pub detect_cgnat: bool,
    pub cache: Option<CacheSpec>,
    pub cache_ttl_ms: Option<f64>,
}

impl Default for Config {
    fn default() -> Self {
        let owned = |l: &[&str]| l.iter().map(|x| x.to_string()).collect();
        Config {
            family: Family::Auto,
            ensure: 3,
            timeout: Duration::from_millis(10_000),
            timeout_ms: 10_000.0,
            concurrency: None,
            retries: 0,
            verbose: false,
            detailed: false,
            collect_all: false,
            no_cache: false,
            custom: Vec::new(),
            only_custom: false,
            exclude: Vec::new(),
            http_v4: owned(services::IPV4),
            http_v6: owned(services::IPV6),
            stun: owned(services::STUN),
            dns_echo: true,
            local_ipv6_source: true,
            detect_cgnat: false,
            cache: None,
            cache_ttl_ms: None,
        }
    }
}

// ---------------------------------------------------------------- errors and results

/// Structured error like in gip: stable `code` plus machine-readable details.
#[derive(Clone, Debug)]
pub struct YpError {
    pub code: String,
    pub message: String,
    pub ensure: Option<f64>,
    pub found: Vec<(IpAddr, usize)>,
    pub errors: Vec<String>,
    pub timeout: Option<f64>,
    pub max_ensure: Option<usize>,
    pub exclude: Vec<String>,
    pub ttl_ms: Option<f64>,
    pub type_name: Option<String>,
    pub concurrency: Option<f64>,
    pub retries: Option<f64>,
    pub sources: Option<Vec<SourceResult>>,
    pub cgnat: Option<CgnatInfo>,
}

impl YpError {
    fn new(code: &str, message: String) -> Self {
        YpError { code: code.to_string(), message, ensure: None, found: Vec::new(), errors: Vec::new(), timeout: None, max_ensure: None, exclude: Vec::new(), ttl_ms: None, type_name: None, concurrency: None, retries: None, sources: None, cgnat: None }
    }

    /// CLI error JSON: {"error":..,"code":.., ...details} (same key order as cli.mjs).
    pub fn to_json(&self) -> String {
        let mut parts = vec![format!("\"error\":{}", json_string(&self.message)), format!("\"code\":{}", json_string(&self.code))];
        if let Some(v) = self.ensure {
            parts.push(format!("\"ensure\":{}", fmt_js_num(v)));
        }
        if let Some(v) = self.max_ensure {
            parts.push(format!("\"maxEnsure\":{v}"));
        }
        if !self.found.is_empty() {
            let inner: Vec<String> = self.found.iter().map(|(ip, n)| format!("{}:{n}", json_string(&ip.to_string()))).collect();
            parts.push(format!("\"found\":{{{}}}", inner.join(",")));
        }
        if let Some(v) = self.timeout {
            parts.push(format!("\"timeout\":{}", fmt_js_num(v)));
        }
        if !self.exclude.is_empty() {
            let inner: Vec<String> = self.exclude.iter().map(|d| json_string(d)).collect();
            parts.push(format!("\"exclude\":[{}]", inner.join(",")));
        }
        if let Some(v) = self.ttl_ms {
            parts.push(format!("\"ttlMs\":{}", fmt_js_num(v)));
        }
        if let Some(t) = &self.type_name {
            parts.push(format!("\"type\":{}", json_string(t)));
        }
        if let Some(v) = self.concurrency {
            parts.push(format!("\"concurrency\":{}", fmt_js_num(v)));
        }
        if let Some(v) = self.retries {
            parts.push(format!("\"retries\":{}", fmt_js_num(v)));
        }
        if self.code == "ERR_YP_NOT_ENOUGH" || self.code == "ERR_YP_TIMEOUT" || self.code == "ERR_YP_NO_VALID_IP" {
            let inner: Vec<String> = self.errors.iter().map(|e| json_string(e)).collect();
            parts.push(format!("\"errors\":[{}]", inner.join(",")));
        }
        if let Some(sources) = &self.sources {
            let inner: Vec<String> = sources.iter().map(source_result_json).collect();
            parts.push(format!("\"sources\":[{}]", inner.join(",")));
        }
        if let Some(c) = &self.cgnat {
            parts.push(format!("\"cgnat\":{}", cgnat_json(c)));
        }
        format!("{{{}}}", parts.join(","))
    }
}

impl std::fmt::Display for YpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for YpError {}

#[derive(Clone, Debug)]
pub struct SourceResult {
    pub source: String,
    pub kind: String,
    pub family: u8,
    pub ip: Option<IpAddr>,
    pub error: Option<String>,
    pub latency_ms: Option<u64>,
    pub attempts: usize,
}

fn source_result_json(s: &SourceResult) -> String {
    let ip = s.ip.map(|i| json_string(&i.to_string())).unwrap_or_else(|| "null".into());
    let err = s.error.as_ref().map(|e| json_string(e)).unwrap_or_else(|| "null".into());
    let lat = s.latency_ms.map(|v| v.to_string()).unwrap_or_else(|| "null".into());
    format!("{{\"source\":{},\"kind\":{},\"family\":{},\"ip\":{},\"error\":{},\"latencyMs\":{},\"attempts\":{}}}", json_string(&s.source), json_string(&s.kind), s.family, ip, err, lat, s.attempts)
}

#[derive(Clone, Debug)]
pub struct CgnatInfo {
    pub router_ip: Option<IpAddr>,
    pub kind: &'static str,
}

fn cgnat_json(c: &CgnatInfo) -> String {
    let ip = c.router_ip.map(|i| json_string(&i.to_string())).unwrap_or_else(|| "null".into());
    format!("{{\"routerIp\":{},\"kind\":{},\"behindCgnat\":{}}}", ip, json_string(c.kind), c.kind == "cgnat")
}

#[derive(Clone, Debug)]
pub struct CachedInfo {
    pub ip: IpAddr,
    pub ts: u64,
    pub age_ms: u64,
}

#[derive(Clone, Debug)]
pub struct DetailedResult {
    pub ip: Option<IpAddr>,
    /// Votes in first-seen order (sorting by count is stable).
    pub votes: Vec<(IpAddr, usize)>,
    pub sources: Vec<SourceResult>,
    pub duration_ms: u64,
    pub cgnat: Option<CgnatInfo>,
    pub cached: Option<CachedInfo>,
}

impl DetailedResult {
    pub fn type_str(&self) -> Option<&'static str> {
        self.ip.map(|ip| if ip.is_ipv6() { "ipv6" } else { "ipv4" })
    }
    pub fn family_num(&self) -> u8 {
        self.ip.map(|ip| family_of(&ip).num()).unwrap_or(0)
    }
    /// Votes sorted from most to least confirmed.
    pub fn sorted_votes(&self) -> Vec<(IpAddr, usize)> {
        let mut v = self.votes.clone();
        v.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        v
    }
    pub fn to_json(&self) -> String {
        let mut parts = vec![format!("\"ip\":{}", self.ip.map(|i| json_string(&i.to_string())).unwrap_or_else(|| "null".into())), format!("\"type\":{}", self.type_str().map(json_string).unwrap_or_else(|| "null".into())), format!("\"family\":{}", self.family_num())];
        let votes: Vec<String> = self.sorted_votes().iter().map(|(ip, n)| format!("{{\"ip\":{},\"count\":{n}}}", json_string(&ip.to_string()))).collect();
        parts.push(format!("\"votes\":[{}]", votes.join(",")));
        let sources: Vec<String> = self.sources.iter().map(source_result_json).collect();
        parts.push(format!("\"sources\":[{}]", sources.join(",")));
        parts.push(format!("\"durationMs\":{}", self.duration_ms));
        if let Some(c) = &self.cgnat {
            parts.push(format!("\"cgnat\":{}", cgnat_json(c)));
        }
        if let Some(c) = &self.cached {
            parts.push(format!("\"cached\":{{\"ip\":{},\"type\":{},\"ts\":{},\"ageMs\":{}}}", json_string(&c.ip.to_string()), json_string(if c.ip.is_ipv6() { "ipv6" } else { "ipv4" }), c.ts, c.age_ms));
        }
        format!("{{{}}}", parts.join(","))
    }
}

// ---------------------------------------------------------------- small JSON/time helpers

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Number formatting like JSON.stringify: integers without a fraction, NaN/Infinity as null.
fn fmt_js_num(v: f64) -> String {
    if !v.is_finite() {
        return "null".into();
    }
    if v.fract() == 0.0 && v.abs() < 1e15 { format!("{}", v as i64) } else { format!("{v}") }
}

fn epoch_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// ISO 8601 UTC like `new Date(ts).toISOString()` (Hinnant's civil-from-days algorithm).
fn iso8601_utc(ms: u64) -> String {
    let days = (ms / 86_400_000) as i64;
    let rem = ms % 86_400_000;
    let (hh, mm, ss, frac) = (rem / 3_600_000, (rem % 3_600_000) / 60_000, (rem % 60_000) / 1_000, rem % 1_000);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{frac:03}Z")
}

// ---------------------------------------------------------------- disk cache

struct CacheSettings {
    path: PathBuf,
    ttl: Duration,
}

fn default_cache_path() -> PathBuf {
    let base = match std::env::var("XDG_CACHE_HOME") {
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v.trim()),
        _ => {
            let home = std::env::var("HOME").unwrap_or_default();
            PathBuf::from(home).join(".cache")
        }
    };
    base.join("yp").join("last-ip.json")
}

#[allow(clippy::result_large_err)]
fn validate_cache_ttl(ttl_ms: f64) -> Result<Duration, YpError> {
    if !ttl_ms.is_finite() || ttl_ms <= 0.0 {
        let mut e = YpError::new("ERR_YP_INVALID_CACHE_TTL", format!("Invalid cache TTL: {}. Expected a positive finite number of milliseconds.", fmt_js_num(ttl_ms)));
        e.ttl_ms = Some(ttl_ms);
        return Err(e);
    }
    Ok(Duration::from_secs_f64(ttl_ms / 1000.0))
}

#[allow(clippy::result_large_err)]
fn resolve_cache_settings(cfg: &Config) -> Result<Option<CacheSettings>, YpError> {
    let ttl_ms = cfg.cache_ttl_ms.unwrap_or(DEFAULT_CACHE_TTL_MS);
    match &cfg.cache {
        Some(spec) if !cfg.no_cache => {
            let ttl = validate_cache_ttl(ttl_ms)?;
            let path = match spec {
                CacheSpec::Path(p) => p.clone(),
                CacheSpec::DefaultPath => default_cache_path(),
            };
            Ok(Some(CacheSettings { path, ttl }))
        }
        _ => {
            // As in the original: a standalone cacheTtl is validated even without cache (unless noCache).
            if cfg.cache_ttl_ms.is_some() && !cfg.no_cache {
                validate_cache_ttl(ttl_ms)?;
            }
            Ok(None)
        }
    }
}

fn write_disk_cache(settings: &CacheSettings, ip: IpAddr) {
    // Cache write errors must never break resolution (as in gip).
    let _ = (|| -> std::io::Result<()> {
        if let Some(parent) = settings.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = format!("{{\"ip\":{},\"type\":{},\"ts\":{}}}", json_string(&ip.to_string()), json_string(if ip.is_ipv6() { "ipv6" } else { "ipv4" }), epoch_ms());
        std::fs::write(&settings.path, body)
    })();
}

fn json_extract_string(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let start = body.find(&pat)? + pat.len();
    let rest = body[start..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => out.push(chars.next()?),
            _ => out.push(c),
        }
    }
    None
}

fn json_extract_number(body: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\"");
    let start = body.find(&pat)? + pat.len();
    let rest = body[start..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-' | 'e' | 'E' | '+'))).unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

fn read_disk_cache(settings: &CacheSettings) -> Option<CachedInfo> {
    let body = std::fs::read_to_string(&settings.path).ok()?;
    let ip_text = json_extract_string(&body, "ip")?;
    let ip: IpAddr = ip_text.trim().parse().ok()?;
    let ts_f = json_extract_number(&body, "ts")?;
    if ts_f < 0.0 {
        return None;
    }
    let ts = ts_f as u64;
    let now = epoch_ms();
    let age = now.checked_sub(ts)?;
    if Duration::from_millis(age) > settings.ttl {
        return None;
    }
    Some(CachedInfo { ip, ts, age_ms: age })
}

// ---------------------------------------------------------------- tasks (sources)

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Kind {
    Http,
    Dns,
    Stun,
    Local,
}

impl Kind {
    fn as_str(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Dns => "dns",
            Kind::Stun => "stun",
            Kind::Local => "local",
        }
    }
}

#[derive(Clone)]
struct Task {
    kind: Kind,
    family: Family,
    label: String,
    /// URL for HTTP; host:port for STUN; empty otherwise.
    target: String,
}

/// Format a user service like the gip module: trim, and without
/// an http(s):// scheme prepend https:// (after stripping leading non-word characters).
fn format_custom_service(s: &str) -> String {
    let trimmed = s.trim();
    let lower = trimmed.to_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return trimmed.to_string();
    }
    let stripped: String = trimmed.trim_start_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).to_string();
    format!("https://{stripped}")
}

fn host_of(url: &str) -> String {
    url.parse::<http::Uri>().ok().and_then(|u| u.host().map(|h| h.to_lowercase())).unwrap_or_default()
}

/// Normalize an exclude entry like in gip: bare domain, "*.domain", or URL.
fn normalize_exclude_domain(entry: &str) -> String {
    let trimmed = entry.trim().to_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    let host = if trimmed.contains("://") {
        match trimmed.parse::<http::Uri>() {
            Ok(u) => u.host().unwrap_or("").to_string(),
            Err(_) => return String::new(),
        }
    } else {
        trimmed.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_string()
    };
    let host = host.strip_prefix("*.").unwrap_or(&host);
    host.trim_matches('.').to_string()
}

#[allow(clippy::result_large_err)]
fn build_tasks(cfg: &Config) -> Result<Vec<Task>, YpError> {
    let formatted_custom: Vec<String> = cfg.custom.iter().map(|s| format_custom_service(s)).collect();

    let http_task = |url: &str, fam: Family| Task { kind: Kind::Http, family: fam, label: url.to_string(), target: url.to_string() };

    let mut builtin: Vec<Task> = Vec::new();
    match cfg.family {
        Family::V4 => builtin.extend(cfg.http_v4.iter().map(|u| http_task(u, Family::V4))),
        Family::V6 => builtin.extend(cfg.http_v6.iter().map(|u| http_task(u, Family::V6))),
        Family::Auto => {
            builtin.extend(cfg.http_v4.iter().map(|u| http_task(u, Family::V4)));
            builtin.extend(cfg.http_v6.iter().map(|u| http_task(u, Family::V6)));
        }
    }

    // Non-HTTP sources only together with the built-in lists (as in gip).
    let wants_v4 = cfg.family != Family::V6;
    let wants_v6 = cfg.family != Family::V4;
    if wants_v4 && !cfg.http_v4.is_empty() {
        if cfg.dns_echo {
            builtin.push(Task { kind: Kind::Dns, family: Family::V4, label: "myip.opendns.com (OpenDNS DNS)".into(), target: String::new() });
        }
        for hp in &cfg.stun {
            builtin.push(Task { kind: Kind::Stun, family: Family::V4, label: format!("{} (STUN)", hp.rsplit_once(':').map(|(h, _)| h).unwrap_or(hp)), target: hp.clone() });
        }
    }
    if wants_v6 && !cfg.http_v6.is_empty() {
        if cfg.dns_echo {
            builtin.push(Task { kind: Kind::Dns, family: Family::V6, label: "myip.opendns.com (OpenDNS DNS)".into(), target: String::new() });
        }
        for hp in &cfg.stun {
            builtin.push(Task { kind: Kind::Stun, family: Family::V6, label: format!("{} (STUN)", hp.rsplit_once(':').map(|(h, _)| h).unwrap_or(hp)), target: hp.clone() });
        }
        if cfg.local_ipv6_source {
            builtin.push(Task { kind: Kind::Local, family: Family::V6, label: "local interface".into(), target: String::new() });
        }
    }

    if cfg.only_custom && formatted_custom.is_empty() {
        return Err(YpError::new("ERR_YP_NO_CUSTOM_SERVICES", "onlyCustomServices requires at least one custom service passed in \"services\"".into()));
    }

    let builtin_urls: HashSet<String> = builtin.iter().filter(|t| t.kind == Kind::Http).map(|t| t.target.clone()).collect();
    let custom_tasks: Vec<Task> = formatted_custom.iter().filter(|url| cfg.only_custom || !builtin_urls.contains(*url)).map(|url| http_task(url, cfg.family)).collect();

    let mut seen: HashSet<(Kind, u8, String)> = HashSet::new();
    let mut tasks: Vec<Task> = Vec::new();
    let merged: Vec<Task> = if cfg.only_custom { custom_tasks } else { builtin.into_iter().chain(custom_tasks).collect() };
    for task in merged {
        if seen.insert((task.kind, task.family.num(), task.label.clone())) {
            tasks.push(task);
        }
    }

    let excluded: Vec<String> = cfg.exclude.iter().map(|e| normalize_exclude_domain(e)).filter(|d| !d.is_empty()).collect();
    if !excluded.is_empty() {
        tasks.retain(|task| {
            if task.kind != Kind::Http {
                return true;
            }
            let host = host_of(&task.target);
            !excluded.iter().any(|d| &host == d || host.ends_with(&format!(".{d}")))
        });
    }

    if tasks.is_empty() {
        let mut e = YpError::new("ERR_YP_NO_SERVICES_LEFT", "No services left after applying the exclude filter".into());
        e.exclude = excluded;
        return Err(e);
    }
    if cfg.ensure > tasks.len() {
        let mut e = YpError::new("ERR_YP_ENSURE_TOO_LARGE", format!("Maximum ensure count is {}", tasks.len()));
        e.ensure = Some(cfg.ensure as f64);
        e.max_ensure = Some(tasks.len());
        return Err(e);
    }
    Ok(tasks)
}

// ---------------------------------------------------------------- running sources

fn error_chain_text(e: &(dyn std::error::Error + 'static)) -> String {
    let mut parts = vec![e.to_string()];
    let mut src = e.source();
    while let Some(s) = src {
        parts.push(s.to_string());
        src = s.source();
    }
    parts.join(": ")
}

/// Map hyper errors to Node-style messages (including ENOTFOUND-style codes,
/// which `friendlyErrorLines` in the original CLI looks for).
fn node_like_http_error(e: &(dyn std::error::Error + 'static), is_connect: bool, is_timeout: bool) -> String {
    let chain_full = error_chain_text(e);
    let chain = chain_full.to_lowercase();
    if is_timeout || chain.contains("timed out") {
        return format!("ETIMEDOUT: {chain_full}");
    }
    if is_connect {
        let code = if chain.contains("connection refused") {
            "ECONNREFUSED"
        } else if chain.contains("network is unreachable") {
            "ENETUNREACH"
        } else if chain.contains("address family not supported") {
            "EAFNOSUPPORT"
        } else if chain.contains("temporary failure in name resolution") {
            "EAI_AGAIN"
        } else {
            "ENOTFOUND"
        };
        return format!("{code}: {chain_full}");
    }
    if chain.contains("connection closed") {
        return "Connection closed before response completed".into();
    }
    chain_full
}

type HttpClient = hyper_util::client::legacy::Client<hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>, http_body_util::Full<hyper::body::Bytes>>;

// The ring provider has no post-quantum key exchange; that is a deliberate
// size trade-off (aws-lc-rs roughly doubles the binary), acceptable here
// because the payload is a public IP address over otherwise normal TLS.
#[allow(deprecated)]
fn build_http_client(family: Family) -> Result<HttpClient, String> {
    let mut connector = hyper_util::client::legacy::connect::HttpConnector::new();
    // HttpsConnector delegates the raw TCP connection to this connector
    // for https URIs too, so it must not reject non-http schemes itself.
    connector.enforce_http(false);
    connector.set_nodelay(true);
    if family != Family::Auto {
        connector.set_local_address(Some(family.unspecified()));
    }
    let connector = hyper_rustls::HttpsConnectorBuilder::new().with_provider_and_native_roots(std::sync::Arc::new(rustls::crypto::ring::default_provider())).map_err(|e| e.to_string())?.https_or_http().enable_http1().wrap_connector(connector);
    Ok(hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new()).build(connector))
}

fn resolve_redirect(base: &str, location: &str) -> String {
    let lower = location.to_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return location.to_string();
    }
    let Some(scheme_end) = base.find("://") else {
        return location.to_string();
    };
    let scheme = &base[..scheme_end];
    let rest = &base[scheme_end + 3..];
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if let Some(absolute) = location.strip_prefix("//") {
        return format!("{scheme}://{absolute}");
    }
    if location.starts_with('/') {
        return format!("{scheme}://{authority}{location}");
    }
    let dir = match path.rfind('/') {
        Some(i) => &path[..i],
        None => "",
    };
    format!("{scheme}://{authority}{dir}/{location}")
}

#[allow(clippy::too_many_arguments)]
async fn hyper_request_text(client: &HttpClient, method: http::Method, url_str: &str, headers: &[(String, String)], body: Option<hyper::body::Bytes>, max_redirects: usize, max_bytes: usize, timeout_dur: Duration) -> Result<String, String> {
    use http_body_util::BodyExt as _;
    let fut = async {
        let mut url = url_str.to_string();
        let mut method = method;
        let mut body = body;
        let mut redirects_left = max_redirects;
        loop {
            let uri: http::Uri = url.parse().map_err(|_| "Invalid URL".to_string())?;
            let mut builder = http::Request::builder().method(method.clone()).uri(uri);
            for (name, value) in headers {
                builder = builder.header(name.as_str(), value.as_str());
            }
            let req = builder.body(http_body_util::Full::new(body.clone().unwrap_or_default())).map_err(|e| e.to_string())?;
            let mut resp = client.request(req).await.map_err(|e| node_like_http_error(&e, e.is_connect(), false))?;
            let status = resp.status();
            if status.is_redirection() {
                let location = resp.headers().get(http::header::LOCATION).and_then(|v| v.to_str().ok()).map(|s| s.to_string());
                if let Some(loc) = location {
                    if redirects_left == 0 {
                        return Err("Too many redirects".into());
                    }
                    url = resolve_redirect(&url, &loc);
                    redirects_left -= 1;
                    if matches!(status.as_u16(), 301..=303) {
                        method = http::Method::GET;
                        body = None;
                    }
                    continue;
                }
            }
            if !status.is_success() {
                return Err(format!("HTTP {}", status.as_u16()));
            }
            let mut buf: Vec<u8> = Vec::with_capacity(64);
            while let Some(frame) = resp.body_mut().frame().await {
                let frame = frame.map_err(|e| node_like_http_error(&e, false, e.is_timeout()))?;
                if let Ok(chunk) = frame.into_data() {
                    buf.extend_from_slice(&chunk);
                    if buf.len() > max_bytes {
                        return Err("Response too large".into());
                    }
                }
            }
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
    };
    match timeout(timeout_dur, fut).await {
        Ok(result) => result,
        Err(_) => Err("ETIMEDOUT: operation timed out".into()),
    }
}

async fn http_text(client: &HttpClient, url_str: &str, no_cache: bool, timeout_dur: Duration) -> Result<String, String> {
    let url = if no_cache {
        let (main, fragment) = match url_str.find('#') {
            Some(i) => (&url_str[..i], &url_str[i..]),
            None => (url_str, ""),
        };
        let sep = if main.contains('?') { "&" } else { "?" };
        format!("{main}{sep}_={}{fragment}", epoch_ms())
    } else {
        url_str.to_string()
    };
    let text = hyper_request_text(client, http::Method::GET, &url, &[], None, MAX_REDIRECTS, MAX_RESPONSE_LENGTH, timeout_dur).await?;
    Ok(text.trim().to_string())
}

// ---------------------------------------------------------------- STUN (RFC 5389)

const MAGIC: u32 = 0x2112_A442;

async fn stun_ip(hostport: &str, fam: Family) -> Result<IpAddr, String> {
    let server: SocketAddr = tokio::net::lookup_host(hostport).await.map_err(|e| e.to_string())?.find(|a| fam.matches(&a.ip())).ok_or_else(|| "no address of requested family".to_string())?;

    let sock = UdpSocket::bind((fam.unspecified(), 0)).await.map_err(|e| e.to_string())?;
    sock.connect(server).await.map_err(|e| e.to_string())?;

    let txid: [u8; 12] = rand::random();
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    req[8..20].copy_from_slice(&txid);
    sock.send(&req).await.map_err(|e| e.to_string())?;

    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
    parse_binding_response(&buf[..n], &txid)
}

fn parse_binding_response(pkt: &[u8], txid: &[u8; 12]) -> Result<IpAddr, String> {
    if pkt.len() < 20 || u16::from_be_bytes([pkt[0], pkt[1]]) != 0x0101 || pkt[4..8] != MAGIC.to_be_bytes() || &pkt[8..20] != txid {
        return Err("Invalid STUN response".into());
    }
    let end = (20 + u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    let mut attrs = &pkt[20..end];
    while attrs.len() >= 4 {
        let ty = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = u16::from_be_bytes([attrs[2], attrs[3]]) as usize;
        let Some(val) = attrs.get(4..4 + len) else { break };
        if ty == 0x0020 {
            return decode_xor_addr(val, txid).ok_or_else(|| "Invalid STUN response".to_string());
        }
        attrs = attrs.get((4 + ((len + 3) & !3))..).unwrap_or(&[]);
    }
    Err("STUN response without XOR-MAPPED-ADDRESS".into())
}

fn decode_xor_addr(v: &[u8], txid: &[u8; 12]) -> Option<IpAddr> {
    match (v.get(1), v.len()) {
        (Some(0x01), 8..) => {
            let m = MAGIC.to_be_bytes();
            let a = [v[4] ^ m[0], v[5] ^ m[1], v[6] ^ m[2], v[7] ^ m[3]];
            Some(Ipv4Addr::from(a).into())
        }
        (Some(0x02), 20..) => {
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&MAGIC.to_be_bytes());
            mask[4..].copy_from_slice(txid);
            let mut a: [u8; 16] = v[4..20].try_into().ok()?;
            a.iter_mut().zip(mask).for_each(|(b, m)| *b ^= m);
            Some(Ipv6Addr::from(a).into())
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- DNS echo (OpenDNS)

fn build_dns_query(id: u16, fam: Family) -> Vec<u8> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    q.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    q.extend_from_slice(&[0, 0, 0, 0]); // ancount, nscount, arcount
    for label in ["myip", "opendns", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    let qtype: u16 = if fam == Family::V6 { 28 } else { 1 };
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

/// Position just after a DNS name (handling 0xC0 compression pointers).
fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let b = *pkt.get(pos)?;
        if b == 0 {
            return Some(pos + 1);
        }
        if b & 0xC0 == 0xC0 {
            return pkt.get(pos + 1).map(|_| pos + 2);
        }
        pos += 1 + b as usize;
        if pos >= pkt.len() {
            return None;
        }
    }
}

fn parse_dns_response(pkt: &[u8], fam: Family) -> Option<IpAddr> {
    if pkt.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_dns_name(pkt, pos)?;
        pos += 4;
    }
    let want: u16 = if fam == Family::V6 { 28 } else { 1 };
    for _ in 0..an {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let ty = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if ty == want {
            let rdata = &pkt[pos..pos + rdlen];
            return match (fam, rdata.len()) {
                (Family::V6, 16) => Some(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?).into()),
                (Family::V4, 4) => Some(Ipv4Addr::from(<[u8; 4]>::try_from(rdata).ok()?).into()),
                _ => None,
            };
        }
        pos += rdlen;
    }
    None
}

async fn dns_echo_ip(fam: Family, budget: Duration) -> Result<IpAddr, String> {
    let servers: &[&str] = if fam == Family::V6 { &["[2620:119:35::35]:53", "[2620:119:53::53]:53"] } else { &["208.67.222.222:53", "208.67.220.220:53"] };
    let deadline = Instant::now() + budget;
    let mut last_err = "DNS echo returned no addresses".to_string();
    for server_str in servers {
        let server: SocketAddr = match server_str.parse() {
            Ok(a) => a,
            Err(e) => {
                last_err = e.to_string();
                continue;
            }
        };
        let query = build_dns_query(rand::random::<u16>(), fam);
        let attempt = async {
            let sock = UdpSocket::bind((fam.unspecified(), 0)).await.map_err(|e| e.to_string())?;
            sock.connect(server).await.map_err(|e| e.to_string())?;
            sock.send(&query).await.map_err(|e| e.to_string())?;
            let mut buf = [0u8; 512];
            let n = sock.recv(&mut buf).await.map_err(|e| e.to_string())?;
            parse_dns_response(&buf[..n], fam).ok_or_else(|| "DNS echo returned no addresses".to_string())
        };
        match timeout_at(deadline, attempt).await {
            Ok(Ok(ip)) => return Ok(ip),
            Ok(Err(e)) => last_err = e,
            Err(_) => return Err("DNS echo timeout".into()),
        }
    }
    Err(last_err)
}

// ---------------------------------------------------------------- local IPv6 address

/// Parser for /proc/net/if_inet6 contents: first global address (like localIPv6 in gip).
fn parse_local_ipv6(text: &str) -> Option<Ipv6Addr> {
    for line in text.lines() {
        let mut f = line.split_whitespace();
        let (Some(addr_hex), _, _, Some(scope_hex)) = (f.next(), f.next(), f.next(), f.next()) else {
            continue;
        };
        if u32::from_str_radix(scope_hex, 16).unwrap_or(1) != 0 {
            continue; // global scope only (Node skips addresses with a scopeid)
        }
        if addr_hex.len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&addr_hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => bytes[i] = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let addr = Ipv6Addr::from(bytes);
        let seg0 = addr.segments()[0];
        if addr.is_loopback() || addr.is_unspecified() {
            continue;
        }
        if seg0 & 0xffc0 == 0xfe80 {
            continue; // link-local fe80::/10
        }
        if seg0 & 0xfe00 == 0xfc00 {
            continue; // unique-local fc00::/7
        }
        return Some(addr);
    }
    None
}

#[cfg(target_os = "linux")]
fn local_ipv6() -> Option<Ipv6Addr> {
    std::fs::read_to_string("/proc/net/if_inet6").ok().and_then(|t| parse_local_ipv6(&t))
}

#[cfg(not(target_os = "linux"))]
fn local_ipv6() -> Option<Ipv6Addr> {
    None
}

// ---------------------------------------------------------------- running a single source

struct TaskOutcome {
    result: Result<IpAddr, String>,
    attempts: usize,
    latency_ms: u64,
}

async fn run_source_once(task: &Task, clients: &HashMap<Family, HttpClient>, cfg: &Config) -> Result<String, String> {
    match task.kind {
        Kind::Http => {
            let client = clients.get(&task.family).ok_or("no http client")?;
            http_text(client, &task.target, cfg.no_cache, cfg.timeout).await
        }
        Kind::Dns => {
            let budget = cfg.timeout.min(Duration::from_secs(5));
            match timeout(budget, dns_echo_ip(task.family, budget)).await {
                Ok(Ok(ip)) => Ok(ip.to_string()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("DNS echo timeout".into()),
            }
        }
        Kind::Stun => {
            let budget = cfg.timeout.min(Duration::from_secs(5));
            match timeout(budget, stun_ip(&task.target, task.family)).await {
                Ok(Ok(ip)) => Ok(ip.to_string()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("STUN timeout".into()),
            }
        }
        Kind::Local => local_ipv6().map(|ip| ip.to_string()).ok_or_else(|| "No global IPv6 address on local interfaces".to_string()),
    }
}

async fn run_task(index: usize, task: Task, clients: std::sync::Arc<HashMap<Family, HttpClient>>, cfg: std::sync::Arc<Config>) -> (usize, TaskOutcome) {
    let started = Instant::now();
    let mut attempts = 0usize;
    let mut result: Result<IpAddr, String> = Err("no attempt".into());
    for attempt in 1..=(cfg.retries + 1) {
        attempts = attempt;
        match run_source_once(&task, &clients, &cfg).await {
            Ok(raw) => {
                // An invalid response is NOT retried (as in gip).
                result = match raw.trim().parse::<IpAddr>() {
                    Ok(ip) if cfg.family.accepts(&ip) => Ok(ip),
                    _ => Err("Invalid IP address in response".into()),
                };
                break;
            }
            Err(e) => {
                if attempt <= cfg.retries {
                    tokio::time::sleep(Duration::from_millis(100 * attempt as u64)).await;
                    result = Err(e);
                    continue;
                }
                result = Err(e);
            }
        }
    }
    (index, TaskOutcome { result, attempts, latency_ms: started.elapsed().as_millis() as u64 })
}

// ---------------------------------------------------------------- UPnP / CGNAT detection

fn classify_router_ip(ip: Option<IpAddr>) -> &'static str {
    let Some(ip) = ip else { return "unavailable" };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b] = [v4.octets()[0], v4.octets()[1]];
            if a == 100 && (64..=127).contains(&b) {
                "cgnat" // 100.64.0.0/10
            } else if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || a == 127 {
                "private"
            } else {
                "public"
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            if seg0 & 0xffc0 == 0xfe80 || seg0 & 0xfe00 == 0xfc00 || v6.is_loopback() { "private" } else { "public" }
        }
    }
}

fn cgnat_report(router_ip: Option<IpAddr>) -> CgnatInfo {
    let kind = classify_router_ip(router_ip);
    CgnatInfo { router_ip, kind }
}

fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let end = text[start..].find(&close)? + start;
    Some(text[start..end].to_string())
}

fn xml_tag_ci(text: &str, tag: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let open = format!("<{}>", tag.to_lowercase());
    let close = format!("</{}>", tag.to_lowercase());
    let start = lower.find(&open)? + open.len();
    let end = lower[start..].find(&close)? + start;
    Some(text[start..end].to_string())
}

async fn upnp_http_text(deadline: Instant, method: http::Method, url: &str, headers: Vec<(String, String)>, body: Option<String>, max_bytes: usize) -> Result<String, String> {
    let client = build_http_client(Family::Auto)?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    hyper_request_text(&client, method, url, &headers, body.map(hyper::body::Bytes::from), 10, max_bytes, remaining).await
}

async fn ssdp_discover(deadline: Instant) -> Result<String, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
    let _ = sock.set_ttl(2);
    let discovery = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
    sock.send_to(discovery.as_bytes(), "239.255.255.250:1900").await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2048];
    loop {
        let n = match timeout_at(deadline, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => n,
            Ok(Err(e)) => return Err(e.to_string()),
            Err(_) => return Err("SSDP discovery timed out".into()),
        };
        let text = String::from_utf8_lossy(&buf[..n]);
        for line in text.lines() {
            if line.len() > 9 && line[..9].eq_ignore_ascii_case("location:") {
                return Ok(line[9..].trim().to_string());
            }
        }
    }
}

async fn get_router_wan_ip(budget: Duration) -> Result<IpAddr, String> {
    let deadline = Instant::now() + budget;
    let check_remaining = |deadline: Instant| -> Result<(), String> { if Instant::now() >= deadline { Err("Router query timed out".into()) } else { Ok(()) } };
    let ssdp_deadline = (Instant::now() + Duration::from_millis(2500)).min(deadline);
    let description_url = ssdp_discover(ssdp_deadline).await?;
    check_remaining(deadline)?;
    let description = upnp_http_text(deadline, http::Method::GET, &description_url, Vec::new(), None, 131_072).await?;

    let mut service: Option<(String, String)> = None;
    let mut rest = description.as_str();
    while let Some(s) = rest.find("<service>") {
        let after = &rest[s + "<service>".len()..];
        let Some(e) = after.find("</service>") else { break };
        let block = &after[..e];
        if let (Some(st), Some(cu)) = (xml_tag(block, "serviceType"), xml_tag(block, "controlURL"))
            && (st.contains("WANPPPConnection") || st.contains("WANIPConnection"))
        {
            service = Some((st.trim().to_string(), cu.trim().to_string()));
            break;
        }
        rest = &after[e + "</service>".len()..];
    }
    let (service_type, control_url_raw) = service.ok_or_else(|| "No WAN connection service in router description".to_string())?;

    let url_base = xml_tag_ci(&description, "URLBase");
    let base = url_base.as_deref().unwrap_or(&description_url);
    let control_url = resolve_redirect(base, &control_url_raw);

    check_remaining(deadline)?;
    let soap_body = format!("<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:GetExternalIPAddress xmlns:u=\"{service_type}\"></u:GetExternalIPAddress></s:Body></s:Envelope>");
    let answer = upnp_http_text(deadline, http::Method::POST, &control_url, vec![("Content-Type".to_string(), "text/xml; charset=\"utf-8\"".to_string()), ("SOAPAction".to_string(), format!("\"{service_type}#GetExternalIPAddress\""))], Some(soap_body), 16_384).await?;
    let ip_text = xml_tag(&answer, "NewExternalIPAddress").map(|t| t.trim().to_string()).unwrap_or_default();
    ip_text.parse::<IpAddr>().map_err(|_| "Router returned an invalid WAN address".to_string())
}

// ---------------------------------------------------------------- main run (run_detailed)

fn sorted_desc(votes: &[(IpAddr, usize)]) -> Vec<(IpAddr, usize)> {
    let mut v = votes.to_vec();
    v.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    v
}

#[allow(clippy::result_large_err)]
pub async fn run_detailed(cfg: &Config) -> Result<DetailedResult, YpError> {
    if cfg.ensure < 1 {
        let mut e = YpError::new("ERR_YP_INVALID_ENSURE", format!("Invalid ensure count: {}. Expected a positive integer.", fmt_js_num(cfg.ensure as f64)));
        e.ensure = Some(cfg.ensure as f64);
        return Err(e);
    }
    if !cfg.timeout_ms.is_finite() || cfg.timeout_ms <= 0.0 {
        let mut e = YpError::new("ERR_YP_INVALID_TIMEOUT", format!("Invalid timeout: {}. Expected a positive finite number of milliseconds.", fmt_js_num(cfg.timeout_ms)));
        e.timeout = Some(cfg.timeout_ms);
        return Err(e);
    }
    if let Some(c) = cfg.concurrency
        && c < 1
    {
        let mut e = YpError::new("ERR_YP_INVALID_CONCURRENCY", format!("Invalid concurrency: {c}. Expected a positive integer."));
        e.concurrency = Some(c as f64);
        return Err(e);
    }
    let disk_cache = resolve_cache_settings(cfg)?;
    let tasks = build_tasks(cfg)?;

    let mut sources: Vec<SourceResult> = tasks.iter().map(|t| SourceResult { source: t.label.clone(), kind: t.kind.as_str().to_string(), family: t.family.num(), ip: None, error: None, latency_ms: None, attempts: 0 }).collect();

    let started = Instant::now();
    let mut cgnat_handle = if cfg.detect_cgnat {
        let budget = cfg.timeout.min(Duration::from_secs(4));
        Some(tokio::spawn(async move {
            match get_router_wan_ip(budget).await {
                Ok(ip) => cgnat_report(Some(ip)),
                Err(_) => cgnat_report(None),
            }
        }))
    } else {
        None
    };

    // One client per family: a local 0.0.0.0/[::] address forces the family even for
    // dual-stack hosts. Deliberately no User-Agent and no environment proxy,
    // just like node:http in the original. Redirects: max 5.
    let mut clients: HashMap<Family, HttpClient> = HashMap::new();
    for fam in [Family::V4, Family::V6, Family::Auto] {
        let client = build_http_client(fam).map_err(|e| YpError::new("ERR_YP_ERROR", e))?;
        clients.insert(fam, client);
    }
    let clients = std::sync::Arc::new(clients);
    let cfg_arc = std::sync::Arc::new(cfg.clone());

    let limit = cfg.concurrency.unwrap_or(usize::MAX);
    let mut queue: VecDeque<(usize, Task)> = tasks.into_iter().enumerate().collect();
    let mut jobs: JoinSet<(usize, TaskOutcome)> = JoinSet::new();
    let mut starts: HashMap<usize, Instant> = HashMap::new();
    let mut recorded = vec![false; sources.len()];
    let mut votes: Vec<(IpAddr, usize)> = Vec::new();
    let mut errors_list: Vec<String> = Vec::new();
    let deadline = started + cfg.timeout;
    let mut timed_out = false;
    let mut success: Option<IpAddr> = None;

    loop {
        while success.is_none() && jobs.len() < limit {
            let Some((idx, task)) = queue.pop_front() else { break };
            starts.insert(idx, Instant::now());
            jobs.spawn(run_task(idx, task, clients.clone(), cfg_arc.clone()));
        }
        if jobs.is_empty() {
            break;
        }
        match timeout_at(deadline, jobs.join_next()).await {
            Err(_) => {
                timed_out = true;
                break;
            }
            Ok(None) => break,
            Ok(Some(Ok((idx, outcome)))) => {
                recorded[idx] = true;
                sources[idx].latency_ms = Some(outcome.latency_ms);
                sources[idx].attempts = outcome.attempts;
                match outcome.result {
                    Ok(ip) => {
                        sources[idx].ip = Some(ip);
                        let count = match votes.iter_mut().find(|(v, _)| *v == ip) {
                            Some((_, n)) => {
                                *n += 1;
                                *n
                            }
                            None => {
                                votes.push((ip, 1));
                                1
                            }
                        };
                        if !cfg.collect_all && count >= cfg.ensure {
                            success = Some(ip);
                            break;
                        }
                    }
                    Err(msg) => {
                        sources[idx].error = Some(msg.clone());
                        if cfg.verbose {
                            eprintln!("[yp] fetch error ({}): {}", sources[idx].source, msg);
                        }
                        if errors_list.len() < 50 && !errors_list.contains(&msg) {
                            errors_list.push(msg);
                        }
                    }
                }
            }
            Ok(Some(Err(_))) => {}
        }
    }

    let settle = Instant::now();
    jobs.abort_all();
    // Give aborted tasks a brief chance to unwind cooperatively; anything
    // still running after that (e.g. a blocking DNS lookup inside the
    // STUN source) is left to shutdown_background in main.
    {
        let drain_deadline = Instant::now() + Duration::from_millis(100);
        while !jobs.is_empty() {
            match timeout_at(drain_deadline, jobs.join_next()).await {
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
    }
    for (idx, start) in &starts {
        if !recorded[*idx] {
            sources[*idx].latency_ms = Some(settle.duration_since(*start).as_millis() as u64);
            sources[*idx].attempts = 1;
        }
    }
    let duration_ms = started.elapsed().as_millis() as u64;

    let cgnat_info: Option<CgnatInfo> = match cgnat_handle.take() {
        // Failure and report runs wait for the full router answer.
        Some(h) if success.is_none() || (cfg.detailed && cfg.collect_all) => Some(h.await.unwrap_or_else(|_| cgnat_report(None))),
        // Ordinary detailed runs (the CLI always runs detailed) only wait
        // briefly: a fast local router still lands in the report, while a
        // slow or absent router must not delay the already-known address.
        Some(mut h) if cfg.detailed => match timeout(Duration::from_millis(300), &mut h).await {
            Ok(result) => Some(result.unwrap_or_else(|_| cgnat_report(None))),
            Err(_) => {
                h.abort();
                Some(cgnat_report(None))
            }
        },
        Some(h) => {
            h.abort();
            Some(cgnat_report(None))
        }
        None => None,
    };

    let make_result = |ip: Option<IpAddr>, votes: Vec<(IpAddr, usize)>, sources: Vec<SourceResult>, cached: Option<CachedInfo>| DetailedResult { ip, votes, sources, duration_ms, cgnat: cgnat_info.clone(), cached };

    if let Some(ip) = success {
        if let Some(settings) = &disk_cache {
            write_disk_cache(settings, ip);
        }
        return Ok(make_result(Some(ip), votes, sources, None));
    }

    let sorted = sorted_desc(&votes);
    let winner = sorted.first().copied();

    if cfg.collect_all && cfg.detailed {
        return Ok(make_result(winner.map(|(ip, _)| ip), votes, sources, None));
    }
    if cfg.collect_all
        && let Some((wip, n)) = winner
        && n >= cfg.ensure
    {
        if let Some(settings) = &disk_cache {
            write_disk_cache(settings, wip);
        }
        return Ok(make_result(Some(wip), votes, sources, None));
    }

    if let Some(settings) = &disk_cache
        && let Some(cached) = read_disk_cache(settings)
    {
        match votes.iter_mut().find(|(v, _)| *v == cached.ip) {
            Some((_, n)) => *n += 1,
            None => votes.push((cached.ip, 1)),
        }
        sources.push(SourceResult { source: "cache".into(), kind: "cache".into(), family: family_of(&cached.ip).num(), ip: Some(cached.ip), error: None, latency_ms: Some(0), attempts: 0 });
        let ip = cached.ip;
        return Ok(make_result(Some(ip), votes, sources, Some(cached)));
    }

    let mut err = if !votes.is_empty() {
        let found_str = sorted.iter().map(|(ip, n)| format!("{ip} ({n})")).collect::<Vec<_>>().join(", ");
        let mut e = YpError::new("ERR_YP_NOT_ENOUGH", format!("Not enough IP addresses found to meet ensure count of {}. Found: {}", cfg.ensure, found_str));
        e.ensure = Some(cfg.ensure as f64);
        e.found = sorted;
        e.errors = errors_list;
        e
    } else if timed_out {
        let mut e = YpError::new("ERR_YP_TIMEOUT", format!("No valid IP addresses found within {}ms timeout", fmt_js_num(cfg.timeout_ms)));
        e.timeout = Some(cfg.timeout_ms);
        e.errors = errors_list;
        e
    } else {
        let suffix = if errors_list.is_empty() { String::new() } else { format!(": {}", errors_list.iter().take(3).cloned().collect::<Vec<_>>().join("; ")) };
        let mut e = YpError::new("ERR_YP_NO_VALID_IP", format!("No valid IP addresses found. All services failed{suffix}"));
        e.errors = errors_list;
        e
    };
    if cfg.detailed {
        err.sources = Some(sources);
    }
    if cfg.detect_cgnat {
        err.cgnat = cgnat_info;
    }
    Err(err)
}

/// Simplicity matching the original API: just the address (no details).
#[allow(clippy::result_large_err)]
pub async fn get_ip(cfg: &Config) -> Result<IpAddr, YpError> {
    match run_detailed(cfg).await {
        Ok(r) => r.ip.ok_or_else(|| YpError::new("ERR_YP_NO_VALID_IP", "No valid IP addresses found".into())),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------- CLI

const USAGE: &str = r##"Usage: yp [options]

Options:
  --ensure, -e <n>              Matching responses required before returning (default: 3)
  --type, -t <ipv4|ipv6|automatic>
                                IP version to retrieve (default: automatic)
  --timeout <ms>                Global timeout in milliseconds (default: 10000)
  --services, -s <url...>       Service URLs to add (or the only ones with --only-custom-services)
  --only-custom-services        Use only the services passed via --services
  --exclude <domain...>         Skip services whose domain matches (subdomains included)
  --no-cache, --nocache, -n     Append a cache-busting parameter to every request
  --json                        Machine-readable JSON output (errors as JSON on stderr)
  --verbose                     Show technical error details on failure
  --diagnose                    Report every source's answer, speed and failures, then exit
  --both                        Print both the IPv4 and the IPv6 result (labelled lines)
  --concurrency <n>             Query at most <n> sources at the same time
  --retries <n>                 Retry each failing source up to <n> times
  --detect-cgnat                Ask the router (UPnP) for its WAN address; CGNAT state shown with --verbose
  --cache                       Remember the result on disk; reuse it when all services fail
  --cache-file <path>           Cache file path (implies --cache)
  --cache-ttl <ms>              How long a cached result stays usable (default: 86400000)
  --version, -v                 Print version and exit
  --completion <shell>          Print a bash/zsh/fish completion script and exit
  --help, -h                    Print this help and exit

Exit codes: 0 on success, 1 on usage errors and runtime failures.
"##;

const COMPLETION_FLAGS: &str = "--ensure --type --timeout --services --only-custom-services --exclude --no-cache --nocache --json --verbose --diagnose --both --concurrency --retries --detect-cgnat --cache --cache-file --cache-ttl --completion --version --help -e -t -s -n -v -h";

fn completion_script(shell: &str) -> Option<String> {
    // The bash template contains ${COMPLETION_FLAGS} -- substituted like in JS.
    match shell {
        "bash" => Some(
            r##"# bash completion for yp
_yp() {
  local cur prev
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  case "$prev" in
    --type|-t)
      COMPREPLY=( $(compgen -W "ipv4 ipv6 automatic" -- "$cur") )
      return 0 ;;
    --completion)
      COMPREPLY=( $(compgen -W "bash zsh fish" -- "$cur") )
      return 0 ;;
    --ensure|-e|--timeout|--concurrency|--retries|--cache-ttl)
      return 0 ;;
  esac
  if [[ "$cur" == -* ]]; then
    COMPREPLY=( $(compgen -W "__FLAGS__" -- "$cur") )
  fi
  return 0
}
complete -F _yp -o default yp
"##
            .replace("__FLAGS__", COMPLETION_FLAGS),
        ),
        "zsh" => Some(
            r##"#compdef yp
_yp() {
  _arguments -S \
    '-e[Matching responses required]:number:' \
    '--ensure=[Matching responses required]:number:' \
    '-t[IP version to retrieve]:(ipv4 ipv6 automatic)' \
    '--type=[IP version to retrieve]:(ipv4 ipv6 automatic)' \
    '--timeout=[Global timeout in milliseconds]:milliseconds:' \
    '-s[Add service URLs]:url:' \
    '--services=[Add service URLs]:url:' \
    '--only-custom-services[Use only the services passed via --services]' \
    '--exclude=[Drop services by domain]:domain:' \
    '-n[Append a cache-busting parameter]' \
    '--no-cache[Append a cache-busting parameter]' \
    '--nocache[Append a cache-busting parameter]' \
    '--json[Machine-readable JSON output]' \
    '--verbose[Show technical error details]' \
    '--diagnose[Report every source, then exit]' \
    '--both[Print both IPv4 and IPv6 results]' \
    '--concurrency=[Max sources queried at once]:number:' \
    '--retries=[Retry each failing source]:number:' \
    '--detect-cgnat[Ask the router for its WAN address]' \
    '--cache[Remember the last result on disk]' \
    '--cache-file=[Cache file path]:file:_files' \
    '--cache-ttl=[Cache TTL in milliseconds]:milliseconds:' \
    '--completion=[Print completion script for shell]:(bash zsh fish)' \
    '-v[Print version]' \
    '--version[Print version]' \
    '-h[Print usage]' \
    '--help[Print usage]'
}
_yp "$@"
"##
            .to_string(),
        ),
        "fish" => Some(
            r##"# fish completion for yp
complete -c yp -s e -l ensure -r -d "Matching responses required"
complete -c yp -s t -l type -r -a "ipv4 ipv6 automatic" -d "IP version to retrieve"
complete -c yp -l timeout -r -d "Global timeout in milliseconds"
complete -c yp -s s -l services -r -d "Add service URLs"
complete -c yp -l only-custom-services -f -d "Use only the services passed via --services"
complete -c yp -l exclude -r -d "Drop services by domain"
complete -c yp -s n -l no-cache -f -d "Append a cache-busting parameter"
complete -c yp -l nocache -f -d "Append a cache-busting parameter"
complete -c yp -l json -f -d "Machine-readable JSON output"
complete -c yp -l verbose -f -d "Show technical error details"
complete -c yp -l diagnose -f -d "Report every source, then exit"
complete -c yp -l both -f -d "Print both IPv4 and IPv6 results"
complete -c yp -l concurrency -r -d "Max sources queried at once"
complete -c yp -l retries -r -d "Retry each failing source"
complete -c yp -l detect-cgnat -f -d "Ask the router for its WAN address"
complete -c yp -l cache -f -d "Remember the last result on disk"
complete -c yp -l cache-file -r -d "Cache file path"
complete -c yp -l cache-ttl -r -d "Cache TTL in milliseconds"
complete -c yp -l completion -r -a "bash zsh fish" -d "Print completion script for shell"
complete -c yp -s v -l version -f -d "Print version"
complete -c yp -s h -l help -f -d "Print usage"
"##
            .to_string(),
        ),
        _ => None,
    }
}

/// Friendly one-line error explanations (counterpart of `friendlyErrorLines`).
fn friendly_error_lines(err: &YpError, requested: Option<Family>) -> Vec<String> {
    let joined = err.errors.join(" ");
    let unreachable = ["ENETUNREACH", "EAFNOSUPPORT", "ENOTFOUND", "EAI_AGAIN", "ECONNREFUSED", "ETIMEDOUT"].iter().any(|c| joined.contains(c));
    match err.code.as_str() {
        "ERR_YP_NOT_ENOUGH" => {
            let mut lines = vec![err.message.clone()];
            if let Some(max) = err.found.iter().map(|(_, n)| *n).max() {
                lines.push(format!("Try again, or lower --ensure to {max} or less."));
            }
            lines
        }
        "ERR_YP_TIMEOUT" => vec![format!("Couldn't get your IP address within {}ms.", fmt_js_num(err.timeout.unwrap_or(0.0))), "Services may be slow or unreachable. Try again, increase --timeout, or lower --ensure.".into()],
        "ERR_YP_NO_VALID_IP" => {
            if requested == Some(Family::V6) && unreachable {
                vec!["Couldn't get an IPv6 address.".into(), "This machine may not have IPv6 connectivity. Check your network, or try: yp --type ipv4".into()]
            } else if requested == Some(Family::V4) && unreachable {
                vec!["Couldn't get an IPv4 address.".into(), "This machine may not have network connectivity. Check your connection and try again.".into()]
            } else if unreachable {
                vec!["Couldn't get your IP address.".into(), "Check your internet connection and try again.".into()]
            } else {
                vec!["Couldn't get your IP address.".into(), "All services failed to answer. Try again in a moment.".into()]
            }
        }
        _ => vec![err.message.clone()],
    }
}

type Tally = (Option<(IpAddr, usize)>, Option<(IpAddr, usize)>);

fn tally_sources(sources: &[SourceResult]) -> Tally {
    let mut counts: HashMap<Family, Vec<(IpAddr, usize)>> = HashMap::new();
    for s in sources {
        let Some(ip) = s.ip else { continue };
        let entry = counts.entry(family_of(&ip)).or_default();
        match entry.iter_mut().find(|(v, _)| *v == ip) {
            Some((_, n)) => *n += 1,
            None => entry.push((ip, 1)),
        }
    }
    let top = |fam: Family| counts.get(&fam).and_then(|v| sorted_desc(v).into_iter().next());
    (top(Family::V4), top(Family::V6))
}

fn print_diagnose(report: &DetailedResult) -> i32 {
    let (t4, t6) = tally_sources(&report.sources);
    println!("yp diagnose");
    for (name, top) in [("IPV4", t4), ("IPV6", t6)] {
        match top {
            Some((ip, n)) => println!("{name}: {ip} ({n} source{})", if n == 1 { "" } else { "s" }),
            None => println!("{name}: unavailable"),
        }
    }
    println!();
    for s in &report.sources {
        let answer = s.ip.map(|i| i.to_string()).unwrap_or_else(|| "FAILED".into());
        let detail = s.error.as_ref().map(|e| format!(" ({})", e.chars().take(60).collect::<String>())).unwrap_or_default();
        let lat = s.latency_ms.map(|v| v.to_string()).unwrap_or_else(|| "null".into());
        println!("{:<6} {} -> {}{} [{}ms]", s.kind, s.source, answer, detail, lat);
    }
    let answered = report.sources.iter().filter(|s| s.ip.is_some()).count();
    println!("\n{answered}/{} sources answered", report.sources.len());
    if let Some(c) = &report.cgnat {
        let router = c.router_ip.map(|i| i.to_string()).unwrap_or_else(|| "unavailable".into());
        println!("Router WAN: {router} ({})", c.kind);
    }
    if t4.is_some() || t6.is_some() { 0 } else { 1 }
}

#[derive(Default, Debug, PartialEq)]
struct CliOptions {
    ensure: Option<usize>,
    family: Option<Family>,
    timeout_ms: Option<f64>,
    services: Vec<String>,
    only_custom: bool,
    exclude: Vec<String>,
    no_cache: bool,
    json: bool,
    verbose: bool,
    diagnose: bool,
    both: bool,
    concurrency: Option<usize>,
    retries: Option<usize>,
    detect_cgnat: bool,
    cache: Option<CacheSpec>,
    cache_ttl_ms: Option<f64>,
}

impl CliOptions {
    fn friendly_requested(&self) -> Option<Family> {
        match self.family {
            Some(Family::Auto) | None => None,
            other => other,
        }
    }
}

/// CLI usage error like in cli.mjs: returns code 1 (after printing the message).
fn fail(json_mode: bool, message: &str) -> i32 {
    if json_mode {
        eprintln!("{{\"error\":{},\"code\":\"ERR_YP_USAGE\"}}", json_string(message));
    } else {
        eprintln!("Error: {message}");
        eprint!("{USAGE}");
    }
    1
}

/// JS Number(): empty -> 0, hex 0x.., otherwise float parse or NaN.
fn js_number(s: &str) -> f64 {
    let t = s.trim();
    if t.is_empty() {
        return 0.0;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).map(|v| v as f64).unwrap_or(f64::NAN);
    }
    t.parse::<f64>().unwrap_or(f64::NAN)
}

fn is_integer(v: f64) -> bool {
    v.is_finite() && v.fract() == 0.0
}

fn collect_values(args: &[String], from: usize, flag: &str, json_mode: bool) -> Result<(Vec<String>, usize), i32> {
    let mut collected = Vec::new();
    let mut idx = from;
    while idx + 1 < args.len() && !args[idx + 1].starts_with('-') {
        idx += 1;
        collected.push(args[idx].clone());
    }
    if collected.is_empty() {
        return Err(fail(json_mode, &format!("{flag} requires at least one value")));
    }
    Ok((collected, idx))
}

/// Argument parsing 1:1 with cli.mjs. Err(code) means an exiting action was printed
/// (help/version/completion or a usage error).
#[allow(unused_assignments)]
fn parse_cli(args: &[String], json_mode: bool) -> Result<CliOptions, i32> {
    let mut o = CliOptions::default();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].clone();
        macro_rules! next_value {
            ($msg:expr) => {
                match args.get(i + 1) {
                    Some(v) => {
                        let v = v.clone();
                        i += 1;
                        v
                    }
                    None => return Err(fail(json_mode, $msg)),
                }
            };
        }
        match a.as_str() {
            "--help" | "-h" => {
                print!("{USAGE}");
                return Err(0);
            }
            "--version" | "-v" => {
                println!("{}", env!("CARGO_PKG_VERSION"));
                return Err(0);
            }
            "--ensure" | "-e" => {
                let raw = next_value!("--ensure requires a value");
                let parsed = js_number(&raw);
                if !is_integer(parsed) || parsed < 1.0 {
                    return Err(fail(json_mode, &format!("Invalid value for --ensure: '{raw}'. Expected a positive integer.")));
                }
                o.ensure = Some(parsed as usize);
            }
            "--services" | "-s" => {
                let (collected, last) = collect_values(args, i, "--services", json_mode)?;
                o.services.extend(collected);
                i = last;
            }
            "--only-custom-services" => o.only_custom = true,
            "--exclude" => {
                let (collected, last) = collect_values(args, i, "--exclude", json_mode)?;
                o.exclude.extend(collected);
                i = last;
            }
            "--type" | "-t" => {
                let raw = next_value!("--type requires a value");
                match raw.to_lowercase().as_str() {
                    "ipv4" => o.family = Some(Family::V4),
                    "ipv6" => o.family = Some(Family::V6),
                    "automatic" => o.family = Some(Family::Auto),
                    _ => return Err(fail(json_mode, &format!("Invalid value for --type: '{raw}'. Expected \"ipv4\", \"ipv6\", or \"automatic\"."))),
                }
            }
            // Backward-compatible alias (the former -4/--ipv4, -6/--ipv6).
            "-4" | "--ipv4" => o.family = Some(Family::V4),
            "-6" | "--ipv6" => o.family = Some(Family::V6),
            "--timeout" => {
                let raw = next_value!("--timeout requires a value");
                let parsed = js_number(&raw);
                if !parsed.is_finite() || parsed <= 0.0 {
                    return Err(fail(json_mode, &format!("Invalid value for --timeout: '{raw}'. Expected a positive number of milliseconds.")));
                }
                o.timeout_ms = Some(parsed);
            }
            "--concurrency" => {
                let raw = next_value!("--concurrency requires a value");
                let parsed = js_number(&raw);
                if !is_integer(parsed) || parsed < 1.0 {
                    return Err(fail(json_mode, &format!("Invalid value for --concurrency: '{raw}'. Expected a positive integer.")));
                }
                o.concurrency = Some(parsed as usize);
            }
            // Backward-compatible alias: --fanout N (0 = unlimited, the former default).
            "--fanout" => {
                let raw = next_value!("--fanout requires a value");
                let parsed = js_number(&raw);
                if !is_integer(parsed) || parsed < 0.0 {
                    return Err(fail(json_mode, &format!("Invalid value for --fanout: '{raw}'. Expected a non-negative integer.")));
                }
                o.concurrency = if parsed == 0.0 { None } else { Some(parsed as usize) };
            }
            "--retries" => {
                let raw = next_value!("--retries requires a value");
                let parsed = js_number(&raw);
                if !is_integer(parsed) || parsed < 0.0 {
                    return Err(fail(json_mode, &format!("Invalid value for --retries: '{raw}'. Expected a non-negative integer.")));
                }
                o.retries = Some(parsed as usize);
            }
            "--diagnose" => o.diagnose = true,
            "--both" => o.both = true,
            "--detect-cgnat" => o.detect_cgnat = true,
            "--cache" => o.cache = Some(CacheSpec::DefaultPath),
            "--cache-file" => {
                let raw = next_value!("--cache-file requires a value");
                o.cache = Some(CacheSpec::Path(PathBuf::from(raw)));
            }
            "--cache-ttl" => {
                let raw = next_value!("--cache-ttl requires a value");
                let parsed = js_number(&raw);
                if !parsed.is_finite() || parsed <= 0.0 {
                    return Err(fail(json_mode, &format!("Invalid value for --cache-ttl: '{raw}'. Expected a positive number of milliseconds.")));
                }
                o.cache_ttl_ms = Some(parsed);
            }
            "--json" => o.json = true,
            "--verbose" => o.verbose = true,
            "--no-cache" | "--nocache" | "-n" => o.no_cache = true,
            "--completion" => {
                let raw = next_value!("--completion requires a value (bash, zsh or fish)");
                let shell = raw.to_lowercase();
                match completion_script(&shell) {
                    Some(script) => {
                        print!("{script}");
                        return Err(0);
                    }
                    None => return Err(fail(json_mode, &format!("Invalid value for --completion: '{raw}'. Expected bash, zsh or fish."))),
                }
            }
            other => {
                return Err(fail(json_mode, &format!("Unknown argument '{other}'.")));
            }
        }
        i += 1;
    }

    if o.diagnose && o.both {
        return Err(fail(json_mode, "--diagnose and --both cannot be combined"));
    }
    if o.both && o.family.is_some() {
        return Err(fail(json_mode, "--both cannot be combined with --type (it queries both families)"));
    }
    Ok(o)
}

fn base_config(cli: &CliOptions) -> Config {
    let (timeout, timeout_ms) = match cli.timeout_ms {
        Some(ms) => (Duration::from_millis(ms as u64), ms),
        None => (Duration::from_millis(10_000), 10_000.0),
    };
    Config {
        family: cli.family.unwrap_or(Family::Auto),
        ensure: cli.ensure.unwrap_or(3),
        timeout,
        timeout_ms,
        concurrency: cli.concurrency,
        retries: cli.retries.unwrap_or(0),
        // Per-source logs stay off in the CLI, as in cli.mjs; main handles --verbose.
        verbose: false,
        detailed: true,
        no_cache: cli.no_cache,
        custom: cli.services.clone(),
        only_custom: cli.only_custom,
        exclude: cli.exclude.clone(),
        detect_cgnat: cli.detect_cgnat,
        cache: cli.cache.clone(),
        cache_ttl_ms: cli.cache_ttl_ms,
        ..Default::default()
    }
}

fn print_caught_error(err: &YpError, cli: &CliOptions, json_mode: bool) {
    if json_mode {
        eprintln!("{}", err.to_json());
        return;
    }
    let lines = friendly_error_lines(err, cli.friendly_requested());
    for line in &lines {
        eprintln!("{line}");
    }
    if cli.verbose && lines.first().map(|l| l != &err.message).unwrap_or(false) {
        eprintln!("Details: {}", err.message);
    }
}

fn opt_ip_json(ip: Option<IpAddr>) -> String {
    ip.map(|i| json_string(&i.to_string())).unwrap_or_else(|| "null".into())
}

fn main() -> ExitCode {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("failed to build tokio runtime");
    let code = runtime.block_on(async_main());
    // The result is already returned (and printed by the caller), so do
    // not let the default runtime drop wait for detached or blocking
    // leftovers such as an in-flight DNS lookup in the STUN source.
    // shutdown_background lets the process exit promptly; the OS closes
    // any remaining sockets.
    runtime.shutdown_background();
    code
}

async fn async_main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let json_mode = argv.iter().any(|a| a == "--json");
    let cli = match parse_cli(&argv, json_mode) {
        Ok(c) => c,
        Err(code) => return ExitCode::from(code as u8),
    };
    let mut base = base_config(&cli);

    if cli.diagnose {
        base.collect_all = true;
        return match run_detailed(&base).await {
            Ok(report) => {
                if cli.json {
                    println!("{}", report.to_json());
                    let (t4, t6) = tally_sources(&report.sources);
                    ExitCode::from(if t4.is_none() && t6.is_none() { 1 } else { 0 })
                } else {
                    ExitCode::from(print_diagnose(&report) as u8)
                }
            }
            Err(e) => {
                print_caught_error(&e, &cli, json_mode);
                ExitCode::from(1)
            }
        };
    }

    if cli.both {
        let mut c4 = base.clone();
        c4.family = Family::V4;
        let mut c6 = base.clone();
        c6.family = Family::V6;
        let (r4, r6) = tokio::join!(run_detailed(&c4), run_detailed(&c6));
        let any_err = r4.is_err() || r6.is_err();
        let ip4 = match &r4 {
            Ok(r) => r.ip,
            Err(_) => None,
        };
        let ip6 = match &r6 {
            Ok(r) => r.ip,
            Err(_) => None,
        };
        if cli.json {
            println!("{{\"ipv4\":{},\"ipv6\":{}}}", opt_ip_json(ip4), opt_ip_json(ip6));
        } else {
            println!("IPv4: {}", ip4.map(|i| i.to_string()).unwrap_or_else(|| "unavailable".into()));
            println!("IPv6: {}", ip6.map(|i| i.to_string()).unwrap_or_else(|| "unavailable".into()));
            for (res, req) in [(r4, Family::V4), (r6, Family::V6)] {
                if let Err(e) = res {
                    for line in friendly_error_lines(&e, Some(req)) {
                        eprintln!("{line}");
                    }
                }
            }
        }
        return ExitCode::from(if any_err { 1 } else { 0 });
    }

    match run_detailed(&base).await {
        Ok(result) => {
            let Some(ip) = result.ip else {
                return ExitCode::from(1);
            };
            if cli.json {
                let mut parts = vec![format!("\"ip\":{}", json_string(&ip.to_string())), format!("\"type\":{}", json_string(result.type_str().unwrap_or("ipv4")))];
                if result.cached.is_some() {
                    parts.push("\"cached\":true".into());
                }
                println!("{{{}}}", parts.join(","));
            } else {
                println!("{ip}");
                if let Some(cached) = &result.cached {
                    eprintln!("Note: using the cached address saved at {}.", iso8601_utc(cached.ts));
                }
                if cli.verbose
                    && let Some(c) = &result.cgnat
                {
                    match c.kind {
                        "cgnat" => eprintln!("Note: your router reports a CGNAT address ({}); your public IPv4 address is shared with other customers.", c.router_ip.map(|i| i.to_string()).unwrap_or_default()),
                        "private" => eprintln!("Note: your router reports a private WAN address ({}); you may be behind another NAT.", c.router_ip.map(|i| i.to_string()).unwrap_or_default()),
                        _ => {}
                    }
                }
            }
            ExitCode::from(0)
        }
        Err(e) => {
            print_caught_error(&e, &cli, json_mode);
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------- tests (offline, local mocks)

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    fn stun_response(txid: &[u8], ip: Ipv4Addr, port: u16) -> Vec<u8> {
        let mut p = vec![0x01, 0x01, 0x00, 0x0c];
        p.extend_from_slice(&MAGIC.to_be_bytes());
        p.extend_from_slice(txid);
        p.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
        p.extend_from_slice(&(port ^ (MAGIC >> 16) as u16).to_be_bytes());
        let o = ip.octets();
        let m = MAGIC.to_be_bytes();
        p.extend_from_slice(&[o[0] ^ m[0], o[1] ^ m[1], o[2] ^ m[2], o[3] ^ m[3]]);
        p
    }

    #[test]
    fn parses_xor_mapped_v4() {
        let txid = [7u8; 12];
        let pkt = stun_response(&txid, Ipv4Addr::new(203, 0, 113, 7), 54321);
        assert_eq!(parse_binding_response(&pkt, &txid).unwrap(), IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
    }

    #[test]
    fn parses_xor_mapped_v6() {
        let txid: [u8; 12] = *b"abcdefghijkl";
        let ip: Ipv6Addr = "2001:db8::1234".parse().unwrap();
        let mut mask = [0u8; 16];
        mask[..4].copy_from_slice(&MAGIC.to_be_bytes());
        mask[4..].copy_from_slice(&txid);
        let mut p = vec![0x01, 0x01, 0x00, 0x18];
        p.extend_from_slice(&MAGIC.to_be_bytes());
        p.extend_from_slice(&txid);
        p.extend_from_slice(&[0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0x11, 0x11]);
        p.extend(ip.octets().iter().zip(mask).map(|(b, m)| b ^ m));
        assert_eq!(parse_binding_response(&p, &txid).unwrap(), IpAddr::V6(ip));
    }

    #[test]
    fn rejects_wrong_txid() {
        let pkt = stun_response(&[1u8; 12], Ipv4Addr::new(1, 2, 3, 4), 1);
        assert!(parse_binding_response(&pkt, &[2u8; 12]).is_err());
    }

    #[test]
    fn services_file_is_sane() {
        for list in [services::IPV4, services::IPV6] {
            assert!(!list.is_empty());
            assert!(list.iter().all(|u| u.parse::<http::Uri>().is_ok()), "bad URL on the list");
        }
        assert!(services::STUN.iter().all(|h| h.rsplit_once(':').is_some()));
    }

    #[test]
    fn classify_router_addresses_like_yp() {
        let parse = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(classify_router_ip(Some(parse("100.64.0.1"))), "cgnat");
        assert_eq!(classify_router_ip(Some(parse("100.127.9.9"))), "cgnat");
        assert_eq!(classify_router_ip(Some(parse("100.128.0.1"))), "public");
        assert_eq!(classify_router_ip(Some(parse("192.168.1.1"))), "private");
        assert_eq!(classify_router_ip(Some(parse("172.16.0.5"))), "private");
        assert_eq!(classify_router_ip(Some(parse("172.32.0.5"))), "public");
        assert_eq!(classify_router_ip(Some(parse("fe80::1"))), "private");
        assert_eq!(classify_router_ip(Some(parse("fd00::1"))), "private");
        assert_eq!(classify_router_ip(Some(parse("2001:db8::1"))), "public");
        assert_eq!(classify_router_ip(None), "unavailable");
    }

    #[test]
    fn local_ipv6_parser_skips_non_global() {
        let text = "\
00000000000000000000000000000001 01 80 00 00000000 lo
fe800000000000000000000000000001 02 40 20 00000000 eth0
fd000000000000000000000000000001 02 40 00 00000000 eth0
20010db8000000000000000000000001 02 40 00 00000000 eth0
";
        assert_eq!(parse_local_ipv6(text), Some("2001:db8::1".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(parse_local_ipv6("fe800000000000000000000000000001 02 40 20 00000000 eth0\n"), None);
    }

    #[test]
    fn parses_dns_echo_response() {
        // header(12) + question + answer with a 0xC00C compression pointer
        let mut p = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        for label in ["myip", "opendns", "com"] {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        p.extend_from_slice(&[0xC0, 0x0C]); // name -> question
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        p.extend_from_slice(&[0x00, 0x00, 0x0E, 0x10]); // TTL 3600
        p.extend_from_slice(&[0x00, 0x04]); // rdlen
        p.extend_from_slice(&[203, 0, 113, 7]);
        assert_eq!(parse_dns_response(&p, Family::V4), Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))));
        assert_eq!(parse_dns_response(&p, Family::V6), None);
    }

    #[test]
    fn iso8601_formatting_matches_js() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601_utc(1_700_000_000_000), "2023-11-14T22:13:20.000Z");
    }

    fn argv(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn cli_parsing_matches_yp_rules() {
        assert!(parse_cli(&argv(&[]), false).is_ok());
        assert_eq!(parse_cli(&argv(&["--bogus"]), false), Err(1));
        assert_eq!(parse_cli(&argv(&["--ensure", "2.5"]), false), Err(1));
        assert_eq!(parse_cli(&argv(&["--ensure"]), false), Err(1));
        assert_eq!(parse_cli(&argv(&["-v"]), false), Err(0));
        assert_eq!(parse_cli(&argv(&["--both", "--type", "ipv4"]), false), Err(1));
        assert_eq!(parse_cli(&argv(&["--diagnose", "--both"]), false), Err(1));
        let o = parse_cli(&argv(&["--services", "a.example", "b.example", "--json", "-e", "4"]), false).unwrap();
        assert_eq!(o.services, vec!["a.example".to_string(), "b.example".to_string()]);
        assert!(o.json);
        assert_eq!(o.ensure, Some(4));
        let o = parse_cli(&argv(&["--type", "IPV6"]), false).unwrap();
        assert_eq!(o.family, Some(Family::V6));
    }

    /// HTTP server: replies `body` after `delay`.
    async fn http_mock(body: &'static str, delay: Duration) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                    tokio::time::sleep(delay).await;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        url
    }

    /// HTTP server: first request -> 500, subsequent ones -> `body`.
    async fn http_mock_flaky(body: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                let hits = hits.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                    let n = hits.fetch_add(1, Ordering::SeqCst);
                    let r = if n == 0 { "HTTP/1.1 500 Err\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr".to_string() } else { format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()) };
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        url
    }

    /// HTTP server: / -> 302 to /final, /final -> `body`.
    async fn http_mock_redirect(body: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let r = if req.contains("/final") { format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()) } else { "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string() };
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        url
    }

    /// STUN server: replies with the given address.
    async fn stun_mock(ip: Ipv4Addr) -> String {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = s.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = s.recv_from(&mut buf).await {
                if n >= 20 {
                    let _ = s.send_to(&stun_response(&buf[8..20], ip, peer.port()), peer).await;
                }
            }
        });
        addr
    }

    fn cfg(http: Vec<String>, stun: Vec<String>, ensure: usize, concurrency: Option<usize>) -> Config {
        Config { family: Family::V4, ensure, concurrency, timeout: Duration::from_secs(3), timeout_ms: 3000.0, retries: 0, verbose: true, detailed: false, collect_all: false, no_cache: false, custom: vec![], only_custom: false, exclude: vec![], http_v4: http, http_v6: vec![], stun, dns_echo: false, local_ipv6_source: false, detect_cgnat: false, cache: None, cache_ttl_ms: None }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn quorum_mixed_sources_beats_liar_and_slowpoke() {
        let good = Ipv4Addr::new(203, 0, 113, 7);
        let http = vec![
            http_mock("203.0.113.7\n", Duration::ZERO).await,
            http_mock("198.51.100.99", Duration::ZERO).await,       // liar
            http_mock("203.0.113.7", Duration::from_secs(2)).await, // slowpoke
        ];
        let stun = vec![stun_mock(good).await];
        let t = Instant::now();
        let ip = get_ip(&cfg(http, stun, 2, None)).await.unwrap();
        assert_eq!(ip, IpAddr::V4(good));
        assert!(t.elapsed() < Duration::from_millis(1500), "{:?}", t.elapsed());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn no_quorum_is_a_not_enough_error() {
        let http = vec![http_mock("203.0.113.1", Duration::ZERO).await, http_mock("203.0.113.2", Duration::ZERO).await];
        let err = get_ip(&cfg(http, vec![], 2, None)).await.unwrap_err();
        assert_eq!(err.code, "ERR_YP_NOT_ENOUGH");
        assert!(err.message.contains("Not enough IP addresses"), "{}", err.message);
        assert!(err.message.contains("203.0.113.1 (1)"), "{}", err.message);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn concurrency_one_still_reaches_quorum_past_dead_sources() {
        let http = vec!["http://127.0.0.1:1".to_string(), http_mock("203.0.113.7", Duration::ZERO).await, http_mock("203.0.113.7", Duration::ZERO).await];
        let ip = get_ip(&cfg(http, vec![], 2, Some(1))).await.unwrap();
        assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn duplicate_urls_are_one_source() {
        let one = http_mock("203.0.113.7", Duration::ZERO).await;
        let err = get_ip(&cfg(vec![one.clone(), one], vec![], 2, None)).await.unwrap_err();
        assert_eq!(err.code, "ERR_YP_ENSURE_TOO_LARGE");
        assert_eq!(err.max_ensure, Some(1));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn retries_recover_flaky_source() {
        let flaky = http_mock_flaky("203.0.113.7").await;
        let mut c = cfg(vec![flaky.clone()], vec![], 1, None);
        c.retries = 1;
        assert_eq!(get_ip(&c).await.unwrap(), "203.0.113.7".parse::<IpAddr>().unwrap());

        let flaky2 = http_mock_flaky("203.0.113.7").await;
        let err = get_ip(&cfg(vec![flaky2], vec![], 1, None)).await.unwrap_err();
        assert_eq!(err.code, "ERR_YP_NO_VALID_IP");
        assert!(err.errors.iter().any(|e| e == "HTTP 500"), "{:?}", err.errors);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invalid_response_is_not_retried() {
        let bad = http_mock("not-an-ip", Duration::ZERO).await;
        let mut c = cfg(vec![bad], vec![], 1, None);
        c.retries = 2;
        c.detailed = true;
        c.collect_all = true;
        let r = run_detailed(&c).await.unwrap();
        assert_eq!(r.ip, None);
        assert_eq!(r.sources[0].attempts, 1);
        assert_eq!(r.sources[0].error.as_deref(), Some("Invalid IP address in response"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn oversized_response_is_rejected() {
        let body: &'static str = Box::leak("1".repeat(200).into_boxed_str());
        let big = http_mock(body, Duration::ZERO).await;
        let mut c = cfg(vec![big], vec![], 1, None);
        c.detailed = true;
        c.collect_all = true;
        let r = run_detailed(&c).await.unwrap();
        assert_eq!(r.sources[0].error.as_deref(), Some("Response too large"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn redirects_are_followed() {
        let redir = http_mock_redirect("203.0.113.7").await;
        let ip = get_ip(&cfg(vec![redir], vec![], 1, None)).await.unwrap();
        assert_eq!(ip, "203.0.113.7".parse::<IpAddr>().unwrap());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn collect_all_reports_every_source() {
        let a = http_mock("203.0.113.1", Duration::ZERO).await;
        let b = http_mock("203.0.113.2", Duration::ZERO).await;
        let mut c = cfg(vec![a, b], vec![], 2, Some(1));
        c.detailed = true;
        c.collect_all = true;
        let r = run_detailed(&c).await.unwrap();
        assert_eq!(r.sources.len(), 2);
        assert!(r.sources.iter().all(|s| s.ip.is_some()));
        assert_eq!(r.votes.len(), 2);
        let (t4, t6) = tally_sources(&r.sources);
        assert_eq!(t4, Some(("203.0.113.1".parse::<IpAddr>().unwrap(), 1)));
        assert_eq!(t6, None);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn exclude_and_only_custom_match_yp() {
        let a = http_mock("203.0.113.1", Duration::ZERO).await;
        let mut c = cfg(vec![a], vec![], 1, None);
        c.exclude = vec!["127.0.0.1".into()];
        let err = get_ip(&c).await.unwrap_err();
        assert_eq!(err.code, "ERR_YP_NO_SERVICES_LEFT");
        assert_eq!(err.exclude, vec!["127.0.0.1".to_string()]);

        let mut c2 = cfg(vec![], vec![], 1, None);
        c2.only_custom = true;
        let err2 = get_ip(&c2).await.unwrap_err();
        assert_eq!(err2.code, "ERR_YP_NO_CUSTOM_SERVICES");
    }

    /// IPv6-only HTTP server (on [::1]) -- v6 tasks force the family.
    async fn http_mock6(body: &'static str) -> String {
        let l = TcpListener::bind("[::1]:0").await.unwrap();
        let url = format!("http://[::1]:{}", l.local_addr().unwrap().port());
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else { break };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        url
    }

    #[tokio::test(flavor = "current_thread")]
    async fn ipv6_spellings_vote_together() {
        let a = http_mock6("2001:0DB8:0000:0000:0000:0000:0000:0001").await;
        let b = http_mock6("2001:db8::1\n").await;
        let mut c = cfg(vec![], vec![], 2, None);
        c.family = Family::Auto;
        c.http_v6 = vec![a, b];
        assert_eq!(get_ip(&c).await.unwrap().to_string(), "2001:db8::1");
    }

    fn temp_cache_file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("yp-test-{}-{name}", std::process::id()))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn disk_cache_stores_and_falls_back() {
        let file = temp_cache_file("fallback.json");
        let _ = std::fs::remove_file(&file);
        let mut c = cfg(vec!["http://127.0.0.1:1".to_string()], vec![], 1, None);
        c.cache = Some(CacheSpec::Path(file.clone()));
        // Fresh entry -> fallback after all sources fail.
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, format!("{{\"ip\":\"203.0.113.9\",\"type\":\"ipv4\",\"ts\":{}}}", epoch_ms())).unwrap();
        assert_eq!(get_ip(&c).await.unwrap().to_string(), "203.0.113.9");

        // Expired entry -> no fallback.
        std::fs::write(&file, format!("{{\"ip\":\"203.0.113.9\",\"type\":\"ipv4\",\"ts\":{}}}", epoch_ms() - 10 * 86_400_000)).unwrap();
        assert_eq!(get_ip(&c).await.unwrap_err().code, "ERR_YP_NO_VALID_IP");

        // Success writes the cache (creating directories).
        let file2 = temp_cache_file("written/nested/last.json");
        let good = http_mock("203.0.113.7", Duration::ZERO).await;
        let mut c2 = cfg(vec![good], vec![], 1, None);
        c2.cache = Some(CacheSpec::Path(file2.clone()));
        assert_eq!(get_ip(&c2).await.unwrap().to_string(), "203.0.113.7");
        let saved = std::fs::read_to_string(&file2).unwrap();
        assert!(saved.contains("\"ip\":\"203.0.113.7\""), "{saved}");
        let _ = std::fs::remove_dir_all(file2.parent().unwrap().parent().unwrap());
    }

    /// A dual-stack host (localhost -> 127.0.0.1 and ::1) must be queried with the forced family.
    #[tokio::test(flavor = "current_thread")]
    async fn family_is_forced_on_dual_stack_host() {
        let Ok(l6) = TcpListener::bind("[::1]:0").await else {
            eprintln!("skipped: no IPv6 on loopback");
            return;
        };
        let port = l6.local_addr().unwrap().port();
        let Ok(l4) = TcpListener::bind(("127.0.0.1", port)).await else {
            eprintln!("skipped: could not bind the same port on IPv4");
            return;
        };
        let both = tokio::net::lookup_host(("localhost", port)).await.map(|i| i.collect::<Vec<_>>()).unwrap_or_default();
        if !(both.iter().any(|a| a.is_ipv4()) && both.iter().any(|a| a.is_ipv6())) {
            eprintln!("skipped: localhost does not resolve to both addresses");
            return;
        }
        for (l, body) in [(l4, "203.0.113.7"), (l6, "2001:db8::7")] {
            tokio::spawn(async move {
                loop {
                    let Ok((mut s, _)) = l.accept().await else { break };
                    let mut buf = [0u8; 1024];
                    let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                    let r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                    let _ = s.write_all(r.as_bytes()).await;
                }
            });
        }
        let url = format!("http://localhost:{port}");
        for (fam, want) in [(Family::V4, "203.0.113.7"), (Family::V6, "2001:db8::7")] {
            let mut c = cfg(vec![url.clone()], vec![], 1, None);
            (c.family, c.http_v6) = (fam, vec![url.clone()]);
            assert_eq!(get_ip(&c).await.unwrap(), want.parse::<IpAddr>().unwrap(), "{fam:?}");
        }
    }
}
