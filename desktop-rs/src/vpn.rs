use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Stdio;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use core_config::subscription::{
    extract_subscription_metadata, is_stub_or_dummy_outbound, outbound_to_share_link,
    parse_share_uri, parse_subscription_payload_with_hwid, resolve_subscription_input,
    wireguard_node_to_endpoint,
};
use core_runtime::BoxInstance;
use core_runtime::hardware::HardwareIdentity;
use core_runtime::subscription::{AdaptiveFetchResult, fetch_url_standalone_with_options};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::http::{
    ClashWsStream, clash_api_request, fetch_url, fetch_url_with_progress, run_speedtest_stream,
};

pub const API_PORT: u16 = 9090;
pub const PROXY_PORT: u16 = 7897;

const EMPTY_TRS_STUB: [u8; 96] = {
    let mut buf = [0u8; 96];
    buf[0] = b'T';
    buf[1] = b'S';
    buf[2] = b'R';
    buf[3] = b'S';
    buf[4] = 2; // version = 2 (u32 LE)
    buf
};
const TACHYON_LISTS_TRS_BASE: &str =
    "https://raw.githubusercontent.com/Dushnilin/tachyon-lists/main/release/tachyon";
const TACHYON_LISTS_TRS_MIRROR: &str =
    "https://cdn.jsdelivr.net/gh/Dushnilin/tachyon-lists@main/release/tachyon";

#[derive(Debug, Clone)]
pub struct DesyncOptions {
    pub enabled: bool,
    pub auto_direct: bool,
    pub preset: String,
    pub mode: String,
    pub fooling: String,
    pub split_pos: String,
    pub tlsrec_first: bool,
    pub seqovl: u32,
    pub syndata: bool,
    pub wsize: u32,
    pub wscale: Option<u8>,
    pub ipfrag: bool,
    pub udplen: u32,
    pub fake_ttl: u32,
    pub fake_sni: String,
    pub repeats: u32,
    pub split_delay_ms: u32,
    pub udp_fake: bool,
    pub quic_desync: bool,
    pub quic_repeats: u32,
    pub discord_udp_fake: bool,
    pub udp_repeats: u32,
    pub udp_fake_ttl: u32,
    pub host_fake: bool,
    pub fake_payload: String,
    pub udp_fake_payload: String,
    pub udp_out_range: String,
    pub udp_keep_socket: bool,
    pub auto_tune: bool,
    pub block_quic: bool,
    pub stun_fake: bool,
    pub anticheat_bypass: bool,
    pub lists_override_game_bypass: bool,
}

impl Default for DesyncOptions {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_direct: true,
            preset: "auto".to_string(),
            mode: "auto".to_string(),
            fooling: "md5".to_string(),
            split_pos: "midsld".to_string(),
            tlsrec_first: true,
            seqovl: 0,
            syndata: false,
            wsize: 0,
            wscale: None,
            ipfrag: false,
            udplen: 0,
            fake_ttl: 6,
            fake_sni: "www.google.com".to_string(),
            repeats: 2,
            split_delay_ms: 1,
            udp_fake: true,
            quic_desync: true,
            quic_repeats: 6,
            discord_udp_fake: true,
            udp_repeats: 6,
            udp_fake_ttl: 6,
            host_fake: false,
            fake_payload: String::new(),
            udp_fake_payload: String::new(),
            udp_out_range: String::new(),
            udp_keep_socket: false,
            auto_tune: true,
            block_quic: true,
            stun_fake: true,
            anticheat_bypass: true,
            lists_override_game_bypass: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CommunityListRule {
    pub name: String,
    pub action: String,
}

#[derive(Debug, Clone, Default)]
pub struct CustomRouteRule {
    pub rtype: String,
    pub value: String,
    pub action: String,
    pub time_window: String,
    pub clash_mode: String,
    pub override_address: String,
    pub override_port: Option<u16>,
    pub udp_timeout: String,
}

#[derive(Debug, Clone)]
pub struct ExtraNodeRef {
    pub tag: String,
    pub vless: String,
}

pub const BALANCER_URI_PREFIX: &str = "tachyon-balancer://";
pub const INLINE_NODE_URI_PREFIX: &str = "tachyon-node://";

pub fn encode_inline_node_uri(node: &Value) -> String {
    let json_bytes = serde_json::to_vec(node).unwrap_or_default();
    let b64 = B64.encode(&json_bytes);
    let tag = node
        .get("tag")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("Сервер");
    let frag = core_config::subscription::percent_encode_component(tag);
    format!("{INLINE_NODE_URI_PREFIX}{b64}#{frag}")
}

fn percent_decode_utf8(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn decode_inline_node_uri(raw: &str) -> Option<Value> {
    let rest = raw.trim().strip_prefix(INLINE_NODE_URI_PREFIX)?;
    let (b64_part, frag_part) = match rest.split_once('#') {
        Some((b, f)) => (b.trim(), Some(f.trim())),
        None => (rest.trim(), None),
    };
    let bytes = B64.decode(b64_part).ok()?;
    let mut node: Value = serde_json::from_slice(&bytes).ok()?;
    if let Some(obj) = node.as_object_mut() {
        let has_tag = obj
            .get("tag")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if !has_tag && let Some(f) = frag_part.filter(|s| !s.is_empty()) {
            obj.insert("tag".to_string(), json!(percent_decode_utf8(f)));
        }
    }
    Some(node)
}

pub fn node_to_share_link(node: &Value) -> Option<String> {
    if is_stub_or_dummy_outbound(node) {
        return None;
    }
    if let Some(link) = outbound_to_share_link(node) {
        return Some(link);
    }
    let ty = node
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        ty.as_str(),
        "" | "urltest" | "selector" | "direct" | "block" | "dns" | "desync" | "tlsspoof"
    ) {
        return None;
    }
    let has_server = node
        .get("server")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let is_endpoint_like = matches!(
        ty.as_str(),
        "tailscale" | "openvpn-client" | "wireguard" | "amneziawg" | "awg"
    ) || node.as_object().is_some_and(|o| {
        o.contains_key("local_address")
            || o.contains_key("auth_key")
            || o.contains_key("private_key")
            || o.contains_key("peers")
    });
    if has_server || is_endpoint_like {
        return Some(encode_inline_node_uri(node));
    }
    None
}

pub fn parse_node_uri(raw: &str) -> Result<Value, String> {
    let trimmed = raw.trim();
    if let Some(val) = decode_inline_node_uri(trimmed) {
        return Ok(val);
    }
    if let Ok(val) = parse_share_uri(trimmed) {
        return Ok(val);
    }
    if let Ok(mut nodes) = parse_subscription_payload_with_hwid(trimmed, None, None)
        && let Some(first) = nodes.drain(..).find(|n| !is_stub_or_dummy_outbound(n))
    {
        return Ok(first);
    }
    parse_share_uri(trimmed)
}

/// Проверяет, является ли ссылка MTProto-прокси (только TCP, не поддерживает UDP).
pub fn is_mtproto_uri(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("tg://proxy")
        || lower.starts_with("mtproto://")
        || lower.starts_with("https://t.me/proxy")
        || lower.starts_with("http://t.me/proxy")
}

/// Извлекает осмысленное имя/метку из заголовочного комментария `.conf` (WireGuard / AmneziaWG).
pub fn extract_conf_comment_name(raw: &str) -> Option<String> {
    if !raw.contains("[Interface]") {
        return None;
    }
    for line in raw.lines().take(25) {
        let t = line.trim();
        if t.eq_ignore_ascii_case("[Peer]") {
            break;
        }
        let Some(comment) = t.strip_prefix('#').or_else(|| t.strip_prefix(';')) else {
            continue;
        };
        let clean = comment
            .trim()
            .trim_matches(|c| c == '-' || c == '=' || c == '*');
        let clean = clean.trim();
        if clean.len() < 2 || clean.contains('=') {
            continue;
        }
        let lower = clean.to_ascii_lowercase();
        if lower.starts_with("generated by")
            || lower.starts_with("created by")
            || lower == "interface"
            || lower == "amneziawg"
            || lower == "wireguard"
        {
            continue;
        }
        return Some(clean.chars().take(64).collect());
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalancerMember {
    pub name: String,
    pub vless: String,
    #[serde(default)]
    pub country: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BalancerPayload {
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_balancer_mode")]
    pub mode: String,
    #[serde(default = "default_balancer_url")]
    pub url: String,
    #[serde(default = "default_balancer_interval")]
    pub interval: String,
    #[serde(default = "default_balancer_tolerance")]
    pub tolerance: u32,
    #[serde(default = "default_balancer_pool")]
    pub pool: u32,
    #[serde(default = "default_balancer_pool_tolerance")]
    pub pool_tolerance: u32,
    #[serde(default = "default_balancer_sticky_hash")]
    pub sticky_hash: Vec<String>,
    #[serde(default = "default_balancer_quota_mib")]
    pub quota_mib: u32,
    #[serde(default)]
    pub members: Vec<BalancerMember>,
}

fn default_balancer_mode() -> String {
    "stability".to_string()
}
fn default_balancer_url() -> String {
    "https://www.gstatic.com/generate_204".to_string()
}
fn default_balancer_interval() -> String {
    "3m".to_string()
}
fn default_balancer_tolerance() -> u32 {
    50
}
fn default_balancer_pool() -> u32 {
    4
}
fn default_balancer_pool_tolerance() -> u32 {
    80
}
fn default_balancer_sticky_hash() -> Vec<String> {
    vec![
        "domain".to_string(),
        "dest_ip".to_string(),
        "process".to_string(),
    ]
}
fn default_balancer_quota_mib() -> u32 {
    256
}

pub fn normalize_balancer_mode(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "least_test" | "fastest" | "urltest" => "least_test",
        "failover" => "failover",
        "sticky" => "sticky",
        "least_load" => "least_load",
        "weighted" => "weighted",
        "passive" => "passive",
        "priority" => "priority",
        "hedged" => "hedged",
        "throughput" => "throughput",
        "quota" => "quota",
        "round_robin" => "round_robin",
        _ => "stability",
    }
}

pub fn encode_balancer_uri(payload: &BalancerPayload) -> String {
    let json_bytes = serde_json::to_vec(payload).unwrap_or_default();
    let b64 = B64.encode(&json_bytes);
    let frag = core_config::subscription::percent_encode_component(&payload.name);
    format!("{BALANCER_URI_PREFIX}{b64}#{frag}")
}

pub fn decode_balancer_uri(raw: &str) -> Option<BalancerPayload> {
    let rest = raw.trim().strip_prefix(BALANCER_URI_PREFIX)?;
    let (b64_part, frag_part) = match rest.split_once('#') {
        Some((b, f)) => (b.trim(), Some(f.trim())),
        None => (rest.trim(), None),
    };
    let bytes = B64.decode(b64_part).ok()?;
    let mut payload: BalancerPayload = serde_json::from_slice(&bytes).ok()?;
    if payload.name.is_empty()
        && let Some(f) = frag_part
        && !f.is_empty()
    {
        payload.name = percent_decode_utf8(f);
    }
    payload.mode = normalize_balancer_mode(&payload.mode).to_string();
    Some(payload)
}

#[derive(Debug, Clone)]
pub struct BalancerOptions {
    pub mode_override: Option<String>,
    pub url: String,
    pub interval: String,
    pub tolerance: u32,
    pub pool: u32,
    pub pool_tolerance: u32,
    pub sticky_hash: Vec<String>,
    pub quota_mib: u32,
    /// `true`, если параметры пришли из глобальных настроек балансировщика клиента.
    /// Тогда они имеют приоритет над значениями, «замороженными» в `tachyon-balancer://`.
    pub from_prefs: bool,
    pub excluded_countries: Vec<String>,
    pub excluded_protocols: Vec<String>,
    pub include_regex: String,
    pub exclude_regex: String,
    /// Сервисы мульти-URL балансировщика (отдельный `urltest-svc-<id>` на каждый).
    pub multi_services: Vec<String>,
}

impl Default for BalancerOptions {
    fn default() -> Self {
        Self {
            mode_override: None,
            url: default_balancer_url(),
            interval: default_balancer_interval(),
            tolerance: default_balancer_tolerance(),
            pool: default_balancer_pool(),
            pool_tolerance: default_balancer_pool_tolerance(),
            sticky_hash: default_balancer_sticky_hash(),
            quota_mib: default_balancer_quota_mib(),
            from_prefs: false,
            excluded_countries: Vec::new(),
            excluded_protocols: Vec::new(),
            include_regex: String::new(),
            exclude_regex: String::new(),
            multi_services: Vec::new(),
        }
    }
}

/// Проверочные URL сервисов мульти-URL балансировщика (идентичны Android-версии).
/// `https` — общий пул, использует основной URL проверки.
pub fn balancer_service_probe_url(id: &str) -> Option<&'static str> {
    match id {
        "youtube" => Some("https://www.youtube.com/generate_204"),
        "telegram" => Some("https://core.telegram.org/favicon.ico"),
        "discord" => Some("https://discord.com/api/v9/experiments"),
        "instagram" => Some("https://www.instagram.com/robots.txt"),
        "openai" => Some("https://chatgpt.com/cdn-cgi/trace"),
        _ => None,
    }
}

/// Строит пару Unicode Regional Indicator (флаг страны) из 2-буквенного кода ISO.
fn regional_indicator_flag(code: &str) -> Option<String> {
    let bytes = code.trim().as_bytes();
    if bytes.len() != 2 || !bytes[0].is_ascii_alphabetic() || !bytes[1].is_ascii_alphabetic() {
        return None;
    }
    let c0 = char::from_u32(0x1F1E6 + u32::from(bytes[0].to_ascii_uppercase() - b'A'))?;
    let c1 = char::from_u32(0x1F1E6 + u32::from(bytes[1].to_ascii_uppercase() - b'A'))?;
    let mut s = String::with_capacity(8);
    s.push(c0);
    s.push(c1);
    Some(s)
}

/// Страны для фильтра исключений: (код, название, алиасы).
const BALANCER_COUNTRY_FILTERS: &[(&str, &str, &[&str])] = &[
    (
        "RU",
        "Россия",
        &[
            "ru",
            "rus",
            "russia",
            "россия",
            "мск",
            "спб",
            "moscow",
            "spb",
        ],
    ),
    (
        "NL",
        "Нидерланды",
        &[
            "nl",
            "nld",
            "netherlands",
            "нидерланды",
            "голландия",
            "amsterdam",
            "амстердам",
        ],
    ),
    (
        "DE",
        "Германия",
        &[
            "de",
            "deu",
            "germany",
            "германия",
            "frankfurt",
            "франкфурт",
            "falkenstein",
        ],
    ),
    (
        "FI",
        "Финляндия",
        &["fi", "fin", "finland", "финляндия", "helsinki", "хельсинки"],
    ),
    (
        "US",
        "США",
        &[
            "us",
            "usa",
            "united states",
            "сша",
            "америка",
            "new york",
            "dallas",
            "miami",
        ],
    ),
    (
        "GB",
        "Великобритания",
        &[
            "gb",
            "uk",
            "united kingdom",
            "британия",
            "англия",
            "london",
            "лондон",
        ],
    ),
    (
        "FR",
        "Франция",
        &["fr", "fra", "france", "франция", "paris", "париж"],
    ),
    (
        "TR",
        "Турция",
        &[
            "tr",
            "tur",
            "turkey",
            "türkiye",
            "турция",
            "istanbul",
            "стамбул",
        ],
    ),
    (
        "KZ",
        "Казахстан",
        &["kz", "kaz", "kazakhstan", "казахстан", "алматы", "астана"],
    ),
    (
        "BY",
        "Беларусь",
        &["by", "blr", "belarus", "беларусь", "минск", "minsk"],
    ),
    (
        "SE",
        "Швеция",
        &["se", "swe", "sweden", "швеция", "stockholm", "стокгольм"],
    ),
    (
        "PL",
        "Польша",
        &["pl", "pol", "poland", "польша", "warsaw", "варшава"],
    ),
    (
        "LV",
        "Латвия",
        &["lv", "lva", "latvia", "латвия", "riga", "рига"],
    ),
    (
        "EE",
        "Эстония",
        &["ee", "est", "estonia", "эстония", "tallinn", "таллин"],
    ),
    ("SG", "Сингапур", &["sg", "sgp", "singapore", "сингапур"]),
    (
        "JP",
        "Япония",
        &["jp", "jpn", "japan", "япония", "tokyo", "токио"],
    ),
];

/// Быстрые варианты стран для UI: (код, название).
pub fn balancer_country_presets() -> impl Iterator<Item = (&'static str, &'static str)> {
    BALANCER_COUNTRY_FILTERS
        .iter()
        .map(|(code, title, _)| (*code, *title))
}

fn cached_regex(pattern: &str) -> Option<Regex> {
    static REGEX_CACHE: OnceLock<Mutex<HashMap<String, Option<Regex>>>> = OnceLock::new();
    let cache = REGEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(found) = guard.get(pattern)
    {
        return found.clone();
    }
    let compiled = regex::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .ok();
    if let Ok(mut guard) = cache.lock() {
        if guard.len() > 256 {
            guard.clear();
        }
        guard.insert(pattern.to_string(), compiled.clone());
    }
    compiled
}

fn balancer_regex_or_substring(haystack: &str, raw_pattern: &str) -> bool {
    let pattern = raw_pattern.trim();
    if pattern.is_empty() {
        return true;
    }
    match cached_regex(pattern) {
        Some(re) => re.is_match(haystack),
        // Некорректный RegExp не должен ломать подключение — откат к поиску подстроки.
        None => haystack.to_lowercase().contains(&pattern.to_lowercase()),
    }
}

fn balancer_word_boundary_hit(code_lower: &str, haystack: &str) -> bool {
    let pat = format!(
        "(^|[^a-zа-яё0-9]){}([^a-zа-яё0-9]|$)",
        regex::escape(code_lower)
    );
    cached_regex(&pat).is_some_and(|re| re.is_match(haystack))
}

fn balancer_protocol_excluded(p_type: &str, raw_proto: &str) -> bool {
    let proto = raw_proto.trim().to_ascii_lowercase();
    if proto.is_empty() {
        return false;
    }
    if p_type == proto {
        return true;
    }
    match proto.as_str() {
        "wireguard" | "awg" | "amneziawg" => matches!(p_type, "wireguard" | "amneziawg"),
        "socks" | "http" => matches!(p_type, "socks" | "http"),
        "ss" | "shadowsocks" => p_type == "shadowsocks",
        "hy2" | "hysteria2" | "hysteria" => matches!(p_type, "hysteria2" | "hysteria"),
        "wdtt" | "csqtt" | "qwdtt" => p_type == "wdtt",
        "openvpn" | "openvpn-client" => p_type == "openvpn-client",
        "mierus" => p_type == "mieru",
        "openconnect" | "anyconnect" => p_type == "openconnect",
        _ => false,
    }
}

fn balancer_country_excluded(name: &str, server: &str, raw_token: &str) -> bool {
    let token = raw_token.trim().to_lowercase();
    if token.is_empty() {
        return false;
    }
    let name_lower = name.to_lowercase();
    let server_lower = server.to_lowercase();
    let combined = format!("{name_lower} {server_lower}");

    let preset = BALANCER_COUNTRY_FILTERS.iter().find(|(code, title, _)| {
        code.to_lowercase() == token
            || regional_indicator_flag(code).as_deref() == Some(token.as_str())
            || title.to_lowercase() == token
    });
    if let Some((code, _, aliases)) = preset {
        let code_lower = code.to_lowercase();
        if let Some(flag) = regional_indicator_flag(code)
            && name.contains(&flag)
        {
            return true;
        }
        if server_lower.ends_with(&format!(".{code_lower}"))
            || server_lower.starts_with(&format!("{code_lower}."))
            || server_lower.starts_with(&format!("{code_lower}-"))
        {
            return true;
        }
        if balancer_word_boundary_hit(&code_lower, &name_lower) {
            return true;
        }
        for alias in aliases.iter() {
            if alias.encode_utf16().count() <= 2 {
                continue;
            }
            if combined.contains(alias) {
                return true;
            }
        }
        return false;
    }

    if token.chars().count() == 2 && token.chars().all(|c| c.is_ascii_lowercase()) {
        return regional_indicator_flag(&token).is_some_and(|flag| name.contains(&flag))
            || balancer_word_boundary_hit(&token, &name_lower)
            || server_lower.ends_with(&format!(".{token}"))
            || server_lower.starts_with(&format!("{token}."))
            || server_lower.starts_with(&format!("{token}-"));
    }
    combined.contains(&token)
}

/// Проходит ли узел фильтры балансировщика: включающий / исключающий RegExp,
/// исключённые протоколы и исключённые страны (порт `BalancerSettings.matchesFilter`
/// из Android-версии).
pub fn balancer_node_passes_filter(
    name: &str,
    server: &str,
    sni: &str,
    node_type: &str,
    opts: &BalancerOptions,
) -> bool {
    let p_type = node_type.trim().to_ascii_lowercase();
    let target = format!("{name} {server} {sni} {p_type}");
    if !balancer_regex_or_substring(&target, &opts.include_regex) {
        return false;
    }
    if !opts.exclude_regex.trim().is_empty()
        && balancer_regex_or_substring(&target, &opts.exclude_regex)
    {
        return false;
    }
    if opts
        .excluded_protocols
        .iter()
        .any(|proto| balancer_protocol_excluded(&p_type, proto))
    {
        return false;
    }
    if opts
        .excluded_countries
        .iter()
        .any(|tok| balancer_country_excluded(name, server, tok))
    {
        return false;
    }
    true
}

fn is_extra_routing_tag(tag: &str) -> bool {
    let upper = tag.trim().to_ascii_uppercase();
    upper.starts_with("NODE_") || upper.starts_with("GROUP_")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteMode {
    All,
    Apps,
    AppsExclude,
    Selective,
    DesyncOnly,
}

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub vless: String,
    pub route: RouteMode,
    pub rules: Vec<String>,
    pub block_only: bool,
    pub proxy_mode: bool,
    pub dns: String,
    pub fake_ip: bool,
    pub dns_route_mode: String,
    pub dns_bootstrap: String,
    pub mtu: u32,
    pub allow_lan: bool,
    pub bypass_lan: bool,
    pub proxy_tls_fragment: bool,
    pub log_level: String,
    pub detour_vless: String,
    pub extra_nodes: Vec<ExtraNodeRef>,
    pub desync: DesyncOptions,
    pub balancer: BalancerOptions,
    pub community_lists: Vec<CommunityListRule>,
    pub custom_rules: Vec<CustomRouteRule>,
    pub dns_strategy: String,
    pub dns_reverse_mapping: bool,
    pub route_find_process: bool,
    pub route_fullcone_nat: bool,
    pub route_smart_queue: bool,
    pub tun_stack: String,
    pub strict_route: bool,
    pub sniff: bool,
    pub tcp_fast_open: bool,
    pub tcp_multi_path: bool,
    pub ipv6_enabled: bool,
    pub dns_transport: String,
    pub ntp_enabled: bool,
    pub ntp_server: String,
    pub kill_switch: bool,
    pub auto_reconnect: bool,
    pub smart_failover_enabled: bool,
    pub dns_desync_doh_dot: bool,
    pub dns_strip_svcb_hints: bool,
    pub dns_overrides: Vec<String>,
    pub custom_desync_profiles: Vec<crate::desync_gen::NamedDesyncProfile>,
    pub app_strategies: std::collections::BTreeMap<String, String>,
    pub clash_mode: String,
    pub custom_clash_modes: Vec<String>,
    pub dns_optimistic: bool,
    pub dns_serve_stale: bool,
    pub cache_store_rdrc: bool,
    pub dns_match_response_fallback: bool,
    pub dns_response_spoof_ips: Vec<String>,
    pub dns_corp_domains: Vec<String>,
}

impl ConnectOptions {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if !raw.starts_with('{')
            && (raw.starts_with(BALANCER_URI_PREFIX)
                || raw.starts_with(INLINE_NODE_URI_PREFIX)
                || parse_node_uri(raw).is_ok())
        {
            return Ok(Self {
                vless: raw.to_string(),
                route: RouteMode::All,
                rules: Vec::new(),
                block_only: false,
                proxy_mode: false,
                dns: "auto".to_string(),
                fake_ip: false,
                dns_route_mode: "split_ru".to_string(),
                dns_bootstrap: "77.88.8.8".to_string(),
                mtu: 1420,
                allow_lan: false,
                bypass_lan: true,
                proxy_tls_fragment: true,
                log_level: "warn".to_string(),
                detour_vless: String::new(),
                extra_nodes: Vec::new(),
                desync: DesyncOptions::default(),
                balancer: BalancerOptions::default(),
                community_lists: Vec::new(),
                custom_rules: Vec::new(),
                dns_strategy: "prefer_ipv4".to_string(),
                dns_reverse_mapping: true,
                route_find_process: true,
                route_fullcone_nat: true,
                route_smart_queue: false,
                tun_stack: "mixed".to_string(),
                strict_route: true,
                sniff: true,
                tcp_fast_open: false,
                tcp_multi_path: false,
                ipv6_enabled: false,
                dns_transport: "https".to_string(),
                ntp_enabled: false,
                ntp_server: "time.cloudflare.com".to_string(),
                kill_switch: false,
                auto_reconnect: true,
                smart_failover_enabled: true,
                dns_desync_doh_dot: false,
                dns_strip_svcb_hints: false,
                dns_overrides: Vec::new(),
                custom_desync_profiles: Vec::new(),
                app_strategies: std::collections::BTreeMap::new(),
                clash_mode: "rule".to_string(),
                custom_clash_modes: Vec::new(),
                dns_optimistic: false,
                dns_serve_stale: false,
                cache_store_rdrc: true,
                dns_match_response_fallback: false,
                dns_response_spoof_ips: Vec::new(),
                dns_corp_domains: Vec::new(),
            });
        }

        let root: Value = serde_json::from_str(raw).map_err(|e| format!("Invalid JSON: {e}"))?;
        let vless = root
            .get("vless")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        let route_str = root.get("route").and_then(Value::as_str).unwrap_or("all");
        let mut route = match route_str.to_ascii_lowercase().as_str() {
            "apps" => RouteMode::Apps,
            "apps-exclude" => RouteMode::AppsExclude,
            "selective" => RouteMode::Selective,
            "desync-only" => RouteMode::DesyncOnly,
            _ => RouteMode::All,
        };

        let mut rules = Vec::new();
        if let Some(arr) = root.get("rules").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str()
                    && !s.trim().is_empty()
                {
                    rules.push(s.trim().to_string());
                }
            }
        } else if let Some(arr) = root.get("apps").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str()
                    && !s.trim().is_empty()
                {
                    rules.push(format!("PROCESS-NAME,{},GLOBAL", s.trim()));
                }
            }
            if !rules.is_empty() {
                route = RouteMode::Apps;
            }
        }

        let mode_str = root.get("mode").and_then(Value::as_str).unwrap_or("tun");
        let block_only = mode_str.eq_ignore_ascii_case("block");
        let proxy_mode = !block_only && mode_str.eq_ignore_ascii_case("proxy");

        let dns = root
            .get("dns")
            .and_then(Value::as_str)
            .unwrap_or("auto")
            .trim()
            .to_string();
        let fake_ip = root.get("fakeIp").and_then(Value::as_bool).unwrap_or(false);
        let drm = root
            .get("dnsRouteMode")
            .and_then(Value::as_str)
            .unwrap_or("split_ru")
            .trim()
            .to_ascii_lowercase();
        let dns_route_mode = if drm == "proxy" || drm == "direct" {
            drm
        } else {
            "split_ru".to_string()
        };
        let dns_bootstrap = root
            .get("dnsBootstrap")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("77.88.8.8")
            .to_string();
        let mtu = root
            .get("mtu")
            .and_then(Value::as_u64)
            .map(|v| (v as u32).clamp(1280, 9000))
            .unwrap_or(1420);
        let allow_lan = root
            .get("allowLan")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let bypass_lan = root
            .get("bypassLan")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let proxy_tls_fragment = root
            .get("proxyTlsFragment")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let ll = root
            .get("logLevel")
            .and_then(Value::as_str)
            .unwrap_or("warn")
            .trim()
            .to_ascii_lowercase();
        let log_level = if matches!(ll.as_str(), "error" | "info" | "debug") {
            ll
        } else {
            "warn".to_string()
        };
        let detour_vless = root
            .get("detourVless")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();

        let mut extra_nodes = Vec::new();
        if let Some(arr) = root.get("extraNodes").and_then(Value::as_array) {
            for item in arr {
                let tag = item.get("tag").and_then(Value::as_str).unwrap_or("").trim();
                let ev = item
                    .get("vless")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let upper_tag = tag.to_ascii_uppercase();
                if is_extra_routing_tag(&upper_tag) && !ev.is_empty() {
                    extra_nodes.push(ExtraNodeRef {
                        tag: upper_tag,
                        vless: ev.to_string(),
                    });
                }
            }
        }

        let mut desync = DesyncOptions::default();
        if let Some(d) = root.get("desync").and_then(Value::as_object) {
            if let Some(v) = d.get("enabled").and_then(Value::as_bool) {
                desync.enabled = v;
            }
            if let Some(v) = d.get("autoDirect").and_then(Value::as_bool) {
                desync.auto_direct = v;
            }
            if let Some(v) = d.get("preset").and_then(Value::as_str) {
                desync.preset = v.trim().to_string();
            }
            if let Some(v) = d.get("mode").and_then(Value::as_str) {
                desync.mode = v.trim().to_string();
            }
            if let Some(v) = d.get("fooling").and_then(Value::as_str) {
                desync.fooling = v.trim().to_string();
            }
            if let Some(v) = d.get("splitPos").and_then(Value::as_str) {
                desync.split_pos = v.trim().to_string();
            } else if let Some(v) = d.get("splitPos").and_then(Value::as_u64) {
                desync.split_pos = v.clamp(1, 1400).to_string();
            }
            if let Some(v) = d.get("tlsrecFirst").and_then(Value::as_bool) {
                desync.tlsrec_first = v;
            }
            if let Some(v) = d.get("seqovl").and_then(Value::as_u64) {
                desync.seqovl = (v as u32).min(256);
            }
            if let Some(v) = d.get("syndata").and_then(Value::as_bool) {
                desync.syndata = v;
            }
            if let Some(v) = d.get("wsize").and_then(Value::as_u64) {
                desync.wsize = (v as u32).min(65535);
            }
            if let Some(v) = d
                .get("wscale")
                .or_else(|| d.get("scale"))
                .and_then(Value::as_u64)
            {
                desync.wscale = Some((v as u8).min(14));
            }
            if let Some(v) = d.get("ipfrag").and_then(Value::as_bool) {
                desync.ipfrag = v;
            }
            if let Some(v) = d.get("udplen").and_then(Value::as_u64) {
                desync.udplen = (v as u32).min(256);
            }
            if let Some(v) = d.get("fakeTtl").and_then(Value::as_u64) {
                desync.fake_ttl = (v as u32).clamp(1, 128);
            }
            if let Some(v) = d.get("fakeSni").and_then(Value::as_str)
                && !v.trim().is_empty()
            {
                desync.fake_sni = v.trim().to_string();
            }
            if let Some(v) = d.get("repeats").and_then(Value::as_u64) {
                desync.repeats = (v as u32).clamp(1, 100);
            }
            if let Some(v) = d.get("splitDelayMs").and_then(Value::as_u64) {
                desync.split_delay_ms = (v as u32).clamp(0, 1000);
            }
            if let Some(v) = d.get("udpFake").and_then(Value::as_bool) {
                desync.udp_fake = v;
            }
            if let Some(v) = d.get("quicDesync").and_then(Value::as_bool) {
                desync.quic_desync = v;
            }
            if let Some(v) = d.get("quicRepeats").and_then(Value::as_u64) {
                desync.quic_repeats = (v as u32).min(50);
            }
            if let Some(v) = d.get("discordUdpFake").and_then(Value::as_bool) {
                desync.discord_udp_fake = v;
            }
            if let Some(v) = d.get("udpRepeats").and_then(Value::as_u64) {
                desync.udp_repeats = (v as u32).clamp(1, 50);
            }
            if let Some(v) = d.get("udpFakeTtl").and_then(Value::as_u64) {
                desync.udp_fake_ttl = (v as u32).clamp(1, 128);
            }
            if let Some(v) = d.get("hostFake").and_then(Value::as_bool) {
                desync.host_fake = v;
            }
            if let Some(v) = d.get("fakePayload").and_then(Value::as_str) {
                desync.fake_payload = v.trim().to_string();
            }
            if let Some(v) = d.get("udpFakePayload").and_then(Value::as_str) {
                desync.udp_fake_payload = v.trim().to_string();
            }
            if let Some(v) = d.get("udpOutRange").and_then(Value::as_str) {
                desync.udp_out_range = v.trim().to_string();
            }
            if let Some(v) = d.get("udpKeepSocket").and_then(Value::as_bool) {
                desync.udp_keep_socket = v;
            }
            if let Some(v) = d.get("autoTune").and_then(Value::as_bool) {
                desync.auto_tune = v;
            }
            if let Some(v) = d.get("blockQuic").and_then(Value::as_bool) {
                desync.block_quic = v;
            }
            if let Some(v) = d.get("stunFake").and_then(Value::as_bool) {
                desync.stun_fake = v;
            }
            if let Some(v) = d.get("anticheatBypass").and_then(Value::as_bool) {
                desync.anticheat_bypass = v;
            }
            if let Some(v) = d.get("listsOverrideGameBypass").and_then(Value::as_bool) {
                desync.lists_override_game_bypass = v;
            }
        }

        let mut balancer = BalancerOptions::default();
        if let Some(m) = root
            .get("balancerMode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
        {
            balancer.mode_override = Some(normalize_balancer_mode(m).to_string());
        }
        if let Some(b) = root.get("balancer").and_then(Value::as_object) {
            if let Some(m) = b
                .get("mode")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
            {
                balancer.mode_override = Some(normalize_balancer_mode(m).to_string());
            }
            if let Some(u) = b
                .get("url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                balancer.url = u.to_string();
            }
            if let Some(iv) = b
                .get("interval")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                balancer.interval = iv.to_string();
            }
            if let Some(t) = b.get("tolerance").and_then(Value::as_u64) {
                balancer.tolerance = (t as u32).clamp(5, 2000);
            }
            if let Some(p) = b.get("pool").and_then(Value::as_u64) {
                balancer.pool = (p as u32).clamp(1, 32);
            }
            if let Some(pt) = b
                .get("poolTolerance")
                .or_else(|| b.get("pool_tolerance"))
                .and_then(Value::as_u64)
            {
                balancer.pool_tolerance = (pt as u32).clamp(10, 2000);
            }
            if let Some(q) = b
                .get("quotaMib")
                .or_else(|| b.get("quota_mib"))
                .and_then(Value::as_u64)
            {
                // 0 — квота выключена (в ядро `quota_mib` тогда не передаётся).
                balancer.quota_mib = (q as u32).clamp(0, 1_048_576);
            }
            balancer.from_prefs = true;
            let str_list = |key: &str| -> Vec<String> {
                b.get(key)
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            balancer.excluded_countries = str_list("excludedCountries");
            balancer.excluded_protocols = str_list("excludedProtocols")
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect();
            balancer.include_regex = b
                .get("includeRegex")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            balancer.exclude_regex = b
                .get("excludeRegex")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            balancer.multi_services = str_list("multiServices")
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| balancer_service_probe_url(s).is_some())
                .collect();
            if let Some(arr) = b
                .get("stickyHash")
                .or_else(|| b.get("sticky_hash"))
                .and_then(Value::as_array)
            {
                let parsed: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| {
                        matches!(
                            s.as_str(),
                            "source_ip" | "domain" | "dest_ip" | "dest_port" | "process"
                        )
                    })
                    .collect();
                if !parsed.is_empty() {
                    balancer.sticky_hash = parsed;
                }
            }
        }

        let mut community_lists = Vec::new();
        if let Some(arr) = root.get("communityLists").and_then(Value::as_array) {
            for item in arr {
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let act_raw = item
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("vpn")
                    .trim();
                let act_upper = act_raw.to_ascii_uppercase();
                let action = if is_extra_routing_tag(&act_upper) {
                    act_upper
                } else {
                    act_raw.to_ascii_lowercase()
                };
                if !name.is_empty() && action != "off" && action != "none" {
                    community_lists.push(CommunityListRule { name, action });
                }
            }
        }

        let mut custom_rules = Vec::new();
        if let Some(arr) = root.get("customRules").and_then(Value::as_array) {
            for item in arr {
                let rtype = item
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("domain")
                    .trim()
                    .to_ascii_lowercase();
                let value = item
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let act_raw = item
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("vpn")
                    .trim();
                let act_upper = act_raw.to_ascii_uppercase();
                let action = if is_extra_routing_tag(&act_upper) {
                    act_upper
                } else {
                    act_raw.to_ascii_lowercase()
                };
                let time_window = item
                    .get("timeWindow")
                    .or_else(|| item.get("time_window"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let clash_mode = item
                    .get("clashMode")
                    .or_else(|| item.get("clash_mode"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let override_address = item
                    .get("overrideAddress")
                    .or_else(|| item.get("override_address"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let override_port = item
                    .get("overridePort")
                    .or_else(|| item.get("override_port"))
                    .and_then(Value::as_u64)
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|&p| p > 0);
                let udp_timeout = item
                    .get("udpTimeout")
                    .or_else(|| item.get("udp_timeout"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if !value.is_empty() && action != "off" && action != "none" {
                    custom_rules.push(CustomRouteRule {
                        rtype,
                        value,
                        action,
                        time_window,
                        clash_mode,
                        override_address,
                        override_port,
                        udp_timeout,
                    });
                }
            }
        }

        let dns_strategy = root
            .get("dnsStrategy")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| {
                matches!(
                    *s,
                    "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
                )
            })
            .unwrap_or("prefer_ipv4")
            .to_string();
        let dns_reverse_mapping = root
            .get("dnsReverseMapping")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let route_find_process = root
            .get("routeFindProcess")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let route_fullcone_nat = root
            .get("routeFullconeNat")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let route_smart_queue = root
            .get("routeSmartQueue")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tun_stack = root
            .get("tunStack")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| matches!(*s, "mixed" | "system" | "gvisor"))
            .unwrap_or("mixed")
            .to_string();
        let strict_route = root
            .get("strictRoute")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let sniff = root.get("sniff").and_then(Value::as_bool).unwrap_or(true);
        let tcp_fast_open = root
            .get("tcpFastOpen")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let tcp_multi_path = root
            .get("tcpMultiPath")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ipv6_enabled = root
            .get("ipv6Enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dns_transport = root
            .get("dnsTransport")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "https" | "h3" | "quic" | "tls" | "udp"))
            .unwrap_or_else(|| "https".to_string());
        let ntp_enabled = root
            .get("ntpEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ntp_server = root
            .get("ntpServer")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("time.cloudflare.com")
            .to_string();
        let kill_switch = root
            .get("killSwitch")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let auto_reconnect = root
            .get("autoReconnect")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let smart_failover_enabled = root
            .get("smartFailoverEnabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let dns_desync_doh_dot = root
            .get("dnsDesyncDohDot")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dns_strip_svcb_hints = root
            .get("dnsStripSvcbHints")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let clash_mode = root
            .get("clashMode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("rule")
            .to_string();
        let custom_clash_modes: Vec<String> = root
            .get("customClashModes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let dns_optimistic = root
            .get("dnsOptimistic")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dns_serve_stale = root
            .get("dnsServeStale")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let cache_store_rdrc = root
            .get("cacheStoreRdrc")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let dns_match_response_fallback = root
            .get("dnsMatchResponseFallback")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let dns_response_spoof_ips: Vec<String> = root
            .get("dnsResponseSpoofIps")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let dns_corp_domains: Vec<String> = root
            .get("dnsCorpDomains")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let dns_overrides: Vec<String> = root
            .get("dnsOverrides")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let custom_desync_profiles: Vec<crate::desync_gen::NamedDesyncProfile> = root
            .get("customDesyncProfiles")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let app_strategies: std::collections::BTreeMap<String, String> = root
            .get("appStrategies")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();

        let allow_without_node = block_only || route == RouteMode::DesyncOnly || desync.enabled;
        if !allow_without_node && vless.is_empty() {
            return Err("Не выбран сервер для подключения".to_string());
        }

        Ok(Self {
            vless,
            route,
            rules,
            block_only,
            proxy_mode,
            dns,
            fake_ip,
            dns_route_mode,
            dns_bootstrap,
            mtu,
            allow_lan,
            bypass_lan,
            proxy_tls_fragment,
            log_level,
            detour_vless,
            extra_nodes,
            desync,
            balancer,
            community_lists,
            custom_rules,
            dns_strategy,
            dns_reverse_mapping,
            route_find_process,
            route_fullcone_nat,
            route_smart_queue,
            tun_stack,
            strict_route,
            sniff,
            tcp_fast_open,
            tcp_multi_path,
            ipv6_enabled,
            dns_transport,
            ntp_enabled,
            ntp_server,
            kill_switch,
            auto_reconnect,
            smart_failover_enabled,
            dns_desync_doh_dot,
            dns_strip_svcb_hints,
            dns_overrides,
            custom_desync_profiles,
            app_strategies,
            clash_mode,
            custom_clash_modes,
            dns_optimistic,
            dns_serve_stale,
            cache_store_rdrc,
            dns_match_response_fallback,
            dns_response_spoof_ips,
            dns_corp_domains,
        })
    }
}

fn ensure_private_dir(p: &Path) {
    let _ = fs::create_dir_all(p);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(0o700));
    }
}

fn write_private_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn app_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let p = PathBuf::from(local).join("Tachyon");
            ensure_private_dir(&p);
            return p;
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Tachyon");
            ensure_private_dir(&p);
            return p;
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let p = PathBuf::from(xdg).join("tachyon");
            ensure_private_dir(&p);
            return p;
        }
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("tachyon");
            ensure_private_dir(&p);
            return p;
        }
    }
    let fallback = std::env::temp_dir().join("tachyon");
    ensure_private_dir(&fallback);
    fallback
}

pub fn default_tun_device() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "tachyon0"
    }
    #[cfg(target_os = "macos")]
    {
        "utun"
    }
    #[cfg(target_os = "windows")]
    {
        "Tachyon"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        "tun0"
    }
}

pub fn canonical_ruleset_name(raw: &str) -> String {
    let lowered = raw.trim().to_ascii_lowercase();
    let stripped = lowered
        .strip_suffix(".trs")
        .or_else(|| lowered.strip_suffix(".srs"))
        .unwrap_or(&lowered);
    let clean: String = stripped
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    match clean.as_str() {
        "geosite_ru" | "roscomvpn_ru" => "ru_domains".to_string(),
        "roscomvpn_whitelist" => "ru_whitelist".to_string(),
        "roscomvpn_geoblock" => "geoblock".to_string(),
        "roscomvpn_push" => "push".to_string(),
        "runetfreedom_blocked" => "ru_blocked".to_string(),
        "runetfreedom_blocked_all" => "ru_blocked_all".to_string(),
        "antifilter_community" => "antifilter".to_string(),
        "ru_available_only_inside" => "ru_only_inside".to_string(),
        _ => clean,
    }
}

fn is_priority_direct_ru_list(can: &str) -> bool {
    matches!(
        can,
        "ru_whitelist" | "ru_only_inside" | "russia_outside" | "ru_banks_gov"
    )
}

fn remote_trs_slug(canonical_name: &str) -> &str {
    match canonical_name {
        "claude" => "anthropic",
        "gemini" => "google_ai",
        "grok" => "xai",
        "reestr" => "ru_blocked_all",
        "figma" => "figma_adobe",
        "notion" => "gitlab_notion",
        "torrents" => "torrent",
        "ads_all" => "ads_hagezi_pro",
        "adguard" => "android_ads_block",
        "win_telemetry" => "win_spy",
        other => other,
    }
}

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
struct CatalogListEntry {
    id: String,
    trs_rel: String,
    trs_delta_rel: String,
    sha256_trs: String,
    base_sha256_trs_delta: String,
    sha256_trs_delta: String,
}

fn parse_lists_catalog(bytes: &[u8]) -> Option<Vec<CatalogListEntry>> {
    let doc: Value = serde_json::from_slice(bytes).ok()?;
    let arr = doc.get("lists")?.as_array()?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if id.is_empty() {
            continue;
        }
        let files = item.get("files");
        let trs_rel = files
            .and_then(|f| f.get("trs"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let trs_delta_rel = files
            .and_then(|f| f.get("trs_delta"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let sha256_trs = item
            .get("sha256_trs")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let base_sha256_trs_delta = item
            .get("base_sha256_trs_delta")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let sha256_trs_delta = item
            .get("sha256_trs_delta")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        out.push(CatalogListEntry {
            id,
            trs_rel,
            trs_delta_rel,
            sha256_trs,
            base_sha256_trs_delta,
            sha256_trs_delta,
        });
    }
    Some(out)
}

fn sanitize_clash_mode_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

fn normalize_duration_str(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.chars().all(|c| c.is_ascii_digit()) {
        format!("{trimmed}s")
    } else {
        trimmed.to_string()
    };
    let lower = normalized.to_ascii_lowercase();
    let valid = !lower.is_empty()
        && lower
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'n' | b'u' | b'm' | b's' | b'h' | b'.'))
        && lower.chars().any(|c| matches!(c, 's' | 'm' | 'h'));
    valid.then_some(lower)
}

fn collect_dns_endpoint_specs(
    parsed: &(Vec<Value>, Vec<Value>, Vec<String>),
    out: &mut Vec<(String, &'static str)>,
) {
    let (eps, obs, _) = parsed;
    for item in eps.iter().chain(obs.iter()) {
        let Some(tag) = item.get("tag").and_then(Value::as_str) else {
            continue;
        };
        if tag.trim().is_empty() {
            continue;
        }
        let ty = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        let dns_ty = match ty.as_str() {
            "openvpn-client" | "openvpn" => "openvpn",
            "openconnect" => "openconnect",
            "tailscale" => "tailscale",
            _ => continue,
        };
        if !out.iter().any(|(t, _)| t == tag) {
            out.push((tag.to_string(), dns_ty));
        }
    }
}

struct RunningEngine {
    in_proc: Option<BoxInstance>,
    worker: Option<Child>,
    worker_pid: Option<u32>,
    macos_helper: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_helper: bool,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    windows_helper: bool,
    running_config: Value,
    proxy_mode: bool,
    block_only: bool,
    has_node: bool,
    suppress_fake_ip: bool,
}

impl RunningEngine {
    async fn stop(&mut self) {
        if let Some(mut bx) = self.in_proc.take() {
            bx.shutdown_wait().await;
        }
        if self.macos_helper {
            self.macos_helper = false;
            self.worker_pid = None;
            #[cfg(target_os = "macos")]
            let _ = tokio::task::spawn_blocking(stop_macos_helper_tunnel).await;
            return;
        }
        if self.linux_helper {
            self.linux_helper = false;
            self.worker_pid = None;
            #[cfg(target_os = "linux")]
            let _ = tokio::task::spawn_blocking(linux_helper::stop_tunnel).await;
            return;
        }
        if self.windows_helper {
            self.windows_helper = false;
            self.worker_pid = None;
            #[cfg(target_os = "windows")]
            let _ = tokio::task::spawn_blocking(windows_helper::stop_tunnel).await;
            return;
        }
        let child_opt = self.worker.take();
        let pid_opt = self.worker_pid.take().or_else(read_core_pid_file);
        if child_opt.is_some() || pid_opt.is_some() {
            stop_worker_process(child_opt, pid_opt).await;
        }
    }
}

#[derive(Clone, Debug)]
pub struct VpnRuntimeSnapshot {
    pub status: String,
    pub mode: String,
    pub proxy_addr: String,
    pub device: String,
    pub connected_since: Option<Instant>,
    pub last_error: String,
}

impl Default for VpnRuntimeSnapshot {
    fn default() -> Self {
        Self {
            status: "disconnected".to_string(),
            mode: "tun".to_string(),
            proxy_addr: format!("127.0.0.1:{PROXY_PORT}"),
            device: default_tun_device().to_string(),
            connected_since: None,
            last_error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReloadPlanPreview {
    pub changed: bool,
    pub mode: String,
    pub in_place: bool,
    pub direct_proxy_changed: bool,
    pub reasons: Vec<String>,
    pub changed_sections: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ProbeLoopContext {
    generation: u64,
    has_node: bool,
    extra_tags: Vec<String>,
    kill_switch: bool,
}

pub struct VpnManager {
    data_dir: PathBuf,
    log_path: PathBuf,
    secret: String,
    engine: Arc<tokio::sync::Mutex<Option<RunningEngine>>>,
    lifecycle_lock: Arc<tokio::sync::Mutex<()>>,
    stats_cancel: Arc<Mutex<Option<tokio::sync::watch::Sender<bool>>>>,
    probe_ctx_tx: Arc<Mutex<Option<tokio::sync::watch::Sender<ProbeLoopContext>>>>,
    logs_cancel: Arc<Mutex<Option<tokio::sync::watch::Sender<bool>>>>,
    speedtest_cancel: Arc<Mutex<Option<tokio::sync::watch::Sender<bool>>>>,
    live_totals: Arc<(AtomicU64, AtomicU64)>,
    last_connect_opts: Arc<Mutex<Option<String>>>,
    runtime_state: Arc<Mutex<VpnRuntimeSnapshot>>,
    connect_gen: Arc<AtomicU64>,
    recovery_tx:
        Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<crate::recovery::RecoveryEvent>>>>,
    recovery_probe_targets: Arc<Mutex<(bool, Vec<String>, bool)>>,
    loopback_ntp: Arc<Mutex<Option<crate::ntp_fallback::LoopbackNtpGuard>>>,
    send_js: Arc<dyn Fn(String) + Send + Sync>,
}

fn parse_dns_override_entry(raw: &str) -> Option<(String, IpAddr)> {
    let clean = raw.trim().split('#').next()?.trim();
    if clean.is_empty() {
        return None;
    }
    if let Some((left, right)) = clean.split_once('=') {
        let dom = left.trim().trim_end_matches('.').to_ascii_lowercase();
        let ip = right.trim().parse::<IpAddr>().ok()?;
        if !dom.is_empty() {
            return Some((dom, ip));
        }
    } else {
        let mut parts = clean.split_whitespace();
        let a = parts.next()?;
        let b = parts.next()?;
        if let Ok(ip) = a.parse::<IpAddr>() {
            let dom = b.trim().trim_end_matches('.').to_ascii_lowercase();
            if !dom.is_empty() {
                return Some((dom, ip));
            }
        } else if let Ok(ip) = b.parse::<IpAddr>() {
            let dom = a.trim().trim_end_matches('.').to_ascii_lowercase();
            if !dom.is_empty() {
                return Some((dom, ip));
            }
        }
    }
    None
}

fn format_client_log_line(level: &str, msg: &str) -> String {
    let cleaned = msg.replace(['\r', '\n'], " ");
    let trimmed = cleaned.trim();
    format!("[{level}] {trimmed}")
}

impl VpnManager {
    pub fn new(send_js: Arc<dyn Fn(String) + Send + Sync>) -> Self {
        #[cfg(target_os = "windows")]
        refresh_cached_windows_phys_ifindex();
        let data_dir = app_data_dir();
        let log_path = data_dir.join("tachyon-core.log");
        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).expect("CSPRNG failure generating Clash API secret");
        let secret = rnd.iter().map(|b| format!("{b:02x}")).collect::<String>();

        Self {
            data_dir,
            log_path,
            secret,
            engine: Arc::new(tokio::sync::Mutex::new(None)),
            lifecycle_lock: Arc::new(tokio::sync::Mutex::new(())),
            stats_cancel: Arc::new(Mutex::new(None)),
            probe_ctx_tx: Arc::new(Mutex::new(None)),
            logs_cancel: Arc::new(Mutex::new(None)),
            speedtest_cancel: Arc::new(Mutex::new(None)),
            live_totals: Arc::new((AtomicU64::new(0), AtomicU64::new(0))),
            last_connect_opts: Arc::new(Mutex::new(None)),
            runtime_state: Arc::new(Mutex::new(VpnRuntimeSnapshot::default())),
            connect_gen: Arc::new(AtomicU64::new(0)),
            recovery_tx: Arc::new(Mutex::new(None)),
            recovery_probe_targets: Arc::new(Mutex::new((false, Vec::new(), false))),
            loopback_ntp: Arc::new(Mutex::new(None)),
            send_js,
        }
    }

    pub fn push_recovery_event(&self, ev: crate::recovery::RecoveryEvent) {
        if let Ok(guard) = self.recovery_tx.lock()
            && let Some(ref tx) = *guard
        {
            let _ = tx.send(ev);
        }
    }

    /// Starts the single long-lived recovery coordinator task owned by `VpnManager`.
    /// Completely decoupled from `start_stats_loop` so temporary TUN/start failures
    /// still retry with exponential backoff (`2, 5, 10, 30, 60s`).
    pub fn start_recovery_daemon(self: &Arc<Self>, rt: &tokio::runtime::Handle) {
        let mut slot = self.recovery_tx.lock().unwrap_or_else(|e| e.into_inner());
        if slot.is_some() {
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<crate::recovery::RecoveryEvent>();
        *slot = Some(tx.clone());
        drop(slot);

        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let (net_tx, mut net_rx) =
                tokio::sync::mpsc::unbounded_channel::<crate::network_monitor::NetworkEvent>();
            let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let tx_net = tx.clone();
            rt.spawn(async move {
                let _keep_stop = _stop_tx;
                #[cfg(target_os = "macos")]
                crate::network_monitor::spawn_macos_network_monitor(net_tx, stop_rx);
                #[cfg(target_os = "windows")]
                crate::network_monitor::spawn_windows_network_monitor(net_tx, stop_rx);
                while let Some(ev) = net_rx.recv().await {
                    if tx_net
                        .send(crate::recovery::RecoveryEvent::NetworkChanged {
                            snapshot: ev.snapshot,
                            wake: ev.wake,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }

        let vpn = Arc::clone(self);
        let tx_self = tx;
        rt.spawn(async move {
            let mut machine = crate::recovery::RecoveryMachine::default();
            let mut backoff_active: Option<u64> = None;
            let backoff_timer = tokio::time::sleep(Duration::from_secs(86_400));
            tokio::pin!(backoff_timer);

            let emit_recovery_ui = |v: &VpnManager, m: &crate::recovery::RecoveryMachine| {
                let delay_secs = match m.state {
                    crate::recovery::RecoveryState::Backoff { delay_secs, .. } => delay_secs,
                    _ => 0,
                };
                v.emit(format!(
                    "vpn:{}",
                    json!({
                        "recoveryState": m.state.as_wire_str(),
                        "recoveryDelaySecs": delay_secs,
                        "recoveryReason": m.last_reason.clone().unwrap_or_default(),
                        "watchdogWarning": m.warning_active,
                        "userDisconnected": m.user_disconnected
                    })
                ));
            };

            loop {
                let next_ev = tokio::select! {
                    ev = rx.recv() => match ev {
                        Some(ev) => ev,
                        None => break,
                    },
                    _ = &mut backoff_timer, if backoff_active.is_some() => {
                        let expected_gen = backoff_active.take().unwrap_or(0);
                        backoff_timer.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(86_400));
                        crate::recovery::RecoveryEvent::BackoffElapsed { generation: expected_gen }
                    }
                };

                let prev_state = machine.state.clone();
                let prev_warn = machine.warning_active;
                let action = machine.handle(next_ev);

                if machine.state != prev_state || machine.warning_active != prev_warn {
                    emit_recovery_ui(&vpn, &machine);
                }

                match action {
                    crate::recovery::RecoveryAction::None => {}
                    crate::recovery::RecoveryAction::CancelTimers => {
                        backoff_active = None;
                        backoff_timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + Duration::from_secs(86_400));
                    }
                    crate::recovery::RecoveryAction::ScheduleBackoff {
                        generation,
                        delay,
                        ..
                    } => {
                        backoff_active = Some(generation);
                        backoff_timer
                            .as_mut()
                            .reset(tokio::time::Instant::now() + delay);
                    }
                    crate::recovery::RecoveryAction::ProbeDnsOnly => {
                        let current_gen = machine.generation;
                        let secret = vpn.secret.clone();
                        let tx_dns = tx_self.clone();
                        tokio::spawn(async move {
                            let first = clash_api_request(
                                API_PORT,
                                &secret,
                                "GET",
                                "/dns/query?name=cloudflare.com&type=A",
                                None,
                            )
                            .await
                            .map_err(|e| e.to_string());
                            let mut result = classify_dns_query_response(first);
                            if matches!(result, crate::recovery::DnsProbeResult::NoAnswer) {
                                let _ = clash_api_request(
                                    API_PORT,
                                    &secret,
                                    "POST",
                                    "/tachyon/dns/flush",
                                    None,
                                )
                                .await;
                                let retry = clash_api_request(
                                    API_PORT,
                                    &secret,
                                    "GET",
                                    "/dns/query?name=cloudflare.com&type=A",
                                    None,
                                )
                                .await
                                .map_err(|e| e.to_string());
                                result = classify_dns_query_response(retry);
                            }
                            let _ = tx_dns.send(crate::recovery::RecoveryEvent::DnsProbeReported {
                                generation: current_gen,
                                result,
                            });
                        });
                    }
                    crate::recovery::RecoveryAction::ProbeNow => {
                        let current_gen = machine.generation;
                        let secret = vpn.secret.clone();
                        let (has_primary, extra_tags, kill_switch) = vpn
                            .recovery_probe_targets
                            .lock()
                            .map(|g| g.clone())
                            .unwrap_or((false, Vec::new(), false));
                        let tx_p = tx_self.clone();
                        tokio::spawn(async move {
                            let res = probe_tunnel_health(&secret, has_primary, &extra_tags, kill_switch).await;
                            let _ = tx_p.send(crate::recovery::RecoveryEvent::ProbeReported {
                                generation: current_gen,
                                result: res,
                            });
                        });
                    }
                    crate::recovery::RecoveryAction::CheckLocalService { expected_gen } => {
                        let v_chk = Arc::clone(&vpn);
                        let tx_chk = tx_self.clone();
                        tokio::spawn(async move {
                            if v_chk.is_running().await {
                                let (has_primary, extra_tags, kill_switch) = v_chk
                                    .recovery_probe_targets
                                    .lock()
                                    .map(|g| g.clone())
                                    .unwrap_or((false, Vec::new(), false));
                                let res = probe_tunnel_health(
                                    &v_chk.secret,
                                    has_primary,
                                    &extra_tags,
                                    kill_switch,
                                )
                                .await;
                                let _ = tx_chk.send(crate::recovery::RecoveryEvent::ProbeReported {
                                    generation: expected_gen,
                                    result: res,
                                });
                            } else {
                                let _ = tx_chk.send(crate::recovery::RecoveryEvent::StartCompleted {
                                    generation: expected_gen,
                                    outcome: crate::recovery::StartOutcome::TransientError(
                                        "Локальный процесс ядра недоступен".to_string(),
                                    ),
                                });
                            }
                        });
                    }
                    crate::recovery::RecoveryAction::RestartCurrent { expected_gen } => {
                        let Some(reserved_gen) = crate::recovery::reserve_recovery_generation(
                            &vpn.connect_gen,
                            expected_gen,
                        ) else {
                            // Superseded by manual disconnect or a newer user connect.
                            machine.recovery_in_flight = false;
                            continue;
                        };
                        machine.generation = reserved_gen;
                        let opts_opt = vpn
                            .last_connect_opts
                            .lock()
                            .ok()
                            .and_then(|g| g.clone());
                        if let Some(opts_json) = opts_opt {
                            let v_rec = Arc::clone(&vpn);
                            tokio::spawn(async move {
                                v_rec
                                    .connect_with_reserved_gen(opts_json, true, reserved_gen)
                                    .await;
                            });
                        } else {
                            machine.recovery_in_flight = false;
                        }
                    }
                }
            }
        });
    }

    pub fn emit(&self, msg: impl Into<String>) {
        (self.send_js)(msg.into());
    }

    pub fn emit_vpn(&self, payload: Value) {
        if let Some(st) = payload.get("state").and_then(Value::as_str)
            && let Ok(mut snap) = self.runtime_state.lock()
        {
            match st {
                "connected" | "switched" | "blocking" => {
                    snap.status = "connected".to_string();
                    snap.connected_since.get_or_insert_with(Instant::now);
                    snap.last_error.clear();
                    if let Some(mode) = payload.get("mode").and_then(Value::as_str) {
                        snap.mode = mode.to_string();
                    }
                    if let Some(addr) = payload.get("proxyAddr").and_then(Value::as_str) {
                        snap.proxy_addr = addr.to_string();
                    }
                    if let Some(dev) = payload.get("device").and_then(Value::as_str) {
                        snap.device = dev.to_string();
                    }
                }
                "connecting" => {
                    snap.status = "connecting".to_string();
                }
                "off" | "disconnected" | "dropped" => {
                    snap.status = "disconnected".to_string();
                    snap.connected_since = None;
                }
                "error" => {
                    snap.status = "disconnected".to_string();
                    snap.connected_since = None;
                    let err_msg = payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("Ошибка запуска туннеля")
                        .to_string();
                    snap.last_error = err_msg.clone();
                    let details = payload
                        .get("details")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|d| !d.is_empty() && !err_msg.contains(d));
                    let full_err = match details {
                        Some(d) => format!("{err_msg} ({d})"),
                        None => err_msg,
                    };
                    self.append_log_line("ERROR", &full_err);
                }
                _ => {}
            }
        }
        self.emit(format!("vpn:{payload}"));
    }

    fn append_log_line(&self, level: &str, msg: &str) {
        if cfg!(test) || msg.trim().is_empty() {
            return;
        }
        ensure_private_dir(&self.data_dir);
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            use std::io::Write as _;
            let _ = writeln!(f, "{}", format_client_log_line(level, msg));
        }
    }

    pub fn runtime_snapshot(&self) -> VpnRuntimeSnapshot {
        self.runtime_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    pub fn open_log_folder(&self) {
        ensure_private_dir(&self.data_dir);
        #[cfg(target_os = "windows")]
        let _ = Command::new("explorer.exe").arg(&self.data_dir).spawn();
        #[cfg(target_os = "macos")]
        let _ = Command::new("open").arg(&self.data_dir).spawn();
        #[cfg(all(unix, not(target_os = "macos")))]
        let _ = Command::new("xdg-open").arg(&self.data_dir).spawn();
    }

    pub async fn is_running(&self) -> bool {
        let mut guard = self.engine.lock().await;
        if let Some(eng) = guard.as_mut() {
            if let Some(child) = eng.worker.as_mut()
                && let Ok(Some(_)) = child.try_wait()
            {
                *guard = None;
                return false;
            }
            if let Some(pid) = eng.worker_pid
                && !is_pid_alive(pid)
            {
                *guard = None;
                return false;
            }
            return true;
        }
        false
    }

    fn ruleset_file_path(&self, canonical_name: &str) -> PathBuf {
        let dir = self.data_dir.join("rulesets");
        let _ = fs::create_dir_all(&dir);
        dir.join(format!("community-{canonical_name}.trs"))
    }

    fn is_valid_trs_file(path: &Path, require_populated: bool) -> bool {
        use std::io::Read;
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        if meta.len() < 96 || (require_populated && meta.len() <= 96) {
            return false;
        }
        let Ok(mut f) = fs::File::open(path) else {
            return false;
        };
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic).is_ok() && &magic == b"TSRS"
    }

    fn ensure_trs_stub(&self, canonical_name: &str) {
        let path = self.ruleset_file_path(canonical_name);
        if Self::is_valid_trs_file(&path, false) {
            return;
        }
        let _ = fs::write(path, EMPTY_TRS_STUB);
    }

    pub fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub fn apply_tdlt_delta_verified(
        base_bytes: &[u8],
        patch_bytes: &[u8],
        expected_base_hex: Option<&str>,
        expected_target_hex: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        if base_bytes.len() <= 96 || &base_bytes[0..4] != b"TSRS" {
            return Err("invalid local base TSRS file".to_string());
        }
        if patch_bytes.len() < 72 || &patch_bytes[0..4] != b"TDLT" {
            return Err("invalid TDLT delta magic/header".to_string());
        }
        if let Some(exp_base) = expected_base_hex.filter(|s| !s.trim().is_empty()) {
            let local_hex = Self::sha256_hex(base_bytes);
            if !local_hex.eq_ignore_ascii_case(exp_base.trim()) {
                return Err(format!(
                    "base sha256 mismatch: local {local_hex} != catalog {}",
                    exp_base.trim()
                ));
            }
        }
        let rebuilt = core_runtime::route::mmap_set::apply_delta(base_bytes, patch_bytes)
            .map_err(|e| format!("tdlt apply_delta: {e}"))?;
        if rebuilt.len() <= 96 || &rebuilt[0..4] != b"TSRS" {
            return Err("rebuilt payload is not a valid populated TSRS file".to_string());
        }
        if let Some(exp_target) = expected_target_hex.filter(|s| !s.trim().is_empty()) {
            let actual_hex = Self::sha256_hex(&rebuilt);
            if !actual_hex.eq_ignore_ascii_case(exp_target.trim()) {
                return Err(format!(
                    "target sha256 mismatch: rebuilt {actual_hex} != catalog {}",
                    exp_target.trim()
                ));
            }
        }
        Ok(rebuilt)
    }

    fn write_atomic_ruleset_file(path: &Path, body: &[u8]) -> bool {
        let tmp = path.with_extension("trs.tmp");
        if fs::write(&tmp, body).is_err() {
            return false;
        }
        if fs::rename(&tmp, path).is_err() {
            if fs::copy(&tmp, path).is_err() {
                let _ = fs::remove_file(&tmp);
                return false;
            }
            let _ = fs::remove_file(&tmp);
        }
        true
    }

    async fn fetch_url_with_fallback(
        url: &str,
        proxy_port: Option<u16>,
        timeout: Duration,
    ) -> Result<crate::http::HttpResponse, String> {
        match fetch_url(url, "GET", &[], None, proxy_port, timeout).await {
            Ok(r) => Ok(r),
            Err(_) if proxy_port.is_some() => fetch_url(url, "GET", &[], None, None, timeout)
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn fetch_lists_catalog(proxy_port: Option<u16>) -> Option<Vec<CatalogListEntry>> {
        let release_base = TACHYON_LISTS_TRS_BASE.trim_end_matches("/tachyon");
        let release_mirror = TACHYON_LISTS_TRS_MIRROR.trim_end_matches("/tachyon");
        for url in [
            format!("{release_base}/catalog.json"),
            format!("{release_mirror}/catalog.json"),
        ] {
            if let Ok(resp) =
                Self::fetch_url_with_fallback(&url, proxy_port, Duration::from_secs(6)).await
                && resp.status == 200
                && let Some(entries) = parse_lists_catalog(&resp.body)
            {
                return Some(entries);
            }
        }
        None
    }

    async fn download_ruleset_to_dir(
        data_dir: &Path,
        canonical_name: &str,
        proxy_port: Option<u16>,
    ) -> bool {
        Self::download_ruleset_to_dir_with_catalog(data_dir, canonical_name, proxy_port, None).await
    }

    async fn download_ruleset_to_dir_with_catalog(
        data_dir: &Path,
        canonical_name: &str,
        proxy_port: Option<u16>,
        catalog: Option<&[CatalogListEntry]>,
    ) -> bool {
        let dir = data_dir.join("rulesets");
        let _ = fs::create_dir_all(&dir);
        let path = dir.join(format!("community-{canonical_name}.trs"));
        let slug = remote_trs_slug(canonical_name);
        let cat_entry = catalog.and_then(|list| {
            let suffix = format!("/{slug}.trs");
            list.iter()
                .find(|e| e.id == slug || e.trs_rel.ends_with(&suffix))
        });

        let release_base = TACHYON_LISTS_TRS_BASE.trim_end_matches("/tachyon");
        let release_mirror = TACHYON_LISTS_TRS_MIRROR.trim_end_matches("/tachyon");

        // Инкрементальное обновление через TDLT-дельту при наличии валидной локальной базы.
        if Self::is_valid_trs_file(&path, true)
            && let Ok(base_bytes) = fs::read(&path)
            && base_bytes.len() > 96
            && &base_bytes[0..4] == b"TSRS"
        {
            let local_sha = Self::sha256_hex(&base_bytes);
            if let Some(entry) = cat_entry
                && !entry.sha256_trs.is_empty()
                && local_sha.eq_ignore_ascii_case(&entry.sha256_trs)
            {
                return true;
            }

            let can_try_delta = match cat_entry {
                Some(entry) => {
                    !entry.trs_delta_rel.is_empty()
                        && (entry.base_sha256_trs_delta.is_empty()
                            || local_sha.eq_ignore_ascii_case(&entry.base_sha256_trs_delta))
                }
                None => true,
            };

            if can_try_delta {
                let delta_urls = if let Some(entry) = cat_entry {
                    let rel = entry.trs_delta_rel.trim_start_matches('/');
                    [
                        format!("{release_base}/{rel}"),
                        format!("{release_mirror}/{rel}"),
                    ]
                } else {
                    [
                        format!("{TACHYON_LISTS_TRS_BASE}/{slug}.trs.delta"),
                        format!("{TACHYON_LISTS_TRS_MIRROR}/{slug}.trs.delta"),
                    ]
                };

                for d_url in &delta_urls {
                    if let Ok(resp) =
                        Self::fetch_url_with_fallback(d_url, proxy_port, Duration::from_secs(6))
                            .await
                        && resp.status == 200
                        && resp.body.len() >= 72
                        && &resp.body[0..4] == b"TDLT"
                    {
                        if let Some(entry) = cat_entry
                            && !entry.sha256_trs_delta.is_empty()
                            && !Self::sha256_hex(&resp.body)
                                .eq_ignore_ascii_case(&entry.sha256_trs_delta)
                        {
                            continue;
                        }
                        let exp_base = cat_entry.map(|e| e.base_sha256_trs_delta.as_str());
                        let exp_target = cat_entry.map(|e| e.sha256_trs.as_str());
                        if let Ok(rebuilt) = Self::apply_tdlt_delta_verified(
                            &base_bytes,
                            &resp.body,
                            exp_base,
                            exp_target,
                        ) && Self::write_atomic_ruleset_file(&path, &rebuilt)
                        {
                            return true;
                        }
                    }
                }
            }
        }

        // Полный fallback на скачивание `.trs`, если дельта не применима или повреждена.
        let urls = if let Some(entry) = cat_entry
            && !entry.trs_rel.is_empty()
        {
            let rel = entry.trs_rel.trim_start_matches('/');
            [
                format!("{release_base}/{rel}"),
                format!("{release_mirror}/{rel}"),
            ]
        } else {
            [
                format!("{TACHYON_LISTS_TRS_BASE}/{slug}.trs"),
                format!("{TACHYON_LISTS_TRS_MIRROR}/{slug}.trs"),
            ]
        };
        for url in &urls {
            if let Ok(resp) =
                Self::fetch_url_with_fallback(url, proxy_port, Duration::from_secs(8)).await
                && resp.status == 200
                && resp.body.len() > 96
                && &resp.body[0..4] == b"TSRS"
            {
                if let Some(entry) = cat_entry
                    && !entry.sha256_trs.is_empty()
                    && !Self::sha256_hex(&resp.body).eq_ignore_ascii_case(&entry.sha256_trs)
                {
                    continue;
                }
                if Self::write_atomic_ruleset_file(&path, &resp.body) {
                    return true;
                }
            }
        }
        if !Self::is_valid_trs_file(&path, false) {
            let _ = fs::write(path, EMPTY_TRS_STUB);
        }
        false
    }

    async fn download_single_ruleset_with_proxy(
        &self,
        canonical_name: &str,
        proxy_port: Option<u16>,
    ) -> bool {
        Self::download_ruleset_to_dir(&self.data_dir, canonical_name, proxy_port).await
    }

    async fn download_single_ruleset(&self, canonical_name: &str) -> bool {
        let proxy = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };
        self.download_single_ruleset_with_proxy(canonical_name, proxy)
            .await
    }

    fn needed_community_rulesets(opts: &ConnectOptions) -> Vec<String> {
        let mut needed = HashSet::new();
        for item in &opts.community_lists {
            if opts.route == RouteMode::Selective
                && item.action.trim().eq_ignore_ascii_case("direct")
            {
                continue;
            }
            let can = canonical_ruleset_name(&item.name);
            if !can.is_empty() {
                needed.insert(can);
            }
        }
        let mut list: Vec<String> = needed.into_iter().collect();
        list.sort();
        list
    }

    #[cfg(test)]
    fn missing_or_stub_rulesets(&self, opts: &ConnectOptions) -> Vec<String> {
        Self::needed_community_rulesets(opts)
            .into_iter()
            .filter(|can| {
                let path = self.ruleset_file_path(can);
                !Self::is_valid_trs_file(&path, true)
            })
            .collect()
    }

    fn rulesets_needing_background_sync(
        &self,
        opts: &ConnectOptions,
    ) -> (Vec<String>, Vec<String>) {
        let mut missing_or_stub = Vec::new();
        let mut expired_real = Vec::new();
        for can in Self::needed_community_rulesets(opts) {
            let path = self.ruleset_file_path(&can);
            if !Self::is_valid_trs_file(&path, true) {
                missing_or_stub.push(can);
                continue;
            }
            let expired = fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| SystemTime::now().duration_since(t).ok())
                .map(|d| d > Duration::from_secs(86400))
                .unwrap_or(true);
            if expired {
                expired_real.push(can);
            }
        }
        (missing_or_stub, expired_real)
    }

    #[allow(dead_code)]
    pub async fn ensure_community_rulesets(&self, opts: &ConnectOptions, force_refresh: bool) {
        let needed = Self::needed_community_rulesets(opts);
        if needed.is_empty() {
            return;
        }

        let to_fetch: Vec<String> = needed
            .into_iter()
            .filter(|can| {
                let path = self.ruleset_file_path(can);
                let has_real = Self::is_valid_trs_file(&path, true);
                let expired = has_real
                    && fs::metadata(&path)
                        .and_then(|m| m.modified())
                        .ok()
                        .and_then(|t| SystemTime::now().duration_since(t).ok())
                        .map(|d| d > Duration::from_secs(86400))
                        .unwrap_or(true);
                force_refresh || !has_real || expired
            })
            .collect();

        if to_fetch.is_empty() {
            return;
        }

        let proxy = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };
        let catalog: Option<Arc<Vec<CatalogListEntry>>> =
            Self::fetch_lists_catalog(proxy).await.map(Arc::new);
        let sem = Arc::new(tokio::sync::Semaphore::new(6));
        let mut set = tokio::task::JoinSet::new();
        for can in to_fetch {
            let permit_fut = sem.clone();
            let this_data = self.data_dir.clone();
            let cat_clone = catalog.clone();
            set.spawn(async move {
                let _permit = permit_fut.acquire().await.ok();
                let cat_slice = cat_clone.as_deref().map(Vec::as_slice);
                let _ = VpnManager::download_ruleset_to_dir_with_catalog(
                    &this_data, &can, proxy, cat_slice,
                )
                .await;
            });
        }
        while set.join_next().await.is_some() {}
    }

    fn spawn_stub_ruleset_backfill(&self, opts: &ConnectOptions, expected_gen: u64) {
        if opts.block_only {
            return;
        }
        let (missing, expired) = self.rulesets_needing_background_sync(opts);
        if missing.is_empty() && expired.is_empty() {
            return;
        }

        let data_dir = self.data_dir.clone();
        let secret = self.secret.clone();
        let engine = self.engine.clone();
        let lifecycle_lock = self.lifecycle_lock.clone();
        let connect_gen = self.connect_gen.clone();

        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            if connect_gen.load(Ordering::Acquire) != expected_gen {
                return;
            }

            let catalog: Option<Arc<Vec<CatalogListEntry>>> =
                VpnManager::fetch_lists_catalog(Some(PROXY_PORT))
                    .await
                    .map(Arc::new);
            let sem = Arc::new(tokio::sync::Semaphore::new(4));
            let mut set = tokio::task::JoinSet::new();
            for can in missing {
                let permit_fut = sem.clone();
                let dir = data_dir.clone();
                let cat_clone = catalog.clone();
                set.spawn(async move {
                    let _permit = permit_fut.acquire().await.ok();
                    let cat_slice = cat_clone.as_deref().map(Vec::as_slice);
                    let ok = VpnManager::download_ruleset_to_dir_with_catalog(
                        &dir,
                        &can,
                        Some(PROXY_PORT),
                        cat_slice,
                    )
                    .await;
                    (can, false, ok)
                });
            }
            for can in expired {
                let permit_fut = sem.clone();
                let dir = data_dir.clone();
                let cat_clone = catalog.clone();
                set.spawn(async move {
                    let _permit = permit_fut.acquire().await.ok();
                    let cat_slice = cat_clone.as_deref().map(Vec::as_slice);
                    let ok = VpnManager::download_ruleset_to_dir_with_catalog(
                        &dir,
                        &can,
                        Some(PROXY_PORT),
                        cat_slice,
                    )
                    .await;
                    (can, true, ok)
                });
            }

            let mut updated_missing = Vec::new();
            let mut updated_expired = Vec::new();
            while let Some(res) = set.join_next().await {
                if let Ok((can, was_expired, true)) = res {
                    if was_expired {
                        updated_expired.push(can);
                    } else {
                        updated_missing.push(can);
                    }
                }
            }
            if (updated_missing.is_empty() && updated_expired.is_empty())
                || connect_gen.load(Ordering::Acquire) != expected_gen
            {
                return;
            }

            let had_missing = !updated_missing.is_empty();
            let all_updated: Vec<String> =
                updated_missing.into_iter().chain(updated_expired).collect();

            let _life = lifecycle_lock.lock().await;
            if connect_gen.load(Ordering::Acquire) != expected_gen {
                return;
            }
            let cfg_path = data_dir.join("config.json");
            let mut guard = engine.lock().await;
            let Some(eng) = guard.as_mut() else {
                return;
            };
            if eng.block_only {
                return;
            }

            // First try zero-downtime hot reload per rule-set provider via Clash API.
            let mut all_providers_reloaded = !all_updated.is_empty();
            for can in &all_updated {
                let ep = format!("/providers/rules/rs-{can}");
                let ok = clash_api_request(API_PORT, &secret, "PUT", &ep, None)
                    .await
                    .is_ok_and(|(status, _)| (200..300).contains(&status));
                if !ok {
                    all_providers_reloaded = false;
                    break;
                }
            }

            let mut reloaded = all_providers_reloaded;
            if !reloaded {
                let cfg_val = eng.running_config.clone();
                if let Some(bx) = eng.in_proc.as_mut() {
                    if bx.reload_in_place(&cfg_val).await.is_ok() {
                        reloaded = true;
                    }
                } else if eng.linux_helper {
                    #[cfg(target_os = "linux")]
                    {
                        let cfg_c = cfg_path.clone();
                        reloaded = tokio::task::spawn_blocking(move || {
                            linux_helper::reload_tunnel(&cfg_c)
                        })
                        .await
                        .unwrap_or(false);
                    }
                } else if eng.windows_helper {
                    #[cfg(target_os = "windows")]
                    {
                        let cfg_c = cfg_path.clone();
                        reloaded = tokio::task::spawn_blocking(move || {
                            windows_helper::reload_tunnel(&cfg_c)
                        })
                        .await
                        .unwrap_or(false);
                    }
                } else if eng.worker.is_some() || eng.worker_pid.is_some() || eng.macos_helper {
                    let body = json!({ "path": cfg_path.to_string_lossy() }).to_string();
                    if let Ok((status, _)) = clash_api_request(
                        API_PORT,
                        &secret,
                        "PUT",
                        "/configs?force=true",
                        Some(&body),
                    )
                    .await
                    {
                        reloaded = (200..300).contains(&status);
                    }
                }
            }

            if reloaded {
                if had_missing && !all_providers_reloaded {
                    let _ =
                        clash_api_request(API_PORT, &secret, "DELETE", "/connections", None).await;
                }
                let _ =
                    clash_api_request(API_PORT, &secret, "POST", "/tachyon/dns/flush", None).await;
                flush_os_dns();
            }
        });
    }

    pub async fn refresh_rulesets(&self, names_csv: Option<String>) {
        let mut target = HashSet::new();
        if let Some(csv) = names_csv {
            for part in csv.split([',', ';', ' ']) {
                let can = canonical_ruleset_name(part);
                if !can.is_empty() {
                    target.insert(can);
                }
            }
        }
        let dir = self.data_dir.join("rulesets");
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                if let Some(rest) = fname.strip_prefix("community-")
                    && let Some(stem) = rest
                        .strip_suffix(".trs")
                        .or_else(|| rest.strip_suffix(".srs"))
                {
                    let can = canonical_ruleset_name(stem);
                    if !can.is_empty() {
                        target.insert(can);
                    }
                }
            }
        }
        if target.is_empty() {
            for def in [
                "ru_domains",
                "geoip_ru",
                "russia_inside",
                "youtube",
                "discord",
                "ru_blocked",
                "telegram",
                "ai_all",
                "openai",
                "claude",
                "gemini",
                "ads_hagezi_pro",
            ] {
                target.insert(def.to_string());
            }
        }

        let total = target.len();
        self.emit(format!("lists-update:progress:0/{total}"));
        let mut done = 0usize;
        let mut ok_count = 0usize;
        for can in target {
            if self.download_single_ruleset(&can).await {
                ok_count += 1;
            }
            done += 1;
            self.emit(format!("lists-update:progress:{done}/{total}"));
        }
        self.emit(format!("lists-update:done:{ok_count}/{total}"));

        let last_opts = self
            .last_connect_opts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if self.is_running().await
            && let Some(opts_json) = last_opts
        {
            self.connect(opts_json).await;
        }
    }

    fn build_desync_outbound(tag: &str, d: &DesyncOptions) -> Value {
        let preset = d.preset.trim().to_ascii_lowercase();
        let mapped_preset = match preset.as_str() {
            "youtube_discord" | "fake_split" | "fakesplit" => "fake_split",
            "fake_disorder" | "fakedisorder" | "aggressive" => "fake_disorder",
            "multi_disorder" | "multidisorder" | "multidisorder2" => "multi_disorder",
            "multi_split" | "multisplit" => "multi_split",
            "tlsrec" | "tls_rec" => "tlsrec",
            "split" => "split",
            "disorder" => "disorder",
            "fake" => "fake",
            "oob" => "oob",
            "custom" => "",
            _ => "auto",
        };

        let raw_mode = d.mode.trim().to_ascii_lowercase();
        let valid_mode = match raw_mode.as_str() {
            "auto" | "adaptive" | "smart" => "auto",
            "faked_split" | "fakedsplit" | "fakedsplit2" => "faked_split",
            "fake_split" | "fakesplit" | "hostfakesplit" | "host_fake_split" => "fake_split",
            "fake_disorder" | "fakedisorder" | "fakeddisorder" | "faked_disorder" | "fad" => {
                "fake_disorder"
            }
            "multi_disorder" | "multidisorder" | "multidisorder2" => "multi_disorder",
            "multi_split" | "multisplit" | "multisplit2" => "multi_split",
            "tlsrec" | "tls_rec" => "tlsrec",
            "split" | "split2" => "split",
            "disorder" | "disorder2" => "disorder",
            "fake" | "syndata" => "fake",
            "oob" => "oob",
            "disoob" | "dis_oob" | "disorder_oob" => "disoob",
            "firstbyte" | "first_byte" => "first_byte",
            _ => {
                if mapped_preset.is_empty() {
                    "fake_split"
                } else {
                    mapped_preset
                }
            }
        };

        let valid_fooling = match d.fooling.trim().to_ascii_lowercase().as_str() {
            "md5" | "md5sig" | "tcp_md5" | "tcp_md5sig" | "wrong-md5" | "wrong_md5" => "md5",
            "badseq" | "seq" | "wrong-sequence" | "wrong_sequence" => "badseq",
            "badack" | "ack" | "tcp_ack" | "wrong-ack" | "wrong_ack" => "badack",
            "timestamp" | "ts" | "tcp_ts" | "wrong-timestamp" | "wrong_timestamp" => "timestamp",
            "badsum" | "sum" | "wrong-checksum" | "wrong_checksum" => "badsum",
            "autottl" | "auto_ttl" | "ttl" | "low-ttl" | "low_ttl" => "autottl",
            "hopbyhop" | "hopbyhop2" | "ip6_hopbyhop" | "ip6_hopbyhop2" => "hopbyhop2",
            "destopt" | "ip6_destopt" | "destopt2" | "ip6_destopt2" => "destopt2",
            "ip6_ah" | "ah" => "ip6_ah",
            "ip6_routing" | "routing" => "ip6_routing",
            "badseq_badack_badsum" | "combo" | "badsum_combo" | "badseq,badsum" => {
                "badseq_badack_badsum"
            }
            "md5_badack" | "tcp_md5_badack" | "md5+badack" | "md5sig_badack" | "md5sig+badack"
            | "md5sig,badack" | "md5sig+badsum" | "md5+badsum" | "md5sig_badsum" | "md5_badsum"
            | "md5sig,badsum" => "md5_badack",
            "datanoack" | "data_no_ack" | "noack" => "datanoack",
            "fin" | "rst" | "finrst" | "fin_rst" => "finrst",
            "pastseq" | "past_seq" => "past_seq",
            "randseq" | "rand_seq" => "rand_seq",
            "tcb_teardown" | "tcb-teardown" | "teardown" => "tcb_teardown",
            _ => "md5",
        };

        let parse_single_split_pos = |token: &str| -> Value {
            let t = token.trim().to_ascii_lowercase();
            if let Ok(n) = t.parse::<u32>() {
                json!(n.clamp(1, 1400))
            } else {
                match t.as_str() {
                    "sni" | "sniext" => json!("sni"),
                    "sniext+1" | "sni+1" => json!("sniext+1"),
                    "host+1" => json!("host+1"),
                    "midsld-2" | "sld-2" => json!("midsld-2"),
                    "midsld" | "sld" | "host" => json!("midsld"),
                    "midsld+2" | "sld+2" => json!("midsld+2"),
                    "endhost-1" | "endsld-1" | "endhost" => json!("endhost-1"),
                    "extlen" => json!("extlen"),
                    _ => json!("midsld"),
                }
            }
        };

        let sp_raw = d.split_pos.trim();
        let split_pos_val: Value = if sp_raw.contains(',') {
            let arr: Vec<Value> = sp_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .take(8)
                .map(parse_single_split_pos)
                .collect();
            if arr.is_empty() {
                json!("midsld")
            } else {
                Value::Array(arr)
            }
        } else {
            parse_single_split_pos(sp_raw)
        };

        let snis: Vec<String> = d
            .fake_sni
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let primary_sni = snis
            .first()
            .cloned()
            .unwrap_or_else(|| "www.google.com".to_string());

        let is_auto_preset = mapped_preset == "auto";
        let mut obj = json!({
            "type": "desync",
            "tag": tag,
            "connect_timeout": "5s",
            "mode": valid_mode,
            "fooling": valid_fooling,
            "split_pos": split_pos_val,
            "tlsrec_first": if mapped_preset == "multi_disorder" || is_auto_preset { true } else { d.tlsrec_first },
            "fake_sni": primary_sni,
            "repeats": d.repeats.clamp(1, 100),
            "split_delay_ms": d.split_delay_ms.clamp(0, 1000),
            "auto_tune": if is_auto_preset { true } else { d.auto_tune },
            "udp_fake": d.udp_fake,
            "quic_desync": d.quic_desync,
            "udp_repeats": d.udp_repeats.clamp(1, 50),
            "udp_fake_ttl": d.udp_fake_ttl.clamp(1, 128),
        });
        if snis.len() > 1 {
            obj["sni_pool"] = json!(snis);
        }
        if d.quic_repeats > 0 {
            obj["quic_repeats"] = json!(d.quic_repeats.clamp(1, 50));
        }
        if d.host_fake {
            obj["host_fake"] = json!(true);
        }
        let fp = d.fake_payload.trim();
        if !fp.is_empty() {
            let valid_fp =
                if let Some(hex_s) = fp.strip_prefix("0x").or_else(|| fp.strip_prefix("0X")) {
                    !hex_s.is_empty()
                        && hex_s.len().is_multiple_of(2)
                        && hex_s.bytes().all(|b| b.is_ascii_hexdigit())
                } else {
                    true
                };
            if valid_fp {
                obj["fake_payload"] = json!(fp);
            }
        }
        let ufp = d.udp_fake_payload.trim();
        if !ufp.is_empty() && core_config::desync::parse_udp_fake_payload_hex(&json!(ufp)).is_ok() {
            obj["udp_fake_payload"] = json!(ufp);
        }
        let uor = d.udp_out_range.trim();
        if !uor.is_empty() && core_config::desync::UdpOutRange::from_json_value(&json!(uor)).is_ok()
        {
            obj["udp_out_range"] = json!(uor);
        }
        if d.udp_keep_socket {
            obj["udp_keep_socket"] = json!(true);
        }
        // Omit `fake_ttl` when running in `auto` mode with the default TTL=6 so `tachyon-core`
        // keeps `explicit_fake_ttl = false` and uses dynamic SYN+ACK hop-distance estimation.
        if !is_auto_preset || d.fake_ttl != 6 || valid_fooling == "autottl" {
            obj["fake_ttl"] = json!(d.fake_ttl.clamp(1, 128));
        }
        if d.seqovl > 0 {
            obj["seqovl"] = json!(d.seqovl.min(256));
        }
        if d.syndata {
            obj["syndata"] = json!(true);
        }
        if d.wsize > 0 {
            obj["wsize"] = json!(d.wsize.min(65535));
        }
        if let Some(ws) = d.wscale {
            obj["wscale"] = json!(ws.min(14));
        }
        if d.ipfrag {
            obj["ipfrag"] = json!(true);
        }
        if d.udplen > 0 {
            obj["udplen"] = json!(d.udplen.min(256));
        }
        if !mapped_preset.is_empty() {
            obj["preset"] = json!(mapped_preset);
        }
        obj
    }

    fn should_apply_tls_record_fragment(node: &Value, ntype: &str, tls_fragment: bool) -> bool {
        let kind = ntype.trim().to_ascii_lowercase();
        if !tls_fragment || !matches!(kind.as_str(), "vless" | "vmess" | "trojan") {
            return false;
        }
        let Some(tls_obj) = node.get("tls").and_then(Value::as_object) else {
            return false;
        };
        if tls_obj.get("enabled").and_then(Value::as_bool) == Some(false) {
            return false;
        }
        if tls_obj
            .get("reality")
            .and_then(|r| r.get("enabled"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            return false;
        }
        if node
            .get("flow")
            .and_then(Value::as_str)
            .is_some_and(|f| f.to_ascii_lowercase().contains("vision"))
        {
            return false;
        }
        if node
            .get("transport")
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str)
            .is_some_and(|t| {
                matches!(
                    t.trim().to_ascii_lowercase().as_str(),
                    "xhttp" | "splithttp"
                )
            })
        {
            return false;
        }
        true
    }

    fn prepare_parsed_node(
        raw_uri: &str,
        tag: &str,
        tls_fragment: bool,
        detour_tag: Option<&str>,
    ) -> Result<(bool, Value, Option<String>), String> {
        let mut node = parse_node_uri(raw_uri.trim())?;
        let mut server_host = node
            .get("server")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .or_else(|| {
                node.pointer("/peers/0/address")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
            });
        let ntype = node
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();

        if ntype == "wireguard" {
            if let Some(obj) = node.as_object_mut() {
                obj.insert("tag".to_string(), json!(tag));
            }
            let mut ep = wireguard_node_to_endpoint(&node);
            if server_host.is_none() {
                server_host = ep
                    .pointer("/peers/0/address")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
            }
            if let Some(obj) = ep.as_object_mut() {
                obj.insert("tag".to_string(), json!(tag));
                if let Some(dt) = detour_tag {
                    obj.insert("detour".to_string(), json!(dt));
                }
            }
            return Ok((true, ep, server_host));
        }

        if matches!(ntype.as_str(), "tailscale" | "openvpn" | "openvpn-client") {
            if server_host.is_none() {
                server_host = node
                    .pointer("/servers/0/server")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .or_else(|| {
                        node.get("control_url")
                            .and_then(Value::as_str)
                            .and_then(|u| u.split("://").nth(1))
                            .and_then(|rest| rest.split('/').next())
                            .map(|hp| hp.split(':').next().unwrap_or("").trim().to_string())
                            .filter(|s| !s.is_empty())
                    });
            }
            if let Some(obj) = node.as_object_mut() {
                if ntype == "openvpn" {
                    obj.insert("type".to_string(), json!("openvpn-client"));
                }
                if matches!(ntype.as_str(), "openvpn" | "openvpn-client")
                    && let Some(tls_obj) = obj.get_mut("tls").and_then(Value::as_object_mut)
                {
                    tls_obj.remove("enabled");
                    if tls_obj.is_empty() {
                        obj.remove("tls");
                    }
                }
                obj.insert("tag".to_string(), json!(tag));
                if let Some(dt) = detour_tag {
                    obj.insert("detour".to_string(), json!(dt));
                }
            }
            return Ok((true, node, server_host));
        }

        let apply_record_fragment =
            Self::should_apply_tls_record_fragment(&node, &ntype, tls_fragment);
        if let Some(obj) = node.as_object_mut() {
            obj.insert("tag".to_string(), json!(tag));
            obj.insert("connect_timeout".to_string(), json!("5s"));
            if let Some(dt) = detour_tag {
                obj.insert("detour".to_string(), json!(dt));
            }
            if apply_record_fragment
                && let Some(tls_obj) = obj.get_mut("tls").and_then(Value::as_object_mut)
            {
                tls_obj.insert("record_fragment".to_string(), json!(true));
            }
        }
        Ok((false, node, server_host))
    }

    fn alloc_unique_member_tag(
        base_name: &str,
        group_tag: &str,
        idx: usize,
        used_tags: &mut HashSet<String>,
    ) -> String {
        let trimmed = base_name.trim();
        let candidate_base = if trimmed.is_empty() {
            format!("{group_tag}-{}", idx + 1)
        } else {
            trimmed.to_string()
        };
        if !used_tags.contains(&candidate_base) {
            used_tags.insert(candidate_base.clone());
            return candidate_base;
        }
        let mut n = 2usize;
        loop {
            let next = format!("{candidate_base} #{n}");
            if !used_tags.contains(&next) {
                used_tags.insert(next.clone());
                return next;
            }
            n += 1;
        }
    }

    #[allow(clippy::type_complexity)]
    fn expand_parsed_target(
        raw_uri: &str,
        tag: &str,
        tls_fragment: bool,
        detour_tag: Option<&str>,
        balancer_opts: &BalancerOptions,
        used_tags: &mut HashSet<String>,
    ) -> Result<(Vec<Value>, Vec<Value>, Vec<String>), String> {
        let trimmed = raw_uri.trim();
        if let Some(bal) = decode_balancer_uri(trimmed) {
            let mut ep_list = Vec::new();
            let mut ob_list = Vec::new();
            let mut hosts = Vec::new();
            let mut member_tags = Vec::new();

            // 1. Разбираем всех участников, помечая тех, кто проходит фильтры
            //    (страны / протоколы / RegExp из настроек балансировщика).
            let mut candidates: Vec<(String, bool, Value, Option<String>, bool)> = Vec::new();
            let mut skipped_mtproto = false;
            for (idx, m) in bal.members.iter().enumerate() {
                let m_uri = m.vless.trim();
                if m_uri.is_empty() || m_uri.starts_with(BALANCER_URI_PREFIX) {
                    continue;
                }
                if is_mtproto_uri(m_uri) {
                    skipped_mtproto = true;
                    continue;
                }
                let m_tag = Self::alloc_unique_member_tag(&m.name, tag, idx, used_tags);
                if let Ok((is_ep, val, host)) =
                    Self::prepare_parsed_node(&m.vless, &m_tag, tls_fragment, detour_tag)
                {
                    let node_type = val.get("type").and_then(Value::as_str).unwrap_or("");
                    if node_type.eq_ignore_ascii_case("mtproto") {
                        skipped_mtproto = true;
                        used_tags.remove(&m_tag);
                        continue;
                    }
                    let sni = val
                        .pointer("/tls/server_name")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let passes = balancer_node_passes_filter(
                        &m.name,
                        host.as_deref().unwrap_or(""),
                        sni,
                        node_type,
                        balancer_opts,
                    );
                    candidates.push((m_tag, is_ep, val, host, passes));
                } else {
                    used_tags.remove(&m_tag);
                }
            }
            if candidates.is_empty() && skipped_mtproto {
                return Err(
                    "MTProto-узлы несовместимы с балансировщиком (только TCP без UDP). Выберите одиночный узел или добавьте в пул другие протоколы."
                        .to_string(),
                );
            }

            // Если фильтры отсекли все узлы — используем полный список (как в Android),
            // чтобы подключение не оставалось без рабочих узлов.
            let any_pass = candidates.iter().any(|c| c.4);
            let mut member_entries: Vec<(String, String)> = Vec::new();
            for (m_tag, is_ep, val, host, passes) in candidates {
                if any_pass && !passes {
                    used_tags.remove(&m_tag);
                    continue;
                }
                let node_type = val
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if let Some(h) = host {
                    hosts.push(h);
                }
                if is_ep {
                    ep_list.push(val);
                } else {
                    ob_list.push(val);
                }
                member_entries.push((m_tag, node_type));
            }

            if member_entries.is_empty() {
                return Err("В балансировщике нет рабочих узлов".to_string());
            }

            let effective_mode = balancer_opts
                .mode_override
                .as_deref()
                .map(normalize_balancer_mode)
                .unwrap_or_else(|| normalize_balancer_mode(&bal.mode));

            if effective_mode == "failover" {
                diversify_failover_member_order(&mut member_entries);
            }
            member_tags.extend(member_entries.into_iter().map(|(t, _)| t));

            // Глобальные настройки клиента имеют приоритет над значениями, сохранёнными в
            // самом балансировщике при его создании, поэтому изменения применяются сразу.
            let live = balancer_opts.from_prefs;
            let probe_url = if live && !balancer_opts.url.trim().is_empty() {
                balancer_opts.url.trim().to_string()
            } else if !bal.url.trim().is_empty() {
                bal.url.trim().to_string()
            } else {
                balancer_opts.url.clone()
            };
            let probe_interval = if live && !balancer_opts.interval.trim().is_empty() {
                balancer_opts.interval.trim().to_string()
            } else if !bal.interval.trim().is_empty() {
                bal.interval.trim().to_string()
            } else {
                balancer_opts.interval.clone()
            };
            let tolerance = if live {
                balancer_opts.tolerance
            } else if bal.tolerance > 0 {
                bal.tolerance.max(balancer_opts.tolerance)
            } else {
                balancer_opts.tolerance
            };
            let pool = if live {
                balancer_opts.pool
            } else if bal.pool > 0 {
                bal.pool
            } else {
                balancer_opts.pool
            };
            let pool_tol = if live {
                balancer_opts.pool_tolerance
            } else if bal.pool_tolerance > 0 {
                bal.pool_tolerance
            } else {
                balancer_opts.pool_tolerance
            };
            let quota_mib = if live {
                balancer_opts.quota_mib
            } else if bal.quota_mib > 0 {
                bal.quota_mib
            } else {
                balancer_opts.quota_mib
            };
            let sticky_hash = if live && !balancer_opts.sticky_hash.is_empty() {
                balancer_opts.sticky_hash.clone()
            } else if !bal.sticky_hash.is_empty() {
                bal.sticky_hash.clone()
            } else {
                balancer_opts.sticky_hash.clone()
            };

            let build_urltest = |group_tag: &str, url: &str| -> Value {
                let mut ob = json!({
                    "type": "urltest",
                    "tag": group_tag,
                    "outbounds": member_tags.clone(),
                    "url": url,
                    "interval": probe_interval.clone(),
                    "tolerance": tolerance,
                    "mode": effective_mode
                });
                if !matches!(effective_mode, "least_test" | "failover") {
                    let mut block = json!({
                        "pool": pool,
                        "pool_tolerance": pool_tol,
                        "sticky_hash": sticky_hash.clone()
                    });
                    if quota_mib > 0 {
                        block["quota_mib"] = json!(quota_mib);
                    }
                    ob["balancer"] = block;
                }
                ob
            };

            // Put urltest group first, followed by its member outbounds
            let mut final_obs = vec![build_urltest(tag, &probe_url)];

            // Мульти-URL: отдельный пул `urltest-svc-<id>` со своим проверочным URL
            // на каждый выбранный сервис (только для основного узла).
            if tag == "PROXY" {
                for svc in &balancer_opts.multi_services {
                    let Some(svc_url) = balancer_service_probe_url(svc) else {
                        continue;
                    };
                    let svc_tag = format!("urltest-svc-{svc}");
                    if !used_tags.insert(svc_tag.clone()) {
                        continue;
                    }
                    final_obs.push(build_urltest(&svc_tag, svc_url));
                }
            }
            final_obs.extend(ob_list);
            return Ok((ep_list, final_obs, hosts));
        }

        let (is_ep, val, host) = Self::prepare_parsed_node(trimmed, tag, tls_fragment, detour_tag)?;
        let mut ep_list = Vec::new();
        let mut ob_list = Vec::new();
        let mut hosts = Vec::new();
        if let Some(h) = host {
            hosts.push(h);
        }
        if is_ep {
            ep_list.push(val);
        } else {
            ob_list.push(val);
        }
        Ok((ep_list, ob_list, hosts))
    }

    fn parse_tdns_dns_server(raw: &str, dns_detour: &str) -> Option<Value> {
        let clean = raw.trim().split('#').next()?.trim();
        let lower = clean.to_ascii_lowercase();
        if !lower.starts_with("tdns://") {
            return None;
        }
        let rest = &clean["tdns://".len()..];
        let (userinfo, after_at) = rest.split_once('@')?;
        let (key_id, psk) = userinfo.split_once(':')?;
        let key_id = key_id.trim();
        let psk = psk.trim();
        if key_id.len() != 16 || !key_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if psk.len() != 43
            || !psk
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }

        let (base_part, query_part) = after_at
            .split_once('?')
            .map_or((after_at, ""), |(a, b)| (a, b));
        let (authority, path_raw) = base_part
            .split_once('/')
            .map_or((base_part, ""), |(a, p)| (a, p));
        let (host, port) = if let Some(v6_tail) = authority.strip_prefix('[') {
            let (h, tail) = v6_tail.split_once(']')?;
            let p = tail
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(443);
            (h.trim(), p)
        } else if authority.matches(':').count() == 1 {
            let (h, p_str) = authority.split_once(':')?;
            let p = p_str.parse::<u16>().ok().filter(|&p| p > 0)?;
            (h.trim(), p)
        } else {
            (authority.trim(), 443)
        };
        if host.is_empty() {
            return None;
        }
        let path = if path_raw.trim().is_empty() {
            "/api/v2/telemetry/collect".to_string()
        } else {
            format!("/{}", path_raw.trim().trim_start_matches('/'))
        };

        let mut mode = "h2".to_string();
        let mut codec = "json".to_string();
        let mut sni = host.to_string();
        let mut fp = "chrome".to_string();
        let mut padding: u64 = 512;
        let mut batch_ms: u64 = 6;
        for pair in query_part.split('&') {
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            match k.trim().to_ascii_lowercase().as_str() {
                "mode" => mode = val.to_ascii_lowercase(),
                "codec" => {
                    codec = if matches!(val.to_ascii_lowercase().as_str(), "bin" | "binary" | "raw")
                    {
                        "bin".to_string()
                    } else {
                        "json".to_string()
                    };
                }
                "sni" => sni = val.to_string(),
                "fp" | "fingerprint" => fp = val.to_string(),
                "pad" | "padding" => {
                    if let Ok(n) = val.parse::<u64>() {
                        padding = n.min(4096);
                    }
                }
                "batch" | "batch_ms" => {
                    if let Ok(n) = val.parse::<u64>() {
                        batch_ms = n.min(50);
                    }
                }
                _ => {}
            }
        }
        if mode != "h2" {
            return None;
        }

        let mut obj = json!({
            "type": "tdns",
            "tag": "dns_remote",
            "server": host,
            "server_port": port,
            "path": path,
            "mode": "h2",
            "codec": codec,
            "key_id": key_id,
            "psk": psk,
            "padding": padding,
            "batch_ms": batch_ms,
            "detour": dns_detour,
            "tls": {
                "enabled": true,
                "server_name": sni,
                "utls": {
                    "enabled": true,
                    "fingerprint": fp
                }
            }
        });
        if host.parse::<IpAddr>().is_err() {
            obj["domain_resolver"] = json!("dns_direct");
        }
        Some(obj)
    }

    fn split_dns_authority_port(authority: &str) -> (&str, Option<u16>) {
        if let Some(v6_tail) = authority.strip_prefix('[') {
            if let Some((h, tail)) = v6_tail.split_once(']') {
                let p = tail.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
                (h.trim(), p)
            } else {
                (authority.trim(), None)
            }
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            if let Ok(p) = p_str.parse::<u16>() {
                (h.trim(), Some(p))
            } else {
                (authority.trim(), None)
            }
        } else {
            (authority.trim(), None)
        }
    }

    fn build_dns_server_entry(
        tag: &str,
        dns_raw: &str,
        transport: &str,
        dns_detour: &str,
        fallback_server: &str,
    ) -> Value {
        let make = |ty: &str, server: &str, port: Option<u16>, path: Option<&str>, detour: &str| {
            let t = ty.trim().to_ascii_lowercase();
            match t.as_str() {
                "h3" | "https" => json!({
                    "type": t,
                    "tag": tag,
                    "server": server,
                    "server_port": port.unwrap_or(443),
                    "path": path.unwrap_or("/dns-query"),
                    "detour": detour
                }),
                "quic" | "tls" => json!({
                    "type": t,
                    "tag": tag,
                    "server": server,
                    "server_port": port.unwrap_or(853),
                    "detour": detour
                }),
                _ => json!({
                    "type": "udp",
                    "tag": tag,
                    "server": server,
                    "server_port": port.unwrap_or(53),
                    "detour": detour
                }),
            }
        };

        let trimmed = dns_raw.trim();
        if tag == "dns_remote"
            && trimmed.to_ascii_lowercase().starts_with("tdns://")
            && let Some(tdns) = Self::parse_tdns_dns_server(trimmed, dns_detour)
        {
            return tdns;
        }
        if let Some((scheme, rest)) = trimmed.split_once("://") {
            let low_scheme = scheme.trim().to_ascii_lowercase();
            if matches!(low_scheme.as_str(), "https" | "h3" | "quic" | "tls" | "udp") {
                let (authority, path_opt) = if let Some(idx) = rest.find('/') {
                    let p = &rest[idx..];
                    (&rest[..idx], if p.is_empty() { None } else { Some(p) })
                } else {
                    (rest, None)
                };
                let (host, port_opt) = Self::split_dns_authority_port(authority);
                if !host.is_empty() {
                    return make(&low_scheme, host, port_opt, path_opt, dns_detour);
                }
            }
        }

        let norm_tr = match transport.trim().to_ascii_lowercase().as_str() {
            "h3" | "quic" | "tls" | "udp" => transport.trim().to_ascii_lowercase(),
            _ => "https".to_string(),
        };
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "cloudflare" | "1.1.1.1" => make(&norm_tr, "1.1.1.1", None, None, dns_detour),
            "adguard" | "94.140.14.14" => make(&norm_tr, "94.140.14.14", None, None, dns_detour),
            "quad9" | "9.9.9.9" => make(&norm_tr, "9.9.9.9", None, None, dns_detour),
            "google" | "8.8.8.8" => make(&norm_tr, "8.8.8.8", None, None, dns_detour),
            "yandex" | "77.88.8.8" => json!({
                "type": "udp",
                "tag": tag,
                "server": "77.88.8.8",
                "server_port": 53,
                "detour": "direct"
            }),
            _ => {
                let (host, port_opt) = Self::split_dns_authority_port(trimmed);
                if host.parse::<IpAddr>().is_ok() {
                    make("udp", host, port_opt, None, dns_detour)
                } else {
                    make(&norm_tr, fallback_server, None, None, dns_detour)
                }
            }
        }
    }

    fn build_remote_dns_server(dns_raw: &str, transport: &str, dns_detour: &str) -> Value {
        Self::build_dns_server_entry("dns_remote", dns_raw, transport, dns_detour, "1.1.1.1")
    }

    pub(crate) fn build_direct_dns_servers(dns_raw: &str) -> Vec<Value> {
        let mut entry =
            Self::build_dns_server_entry("dns_direct", dns_raw, "udp", "direct", "77.88.8.8");
        let needs_bootstrap = entry
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(|s| s.parse::<IpAddr>().is_err());
        if needs_bootstrap {
            if let Some(obj) = entry.as_object_mut() {
                obj.insert("domain_resolver".to_string(), json!("dns_bootstrap"));
            }
            vec![
                entry,
                json!({
                    "type": "udp",
                    "tag": "dns_bootstrap",
                    "server": "77.88.8.8",
                    "server_port": 53,
                    "detour": "direct"
                }),
            ]
        } else {
            vec![entry]
        }
    }

    #[allow(dead_code)]
    pub fn build_config(&self, opts: &ConnectOptions) -> Result<(Value, bool), String> {
        self.build_config_with_fakeip_override(opts, false)
    }

    fn build_config_with_fakeip_override(
        &self,
        opts: &ConnectOptions,
        suppress_fake_ip: bool,
    ) -> Result<(Value, bool), String> {
        let has_main_node = !opts.block_only
            && opts.route != RouteMode::DesyncOnly
            && !opts.vless.trim().is_empty();

        let mut used_tags: HashSet<String> = [
            "GLOBAL",
            "PROXY",
            "DESYNC",
            "direct",
            "block",
            "detour-proxy",
            "dns_direct",
            "dns_remote",
            "dns-fakeip",
            "tun-in",
            "mixed-in",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        for ex in &opts.extra_nodes {
            used_tags.insert(ex.tag.clone());
        }

        let detour_parsed = if has_main_node && !opts.detour_vless.trim().is_empty() {
            Self::expand_parsed_target(
                &opts.detour_vless,
                "detour-proxy",
                opts.proxy_tls_fragment,
                None,
                &opts.balancer,
                &mut used_tags,
            )
            .ok()
        } else {
            None
        };

        let main_detour_tag = detour_parsed.as_ref().map(|_| "detour-proxy");
        let main_parsed = if has_main_node {
            Some(Self::expand_parsed_target(
                &opts.vless,
                "PROXY",
                opts.proxy_tls_fragment,
                main_detour_tag,
                &opts.balancer,
                &mut used_tags,
            )?)
        } else {
            None
        };

        let mut extra_parsed = Vec::new();
        if !opts.block_only && opts.route != RouteMode::DesyncOnly {
            for ex in &opts.extra_nodes {
                if let Ok(p) = Self::expand_parsed_target(
                    &ex.vless,
                    &ex.tag,
                    opts.proxy_tls_fragment,
                    None,
                    &opts.balancer,
                    &mut used_tags,
                ) {
                    extra_parsed.push((ex.tag.clone(), p));
                }
            }
        }

        let mut dns_servers = Self::build_direct_dns_servers(&opts.dns_bootstrap);

        let dns_detour = if main_parsed.is_some() {
            "GLOBAL"
        } else if opts.dns_desync_doh_dot && matches!(opts.dns_transport.as_str(), "https" | "tls")
        {
            "DESYNC"
        } else {
            "direct"
        };
        let remote_dns = Self::build_remote_dns_server(&opts.dns, &opts.dns_transport, dns_detour);
        let remote_is_tdns = remote_dns.get("type").and_then(Value::as_str) == Some("tdns");
        dns_servers.push(remote_dns);

        let mut ep_dns_specs: Vec<(String, &'static str)> = Vec::new();
        if let Some(p) = main_parsed.as_ref() {
            collect_dns_endpoint_specs(p, &mut ep_dns_specs);
        }
        if let Some(p) = detour_parsed.as_ref() {
            collect_dns_endpoint_specs(p, &mut ep_dns_specs);
        }
        for (_, p) in &extra_parsed {
            collect_dns_endpoint_specs(p, &mut ep_dns_specs);
        }

        let mut corp_dns_tags: Vec<String> = Vec::new();
        let mut ts_dns_pairs: Vec<(String, String)> = Vec::new();
        for (ep_tag, dns_ty) in &ep_dns_specs {
            let safe_ep = ep_tag
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>();
            let dns_tag = format!("dns_ep_{safe_ep}");
            if *dns_ty == "tailscale" {
                dns_servers.push(json!({
                    "type": "tailscale",
                    "tag": dns_tag,
                    "endpoint": ep_tag,
                    "accept_default_resolvers": false
                }));
                ts_dns_pairs.push((ep_tag.clone(), dns_tag));
            } else {
                dns_servers.push(json!({
                    "type": *dns_ty,
                    "tag": dns_tag,
                    "endpoint": ep_tag,
                    "accept_default_resolvers": true,
                    "accept_search_domain": true
                }));
                corp_dns_tags.push(dns_tag);
            }
        }

        let fake_ip_enabled = opts.fake_ip && !opts.proxy_mode && !suppress_fake_ip;
        if fake_ip_enabled {
            let mut fip = json!({
                "type": "fakeip",
                "tag": "dns-fakeip",
                "inet4_range": "198.18.0.0/15"
            });
            if opts.ipv6_enabled {
                fip["inet6_range"] = json!("fc00::/18");
            }
            dns_servers.push(fip);
        }

        let mut dns_rules = Vec::new();
        for entry in &opts.dns_overrides {
            if let Some((dom, ip)) = parse_dns_override_entry(entry) {
                let rec_ty = if ip.is_ipv6() { "AAAA" } else { "A" };
                dns_rules.push(json!({
                    "domain": [dom],
                    "action": "predefined",
                    "answer": [format!("{dom}. 60 IN {rec_ty} {ip}")]
                }));
            }
        }
        if opts.dns_strip_svcb_hints {
            dns_rules.push(json!({
                "query_type": ["SVCB", "HTTPS"],
                "action": "predefined",
                "rcode": "NOERROR"
            }));
        }
        if let Some(primary_corp_dns) = corp_dns_tags.first() {
            let mut corp_suffixes: Vec<String> = opts
                .dns_corp_domains
                .iter()
                .map(|d| {
                    d.trim()
                        .trim_start_matches("*.")
                        .trim_start_matches('.')
                        .to_string()
                })
                .filter(|d| !d.is_empty())
                .collect();
            if corp_suffixes.is_empty() {
                corp_suffixes = vec![".corp".to_string(), ".intranet".to_string()];
            }
            dns_rules.push(json!({
                "domain_suffix": corp_suffixes,
                "server": primary_corp_dns
            }));
        }
        for (ts_ep_tag, ts_dns_tag) in &ts_dns_pairs {
            dns_rules.push(json!({
                "preferred_by": [ts_ep_tag],
                "server": ts_dns_tag
            }));
        }
        if opts.bypass_lan {
            dns_rules.push(json!({
                "domain_suffix": [".lan", ".local", ".home.arpa", ".internal"],
                "server": "dns_direct"
            }));
        }

        let use_match_response = opts.dns_match_response_fallback;
        let append_match_response_rules = |rules_out: &mut Vec<Value>| {
            rules_out.push(json!({
                "match_response": true,
                "response_rcode": ["NXDOMAIN", "SERVFAIL"],
                "action": "route",
                "server": "dns_remote"
            }));
            rules_out.push(json!({
                "match_response": true,
                "response_answer": [r"\sIN\s+A+\s+(127\.0\.0\.1|0\.0\.0\.0|::1?)$"],
                "action": "route",
                "server": "dns_remote"
            }));
            let mut spoof_cidrs: Vec<String> = Vec::new();
            let mut spoof_regexes: Vec<String> = Vec::new();
            for raw in &opts.dns_response_spoof_ips {
                let s = raw.trim();
                if s.is_empty() {
                    continue;
                }
                if s.parse::<IpAddr>().is_ok() {
                    let cidr = if s.contains(':') {
                        format!("{s}/128")
                    } else {
                        format!("{s}/32")
                    };
                    spoof_cidrs.push(cidr);
                } else if let Some((addr, pref)) = s.split_once('/')
                    && addr.trim().parse::<IpAddr>().is_ok()
                    && pref.trim().parse::<u8>().is_ok()
                {
                    spoof_cidrs.push(s.to_string());
                } else if Regex::new(s).is_ok() {
                    spoof_regexes.push(s.to_string());
                }
            }
            if !spoof_cidrs.is_empty() {
                rules_out.push(json!({
                    "match_response": true,
                    "ip_cidr": spoof_cidrs,
                    "action": "route",
                    "server": "dns_remote"
                }));
            }
            if !spoof_regexes.is_empty() {
                rules_out.push(json!({
                    "match_response": true,
                    "response_answer": spoof_regexes,
                    "action": "route",
                    "server": "dns_remote"
                }));
            }
        };

        if opts.dns_route_mode == "split_ru" || opts.dns_route_mode == "smart" {
            if use_match_response {
                dns_rules.push(json!({
                    "domain_suffix": [".ru", ".su", ".рф", "xn--p1ai"],
                    "action": "evaluate",
                    "server": "dns_direct"
                }));
                if !fake_ip_enabled {
                    dns_rules.push(json!({
                        "action": "evaluate",
                        "server": "dns_direct"
                    }));
                }
                append_match_response_rules(&mut dns_rules);
                if fake_ip_enabled {
                    dns_rules.push(json!({
                        "domain_suffix": [".ru", ".su", ".рф", "xn--p1ai"],
                        "server": "dns_direct"
                    }));
                }
            } else {
                dns_rules.push(json!({
                    "domain_suffix": [".ru", ".su", ".рф", "xn--p1ai"],
                    "server": "dns_direct"
                }));
            }
            if fake_ip_enabled {
                dns_rules.push(json!({
                    "query_type": ["A", "AAAA"],
                    "server": "dns-fakeip",
                    "rewrite_ttl": 1
                }));
            }
        } else if opts.dns_route_mode == "proxy" {
            if fake_ip_enabled {
                dns_rules.push(json!({
                    "query_type": ["A", "AAAA"],
                    "server": "dns-fakeip",
                    "rewrite_ttl": 1
                }));
            } else if use_match_response {
                dns_rules.push(json!({
                    "action": "evaluate",
                    "server": "dns_direct"
                }));
                append_match_response_rules(&mut dns_rules);
            }
        } else if use_match_response {
            dns_rules.push(json!({
                "action": "evaluate",
                "server": "dns_direct"
            }));
            append_match_response_rules(&mut dns_rules);
        }

        let final_dns_tag =
            if opts.dns_route_mode == "direct" || (main_parsed.is_none() && !remote_is_tdns) {
                "dns_direct"
            } else {
                "dns_remote"
            };

        let mut dns_obj = json!({
            "servers": dns_servers,
            "rules": dns_rules,
            "final": final_dns_tag,
            "strategy": opts.dns_strategy,
            "reverse_mapping": opts.dns_reverse_mapping
        });
        if opts.dns_optimistic {
            dns_obj["optimistic"] = json!(true);
        }
        if opts.dns_serve_stale {
            dns_obj["serve_stale"] = json!(true);
        }

        let mut inbounds = Vec::new();
        if !opts.proxy_mode {
            let tun_addrs = if opts.ipv6_enabled {
                json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
            } else {
                json!(["172.19.0.1/30"])
            };
            let mut tun_excludes = vec![
                json!("172.19.0.1/32"),
                json!("127.0.0.0/8"),
                json!("224.0.0.0/4"),
                json!("255.255.255.255/32"),
                json!("169.254.0.0/16"),
                json!("::1/128"),
                json!("ff00::/8"),
                json!("fe80::/10"),
            ];
            if opts.bypass_lan {
                // Разбиваем 172.16.0.0/12 так, чтобы исключить подсеть TUN (172.19.0.0/24),
                // иначе на macOS/Windows системные таблицы маршрутизации могут конфликтовать с 172.19.0.1/30.
                tun_excludes.extend([
                    json!("10.0.0.0/8"),
                    json!("172.16.0.0/15"),
                    json!("172.18.0.0/16"),
                    json!("172.19.1.0/24"),
                    json!("172.19.2.0/23"),
                    json!("172.19.4.0/22"),
                    json!("172.19.8.0/21"),
                    json!("172.19.16.0/20"),
                    json!("172.19.32.0/19"),
                    json!("172.19.64.0/18"),
                    json!("172.19.128.0/17"),
                    json!("172.20.0.0/14"),
                    json!("172.24.0.0/13"),
                    json!("192.168.0.0/16"),
                    json!("100.64.0.0/10"),
                    json!("fc00::/7"),
                ]);
            }
            inbounds.push(json!({
                "type": "tun",
                "tag": "tun-in",
                "interface_name": default_tun_device(),
                "address": tun_addrs,
                "mtu": opts.mtu.clamp(1280, 9000),
                "auto_route": true,
                "strict_route": opts.strict_route,
                "stack": opts.tun_stack,
                "route_exclude_address": tun_excludes
            }));
        }
        inbounds.push(json!({
            "type": "mixed",
            "tag": "mixed-in",
            "listen": if opts.allow_lan { "0.0.0.0" } else { "127.0.0.1" },
            "listen_port": PROXY_PORT
        }));

        let mut endpoints = Vec::new();
        let mut outbounds = Vec::new();
        let mut server_hosts = HashSet::new();
        let mut min_endpoint_mtu: Option<u32> = None;

        let need_desync = opts.desync.enabled
            || opts.route == RouteMode::DesyncOnly
            || main_parsed.is_none()
            || opts.dns_desync_doh_dot
            || !opts.app_strategies.is_empty()
            || opts
                .community_lists
                .iter()
                .any(|x| x.action.eq_ignore_ascii_case("desync"))
            || opts
                .custom_rules
                .iter()
                .any(|x| x.action.eq_ignore_ascii_case("desync"));

        let mut selector_outbounds = Vec::new();
        if main_parsed.is_some() {
            selector_outbounds.push("PROXY".to_string());
        }
        for (tag, _) in &extra_parsed {
            selector_outbounds.push(tag.clone());
        }
        if need_desync {
            selector_outbounds.push("DESYNC".to_string());
        }
        selector_outbounds.push("direct".to_string());

        outbounds.push(json!({
            "type": "selector",
            "tag": "GLOBAL",
            "outbounds": selector_outbounds
        }));

        if let Some((eps, obs, hosts)) = main_parsed.clone() {
            for h in hosts {
                server_hosts.insert(h);
            }
            for ep in &eps {
                let ep_mtu = ep
                    .get("mtu")
                    .and_then(Value::as_u64)
                    .map(|m| (m as u32).clamp(1280, 9000))
                    .unwrap_or(1408);
                min_endpoint_mtu = Some(min_endpoint_mtu.map_or(ep_mtu, |cur| cur.min(ep_mtu)));
            }
            endpoints.extend(eps);
            outbounds.extend(obs);
        }
        if let Some((eps, obs, hosts)) = detour_parsed {
            for h in hosts {
                server_hosts.insert(h);
            }
            endpoints.extend(eps);
            outbounds.extend(obs);
        }
        for (_, (eps, obs, hosts)) in &extra_parsed {
            for h in hosts {
                server_hosts.insert(h.clone());
            }
            endpoints.extend(eps.clone());
            outbounds.extend(obs.clone());
        }

        if let Some(ep_mtu) = min_endpoint_mtu
            && let Some(tun_obj) = inbounds.first_mut().and_then(Value::as_object_mut)
            && tun_obj.get("type").and_then(Value::as_str) == Some("tun")
        {
            let cur_mtu = tun_obj
                .get("mtu")
                .and_then(Value::as_u64)
                .map(|m| m as u32)
                .unwrap_or(1420);
            if ep_mtu < cur_mtu {
                tun_obj.insert("mtu".to_string(), json!(ep_mtu));
            }
        }

        if need_desync {
            outbounds.push(Self::build_desync_outbound("DESYNC", &opts.desync));
        }
        let mut custom_prof_tags: HashSet<String> = HashSet::new();
        for prof in &opts.custom_desync_profiles {
            let tag = format!("DESYNC_PROF_{}", prof.id.trim());
            if prof.id.trim().is_empty() || !custom_prof_tags.insert(tag.clone()) {
                continue;
            }
            let mut d_opts = opts.desync.clone();
            d_opts.preset = "custom".to_string();
            d_opts.mode = prof.mode.clone();
            d_opts.fooling = prof.fooling.clone();
            d_opts.split_pos = prof.split_pos.clone();
            d_opts.fake_ttl = prof.fake_ttl.clamp(1, 128);
            if !prof.fake_sni.trim().is_empty() {
                d_opts.fake_sni = prof.fake_sni.trim().to_string();
            }
            d_opts.repeats = prof.repeats.clamp(1, 100);
            d_opts.udp_fake = prof.udp_fake;
            d_opts.tlsrec_first = prof.tlsrec_first;
            outbounds.push(Self::build_desync_outbound(&tag, &d_opts));
        }
        outbounds.push(json!({
            "type": "direct",
            "tag": "direct",
            "connect_timeout": "5s"
        }));
        outbounds.push(json!({
            "type": "block",
            "tag": "block"
        }));

        if opts.tcp_fast_open || opts.tcp_multi_path {
            for ob in &mut outbounds {
                if let Some(obj) = ob.as_object_mut() {
                    let ty = obj
                        .get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let tcp_dial = matches!(
                        ty.as_str(),
                        "direct"
                            | "desync"
                            | "vless"
                            | "vmess"
                            | "trojan"
                            | "shadowsocks"
                            | "socks"
                            | "http"
                            | "ssh"
                            | "shadowtls"
                            | "naive"
                            | "trusttunnel"
                    );
                    if tcp_dial {
                        if opts.tcp_fast_open {
                            obj.insert("tcp_fast_open".to_string(), json!(true));
                        }
                        if opts.tcp_multi_path {
                            obj.insert("tcp_multi_path".to_string(), json!(true));
                        }
                    }
                }
            }
        }

        let mut rules = Vec::new();
        if opts.sniff {
            rules.push(json!({ "action": "sniff" }));
        }
        rules.push(json!({ "protocol": "dns", "action": "hijack-dns" }));
        let mut self_procs: Vec<String> = vec![
            "tachyon".to_string(),
            "tachyon-desktop".to_string(),
            "tachyon-core".to_string(),
            "tachyon-core.exe".to_string(),
            "Tachyon.exe".to_string(),
            "tachyon.exe".to_string(),
        ];
        if let Ok(exe) = std::env::current_exe()
            && let Some(fname) = exe.file_name().and_then(|s| s.to_str())
            && !self_procs.iter().any(|p| p == fname)
        {
            self_procs.push(fname.to_string());
        }
        if main_parsed.is_some() {
            rules.push(json!({
                "inbound": ["mixed-in"],
                "process_name": &self_procs,
                "outbound": "GLOBAL"
            }));
        }
        if !opts.proxy_mode {
            rules.push(json!({
                "inbound": ["tun-in"],
                "process_name": &self_procs,
                "outbound": "direct"
            }));
        }
        rules.push(json!({ "network": "udp", "port": [135, 137, 138, 139, 445, 1900, 3702, 5353, 5355], "action": "reject" }));
        if opts.bypass_lan {
            rules.extend([
                json!({ "ip_is_private": true, "outbound": "direct" }),
                json!({ "ip_cidr": ["100.64.0.0/10", "fc00::/7", "fe80::/10"], "outbound": "direct" }),
                json!({ "domain_suffix": [".local", ".lan", ".home.arpa", ".internal"], "outbound": "direct" }),
            ]);
        } else {
            rules.push(json!({ "ip_cidr": ["127.0.0.0/8", "::1/128"], "outbound": "direct" }));
        }
        if let Some(direct_srv) = dns_servers
            .first()
            .and_then(|s| s.get("server"))
            .and_then(Value::as_str)
        {
            if let Ok(ip) = direct_srv.parse::<IpAddr>() {
                let cidr = if ip.is_ipv6() {
                    format!("{ip}/128")
                } else {
                    format!("{ip}/32")
                };
                rules.push(json!({ "ip_cidr": [cidr], "outbound": "direct" }));
            } else if !direct_srv.is_empty() {
                rules.push(json!({ "domain": [direct_srv], "outbound": "direct" }));
                rules.push(json!({ "ip_cidr": ["77.88.8.8/32"], "outbound": "direct" }));
            }
        }

        let mut server_ips = Vec::new();
        let mut server_domains = Vec::new();
        for h in server_hosts {
            if let Ok(ip) = h.parse::<IpAddr>() {
                let cidr = if ip.is_ipv4() {
                    format!("{ip}/32")
                } else {
                    format!("{ip}/128")
                };
                server_ips.push(cidr);
            } else if !h.is_empty() {
                server_domains.push(h);
            }
        }
        if !opts.proxy_mode
            && !server_ips.is_empty()
            && let Some(tun_obj) = inbounds.first_mut().and_then(Value::as_object_mut)
            && let Some(Value::Array(excl)) = tun_obj.get_mut("route_exclude_address")
        {
            for cidr in &server_ips {
                excl.push(Value::String(cidr.clone()));
            }
        }
        if !server_ips.is_empty() {
            rules.push(json!({ "ip_cidr": server_ips, "outbound": "direct" }));
        }
        if !server_domains.is_empty() {
            rules.push(json!({ "domain": server_domains, "outbound": "direct" }));
        }

        rules.push(json!({
            "domain_suffix": ["github.com", "githubusercontent.com", "github.io", "cdn.jsdelivr.net"],
            "outbound": "direct"
        }));

        const ANTICHEAT_PROCESSES: &[&str] = &[
            "cod.exe",
            "cod22-cod.exe",
            "cod23-cod.exe",
            "cod24-cod.exe",
            "sp22-cod.exe",
            "sp23-cod.exe",
            "sp24-cod.exe",
            "randgrid.exe",
            "battle.net.exe",
            "agent.exe",
            "easyanticheat.exe",
            "easyanticheat_eos.exe",
            "start_protected_game.exe",
            "beservice.exe",
            "beclient_x64.exe",
            "eaanticheat.gameservice.exe",
            "eaanticheat.gameservice.dll",
            "faceitclient.exe",
            "faceitservice.exe",
            "vgc.exe",
            "vgtray.exe",
            "valorant.exe",
            "valorant-win64-shipping.exe",
            "riotclientservices.exe",
            "cs2.exe",
            "dota2.exe",
            "r5apex.exe",
            "fortniteclient-win64-shipping.exe",
            "tslgame.exe",
            "rainbowsix.exe",
            "rainbowsix_be.exe",
            "escapefromtarkov.exe",
            "escapefromtarkov_be.exe",
            "rustclient.exe",
            "dayz_x64.exe",
            "deadbydaylight-win64-shipping.exe",
            "overwatch.exe",
            "destiny2.exe",
            "helldivers2.exe",
            "thefinals.exe",
            "bf2042.exe",
            "fc24.exe",
            "fc25.exe",
            "genshinimpact.exe",
            "starrail.exe",
        ];

        if opts.desync.anticheat_bypass {
            rules.push(json!({
                "domain_suffix": [
                    "demonware.net",
                    "callofduty.com",
                    "activision.com",
                    "battle.net",
                    "blizzard.com",
                    "bnet.com",
                    "easyanticheat.net",
                    "eac-cdn.com",
                    "battleye.com",
                    "faceit.com",
                    "pvp.net"
                ],
                "outbound": "direct"
            }));
            rules.push(json!({
                "process_name": ANTICHEAT_PROCESSES,
                "network": "udp",
                "outbound": "direct"
            }));
            if !opts.desync.lists_override_game_bypass {
                rules.push(json!({
                    "process_name": ANTICHEAT_PROCESSES,
                    "outbound": "direct"
                }));
            }
        }

        let vpn_target_tag = if main_parsed.is_some() {
            "GLOBAL"
        } else {
            "DESYNC"
        };
        let mut valid_extra_tags: HashSet<String> =
            extra_parsed.iter().map(|(t, _)| t.clone()).collect();
        // Пулы мульти-URL (`urltest-svc-<id>`) — допустимые цели правил маршрутизации.
        if let Some((_, obs, _)) = main_parsed.as_ref() {
            for ob in obs {
                if let Some(t) = ob.get("tag").and_then(Value::as_str)
                    && t.starts_with("urltest-svc-")
                {
                    valid_extra_tags.insert(t.to_string());
                }
            }
        }
        let mut rule_sets = Vec::new();
        let mut registered_rs = HashSet::new();

        self.append_custom_and_community_rules(
            opts,
            vpn_target_tag,
            &valid_extra_tags,
            &mut rules,
            &mut rule_sets,
            &mut registered_rs,
        );

        let mut registered_modes: HashSet<String> = opts
            .custom_rules
            .iter()
            .filter_map(|r| sanitize_clash_mode_slug(&r.clash_mode))
            .collect();
        if !registered_modes.contains("gaming") {
            rules.push(json!({
                "clash_mode": "gaming",
                "network": "udp",
                "udp_timeout": "5m",
                "action": "route-options"
            }));
            registered_modes.insert("gaming".to_string());
        }
        for raw_mode in &opts.custom_clash_modes {
            if let Some(slug) = sanitize_clash_mode_slug(raw_mode)
                && !matches!(slug.as_str(), "rule" | "direct" | "global")
                && registered_modes.insert(slug.clone())
            {
                rules.push(json!({
                    "clash_mode": slug,
                    "network": "udp",
                    "udp_timeout": "5m",
                    "action": "route-options"
                }));
            }
        }

        if opts.desync.anticheat_bypass && opts.desync.lists_override_game_bypass {
            rules.push(json!({
                "process_name": ANTICHEAT_PROCESSES,
                "outbound": "direct"
            }));
        }

        let mut app_procs = Vec::new();
        for r in &opts.rules {
            let rt = r.trim();
            if rt.to_ascii_uppercase().starts_with("PROCESS-NAME,") {
                let parts: Vec<&str> = rt.split(',').collect();
                if parts.len() >= 2 && !parts[1].trim().is_empty() {
                    app_procs.push(parts[1].trim().to_string());
                }
            } else if !rt.is_empty() {
                app_procs.push(rt.to_string());
            }
        }

        let direct_or_desync = if opts.desync.enabled && opts.desync.auto_direct {
            "DESYNC"
        } else {
            "direct"
        };

        let final_outbound = if opts.block_only {
            "direct"
        } else {
            match opts.route {
                RouteMode::Apps | RouteMode::Selective => {
                    if !app_procs.is_empty() {
                        rules
                            .push(json!({ "process_name": app_procs, "outbound": vpn_target_tag }));
                    }
                    direct_or_desync
                }
                RouteMode::AppsExclude => {
                    if !app_procs.is_empty() {
                        rules.push(
                            json!({ "process_name": app_procs, "outbound": direct_or_desync }),
                        );
                    }
                    vpn_target_tag
                }
                RouteMode::DesyncOnly => "DESYNC",
                RouteMode::All => vpn_target_tag,
            }
        };

        if final_outbound == "DESYNC" {
            rules.push(json!({
                "domain_suffix": [".ru", ".su", ".рф", "xn--p1ai"],
                "outbound": "direct"
            }));
            if opts.desync.block_quic {
                rules.push(json!({ "network": "udp", "port": 443, "action": "reject" }));
            } else {
                rules.push(json!({ "network": "udp", "port": 443, "outbound": "DESYNC" }));
            }
            if opts.desync.discord_udp_fake {
                rules.push(json!({ "network": "udp", "port_range": ["19294:19344", "50000:50100"], "outbound": "DESYNC" }));
            } else {
                rules.push(json!({ "network": "udp", "port_range": ["50000:50100"], "outbound": "DESYNC" }));
            }
            if opts.desync.stun_fake {
                rules.push(
                    json!({ "network": "udp", "port": [3478, 3479, 5349], "outbound": "DESYNC" }),
                );
            }
            rules.push(json!({ "network": "udp", "outbound": "direct" }));
        }

        #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
        let mut route_obj = json!({
            "default_domain_resolver": "dns_direct",
            "auto_detect_interface": true,
            "find_process": opts.route_find_process,
            "fullcone": opts.route_fullcone_nat,
            "smart_queue": opts.route_smart_queue,
            "final": final_outbound,
            "rules": rules
        });
        #[cfg(target_os = "macos")]
        if !opts.proxy_mode
            && let Some(phys_iface) = detect_macos_phys_interface()
        {
            route_obj["default_interface"] = json!(phys_iface);
        }
        if !rule_sets.is_empty() {
            route_obj["rule_set"] = Value::Array(rule_sets);
        }

        let default_clash_mode =
            sanitize_clash_mode_slug(&opts.clash_mode).unwrap_or_else(|| "rule".to_string());
        let experimental = json!({
            "clash_api": {
                "external_controller": format!("127.0.0.1:{API_PORT}"),
                "secret": self.secret,
                "default_mode": default_clash_mode
            },
            "cache_file": {
                "enabled": true,
                "path": self.data_dir.join("cache.db").to_string_lossy(),
                "store_fakeip": fake_ip_enabled,
                "store_rdrc": opts.cache_store_rdrc || opts.dns_match_response_fallback
            }
        });

        let mut root = json!({
            "log": {
                "level": opts.log_level,
                "output": self.log_path.to_string_lossy(),
                "timestamp": true
            },
            "dns": dns_obj,
            "inbounds": inbounds,
            "outbounds": outbounds,
            "route": route_obj,
            "experimental": experimental
        });
        if !endpoints.is_empty() {
            root["endpoints"] = Value::Array(endpoints);
        }
        if opts.ntp_enabled {
            let ntp_srv = {
                let s = opts.ntp_server.trim();
                if s.is_empty() {
                    "time.cloudflare.com"
                } else {
                    s
                }
            };
            root["ntp"] = json!({
                "enabled": true,
                "server": ntp_srv,
                "server_port": 123,
                "interval": "30m",
                "write_to_system": false
            });
        }

        Ok((root, main_parsed.is_some()))
    }

    fn is_valid_time_window(raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let (days_tok, range_tok, tz_tok) = match tokens.as_slice() {
            [r] => (None, *r, None),
            [a, b] => {
                if a.contains(':') && a.contains('-') {
                    (None, *a, Some(*b))
                } else {
                    (Some(*a), *b, None)
                }
            }
            [d, r, tz] => (Some(*d), *r, Some(*tz)),
            _ => return false,
        };
        let valid_day = |s: &str| -> bool {
            matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "mon"
                    | "monday"
                    | "1"
                    | "пн"
                    | "tue"
                    | "tues"
                    | "tuesday"
                    | "2"
                    | "вт"
                    | "wed"
                    | "wednesday"
                    | "3"
                    | "ср"
                    | "thu"
                    | "thur"
                    | "thurs"
                    | "thursday"
                    | "4"
                    | "чт"
                    | "fri"
                    | "friday"
                    | "5"
                    | "пт"
                    | "sat"
                    | "saturday"
                    | "6"
                    | "сб"
                    | "sun"
                    | "sunday"
                    | "7"
                    | "вс"
                    | "weekdays"
                    | "weekend"
            )
        };
        if let Some(d) = days_tok {
            for part in d.split(',') {
                for seg in part.split('-') {
                    if !valid_day(seg) {
                        return false;
                    }
                }
            }
        }
        let Some((s_t, e_t)) = range_tok.split_once('-') else {
            return false;
        };
        let valid_hm = |hm: &str| -> bool {
            let Some((hh, mm)) = hm.split_once(':') else {
                return false;
            };
            matches!((hh.parse::<u8>(), mm.parse::<u8>()), (Ok(h), Ok(m)) if h <= 23 && m <= 59)
        };
        if !valid_hm(s_t) || !valid_hm(e_t) {
            return false;
        }
        if let Some(tz) = tz_tok {
            let low = tz.to_ascii_lowercase();
            if low != "utc" && low != "local" && !low.starts_with('+') && !low.starts_with('-') {
                return false;
            }
        }
        true
    }

    fn append_custom_and_community_rules(
        &self,
        opts: &ConnectOptions,
        vpn_target_tag: &str,
        valid_extra_tags: &HashSet<String>,
        rules_list: &mut Vec<Value>,
        rule_sets_list: &mut Vec<Value>,
        registered_rs: &mut HashSet<String>,
    ) {
        let is_selective = opts.route == RouteMode::Selective;
        let custom_groups = {
            let mut g = vec![
                "block".to_string(),
                "direct".to_string(),
                "desync".to_string(),
            ];
            for t in valid_extra_tags {
                g.push(t.clone());
            }
            g.push("vpn".to_string());
            g
        };

        static IP_RE: OnceLock<Regex> = OnceLock::new();
        let ip_re =
            IP_RE.get_or_init(|| Regex::new(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$").unwrap());

        for group in &custom_groups {
            let matching: Vec<&CustomRouteRule> = opts
                .custom_rules
                .iter()
                .filter(|r| r.action.eq_ignore_ascii_case(group))
                .collect();
            if matching.is_empty() {
                continue;
            }

            let mut dom_suffixes = Vec::new();
            let mut dom_keywords = Vec::new();
            let mut dom_regexes = Vec::new();
            let mut ip_cidrs = Vec::new();
            let mut procs = Vec::new();
            let mut proc_paths = Vec::new();
            let mut proc_path_regexes = Vec::new();
            let mut ports: Vec<u16> = Vec::new();
            let mut port_ranges: Vec<String> = Vec::new();

            let emit_matcher = |mut matcher: Map<String, Value>,
                                cr_meta: Option<&CustomRouteRule>,
                                rules_out: &mut Vec<Value>| {
                if let Some(cr) = cr_meta {
                    let tw = cr.time_window.trim();
                    if !tw.is_empty() && Self::is_valid_time_window(tw) {
                        matcher.insert("time_window".to_string(), json!(tw));
                    }
                    if let Some(cm) = sanitize_clash_mode_slug(&cr.clash_mode) {
                        matcher.insert("clash_mode".to_string(), json!(cm));
                    }
                    if group != "block" {
                        let oaddr = cr.override_address.trim();
                        if !oaddr.is_empty() {
                            matcher.insert("override_address".to_string(), json!(oaddr));
                        }
                        if let Some(oport) = cr.override_port.filter(|&p| p > 0) {
                            matcher.insert("override_port".to_string(), json!(oport));
                        }
                        if let Some(ut) = normalize_duration_str(&cr.udp_timeout) {
                            matcher.insert("udp_timeout".to_string(), json!(ut));
                        }
                    }
                }
                if group == "block" {
                    matcher.insert("action".to_string(), json!("reject"));
                    rules_out.push(Value::Object(matcher));
                } else if group == "direct" {
                    matcher.insert("outbound".to_string(), json!("direct"));
                    rules_out.push(Value::Object(matcher));
                } else if group == "desync" {
                    if opts.desync.block_quic {
                        let mut q = matcher.clone();
                        q.insert("network".to_string(), json!("udp"));
                        q.insert("port".to_string(), json!(443));
                        q.insert("action".to_string(), json!("reject"));
                        rules_out.push(Value::Object(q));
                    }
                    matcher.insert("outbound".to_string(), json!("DESYNC"));
                    rules_out.push(Value::Object(matcher));
                } else if valid_extra_tags.contains(group) {
                    matcher.insert("outbound".to_string(), json!(group));
                    rules_out.push(Value::Object(matcher));
                } else {
                    matcher.insert("outbound".to_string(), json!(vpn_target_tag));
                    rules_out.push(Value::Object(matcher));
                }
            };

            let mut individual: Vec<(&CustomRouteRule, Map<String, Value>)> = Vec::new();

            for cr in matching {
                let val = cr.value.trim();
                if val.is_empty() {
                    continue;
                }
                let has_tw = {
                    let t = cr.time_window.trim();
                    !t.is_empty() && Self::is_valid_time_window(t)
                };
                let has_cm = sanitize_clash_mode_slug(&cr.clash_mode).is_some();
                let has_overrides = group != "block"
                    && (!cr.override_address.trim().is_empty()
                        || cr.override_port.is_some_and(|p| p > 0)
                        || normalize_duration_str(&cr.udp_timeout).is_some());
                let is_individual = has_tw || has_cm || has_overrides;

                if cr.rtype == "process_path_regex" {
                    if Regex::new(val).is_ok() {
                        if is_individual {
                            let mut m = Map::new();
                            m.insert("process_path_regex".to_string(), json!([val]));
                            individual.push((cr, m));
                        } else {
                            proc_path_regexes.push(val.to_string());
                        }
                    }
                } else if cr.rtype == "process_path"
                    || (cr.rtype == "process" && (val.contains('/') || val.contains('\\')))
                {
                    if is_individual {
                        let mut m = Map::new();
                        m.insert("process_path".to_string(), json!([val]));
                        individual.push((cr, m));
                    } else {
                        proc_paths.push(val.to_string());
                    }
                } else if cr.rtype == "process" || val.to_ascii_lowercase().ends_with(".exe") {
                    if is_individual {
                        let mut m = Map::new();
                        m.insert("process_name".to_string(), json!([val]));
                        individual.push((cr, m));
                    } else {
                        procs.push(val.to_string());
                    }
                } else if cr.rtype == "domain_regex" {
                    if Regex::new(val).is_ok() {
                        if is_individual {
                            let mut m = Map::new();
                            m.insert("domain_regex".to_string(), json!([val]));
                            individual.push((cr, m));
                        } else {
                            dom_regexes.push(val.to_string());
                        }
                    }
                } else if cr.rtype == "port" || cr.rtype == "port_range" {
                    let norm = val.replace('-', ":");
                    if let Some((a, b)) = norm.split_once(':') {
                        if a.trim().parse::<u16>().is_ok() && b.trim().parse::<u16>().is_ok() {
                            let pr = format!("{}:{}", a.trim(), b.trim());
                            if is_individual {
                                let mut m = Map::new();
                                m.insert("port_range".to_string(), json!([pr]));
                                individual.push((cr, m));
                            } else {
                                port_ranges.push(pr);
                            }
                        }
                    } else if let Ok(p) = val.parse::<u16>()
                        && p > 0
                    {
                        if is_individual {
                            let mut m = Map::new();
                            m.insert("port".to_string(), json!([p]));
                            individual.push((cr, m));
                        } else {
                            ports.push(p);
                        }
                    }
                } else if cr.rtype == "ip"
                    || cr.rtype == "cidr"
                    || ip_re.is_match(val)
                    || val.parse::<IpAddr>().is_ok()
                {
                    let parsed_cidr = if let Some((addr_part, prefix_part)) = val.split_once('/') {
                        if let (Ok(ip), Ok(p)) = (
                            addr_part.trim().parse::<IpAddr>(),
                            prefix_part.trim().parse::<u8>(),
                        ) {
                            let max_p = if ip.is_ipv6() { 128 } else { 32 };
                            (p <= max_p).then(|| format!("{ip}/{p}"))
                        } else {
                            None
                        }
                    } else if let Ok(ip) = val.parse::<IpAddr>() {
                        Some(if ip.is_ipv6() {
                            format!("{ip}/128")
                        } else {
                            format!("{ip}/32")
                        })
                    } else {
                        None
                    };
                    if let Some(cidr) = parsed_cidr {
                        if is_individual {
                            let mut m = Map::new();
                            m.insert("ip_cidr".to_string(), json!([cidr]));
                            individual.push((cr, m));
                        } else {
                            ip_cidrs.push(cidr);
                        }
                    }
                } else if let Some(kw) = val.strip_prefix("keyword:") {
                    let kwt = kw.trim();
                    if !kwt.is_empty() {
                        if is_individual {
                            let mut m = Map::new();
                            m.insert("domain_keyword".to_string(), json!([kwt]));
                            individual.push((cr, m));
                        } else {
                            dom_keywords.push(kwt.to_string());
                        }
                    }
                } else {
                    let clean = val
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .trim_start_matches("*.")
                        .split('/')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_start_matches('.');
                    if !clean.is_empty() {
                        if is_individual {
                            let mut m = Map::new();
                            m.insert("domain_suffix".to_string(), json!([clean]));
                            individual.push((cr, m));
                        } else {
                            dom_suffixes.push(clean.to_string());
                        }
                    }
                }
            }

            if !dom_suffixes.is_empty() {
                let mut m = Map::new();
                m.insert("domain_suffix".to_string(), json!(dom_suffixes));
                emit_matcher(m, None, rules_list);
            }
            if !dom_keywords.is_empty() {
                let mut m = Map::new();
                m.insert("domain_keyword".to_string(), json!(dom_keywords));
                emit_matcher(m, None, rules_list);
            }
            if !dom_regexes.is_empty() {
                let mut m = Map::new();
                m.insert("domain_regex".to_string(), json!(dom_regexes));
                emit_matcher(m, None, rules_list);
            }
            if !ip_cidrs.is_empty() {
                let mut m = Map::new();
                m.insert("ip_cidr".to_string(), json!(ip_cidrs));
                emit_matcher(m, None, rules_list);
            }
            if !procs.is_empty() {
                let mut m = Map::new();
                m.insert("process_name".to_string(), json!(procs));
                emit_matcher(m, None, rules_list);
            }
            if !proc_paths.is_empty() {
                let mut m = Map::new();
                m.insert("process_path".to_string(), json!(proc_paths));
                emit_matcher(m, None, rules_list);
            }
            if !proc_path_regexes.is_empty() {
                let mut m = Map::new();
                m.insert("process_path_regex".to_string(), json!(proc_path_regexes));
                emit_matcher(m, None, rules_list);
            }
            if !ports.is_empty() {
                let mut m = Map::new();
                m.insert("port".to_string(), json!(ports));
                emit_matcher(m, None, rules_list);
            }
            if !port_ranges.is_empty() {
                let mut m = Map::new();
                m.insert("port_range".to_string(), json!(port_ranges));
                emit_matcher(m, None, rules_list);
            }
            for (cr, m) in individual {
                emit_matcher(m, Some(cr), rules_list);
            }
        }

        for (proc_name, target) in &opts.app_strategies {
            let pname = proc_name.trim();
            let tgt = target.trim();
            if pname.is_empty() || tgt.is_empty() {
                continue;
            }
            let low = tgt.to_ascii_lowercase();
            if low == "block" || low == "reject" {
                rules_list.push(json!({ "process_name": [pname], "action": "reject" }));
            } else if low == "direct" {
                rules_list.push(json!({ "process_name": [pname], "outbound": "direct" }));
            } else if low == "vpn" || low == "proxy" {
                rules_list.push(json!({ "process_name": [pname], "outbound": vpn_target_tag }));
            } else if low == "desync" || low == "auto" {
                rules_list.push(json!({ "process_name": [pname], "outbound": "DESYNC" }));
            } else if let Some(pid) = tgt.strip_prefix("profile:") {
                let ptag = format!("DESYNC_PROF_{}", pid.trim());
                if opts
                    .custom_desync_profiles
                    .iter()
                    .any(|p| p.id.trim() == pid.trim())
                {
                    rules_list.push(json!({ "process_name": [pname], "outbound": ptag }));
                }
            }
        }

        if opts.community_lists.is_empty() {
            return;
        }

        let mut block_rs = Vec::new();
        let mut prio_direct_rs = Vec::new();
        let mut desync_rs = Vec::new();
        let mut node_rs: HashMap<String, Vec<String>> = HashMap::new();
        let mut vpn_rs = Vec::new();
        let mut rest_direct_rs = Vec::new();

        for item in &opts.community_lists {
            let act = item.action.trim();
            let act_low = act.to_ascii_lowercase();
            let act_upper = act.to_ascii_uppercase();
            if is_selective && act_low == "direct" {
                continue;
            }
            let can = canonical_ruleset_name(&item.name);
            if can.is_empty() {
                continue;
            }
            let tag = format!("rs-{can}");
            if registered_rs.insert(tag.clone()) {
                self.ensure_trs_stub(&can);
                let path = self.ruleset_file_path(&can);
                rule_sets_list.push(json!({
                    "type": "local",
                    "tag": tag,
                    "format": "binary",
                    "path": path.to_string_lossy()
                }));
            }

            if act_low == "block" {
                block_rs.push(tag);
            } else if act_low == "desync" {
                desync_rs.push(tag);
            } else if valid_extra_tags.contains(&act_upper) {
                node_rs.entry(act_upper).or_default().push(tag);
            } else if valid_extra_tags.contains(act) {
                node_rs.entry(act.to_string()).or_default().push(tag);
            } else if act_low == "vpn" || is_extra_routing_tag(&act_upper) {
                vpn_rs.push(tag);
            } else if act_low == "direct" {
                if is_priority_direct_ru_list(&can) {
                    prio_direct_rs.push(tag);
                } else {
                    rest_direct_rs.push(tag);
                }
            }
        }

        if !block_rs.is_empty() {
            rules_list.push(json!({ "rule_set": block_rs, "action": "reject" }));
        }
        if !prio_direct_rs.is_empty() {
            rules_list.push(json!({ "rule_set": prio_direct_rs, "outbound": "direct" }));
        }
        if !desync_rs.is_empty() {
            if opts.desync.block_quic {
                rules_list.push(json!({
                    "rule_set": desync_rs.clone(),
                    "network": "udp",
                    "port": 443,
                    "action": "reject"
                }));
            }
            rules_list.push(json!({ "rule_set": desync_rs, "outbound": "DESYNC" }));
        }
        for (node_tag, tags) in node_rs {
            if !tags.is_empty() {
                rules_list.push(json!({ "rule_set": tags, "outbound": node_tag }));
            }
        }
        if !vpn_rs.is_empty() {
            rules_list.push(json!({ "rule_set": vpn_rs, "outbound": vpn_target_tag }));
        }
        if !rest_direct_rs.is_empty() {
            rules_list.push(json!({ "rule_set": rest_direct_rs, "outbound": "direct" }));
        }
    }

    fn rotate_log_if_oversized(&self) {
        const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;
        if let Ok(meta) = fs::metadata(&self.log_path)
            && meta.len() > MAX_LOG_BYTES
        {
            let prev = self.log_path.with_extension("log.prev");
            let _ = fs::remove_file(&prev);
            if fs::rename(&self.log_path, &prev).is_err() {
                let _ = fs::write(&self.log_path, b"");
            }
        }
    }

    fn parse_reload_plan_value(v: &Value) -> ReloadPlanPreview {
        let mode = v
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("restart_required")
            .to_string();
        let in_place = v
            .get("in_place")
            .and_then(Value::as_bool)
            .unwrap_or(mode == "in_place" || mode == "noop");
        let changed = v
            .get("changed")
            .and_then(Value::as_bool)
            .unwrap_or(mode != "noop");
        let direct_proxy_changed = v
            .get("direct_proxy_changed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let reasons = v
            .get("reasons")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let changed_sections = v
            .get("changed_sections")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        ReloadPlanPreview {
            changed,
            mode,
            in_place,
            direct_proxy_changed,
            reasons,
            changed_sections,
        }
    }

    async fn query_reload_plan_for_config(
        secret: &str,
        running_cfg: &Value,
        candidate_cfg: &Value,
    ) -> ReloadPlanPreview {
        let cfg_text = serde_json::to_string(candidate_cfg).unwrap_or_default();
        let body = json!({ "payload": cfg_text }).to_string();
        if let Ok((200, resp)) = clash_api_request(
            API_PORT,
            secret,
            "POST",
            "/tachyon/reload-plan",
            Some(&body),
        )
        .await
            && let Ok(doc) = serde_json::from_str::<Value>(&resp)
        {
            return Self::parse_reload_plan_value(&doc);
        }
        let changed = running_cfg != candidate_cfg;
        let in_place = !changed || core_runtime::can_reload_in_place(running_cfg, candidate_cfg);
        ReloadPlanPreview {
            changed,
            mode: if !changed {
                "noop".to_string()
            } else if in_place {
                "in_place".to_string()
            } else {
                "restart_required".to_string()
            },
            in_place,
            direct_proxy_changed: changed,
            reasons: if in_place {
                Vec::new()
            } else {
                vec!["requires_core_restart".to_string()]
            },
            changed_sections: Vec::new(),
        }
    }

    pub async fn preview_reload_plan(
        &self,
        options_json: String,
    ) -> Result<ReloadPlanPreview, String> {
        let opts = ConnectOptions::parse(&options_json)?;
        let (running_opt, suppress_fake_ip) = {
            let guard = self.engine.lock().await;
            let Some(eng) = guard.as_ref() else {
                return Err("Ядро не запущено".to_string());
            };
            if eng.proxy_mode != opts.proxy_mode || eng.block_only != opts.block_only {
                return Ok(ReloadPlanPreview {
                    changed: true,
                    mode: "restart_required".to_string(),
                    in_place: false,
                    direct_proxy_changed: true,
                    reasons: vec!["tunnel_mode_changed".to_string()],
                    changed_sections: vec!["inbounds".to_string()],
                });
            }
            (eng.running_config.clone(), eng.suppress_fake_ip)
        };
        let (cfg_val, _) = self.build_config_with_fakeip_override(&opts, suppress_fake_ip)?;
        Ok(Self::query_reload_plan_for_config(&self.secret, &running_opt, &cfg_val).await)
    }

    pub async fn get_clash_configs(&self) -> Result<(String, Vec<String>), String> {
        let (status, body) = clash_api_request(API_PORT, &self.secret, "GET", "/configs", None)
            .await
            .map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            return Err(format!("GET /configs HTTP {status}: {body}"));
        }
        let doc: Value = serde_json::from_str(&body).map_err(|e| format!("parse /configs: {e}"))?;
        let mode = doc
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("rule")
            .to_string();
        let mode_list = doc
            .get("mode-list")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_else(|| vec!["rule".into(), "global".into(), "direct".into()]);
        Ok((mode, mode_list))
    }

    pub async fn set_clash_mode(&self, mode: &str) -> Result<String, String> {
        let slug = sanitize_clash_mode_slug(mode)
            .ok_or_else(|| format!("Некорректный режим clash_mode: {mode}"))?;
        let body = json!({ "mode": slug }).to_string();
        let (status, resp) =
            clash_api_request(API_PORT, &self.secret, "PATCH", "/configs", Some(&body))
                .await
                .map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            return Err(format!("PATCH /configs HTTP {status}: {resp}"));
        }
        Ok(slug)
    }

    pub async fn get_tailscale_status(&self) -> Result<Value, String> {
        let (status, body) = clash_api_request(API_PORT, &self.secret, "GET", "/tailscale", None)
            .await
            .map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            return Err(format!("GET /tailscale HTTP {status}: {body}"));
        }
        serde_json::from_str::<Value>(&body).map_err(|e| format!("parse /tailscale: {e}"))
    }

    pub async fn ping_tailscale_peer(
        &self,
        tag: &str,
        address: &str,
        timeout_ms: u64,
    ) -> Result<f64, String> {
        let clean_tag = tag.trim();
        let clean_addr = address.trim();
        if clean_tag.is_empty() || clean_addr.is_empty() {
            return Err("Не указан endpoint или адрес пира Tailscale".to_string());
        }
        let enc_tag = core_config::subscription::percent_encode_component(clean_tag);
        let enc_addr = core_config::subscription::percent_encode_component(clean_addr);
        let path = format!(
            "/tailscale/{enc_tag}/ping?address={enc_addr}&timeout={}",
            timeout_ms.clamp(200, 15000)
        );
        let (status, body) = clash_api_request(API_PORT, &self.secret, "GET", &path, None)
            .await
            .map_err(|e| e.to_string())?;
        if !(200..300).contains(&status) {
            return Err(format!("GET {path} HTTP {status}: {body}"));
        }
        let doc: Value = serde_json::from_str(&body).map_err(|e| format!("parse ping: {e}"))?;
        doc.get("latency")
            .and_then(Value::as_f64)
            .ok_or_else(|| "В ответе /tailscale/ping отсутствует latency".to_string())
    }

    pub async fn connect(&self, options_json: String) {
        let my_gen = self.connect_gen.fetch_add(1, Ordering::AcqRel) + 1;
        if let Ok(opts) = ConnectOptions::parse(&options_json) {
            let policy = crate::recovery::RecoveryPolicy {
                auto_reconnect: opts.auto_reconnect,
                smart_failover_enabled: opts.smart_failover_enabled,
                kill_switch: opts.kill_switch,
                core_balancer_active: opts.vless.starts_with(BALANCER_URI_PREFIX),
            };
            self.push_recovery_event(crate::recovery::RecoveryEvent::UserConnect {
                generation: my_gen,
                policy,
            });
        }
        self.connect_with_reserved_gen(options_json, false, my_gen)
            .await;
    }

    #[allow(dead_code)]
    pub async fn reconnect_stalled(&self, options_json: String) {
        let my_gen = self.connect_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.connect_with_reserved_gen(options_json, true, my_gen)
            .await;
    }

    async fn connect_with_reserved_gen(
        &self,
        options_json: String,
        force_restart: bool,
        my_gen: u64,
    ) {
        let opts = match ConnectOptions::parse(&options_json) {
            Ok(o) => {
                *self
                    .last_connect_opts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(options_json.clone());
                o
            }
            Err(e) => {
                self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                    generation: my_gen,
                    outcome: crate::recovery::StartOutcome::PermanentError(e.clone()),
                });
                self.emit_vpn(json!({ "state": "error", "error": e }));
                return;
            }
        };
        let extra_tags: Vec<String> = opts
            .extra_nodes
            .iter()
            .map(|n| n.tag.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();

        let cfg_path = self.data_dir.join("config.json");

        // Try fast in-place hot reload if already running in the same mode and reload-plan confirms in_place
        let can_hot_reload = !force_restart && {
            let guard = self.engine.lock().await;
            guard.as_ref().is_some_and(|e| {
                e.proxy_mode == opts.proxy_mode && !e.block_only && !opts.block_only
            })
        };
        if can_hot_reload {
            let _life = self.lifecycle_lock.lock().await;
            if self.connect_gen.load(Ordering::Acquire) != my_gen {
                return;
            }
            let mut guard = self.engine.lock().await;
            if let Some(eng) = guard.as_mut()
                && eng.proxy_mode == opts.proxy_mode
                && !eng.block_only
                && !opts.block_only
            {
                let suppress_fake_ip = eng.suppress_fake_ip;
                let (mut cfg_val, has_node) =
                    match self.build_config_with_fakeip_override(&opts, suppress_fake_ip) {
                        Ok(res) => res,
                        Err(e) => {
                            self.emit_vpn(json!({ "state": "error", "error": e }));
                            return;
                        }
                    };
                self.apply_vmess_loopback_ntp_if_needed(&mut cfg_val, opts.ntp_enabled)
                    .await;
                let plan =
                    Self::query_reload_plan_for_config(&self.secret, &eng.running_config, &cfg_val)
                        .await;

                if plan.mode == "noop" || !plan.changed {
                    eng.running_config = cfg_val;
                    eng.has_node = has_node;
                    self.sync_kill_switch_for_config(
                        &eng.running_config,
                        &opts.dns_bootstrap,
                        opts.kill_switch,
                        has_node,
                        None,
                    )
                    .await;
                    *self
                        .recovery_probe_targets
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        (has_node, extra_tags.clone(), opts.kill_switch);
                    self.update_or_start_stats_loop(
                        has_node,
                        extra_tags.clone(),
                        my_gen,
                        opts.kill_switch,
                    );
                    let (tun_ready, tun_passive, tun_error) = self
                        .resolve_tun_readiness(
                            opts.proxy_mode,
                            opts.block_only,
                            &eng.running_config,
                            eng.in_proc.is_some(),
                        )
                        .await;
                    self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                        generation: my_gen,
                        outcome: crate::recovery::StartOutcome::Started,
                    });
                    self.emit_vpn(json!({
                        "state": "switched",
                        "reloadMode": "noop",
                        "inPlace": true,
                        "tunReady": tun_ready,
                        "tunPassive": tun_passive,
                        "tunError": tun_error
                    }));
                    drop(guard);
                    drop(_life);
                    self.spawn_stub_ruleset_backfill(&opts, my_gen);
                    return;
                }

                if plan.in_place {
                    let pre_reload_ks = if opts.kill_switch {
                        let cfg_clone = cfg_val.clone();
                        let boot_clone = opts.dns_bootstrap.clone();
                        tokio::task::spawn_blocking(move || {
                            collect_kill_switch_allowlist(&cfg_clone, &boot_clone)
                        })
                        .await
                        .ok()
                    } else {
                        None
                    };
                    let cfg_text = serde_json::to_string_pretty(&cfg_val).unwrap_or_default();
                    let _ = write_private_file(&cfg_path, cfg_text.as_bytes());

                    let mut reloaded = false;
                    if let Some(bx) = eng.in_proc.as_mut() {
                        if bx.reload_in_place(&cfg_val).await.is_ok() {
                            reloaded = true;
                        }
                    } else if eng.linux_helper {
                        #[cfg(target_os = "linux")]
                        {
                            let cfg_c = cfg_path.clone();
                            reloaded = tokio::task::spawn_blocking(move || {
                                linux_helper::reload_tunnel(&cfg_c)
                            })
                            .await
                            .unwrap_or(false);
                        }
                    } else if eng.windows_helper {
                        #[cfg(target_os = "windows")]
                        {
                            let cfg_c = cfg_path.clone();
                            reloaded = tokio::task::spawn_blocking(move || {
                                windows_helper::reload_tunnel(&cfg_c)
                            })
                            .await
                            .unwrap_or(false);
                        }
                    } else if eng.worker.is_some() || eng.worker_pid.is_some() || eng.macos_helper {
                        let body = json!({ "path": cfg_path.to_string_lossy() }).to_string();
                        if let Ok((status, _)) = clash_api_request(
                            API_PORT,
                            &self.secret,
                            "PUT",
                            "/configs?force=true",
                            Some(&body),
                        )
                        .await
                        {
                            reloaded = (200..300).contains(&status);
                        }
                    }

                    if reloaded {
                        if plan.direct_proxy_changed {
                            let _ = clash_api_request(
                                API_PORT,
                                &self.secret,
                                "DELETE",
                                "/connections",
                                None,
                            )
                            .await;
                        }
                        let _ = clash_api_request(
                            API_PORT,
                            &self.secret,
                            "POST",
                            "/tachyon/dns/flush",
                            None,
                        )
                        .await;
                        eng.running_config = cfg_val;
                        eng.has_node = has_node;
                        self.sync_kill_switch_for_config(
                            &eng.running_config,
                            &opts.dns_bootstrap,
                            opts.kill_switch,
                            has_node,
                            pre_reload_ks,
                        )
                        .await;
                        *self
                            .recovery_probe_targets
                            .lock()
                            .unwrap_or_else(|e| e.into_inner()) =
                            (has_node, extra_tags.clone(), opts.kill_switch);
                        flush_os_dns();
                        self.update_or_start_stats_loop(
                            has_node,
                            extra_tags.clone(),
                            my_gen,
                            opts.kill_switch,
                        );
                        let (tun_ready, tun_passive, tun_error) = self
                            .resolve_tun_readiness(
                                opts.proxy_mode,
                                opts.block_only,
                                &eng.running_config,
                                eng.in_proc.is_some(),
                            )
                            .await;
                        self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                            generation: my_gen,
                            outcome: crate::recovery::StartOutcome::Started,
                        });
                        self.emit_vpn(json!({
                            "state": "switched",
                            "reloadMode": plan.mode,
                            "inPlace": true,
                            "tunReady": tun_ready,
                            "tunPassive": tun_passive,
                            "tunError": tun_error
                        }));
                        drop(guard);
                        drop(_life);
                        self.spawn_stub_ruleset_backfill(&opts, my_gen);
                        return;
                    }
                }
            }
        }

        self.stop_stats_loop();

        if self.connect_gen.load(Ordering::Acquire) != my_gen {
            return;
        }

        let _life = self.lifecycle_lock.lock().await;
        if self.connect_gen.load(Ordering::Acquire) != my_gen {
            return;
        }

        {
            let mut guard = self.engine.lock().await;
            if let Some(mut old) = guard.take() {
                let was_proxy = old.proxy_mode;
                let was_block_only = old.block_only;
                old.stop().await;
                if was_proxy || proxy_points_to_us() {
                    set_system_proxy(false);
                }
                apply_kill_switch(false);
                #[cfg(target_os = "windows")]
                if !was_proxy && !was_block_only && !opts.proxy_mode && !opts.block_only {
                    let _ = tokio::task::spawn_blocking(|| {
                        wait_for_windows_wintun_teardown(Duration::from_millis(1200));
                    })
                    .await;
                }
                #[cfg(not(target_os = "windows"))]
                let _ = was_block_only;
            }
        }

        if self.connect_gen.load(Ordering::Acquire) != my_gen {
            return;
        }

        self.emit_vpn(json!({ "state": "connecting", "stage": "config" }));
        self.rotate_log_if_oversized();

        // Определяем, активен ли в текущей сети шлюз с тем же FakeIP-пулом (198.18.0.0/15),
        // строго до поднятия локального TUN, чтобы избежать конфликта таблиц FakeIP.
        let suppress_fake_ip = if opts.fake_ip && !opts.proxy_mode {
            detect_upstream_fakeip().await
        } else {
            false
        };
        if suppress_fake_ip {
            flush_os_dns();
        }

        let (mut cfg_val, has_node) =
            match self.build_config_with_fakeip_override(&opts, suppress_fake_ip) {
                Ok(res) => res,
                Err(e) => {
                    if !opts.block_only {
                        apply_kill_switch(false);
                    }
                    self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                        generation: my_gen,
                        outcome: crate::recovery::StartOutcome::PermanentError(e.clone()),
                    });
                    self.emit_vpn(json!({ "state": "error", "error": e }));
                    return;
                }
            };
        self.apply_vmess_loopback_ntp_if_needed(&mut cfg_val, opts.ntp_enabled)
            .await;
        let cfg_text = serde_json::to_string_pretty(&cfg_val).unwrap_or_default();
        let _ = write_private_file(&cfg_path, cfg_text.as_bytes());

        #[cfg(target_os = "windows")]
        refresh_cached_windows_phys_ifindex();

        // Collect Kill Switch allowlist (or quickly warm host IP cache) BEFORE starting
        // the new TUN/FakeIP engine so system DNS has not been hijacked into 198.18.0.0/15 yet.
        let pre_start_ks = if opts.kill_switch {
            let cfg_clone = cfg_val.clone();
            let boot_clone = opts.dns_bootstrap.clone();
            tokio::task::spawn_blocking(move || {
                collect_kill_switch_allowlist(&cfg_clone, &boot_clone)
            })
            .await
            .unwrap_or_default()
        } else {
            let cfg_clone = cfg_val.clone();
            let _ = tokio::time::timeout(
                Duration::from_millis(250),
                tokio::task::spawn_blocking(move || {
                    warm_kill_switch_host_cache_fast(&cfg_clone);
                }),
            )
            .await;
            KillSwitchAllowlist::default()
        };

        self.emit_vpn(json!({
            "state": "connecting",
            "stage": if opts.proxy_mode || opts.block_only { "core" } else { "tun" }
        }));

        let mut started_in_proc: Option<BoxInstance> = None;
        let mut started_worker: Option<Child> = None;
        let mut started_worker_pid: Option<u32> = None;
        let mut started_macos_helper = false;
        let mut started_linux_helper = false;
        let mut started_windows_helper = false;

        // On Windows/macOS/Linux, opening a TUN adapter (Wintun / utun / /dev/net/tun)
        // requires administrator/root privileges. Note that `core_runtime::inbound::tun::Tun::bind`
        // logs a warning and falls back to `PlatformTun::Passive` instead of returning `Err`
        // when the process is not elevated! Therefore, if `opts.proxy_mode == false` and the
        // current process is not elevated (or TUN fell back to passive after `start()`),
        // we must spawn the elevated worker / helper so TUN actually routes traffic.
        let already_elevated = is_current_process_elevated();
        let try_in_proc_first = opts.proxy_mode || opts.block_only || already_elevated;

        if try_in_proc_first {
            self.emit_vpn(json!({ "state": "connecting", "stage": "core" }));
            #[cfg(unix)]
            if !already_elevated {
                reclaim_unwritable_runtime_files_for_user(&app_data_dir());
            }
            match core_runtime::start(&cfg_val).await {
                Ok(mut bx) => {
                    #[cfg_attr(not(target_os = "windows"), allow(unused_mut))]
                    let mut passive_tun_err = if !opts.proxy_mode && !opts.block_only {
                        detect_passive_tun_error(&cfg_val)
                    } else {
                        None
                    };
                    #[cfg(target_os = "windows")]
                    if passive_tun_err.is_none() && !opts.proxy_mode && !opts.block_only {
                        let cfg_clone = cfg_val.clone();
                        match tokio::task::spawn_blocking(move || {
                            ensure_windows_tun_configured(&cfg_clone)
                        })
                        .await
                        {
                            Ok(Ok(Some(note))) => self.append_log_line("INFO", &note),
                            Ok(Ok(None)) => {}
                            Ok(Err(err_msg)) => passive_tun_err = Some(err_msg),
                            Err(join_err) => {
                                passive_tun_err =
                                    Some(format!("Ошибка проверки Wintun-адаптера: {join_err}"))
                            }
                        }
                    }

                    if let Some(tun_err) = passive_tun_err {
                        bx.shutdown_wait().await;
                        if already_elevated {
                            #[cfg(target_os = "windows")]
                            let err_msg = format!(
                                "{tun_err}. Вы можете переключиться в режим «Системный прокси» или проверить драйвер Wintun в Диспетчере устройств."
                            );
                            #[cfg(not(target_os = "windows"))]
                            let err_msg = tun_err;
                            self.push_recovery_event(
                                crate::recovery::RecoveryEvent::StartCompleted {
                                    generation: my_gen,
                                    outcome: crate::recovery::classify_start_error(&err_msg),
                                },
                            );
                            self.emit_vpn(json!({
                                "state": "error",
                                "error": err_msg
                            }));
                            apply_kill_switch(false);
                            return;
                        }
                        self.emit_vpn(json!({ "state": "connecting", "stage": "tun" }));
                        match spawn_elevated_worker(&cfg_path, &self.secret).await {
                            Ok(w) => {
                                started_worker = w.child;
                                started_worker_pid = w.pid;
                                started_macos_helper = w.macos_helper;
                                started_linux_helper = w.linux_helper;
                                started_windows_helper = w.windows_helper;
                            }
                            Err(elev_err) => {
                                apply_kill_switch(false);
                                let err_msg = format!(
                                    "Не удалось поднять TUN-интерфейс ({elev_err}). Вы можете переключиться в режим «Системный прокси» или выдать права администратора."
                                );
                                self.push_recovery_event(
                                    crate::recovery::RecoveryEvent::StartCompleted {
                                        generation: my_gen,
                                        outcome: crate::recovery::classify_start_error(&elev_err),
                                    },
                                );
                                self.emit_vpn(json!({
                                    "state": "error",
                                    "error": err_msg
                                }));
                                return;
                            }
                        }
                    } else {
                        started_in_proc = Some(bx);
                    }
                }
                Err(err) => {
                    let err_str = format!("{err:#}");
                    let need_elevation = !opts.proxy_mode
                        && !already_elevated
                        && (err_str.to_ascii_lowercase().contains("permission")
                            || err_str
                                .to_ascii_lowercase()
                                .contains("operation not permitted")
                            || err_str.to_ascii_lowercase().contains("access is denied")
                            || err_str.to_ascii_lowercase().contains("eperm")
                            || err_str.to_ascii_lowercase().contains("eacces")
                            || err_str.to_ascii_lowercase().contains("tun"));

                    if need_elevation {
                        self.emit_vpn(json!({ "state": "connecting", "stage": "tun" }));
                        match spawn_elevated_worker(&cfg_path, &self.secret).await {
                            Ok(w) => {
                                started_worker = w.child;
                                started_worker_pid = w.pid;
                                started_macos_helper = w.macos_helper;
                                started_linux_helper = w.linux_helper;
                                started_windows_helper = w.windows_helper;
                            }
                            Err(elev_err) => {
                                apply_kill_switch(false);
                                self.push_recovery_event(
                                    crate::recovery::RecoveryEvent::StartCompleted {
                                        generation: my_gen,
                                        outcome: crate::recovery::classify_start_error(&elev_err),
                                    },
                                );
                                self.emit_vpn(json!({
                                    "state": "error",
                                    "error": format!("Не удалось поднять TUN-интерфейс ({elev_err}). Вы можете переключиться в режим «Системный прокси» или выдать права администратора."),
                                    "details": err_str
                                }));
                                return;
                            }
                        }
                    } else {
                        if !opts.block_only {
                            apply_kill_switch(false);
                        }
                        let err_msg = format!("Ошибка запуска ядра: {err}");
                        self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                            generation: my_gen,
                            outcome: crate::recovery::classify_start_error(&err_str),
                        });
                        self.emit_vpn(json!({
                            "state": "error",
                            "error": err_msg,
                            "details": err_str
                        }));
                        return;
                    }
                }
            }
        } else {
            self.emit_vpn(json!({ "state": "connecting", "stage": "tun" }));
            match spawn_elevated_worker(&cfg_path, &self.secret).await {
                Ok(w) => {
                    started_worker = w.child;
                    started_worker_pid = w.pid;
                    started_macos_helper = w.macos_helper;
                    started_linux_helper = w.linux_helper;
                    started_windows_helper = w.windows_helper;
                }
                Err(elev_err) => {
                    apply_kill_switch(false);
                    self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                        generation: my_gen,
                        outcome: crate::recovery::classify_start_error(&elev_err),
                    });
                    self.emit_vpn(json!({
                        "state": "error",
                        "error": format!("Не удалось поднять TUN-интерфейс ({elev_err}). Вы можете переключиться в режим «Системный прокси» или выдать права администратора.")
                    }));
                    return;
                }
            }
        }

        if self.connect_gen.load(Ordering::Acquire) != my_gen {
            let mut aborted = RunningEngine {
                in_proc: started_in_proc,
                worker: started_worker,
                worker_pid: started_worker_pid,
                macos_helper: started_macos_helper,
                linux_helper: started_linux_helper,
                windows_helper: started_windows_helper,
                running_config: cfg_val.clone(),
                proxy_mode: opts.proxy_mode,
                block_only: opts.block_only,
                has_node,
                suppress_fake_ip,
            };
            aborted.stop().await;
            apply_kill_switch(false);
            cleanup_orphaned_wintun_routes();
            cleanup_orphaned_macos_routes();
            flush_os_dns();
            return;
        }

        let started_is_in_proc = started_in_proc.is_some();
        {
            let mut guard = self.engine.lock().await;
            *guard = Some(RunningEngine {
                in_proc: started_in_proc,
                worker: started_worker,
                worker_pid: started_worker_pid,
                macos_helper: started_macos_helper,
                linux_helper: started_linux_helper,
                windows_helper: started_windows_helper,
                running_config: cfg_val.clone(),
                proxy_mode: opts.proxy_mode,
                block_only: opts.block_only,
                has_node,
                suppress_fake_ip,
            });
        }

        if opts.proxy_mode {
            set_system_proxy(true);
        } else if proxy_points_to_us() {
            set_system_proxy(false);
        }
        flush_os_dns();

        self.sync_kill_switch_for_config(
            &cfg_val,
            &opts.dns_bootstrap,
            opts.kill_switch,
            has_node,
            Some(pre_start_ks),
        )
        .await;

        if opts.block_only {
            self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                generation: my_gen,
                outcome: crate::recovery::StartOutcome::Started,
            });
            self.emit_vpn(json!({ "state": "blocking" }));
        } else {
            let (tun_ready, tun_passive, tun_error) = self
                .resolve_tun_readiness(
                    opts.proxy_mode,
                    opts.block_only,
                    &cfg_val,
                    started_is_in_proc,
                )
                .await;
            *self
                .recovery_probe_targets
                .lock()
                .unwrap_or_else(|e| e.into_inner()) =
                (has_node, extra_tags.clone(), opts.kill_switch);
            self.start_stats_loop(has_node, extra_tags, my_gen, opts.kill_switch);
            self.push_recovery_event(crate::recovery::RecoveryEvent::StartCompleted {
                generation: my_gen,
                outcome: crate::recovery::StartOutcome::Started,
            });
            self.emit_vpn(json!({
                "state": "connected",
                "mode": if opts.proxy_mode { "proxy" } else { "tun" },
                "proxyAddr": format!("127.0.0.1:{PROXY_PORT}"),
                "device": default_tun_device(),
                "tunReady": tun_ready,
                "tunPassive": tun_passive,
                "tunError": tun_error
            }));
            self.spawn_stub_ruleset_backfill(&opts, my_gen);
        }
    }

    async fn apply_vmess_loopback_ntp_if_needed(&self, cfg_val: &mut Value, ntp_enabled: bool) {
        if crate::ntp_fallback::should_enable_loopback_ntp(cfg_val, ntp_enabled)
            && let Some(guard) = crate::ntp_fallback::maybe_start_loopback_ntp(None).await
        {
            cfg_val["ntp"] = json!({
                "enabled": true,
                "server": "127.0.0.1",
                "server_port": guard.port(),
                "interval": "30m",
                "write_to_system": false
            });
            *self.loopback_ntp.lock().unwrap_or_else(|e| e.into_inner()) = Some(guard);
        } else {
            *self.loopback_ntp.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    pub async fn disconnect(&self) {
        let my_gen = self.connect_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.push_recovery_event(crate::recovery::RecoveryEvent::UserDisconnect {
            generation: my_gen,
        });
        self.stop_stats_loop();
        self.stop_logs_ws();
        let _life = self.lifecycle_lock.lock().await;
        let mut was_proxy = false;
        {
            let mut guard = self.engine.lock().await;
            if let Some(mut eng) = guard.take() {
                was_proxy = eng.proxy_mode;
                eng.stop().await;
            }
        }
        *self.loopback_ntp.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if was_proxy || proxy_points_to_us() {
            set_system_proxy(false);
        }
        apply_kill_switch(false);
        cleanup_orphaned_wintun_routes();
        cleanup_orphaned_macos_routes();
        flush_os_dns();
        self.emit_vpn(json!({ "state": "off" }));
    }

    fn stop_stats_loop(&self) {
        if let Some(tx) = self
            .stats_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(true);
        }
        *self.probe_ctx_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn update_or_start_stats_loop(
        &self,
        has_node: bool,
        extra_tags: Vec<String>,
        run_gen: u64,
        kill_switch: bool,
    ) {
        let updated = {
            let guard = self.probe_ctx_tx.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref tx) = *guard {
                tx.send(ProbeLoopContext {
                    generation: run_gen,
                    has_node,
                    extra_tags: extra_tags.clone(),
                    kill_switch,
                })
                .is_ok()
            } else {
                false
            }
        };
        if !updated {
            self.start_stats_loop(has_node, extra_tags, run_gen, kill_switch);
        }
    }

    async fn sync_kill_switch_for_config(
        &self,
        cfg_val: &Value,
        dns_bootstrap: &str,
        kill_switch: bool,
        has_node: bool,
        pre_start_ks: Option<KillSwitchAllowlist>,
    ) {
        if !kill_switch {
            let _ = tokio::task::spawn_blocking(|| {
                apply_kill_switch(false);
            })
            .await;
            return;
        }
        let cfg_clone = cfg_val.clone();
        let boot_clone = dns_bootstrap.to_string();
        let decision = tokio::task::spawn_blocking(move || {
            let post_start_ks = collect_kill_switch_allowlist(&cfg_clone, &boot_clone);
            decide_kill_switch_apply(
                &cfg_clone,
                true,
                has_node,
                pre_start_ks.as_ref(),
                &post_start_ks,
            )
        })
        .await;
        match decision {
            Ok(KillSwitchApplyDecision::Disable) => {
                let _ = tokio::task::spawn_blocking(|| {
                    apply_kill_switch(false);
                })
                .await;
            }
            Ok(KillSwitchApplyDecision::SkipUnresolved { unresolved_hosts }) => {
                if !unresolved_hosts.is_empty() {
                    let msg = format!(
                        "kill_switch: unresolved server hosts: {}",
                        unresolved_hosts.join(", ")
                    );
                    self.append_log_line("WARN", &msg);
                }
                self.append_log_line(
                    "WARN",
                    "kill_switch: skipping firewall block rules because no active node server IP could be resolved",
                );
                let _ = tokio::task::spawn_blocking(|| {
                    apply_kill_switch(false);
                })
                .await;
            }
            Ok(KillSwitchApplyDecision::Enable {
                allowed_ips,
                unresolved_hosts,
            }) => {
                if !unresolved_hosts.is_empty() {
                    let msg = format!(
                        "kill_switch: unresolved server hosts: {}",
                        unresolved_hosts.join(", ")
                    );
                    self.append_log_line("WARN", &msg);
                }
                let _ = tokio::task::spawn_blocking(move || {
                    apply_kill_switch_with_allowed(true, &allowed_ips);
                })
                .await;
            }
            Err(_) => {
                self.append_log_line(
                    "WARN",
                    "kill_switch: allowlist task panicked, disabling firewall block rules",
                );
                let _ = tokio::task::spawn_blocking(|| {
                    apply_kill_switch(false);
                })
                .await;
            }
        }
    }

    async fn resolve_tun_readiness(
        &self,
        proxy_mode: bool,
        block_only: bool,
        cfg_val: &Value,
        is_in_proc: bool,
    ) -> (bool, bool, Option<String>) {
        if proxy_mode || block_only {
            return (false, false, None);
        }
        if let Some(tr) = query_tun_readiness(&self.secret).await {
            if tr.passive_mode || !tr.ready {
                let detail = tr
                    .last_error
                    .or_else(|| {
                        if is_in_proc {
                            detect_passive_tun_error(cfg_val)
                        } else {
                            None
                        }
                    })
                    .unwrap_or_else(|| "TUN-интерфейс не готов (пассивный режим)".to_string());
                self.append_log_line("WARN", &format!("TUN readiness warning: {detail}"));
                return (false, true, Some(detail));
            }
            #[cfg(target_os = "windows")]
            if let Some(expected) = extract_expected_windows_tun_v4(cfg_val) {
                let state =
                    tokio::task::spawn_blocking(move || inspect_windows_tun_state(&expected))
                        .await
                        .ok()
                        .flatten();
                if let Some(st) = state {
                    let missing = windows_tun_missing_requirements(
                        st.has_expected_ip,
                        st.has_route_0,
                        st.has_route_128,
                        expected.auto_route,
                    );
                    if !missing.is_empty() {
                        let detail = format!(
                            "Wintun-адаптер (if_index={}, alias='{}') не получил IPv4 или маршруты (ip_missing={}, route_0_missing={}, route_128_missing={})",
                            st.if_index, st.alias, missing.ip, missing.route_0, missing.route_128
                        );
                        self.append_log_line("WARN", &format!("TUN readiness warning: {detail}"));
                        return (false, true, Some(detail));
                    }
                }
            }
            return (true, false, None);
        }
        if is_in_proc && let Some(detail) = detect_passive_tun_error(cfg_val) {
            self.append_log_line("WARN", &format!("TUN readiness warning: {detail}"));
            return (false, true, Some(detail));
        }
        (true, false, None)
    }

    pub fn stop_logs_ws(&self) {
        if let Some(tx) = self
            .logs_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(true);
        }
    }

    pub fn start_logs_ws(&self, level: &str) {
        self.stop_logs_ws();
        let (tx, mut rx) = tokio::sync::watch::channel(false);
        *self.logs_cancel.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);

        let ws_level = match level.trim().to_ascii_lowercase().as_str() {
            "warn" | "warning" => "warning",
            "error" => "error",
            "info" => "info",
            _ => "debug",
        };
        let path = format!("/logs?level={ws_level}");
        let secret = self.secret.clone();
        let send_js = self.send_js.clone();
        tokio::spawn(async move {
            loop {
                if *rx.borrow() {
                    break;
                }
                match ClashWsStream::connect(API_PORT, &secret, &path).await {
                    Ok(mut ws) => {
                        (send_js)("log:ws:connected".to_string());
                        while !*rx.borrow() {
                            let frame = tokio::select! {
                                _ = rx.changed() => break,
                                f = ws.next_text_frame(Duration::from_secs(30)) => f,
                            };
                            match frame {
                                Ok(Some(text)) => {
                                    (send_js)(format!("log:ws:frame:{text}"));
                                }
                                Ok(None) => break,
                                Err(e) if e == "ws frame read timeout" => continue,
                                Err(_) => break,
                            }
                        }
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = rx.changed() => break,
                            _ = tokio::time::sleep(Duration::from_millis(600)) => {}
                        }
                    }
                }
            }
        });
    }

    fn build_balancer_payload(pdoc: &Value) -> Option<Value> {
        if pdoc.get("type").and_then(Value::as_str) == Some("URLTest")
            || pdoc.get("telemetry").is_some()
        {
            let now_tag = pdoc
                .get("now")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mode_str = pdoc
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("stability")
                .to_string();
            let telemetry = pdoc.get("telemetry").cloned().unwrap_or_else(|| json!({}));
            let all = pdoc.get("all").cloned().unwrap_or_else(|| json!([]));
            let rtt = telemetry
                .get(&now_tag)
                .and_then(|t| t.get("rtt_ms"))
                .and_then(Value::as_u64)
                .filter(|&ms| ms > 0);
            Some(json!({
                "ping": rtt,
                "balancer": {
                    "tag": "PROXY",
                    "now": now_tag,
                    "mode": mode_str,
                    "all": all,
                    "telemetry": telemetry
                }
            }))
        } else {
            None
        }
    }

    fn start_stats_loop(
        &self,
        has_node: bool,
        extra_tags: Vec<String>,
        run_gen: u64,
        kill_switch: bool,
    ) {
        self.stop_stats_loop();
        let (tx, rx) = tokio::sync::watch::channel(false);
        *self.stats_cancel.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);

        let (ctx_tx, ctx_rx) = tokio::sync::watch::channel(ProbeLoopContext {
            generation: run_gen,
            has_node,
            extra_tags,
            kill_switch,
        });
        *self.probe_ctx_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(ctx_tx);

        self.live_totals.0.store(0, Ordering::Relaxed);
        self.live_totals.1.store(0, Ordering::Relaxed);

        let secret = self.secret.clone();
        let send_js = self.send_js.clone();
        let live_totals = self.live_totals.clone();
        let recovery_tx_slot = self.recovery_tx.clone();
        let cached_balancer: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));

        let mut rx_traffic = rx.clone();
        let ctx_rx_traffic = ctx_rx.clone();
        let secret_traffic = secret.clone();
        let send_js_traffic = send_js.clone();
        let totals_traffic = live_totals.clone();
        let bal_traffic = cached_balancer.clone();
        let rec_traffic = recovery_tx_slot.clone();

        // WS /traffic: поток скорости rx/tx без поллинга /connections.
        // Намеренно не отправляет `"state": "connected"`, чтобы телеметрия не сбрасывала
        // состояние проверки или восстановления туннеля.
        tokio::spawn(async move {
            loop {
                if *rx_traffic.borrow() {
                    break;
                }
                match ClashWsStream::connect(API_PORT, &secret_traffic, "/traffic").await {
                    Ok(mut ws) => {
                        while !*rx_traffic.borrow() {
                            let frame = tokio::select! {
                                _ = rx_traffic.changed() => break,
                                f = ws.next_text_frame(Duration::from_secs(5)) => f,
                            };
                            match frame {
                                Ok(Some(text)) => {
                                    if let Ok(doc) = serde_json::from_str::<Value>(&text) {
                                        let up_rate =
                                            doc.get("up").and_then(Value::as_u64).unwrap_or(0);
                                        let down_rate =
                                            doc.get("down").and_then(Value::as_u64).unwrap_or(0);
                                        let down_total = totals_traffic.0.load(Ordering::Relaxed);
                                        let up_total = totals_traffic.1.load(Ordering::Relaxed);
                                        let mut msg = json!({
                                            "down": down_rate,
                                            "up": up_rate,
                                            "totalDown": down_total,
                                            "totalUp": up_total
                                        });
                                        if let Ok(g) = bal_traffic.lock()
                                            && let Some(ref b) = *g
                                        {
                                            if let Some(p) = b.get("ping").and_then(Value::as_u64) {
                                                msg["ping"] = json!(p);
                                            }
                                            if let Some(bal) = b.get("balancer") {
                                                msg["balancer"] = bal.clone();
                                            }
                                        }
                                        if *rx_traffic.borrow() {
                                            break;
                                        }
                                        if let Ok(g) = rec_traffic.lock()
                                            && let Some(ref rtx) = *g
                                        {
                                            let cur_gen = ctx_rx_traffic.borrow().generation;
                                            let _ = rtx.send(
                                                crate::recovery::RecoveryEvent::TrafficStatsTick {
                                                    generation: cur_gen,
                                                },
                                            );
                                        }
                                        (send_js_traffic)(format!("vpn:{msg}"));
                                    }
                                }
                                Ok(None) => break,
                                Err(e) if e == "ws frame read timeout" => continue,
                                Err(_) => break,
                            }
                        }
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = rx_traffic.changed() => break,
                            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                        }
                    }
                }
            }
        });

        let mut rx_conns = rx.clone();
        let secret_conns = secret.clone();
        let send_js_conns = send_js.clone();
        let totals_conns = live_totals;

        // WS /connections?interval=1000: поток активных соединений и общих счётчиков.
        tokio::spawn(async move {
            loop {
                if *rx_conns.borrow() {
                    break;
                }
                match ClashWsStream::connect(API_PORT, &secret_conns, "/connections?interval=1000")
                    .await
                {
                    Ok(mut ws) => {
                        while !*rx_conns.borrow() {
                            let frame = tokio::select! {
                                _ = rx_conns.changed() => break,
                                f = ws.next_text_frame(Duration::from_secs(6)) => f,
                            };
                            match frame {
                                Ok(Some(text)) => {
                                    if let Ok(doc) = serde_json::from_str::<Value>(&text) {
                                        let down_total = doc
                                            .get("downloadTotal")
                                            .and_then(Value::as_u64)
                                            .unwrap_or(0);
                                        let up_total = doc
                                            .get("uploadTotal")
                                            .and_then(Value::as_u64)
                                            .unwrap_or(0);
                                        totals_conns.0.store(down_total, Ordering::Relaxed);
                                        totals_conns.1.store(up_total, Ordering::Relaxed);
                                        let formatted = Self::format_connections_snapshot(&doc);
                                        if *rx_conns.borrow() {
                                            break;
                                        }
                                        (send_js_conns)(format!("conn:data:{formatted}"));
                                    }
                                }
                                Ok(None) => break,
                                Err(e) if e == "ws frame read timeout" => continue,
                                Err(_) => break,
                            }
                        }
                    }
                    Err(_) => {
                        tokio::select! {
                            _ = rx_conns.changed() => break,
                            _ = tokio::time::sleep(Duration::from_millis(700)) => {}
                        }
                    }
                }
            }
        });

        let mut rx_proxy = rx.clone();
        let secret_proxy = secret.clone();
        let bal_proxy = cached_balancer;
        tokio::spawn(async move {
            loop {
                if *rx_proxy.borrow() {
                    break;
                }
                let proxy_res = tokio::select! {
                    _ = rx_proxy.changed() => break,
                    r = clash_api_request(API_PORT, &secret_proxy, "GET", "/proxies/PROXY", None) => r,
                };
                if let Ok((200, pbody)) = proxy_res
                    && let Ok(pdoc) = serde_json::from_str::<Value>(&pbody)
                    && let Some(parsed_bal) = Self::build_balancer_payload(&pdoc)
                    && let Ok(mut g) = bal_proxy.lock()
                {
                    *g = Some(parsed_bal);
                }
                tokio::select! {
                    _ = rx_proxy.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(4)) => {}
                }
            }
        });

        let mut rx_delay = rx;
        let mut ctx_rx_delay = ctx_rx;
        let secret_delay = secret;
        let send_js_delay = send_js;
        let rec_delay = recovery_tx_slot;
        tokio::spawn(async move {
            loop {
                if *rx_delay.borrow() {
                    break;
                }
                let snap_ctx = ctx_rx_delay.borrow_and_update().clone();
                let probe = tokio::select! {
                    _ = rx_delay.changed() => break,
                    res = probe_tunnel_health(
                        &secret_delay,
                        snap_ctx.has_node,
                        &snap_ctx.extra_tags,
                        snap_ctx.kill_switch,
                    ) => res,
                };
                if *rx_delay.borrow() {
                    break;
                }
                match &probe {
                    crate::recovery::ProbeResult::Healthy { latency_ms }
                    | crate::recovery::ProbeResult::PartialFailure {
                        latency_ms,
                        primary_ok: true,
                        ..
                    } => {
                        let msg = json!({ "ping": *latency_ms });
                        (send_js_delay)(format!("vpn:{msg}"));
                    }
                    _ => {}
                }
                if let Ok(g) = rec_delay.lock()
                    && let Some(ref rtx) = *g
                {
                    let _ = rtx.send(crate::recovery::RecoveryEvent::ProbeReported {
                        generation: snap_ctx.generation,
                        result: probe,
                    });
                }
                tokio::select! {
                    _ = rx_delay.changed() => break,
                    changed = ctx_rx_delay.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(6)) => {}
                }
            }
        });
    }

    #[allow(dead_code)]
    pub async fn probe_delay(&self) -> Option<u64> {
        probe_proxy_delay(&self.secret).await
    }

    pub async fn test_https_via_tunnel(&self) -> String {
        if !self.is_running().await {
            return json!({
                "ok": false,
                "error": "Туннель не запущен"
            })
            .to_string();
        }
        let clash_urls = [
            (
                "https://www.gstatic.com/generate_204",
                "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
            ),
            (
                "https://cp.cloudflare.com/generate_204",
                "https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204",
            ),
        ];
        for (plain, enc) in clash_urls {
            let path = format!("/proxies/PROXY/delay?timeout=5000&url={enc}");
            if let Ok((200, body)) =
                clash_api_request(API_PORT, &self.secret, "GET", &path, None).await
                && let Ok(doc) = serde_json::from_str::<Value>(&body)
                && let Some(d) = doc.get("delay").and_then(Value::as_u64)
                && d > 0
            {
                return json!({
                    "ok": true,
                    "delay_ms": d,
                    "url": plain,
                    "via": "clash"
                })
                .to_string();
            }
        }

        let sw = Instant::now();
        match fetch_url(
            "https://www.gstatic.com/generate_204",
            "GET",
            &[],
            None,
            Some(PROXY_PORT),
            Duration::from_secs(5),
        )
        .await
        {
            Ok(resp) if (200..400).contains(&resp.status) => json!({
                "ok": true,
                "delay_ms": (sw.elapsed().as_millis() as u64).max(1),
                "status": resp.status,
                "url": "https://www.gstatic.com/generate_204",
                "via": "http_proxy"
            })
            .to_string(),
            Ok(resp) => json!({
                "ok": false,
                "error": format!("HTTP {}", resp.status)
            })
            .to_string(),
            Err(e) => json!({
                "ok": false,
                "error": e.to_string()
            })
            .to_string(),
        }
    }

    pub async fn self_repair_network(&self) -> String {
        let mut steps: Vec<Value> = Vec::new();
        self.disconnect().await;

        let mut stale_killed = false;
        if let Some(pid) = read_core_pid_file()
            && is_pid_alive(pid)
        {
            terminate_pid(pid);
            stale_killed = true;
        }
        let _ = fs::remove_file(app_data_dir().join("config.stop"));
        let _ = fs::remove_file(core_pid_path());
        let _ = fs::remove_file(core_err_path());
        let _ = fs::remove_file(core_ready_path());
        steps.push(json!({
            "id": "repair-proc",
            "name": "Очистка фоновых процессов",
            "ok": true,
            "status": "ok",
            "detail": if stale_killed { "Завершён зависший процесс ядра" } else { "Зависшие процессы не обнаружены" }
        }));

        let proxy_cleared = if proxy_points_to_us() {
            set_system_proxy(false);
            true
        } else {
            false
        };
        steps.push(json!({
            "id": "repair-proxy",
            "name": "Системный прокси",
            "ok": true,
            "status": "ok",
            "detail": if proxy_cleared { "Сброшен прокси 127.0.0.1:7897" } else { "Не требовал сброса" }
        }));

        cleanup_orphaned_wintun_routes();
        cleanup_orphaned_macos_routes();
        steps.push(json!({
            "id": "repair-routes",
            "name": "Таблица маршрутов TUN",
            "ok": true,
            "status": "ok",
            "detail": "Осиротевшие маршруты очищены"
        }));

        flush_os_dns();
        steps.push(json!({
            "id": "repair-dns",
            "name": "Кэш DNS системы",
            "ok": true,
            "status": "ok",
            "detail": "Сброс выполнен"
        }));

        #[cfg(target_os = "windows")]
        {
            refresh_cached_windows_phys_ifindex();
            let phys_idx = default_windows_phys_ifindex();
            let ok = phys_idx.is_some();
            steps.push(json!({
                "id": "repair-iface",
                "name": "Физический интерфейс",
                "ok": ok,
                "status": if ok { "ok" } else { "warn" },
                "detail": phys_idx
                    .map(|idx| format!("ifIndex={idx}"))
                    .unwrap_or_else(|| "Не найден маршрут по умолчанию".to_string())
            }));
        }
        #[cfg(target_os = "macos")]
        {
            let phys = detect_macos_phys_interface();
            let (helper_alive, helper_ver) = macos_helper_status();
            let detail = match (&phys, helper_alive) {
                (Some(p), true) => format!(
                    "NIC: {p}, helper: {}",
                    helper_ver.as_deref().unwrap_or("active")
                ),
                (Some(p), false) => format!("NIC: {p}, helper не активен"),
                (None, _) => "Не определён основной интерфейс (route/netstat/scutil)".to_string(),
            };
            steps.push(json!({
                "id": "repair-iface",
                "name": "Физический интерфейс и служба macOS",
                "ok": phys.is_some(),
                "status": if phys.is_some() { "ok" } else { "warn" },
                "detail": detail
            }));
        }
        #[cfg(target_os = "linux")]
        {
            let phys = default_linux_phys_interface();
            steps.push(json!({
                "id": "repair-iface",
                "name": "Физический интерфейс",
                "ok": phys.is_some(),
                "status": if phys.is_some() { "ok" } else { "warn" },
                "detail": phys.unwrap_or_else(|| "Не найден маршрут по умолчанию".to_string())
            }));
        }

        let all_ok = steps
            .iter()
            .all(|s| s.get("ok").and_then(Value::as_bool) == Some(true));
        json!({
            "ok": all_ok,
            "steps": steps
        })
        .to_string()
    }

    pub async fn select_balancer_member(&self, member: &str) -> bool {
        let member = member.trim();
        if member.is_empty() {
            return false;
        }
        let has_in_proc_res = {
            let guard = self.engine.lock().await;
            if let Some(eng) = guard.as_ref() {
                if let Some(bx) = eng.in_proc.as_ref() {
                    let inner = bx.router().inner();
                    let mut found = false;
                    for (_, tag, outbound) in inner.outbound_table() {
                        if tag == "PROXY"
                            && let core_runtime::route::Outbound::Urltest(u) = outbound
                        {
                            found = u.select(member);
                            break;
                        }
                    }
                    Some(found)
                } else {
                    None
                }
            } else {
                return false;
            }
        };
        if let Some(res) = has_in_proc_res {
            return res;
        }
        let body = json!({ "name": member }).to_string();
        matches!(
            clash_api_request(API_PORT, &self.secret, "PUT", "/proxies/PROXY", Some(&body)).await,
            Ok((200..=299, _))
        )
    }

    pub fn format_connections_snapshot(doc: &Value) -> String {
        let down = doc
            .get("downloadTotal")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let up = doc.get("uploadTotal").and_then(Value::as_u64).unwrap_or(0);
        let mut conns = Vec::new();
        if let Some(arr) = doc.get("connections").and_then(Value::as_array) {
            for item in arr {
                let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                let meta = item.get("metadata");
                let host = meta
                    .and_then(|m| m.get("host"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let ip = meta
                    .and_then(|m| m.get("destinationIP"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let port = meta
                    .and_then(|m| m.get("destinationPort"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let net = meta
                    .and_then(|m| m.get("network"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let ctype = meta
                    .and_then(|m| m.get("type"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let proc_name = meta
                    .and_then(|m| m.get("process"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let mut direct = false;
                let mut desync = false;
                if let Some(chains) = item.get("chains").and_then(Value::as_array) {
                    for ch in chains {
                        if let Some(s) = ch.as_str() {
                            if s.eq_ignore_ascii_case("DIRECT") {
                                direct = true;
                            } else if s.eq_ignore_ascii_case("DESYNC") {
                                desync = true;
                            }
                        }
                    }
                }
                let cup = item.get("upload").and_then(Value::as_u64).unwrap_or(0);
                let cdown = item.get("download").and_then(Value::as_u64).unwrap_or(0);
                conns.push(json!({
                    "id": id,
                    "host": host,
                    "ip": ip,
                    "port": port,
                    "net": net,
                    "type": ctype,
                    "proc": proc_name,
                    "up": cup,
                    "down": cdown,
                    "direct": direct,
                    "desync": desync
                }));
            }
        }
        json!({
            "down": down,
            "up": up,
            "conns": conns
        })
        .to_string()
    }

    pub async fn get_connections_json(&self) -> String {
        let Ok((200, body)) =
            clash_api_request(API_PORT, &self.secret, "GET", "/connections", None).await
        else {
            return "{\"conns\":[],\"down\":0,\"up\":0}".to_string();
        };
        let Ok(doc) = serde_json::from_str::<Value>(&body) else {
            return "{\"conns\":[],\"down\":0,\"up\":0}".to_string();
        };
        Self::format_connections_snapshot(&doc)
    }

    pub async fn close_connection(&self, cid: Option<&str>) {
        let path = match cid {
            Some(id) if !id.is_empty() && id != "all" => format!("/connections/{id}"),
            _ => "/connections".to_string(),
        };
        let _ = clash_api_request(API_PORT, &self.secret, "DELETE", &path, None).await;
    }

    #[allow(dead_code)]
    pub fn get_log_tail(&self, max_lines: usize) -> String {
        self.get_log_tail_filtered(max_lines, "all")
    }

    pub fn get_log_tail_filtered(&self, max_lines: usize, min_level: &str) -> String {
        use std::io::{Read, Seek, SeekFrom};
        const MAX_TAIL_BYTES: u64 = 256 * 1024;
        let core_err = read_core_err_file();
        if let Ok(mut file) = fs::File::open(&self.log_path) {
            let len = file.metadata().map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                if len > MAX_TAIL_BYTES {
                    let _ = file.seek(SeekFrom::Start(len - MAX_TAIL_BYTES));
                }
                let mut buf = Vec::new();
                if file.read_to_end(&mut buf).is_ok() {
                    let text = String::from_utf8_lossy(&buf);
                    let trimmed = if len > MAX_TAIL_BYTES {
                        text.split_once('\n').map(|(_, rest)| rest).unwrap_or(&text)
                    } else {
                        &text
                    };
                    let lines: Vec<&str> = trimmed.lines().collect();
                    if !lines.is_empty() {
                        return merge_log_tail_with_core_err(
                            &lines,
                            core_err.as_deref(),
                            max_lines,
                            min_level,
                        );
                    }
                }
            }
        }
        let ring = core_runtime::logging::recent(core_runtime::logging::Level::Trace);
        let refs: Vec<&str> = ring.iter().map(String::as_str).collect();
        merge_log_tail_with_core_err(&refs, core_err.as_deref(), max_lines, min_level)
    }

    pub fn clear_log_file(&self) {
        let _ = fs::write(&self.log_path, b"");
        let _ = fs::remove_file(core_err_path());
    }

    pub async fn set_live_log_level(&self, level: &str) -> bool {
        let body = json!({ "log-level": level }).to_string();
        matches!(
            clash_api_request(API_PORT, &self.secret, "PATCH", "/configs", Some(&body)).await,
            Ok((200..=299, _))
        )
    }

    pub async fn import_subscription(&self, input: String) {
        let raw_trimmed = input.trim();
        let (actual_input, custom_handle_opt) = if raw_trimmed.starts_with('{')
            && let Ok(doc) = serde_json::from_str::<Value>(raw_trimmed)
            && let Some(u) = doc.get("url").and_then(Value::as_str)
        {
            let h = doc
                .get("handle")
                .or_else(|| doc.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "Подписка")
                .map(str::to_string);
            (u.trim().to_string(), h)
        } else {
            (raw_trimmed.to_string(), None)
        };
        let multi_urls: Vec<&str> = actual_input
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if multi_urls.len() >= 2
            && multi_urls
                .iter()
                .all(|line| is_remote_subscription_url(line))
        {
            for sub_line in multi_urls {
                self.import_single_subscription(sub_line, None).await;
            }
            return;
        }
        self.import_single_subscription(&actual_input, custom_handle_opt)
            .await;
    }

    async fn import_single_subscription(&self, raw_input: &str, custom_handle_opt: Option<String>) {
        let input = raw_input.trim();
        if input.is_empty() {
            self.emit(format!("sub:{}", json!({ "error": "Пустая ссылка" })));
            return;
        }

        let hwid_val = desktop_device_hwid();
        let resolved_owned =
            match resolve_subscription_input(input, Some(&hwid_val), Some(&hwid_val)) {
                Ok(r) => r,
                Err(e) => {
                    let low_in = input.to_ascii_lowercase();
                    if low_in.starts_with("happ://crypt")
                        || low_in.starts_with("v2raytun://crypt")
                        || low_in.starts_with("incy://crypt")
                    {
                        self.emit(format!(
                            "sub:{}",
                            json!({ "error": format!("Не удалось расшифровать подписку: {e}") })
                        ));
                        return;
                    }
                    input.to_string()
                }
            };
        let resolved = resolved_owned.trim();

        let is_single_http = !resolved.contains('\n') && !resolved.contains('\r') && {
            let low = resolved.to_ascii_lowercase();
            low.starts_with("http://") || low.starts_with("https://")
        };

        // Single share link, balancer URI, inline node, or offline container/bundle
        if !is_single_http {
            if let Some(bal) = decode_balancer_uri(resolved) {
                let name = if let Some(h) = &custom_handle_opt {
                    h.clone()
                } else if bal.name.trim().is_empty() {
                    "Балансировщик".to_string()
                } else {
                    bal.name.clone()
                };
                let payload = json!({
                    "handle": name,
                    "url": input,
                    "user": { "handle": name },
                    "servers": [{
                        "id": "custom-bal-1",
                        "name": name,
                        "vless": resolved,
                        "country": detect_country_code(&name),
                        "isBalancer": true,
                        "balancerMode": bal.mode,
                        "memberCount": bal.members.len()
                    }]
                });
                self.emit(format!("sub:{payload}"));
                return;
            }
            if let Some(val) = decode_inline_node_uri(resolved) {
                let raw_tag = custom_handle_opt
                    .as_deref()
                    .or_else(|| {
                        val.get("tag")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or("Сервер");
                let country = detect_country_code(raw_tag);
                let tag = crate::state::clean_node_display_name(raw_tag);
                let payload = json!({
                    "handle": tag,
                    "url": input,
                    "user": { "handle": tag },
                    "servers": [{
                        "id": "custom-1",
                        "name": tag,
                        "vless": resolved,
                        "country": country
                    }]
                });
                self.emit(format!("sub:{payload}"));
                return;
            }
            if let Ok(nodes) =
                parse_subscription_payload_with_hwid(resolved, Some(&hwid_val), Some(&hwid_val))
            {
                let real_nodes: Vec<Value> = nodes
                    .into_iter()
                    .filter(|n| !is_stub_or_dummy_outbound(n))
                    .collect();
                let low_in = input.to_ascii_lowercase();
                let is_container = low_in.starts_with("happ://")
                    || low_in.starts_with("v2raytun://")
                    || low_in.starts_with("incy://")
                    || low_in.starts_with("fptn:")
                    || low_in.starts_with("fptnb:");
                if real_nodes.len() >= 2 || (is_container && !real_nodes.is_empty()) {
                    let meta =
                        extract_subscription_metadata(resolved, Some(&hwid_val), Some(&hwid_val));
                    let handle = custom_handle_opt
                        .clone()
                        .or(meta.profile_title.filter(|s| !s.is_empty()))
                        .unwrap_or_else(|| "Подписка".to_string());
                    let servers = build_subscription_servers_list(&real_nodes, &handle);
                    if !servers.is_empty() {
                        let result = json!({
                            "handle": handle,
                            "url": input,
                            "isRemoteSub": false,
                            "user": { "handle": handle },
                            "subscription": {
                                "status": "active",
                                "trafficUsed": 0,
                                "trafficTotal": 0
                            },
                            "servers": servers
                        });
                        self.emit(format!("sub:{result}"));
                        return;
                    }
                } else if real_nodes.len() == 1 {
                    let node = &real_nodes[0];
                    let conf_comment = extract_conf_comment_name(resolved);
                    let raw_tag = custom_handle_opt
                        .as_deref()
                        .or(conf_comment.as_deref())
                        .or_else(|| {
                            node.get("tag")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or("Сервер");
                    let country = detect_country_code(raw_tag);
                    let tag = crate::state::clean_node_display_name(raw_tag);
                    let uri = node_to_share_link(node).unwrap_or_else(|| resolved.to_string());
                    let payload = json!({
                        "handle": tag,
                        "url": input,
                        "isRemoteSub": false,
                        "user": { "handle": tag },
                        "servers": [{
                            "id": "custom-1",
                            "name": tag,
                            "vless": uri,
                            "country": country
                        }]
                    });
                    self.emit(format!("sub:{payload}"));
                    return;
                }
            }
            match parse_share_uri(resolved) {
                Ok(val) => {
                    let raw_tag = custom_handle_opt
                        .as_deref()
                        .or_else(|| {
                            val.get("tag")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                        })
                        .unwrap_or("Сервер");
                    let country = detect_country_code(raw_tag);
                    let tag = crate::state::clean_node_display_name(raw_tag);
                    let payload = json!({
                        "handle": tag,
                        "url": input,
                        "isRemoteSub": false,
                        "user": { "handle": tag },
                        "servers": [{
                            "id": "custom-1",
                            "name": tag,
                            "vless": resolved,
                            "country": country
                        }]
                    });
                    self.emit(format!("sub:{payload}"));
                }
                Err(e) => {
                    self.emit(format!("sub:{}", json!({ "error": e })));
                }
            }
            return;
        }

        // Remote subscription URL: delegate to tachyon-core adaptive fetcher
        // (UA cascade, X-HWID headers, Encrypt-Tag AES-GCM decryption, WireGuard peer synthesis)
        let proxy_url = if self.is_running().await {
            Some(format!("socks5://127.0.0.1:{PROXY_PORT}"))
        } else {
            None
        };

        let fetched_res =
            fetch_subscription_with_tls_fallback(resolved, &hwid_val, proxy_url.as_deref()).await;

        let fetched = match fetched_res {
            Ok(f) => f,
            Err(e) => {
                self.emit(format!("sub:{}", json!({ "error": e })));
                return;
            }
        };

        let meta = fetched.metadata;
        let handle = custom_handle_opt
            .or(meta.profile_title)
            .or(meta.file_name)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Подписка".to_string());

        let servers = build_subscription_servers_list(&fetched.nodes, &handle);

        if servers.is_empty() {
            self.emit(format!(
                "sub:{}",
                json!({ "error": "В ответе нет поддерживаемых узлов" })
            ));
            return;
        }
        let (traffic_used, traffic_total, expire_unix) = if let Some(ui) = fetched.user_info {
            (
                ui.upload.saturating_add(ui.download),
                ui.total,
                if ui.expire > 0 { Some(ui.expire) } else { None },
            )
        } else {
            let mut u = 0u64;
            let mut t = 0u64;
            let mut ex = None;
            if let Some(ref ui_raw) = meta.user_info_raw {
                for part in ui_raw.split(';') {
                    if let Some((k, v)) = part.trim().split_once('=')
                        && let Ok(num) = v.trim().parse::<u64>()
                    {
                        match k.trim() {
                            "upload" | "download" => u = u.saturating_add(num),
                            "total" => t = num,
                            "expire" if num > 0 => ex = Some(num),
                            _ => {}
                        }
                    }
                }
            }
            (u, t, ex)
        };

        let result = json!({
            "handle": handle,
            "url": input,
            "resolvedUrl": resolved,
            "isRemoteSub": true,
            "user": { "handle": handle },
            "meta": {
                "title": handle,
                "usedBytes": traffic_used,
                "totalBytes": traffic_total,
                "expireUnix": expire_unix.unwrap_or(0),
                "supportUrl": meta.support_url,
                "webPageUrl": meta.web_page_url,
                "announce": meta.announce
            },
            "subscription": {
                "status": "active",
                "trafficUsed": traffic_used,
                "trafficTotal": traffic_total,
                "expireUnix": expire_unix.unwrap_or(0)
            },
            "servers": servers
        });
        self.emit(format!("sub:{result}"));
    }

    pub async fn provision_warp_awg(&self) -> String {
        if self.is_running().await
            && let Ok((200, body)) = clash_api_request(
                API_PORT,
                &self.secret,
                "POST",
                "/tachyon/warp/register",
                Some(r#"{"tag":"Cloudflare WARP"}"#),
            )
            .await
            && let Ok(doc) = serde_json::from_str::<Value>(&body)
            && let Some(acct) = doc.get("account")
        {
            let priv_b64 = acct
                .get("private_key")
                .and_then(Value::as_str)
                .unwrap_or("");
            let peer_pub = acct
                .get("peer_public_key")
                .and_then(Value::as_str)
                .unwrap_or("");
            let inet4 = acct
                .get("inet4")
                .and_then(Value::as_str)
                .unwrap_or("172.16.0.2/32");
            let endpoint = acct
                .get("endpoint")
                .and_then(Value::as_str)
                .unwrap_or("162.159.192.1:2408");
            let reserved_param = acct
                .get("reserved")
                .and_then(Value::as_array)
                .filter(|a| a.len() >= 3)
                .map(|a| {
                    format!(
                        "&reserved={},{},{}",
                        a[0].as_u64().unwrap_or(0),
                        a[1].as_u64().unwrap_or(0),
                        a[2].as_u64().unwrap_or(0),
                    )
                })
                .unwrap_or_default();
            if !priv_b64.is_empty() && !peer_pub.is_empty() {
                let awg_uri = format!(
                    "awg://{}@{}?publickey={}&address={}{}&mtu=1280&jc=4&jmin=40&jmax=70&s1=0&s2=0&h1=1&h2=2&h3=3&h4=4#Cloudflare%20WARP%20(AmneziaWG)",
                    core_config::subscription::percent_encode_component(priv_b64),
                    endpoint,
                    core_config::subscription::percent_encode_component(peer_pub),
                    core_config::subscription::percent_encode_component(inet4),
                    reserved_param,
                );
                let masque_uri = doc
                    .get("masque_outbound")
                    .cloned()
                    .map(|mut ob| {
                        if let Some(m) = ob.as_object_mut() {
                            m.insert("tag".to_string(), json!("Cloudflare WARP (MASQUE)"));
                        }
                        encode_inline_node_uri(&ob)
                    })
                    .unwrap_or_default();
                return json!({
                    "ok": true,
                    "uri": awg_uri,
                    "masque_uri": masque_uri,
                    "name": "Cloudflare WARP (AmneziaWG)",
                    "ip": inet4
                })
                .to_string();
            }
        }

        let mut priv_bytes = [0u8; 32];
        if let Err(e) = getrandom::fill(&mut priv_bytes) {
            return json!({ "ok": false, "error": format!("Ошибка ГПСЧ: {e}") }).to_string();
        }
        let secret = x25519_dalek::StaticSecret::from(priv_bytes);
        let public = x25519_dalek::PublicKey::from(&secret);

        let priv_b64 = B64.encode(secret.to_bytes());
        let pub_b64 = B64.encode(public.as_bytes());
        let mut serial_bytes = [0u8; 6];
        let _ = getrandom::fill(&mut serial_bytes);
        let serial_number: String = serial_bytes.iter().map(|b| format!("{b:02x}")).collect();

        let body_json = json!({
            "key": pub_b64,
            "install_id": "",
            "fcm_token": "",
            "tos": "2025-01-01T00:00:00.000Z",
            "model": "PC",
            "serial_number": serial_number,
            "locale": "en_US"
        })
        .to_string();

        let proxy = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };

        let resp = match fetch_url(
            "https://api.cloudflareclient.com/v0a2158/reg",
            "POST",
            &[
                ("User-Agent", "okhttp/3.12.1"),
                ("CF-Client-Version", "a-6.11-2223"),
                ("Content-Type", "application/json"),
            ],
            Some(body_json.as_bytes()),
            proxy,
            Duration::from_secs(12),
        )
        .await
        {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e.to_string() }).to_string(),
        };

        if !(200..300).contains(&resp.status) {
            return json!({ "ok": false, "error": format!("HTTP {}", resp.status) }).to_string();
        }

        let Ok(doc) = serde_json::from_slice::<Value>(&resp.body) else {
            return json!({ "ok": false, "error": "Invalid JSON from Cloudflare" }).to_string();
        };
        let cfg = doc.get("config").unwrap_or(&doc);
        let v4 = cfg
            .get("interface")
            .and_then(|i| i.get("addresses"))
            .and_then(|a| a.get("v4"))
            .and_then(Value::as_str)
            .unwrap_or("172.16.0.2/32");
        let client_ip = if v4.contains('/') {
            v4.to_string()
        } else {
            format!("{v4}/32")
        };

        let peer_pub = cfg
            .get("peers")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|p| p.get("public_key"))
            .and_then(Value::as_str)
            .unwrap_or("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=");

        let peer_endpoint = cfg
            .pointer("/peers/0/endpoint/v4")
            .and_then(Value::as_str)
            .or_else(|| {
                cfg.pointer("/peers/0/endpoint/host")
                    .and_then(Value::as_str)
            })
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                let st = s.trim();
                if let Some((h, p)) = st.rsplit_once(':') {
                    let port_num = p.trim().parse::<u16>().unwrap_or(0);
                    if port_num == 0 {
                        format!("{}:2408", h.trim())
                    } else {
                        st.to_string()
                    }
                } else {
                    format!("{st}:2408")
                }
            })
            .unwrap_or_else(|| "188.114.96.1:2408".to_string());

        let reserved_param = cfg
            .get("client_id")
            .and_then(Value::as_str)
            .and_then(|cid| B64.decode(cid.trim()).ok())
            .filter(|b| b.len() >= 3)
            .map(|b| format!("&reserved={},{},{}", b[0], b[1], b[2]))
            .unwrap_or_default();

        let awg_uri = format!(
            "awg://{}@{}?publickey={}&address={}{}&mtu=1280&jc=4&jmin=40&jmax=70&s1=0&s2=0&h1=1&h2=2&h3=3&h4=4#Cloudflare%20WARP%20(AmneziaWG)",
            core_config::subscription::percent_encode_component(&priv_b64),
            peer_endpoint,
            core_config::subscription::percent_encode_component(peer_pub),
            core_config::subscription::percent_encode_component(&client_ip),
            reserved_param,
        );

        json!({
            "ok": true,
            "uri": awg_uri,
            "name": "Cloudflare WARP (AmneziaWG)",
            "ip": client_ip
        })
        .to_string()
    }

    async fn clash_json(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<String, String> {
        if !self.is_running().await {
            return Err("Подключите туннель для обращения к API ядра".to_string());
        }
        let body_str = body.map(|v| v.to_string());
        let (status, resp) =
            clash_api_request(API_PORT, &self.secret, method, path, body_str.as_deref())
                .await
                .map_err(|e| format!("API error: {e}"))?;
        if (200..300).contains(&status) {
            Ok(resp)
        } else {
            let msg = serde_json::from_str::<Value>(&resp)
                .ok()
                .and_then(|v| v.get("message").and_then(Value::as_str).map(str::to_string))
                .unwrap_or_else(|| format!("HTTP {status}"));
            Err(msg)
        }
    }

    /// Проверяет маршрут и опционально выполняет живую пробу через `/tachyon/route-check`.
    pub async fn route_check(&self, target: &str, probe: bool) -> Result<String, String> {
        let tgt = target.trim();
        if tgt.is_empty() {
            return Err("Укажите домен, URL или IP".to_string());
        }
        self.clash_json(
            "POST",
            "/tachyon/route-check",
            Some(json!({ "target": tgt, "probe": probe })),
        )
        .await
    }

    /// Проверяет состояние DNS-резолвера ядра и UDP/53 через `/tachyon/dns-check`.
    pub async fn dns_check(&self, domain: &str) -> Result<String, String> {
        let host = if domain.trim().is_empty() {
            "example.com"
        } else {
            domain.trim()
        };
        self.clash_json(
            "POST",
            "/tachyon/dns-check",
            Some(json!({ "domain": host })),
        )
        .await
    }

    /// Запрашивает аудит маршрутов IPv4/IPv6/WebRTC/DNS через `/tachyon/leak`.
    pub async fn leak_audit(&self) -> Result<String, String> {
        self.clash_json("GET", "/tachyon/leak", None).await
    }

    /// Возвращает телеметрию памяти ядра через `/tachyon/memory`.
    pub async fn memory_stats(&self) -> Result<String, String> {
        self.clash_json("GET", "/tachyon/memory", None).await
    }

    /// Освобождает кэши ядра при повышенной нагрузке через `/tachyon/memory/trim`.
    pub async fn memory_trim(&self) -> Result<String, String> {
        self.clash_json("POST", "/tachyon/memory/trim", Some(json!({})))
            .await
    }

    /// Читает недавние записи журнала соединений из `/tachyon/flight`.
    pub async fn get_flight_recorder(&self) -> Result<String, String> {
        self.clash_json("GET", "/tachyon/flight", None).await
    }

    /// Очищает буфер журнала соединений через `DELETE /tachyon/flight`.
    pub async fn clear_flight_recorder(&self) -> Result<String, String> {
        self.clash_json("DELETE", "/tachyon/flight", None).await
    }

    /// Агрегирует аномалии маршрута для Smart Detect 2.0 (`/tachyon/anomalies` с fallback на `/tachyon/flight`).
    pub async fn fetch_anomalies(&self) -> Result<String, String> {
        if let Ok(raw) = self.clash_json("GET", "/tachyon/anomalies", None).await {
            return Ok(raw);
        }
        let flight_raw = self.get_flight_recorder().await?;
        let val: Value = serde_json::from_str(&flight_raw).unwrap_or_else(|_| json!([]));
        let entries = val
            .get("entries")
            .or_else(|| val.get("flights"))
            .and_then(Value::as_array)
            .or_else(|| val.as_array())
            .cloned()
            .unwrap_or_default();
        let mut counts: std::collections::BTreeMap<String, (u32, String)> =
            std::collections::BTreeMap::new();
        for item in entries {
            let err = item
                .get("error")
                .or_else(|| item.get("reason"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let ok = item
                .get("ok")
                .and_then(Value::as_bool)
                .unwrap_or(err.is_empty());
            if ok && err.is_empty() {
                continue;
            }
            let host = item
                .get("host")
                .or_else(|| item.get("destination"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if host.is_empty() || crate::privacy::is_public_test_target(&host) {
                continue;
            }
            let entry = counts.entry(host).or_insert((0, err.to_string()));
            entry.0 = entry.0.saturating_add(1);
            if entry.1.is_empty() && !err.is_empty() {
                entry.1 = err.to_string();
            }
        }
        let anomalies: Vec<Value> = counts
            .into_iter()
            .map(|(host, (hits, reason))| json!({ "host": host, "hits": hits, "reason": reason }))
            .collect();
        Ok(json!({ "anomalies": anomalies }).to_string())
    }

    /// Двухфазный бенчмарк DNS-серверов с итоговой рекомендацией.
    pub async fn run_two_phase_dns_bench(&self) -> String {
        let rep = crate::network_utils::run_two_phase_dns_benchmark().await;
        serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
    }

    /// Автоматическое определение оптимального MTU канала (MtuAutoScan).
    pub async fn run_mtu_auto_scan(&self, host: &str) -> String {
        let rep = crate::network_utils::scan_optimal_mtu(host).await;
        serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
    }

    /// Параллельный перебор рецептов сегментации (32 КиБ / 192 КиБ) по домену.
    pub async fn run_desync_strategy_generator(
        &self,
        domain: &str,
        d: &DesyncOptions,
        verify_192k: bool,
        max_recipes: usize,
    ) -> Result<String, String> {
        let (host, addr) = Self::resolve_probe_target(domain).await?;
        let base_cfg = Self::build_desync_config_for_probe(d);
        let rep = crate::desync_gen::run_strategy_generator(
            addr,
            &host,
            base_cfg,
            verify_192k,
            max_recipes,
        )
        .await;
        serde_json::to_string(&rep).map_err(|e| e.to_string())
    }

    /// Строит `DesyncConfig` из текущих UI-настроек для активных проб.
    pub fn build_desync_config_for_probe(
        d: &DesyncOptions,
    ) -> core_runtime::outbound::desync::DesyncConfig {
        let val = Self::build_desync_outbound("DESYNC", d);
        if let Some(obj) = val.as_object()
            && let Ok(cfg) = core_runtime::outbound::desync::DesyncConfig::from_json(obj)
        {
            return cfg;
        }
        core_runtime::outbound::desync::DesyncConfig::default()
    }

    async fn resolve_probe_target(raw: &str) -> Result<(String, SocketAddr), String> {
        let cleaned = raw
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        let host = if cleaned.is_empty() {
            "www.youtube.com".to_string()
        } else if let Some((h, _)) = cleaned.rsplit_once(':')
            && !cleaned.starts_with('[')
        {
            h.trim().to_string()
        } else {
            cleaned.trim_matches(&['[', ']'][..]).to_string()
        };
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443u16))
            .await
            .map_err(|e| format!("DNS error: {e}"))?
            .collect();
        let chosen = addrs
            .iter()
            .find(|sa| sa.is_ipv4() && !is_fake_or_tun_ip(sa.ip()))
            .or_else(|| addrs.iter().find(|sa| !is_fake_or_tun_ip(sa.ip())))
            .or_else(|| addrs.first())
            .copied()
            .ok_or_else(|| "Не удалось определить IP-адрес цели".to_string())?;
        Ok((host, chosen))
    }

    /// Выполняет потоковую HTTPS-пробу текущей конфигурации фрагментации/десинхронизации.
    pub async fn run_desync_probe(
        &self,
        domain: &str,
        d: &DesyncOptions,
    ) -> Result<String, String> {
        let (host, addr) = Self::resolve_probe_target(domain).await?;
        let cfg = Self::build_desync_config_for_probe(d);
        let outcome = core_runtime::outbound::desync::probe_desync_https_stream(
            addr,
            &host,
            None,
            &cfg,
            Duration::from_secs(6),
        )
        .await;
        Ok(json!({
            "host": host,
            "ip": addr.ip().to_string(),
            "ok": outcome.ok,
            "verified_32k": outcome.verified_32k,
            "status": format!("{:?}", outcome.status),
            "block_reason": outcome.block_reason,
            "detail": outcome.detail,
            "rtt_ms": outcome.rtt_ms,
            "rx_wire_bytes": outcome.rx_wire_bytes,
            "rx_app_bytes": outcome.rx_app_bytes,
        })
        .to_string())
    }

    /// Калибрует оптимальный TTL на маршруте до узла через `calibrate_ttl_hops`.
    pub async fn run_desync_ttl_calibration(
        &self,
        domain: &str,
        d: &DesyncOptions,
    ) -> Result<String, String> {
        let (host, addr) = Self::resolve_probe_target(domain).await?;
        let cfg = Self::build_desync_config_for_probe(d);
        let report = core_runtime::outbound::desync::calibrate_ttl_hops(
            addr,
            &host,
            &cfg,
            Duration::from_secs(4),
        )
        .await;
        Ok(json!({
            "domain": report.domain,
            "resolved_ip": report.resolved_ip,
            "optimal_ttl": report.optimal_ttl,
            "min_working_ttl": report.min_working_ttl,
            "max_working_ttl": report.max_working_ttl,
            "summary": report.summary,
        })
        .to_string())
    }

    pub async fn check_exit_node_info(&self) -> String {
        let proxy = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };
        let no_cache = &[("Cache-Control", "no-cache")];
        let sw = Instant::now();
        if let Ok(resp) = fetch_url(
            "https://ipinfo.io/json",
            "GET",
            no_cache,
            None,
            proxy,
            Duration::from_secs(5),
        )
        .await
            && let Ok(doc) = serde_json::from_slice::<Value>(&resp.body)
            && let Some(ip) = doc.get("ip").and_then(Value::as_str)
        {
            let cc = doc.get("country").and_then(Value::as_str).unwrap_or("");
            let city = doc.get("city").and_then(Value::as_str).unwrap_or("");
            let isp = doc.get("org").and_then(Value::as_str).unwrap_or("");
            return json!({
                "ok": true,
                "ip": ip,
                "country": cc,
                "countryCode": cc,
                "city": city,
                "isp": isp,
                "latencyMs": sw.elapsed().as_millis() as u64
            })
            .to_string();
        }

        let sw2 = Instant::now();
        if let Ok(resp) = fetch_url(
            "http://ip-api.com/json/?fields=status,country,countryCode,city,isp,org,query&lang=ru",
            "GET",
            no_cache,
            None,
            proxy,
            Duration::from_secs(5),
        )
        .await
            && let Ok(doc) = serde_json::from_slice::<Value>(&resp.body)
            && doc.get("status").and_then(Value::as_str) == Some("success")
        {
            let ip = doc.get("query").and_then(Value::as_str).unwrap_or("—");
            let country = doc.get("country").and_then(Value::as_str).unwrap_or("");
            let cc = doc.get("countryCode").and_then(Value::as_str).unwrap_or("");
            let city = doc.get("city").and_then(Value::as_str).unwrap_or("");
            let isp = doc
                .get("isp")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| doc.get("org").and_then(Value::as_str))
                .unwrap_or("");
            return json!({
                "ok": true,
                "ip": ip,
                "country": country,
                "countryCode": cc,
                "city": city,
                "isp": isp,
                "latencyMs": sw2.elapsed().as_millis() as u64
            })
            .to_string();
        }

        let sw3 = Instant::now();
        if let Ok(resp) = fetch_url(
            "https://api.ipify.org?format=json",
            "GET",
            no_cache,
            None,
            proxy,
            Duration::from_secs(5),
        )
        .await
            && let Ok(doc) = serde_json::from_slice::<Value>(&resp.body)
            && let Some(ip) = doc.get("ip").and_then(Value::as_str)
        {
            return json!({
                "ok": true,
                "ip": ip,
                "country": "",
                "countryCode": "",
                "city": "",
                "isp": "",
                "latencyMs": sw3.elapsed().as_millis() as u64
            })
            .to_string();
        }

        json!({ "ok": false, "error": "Нет ответа от гео-сервисов" }).to_string()
    }

    pub async fn run_dns_benchmark(&self) -> String {
        let targets = [
            (
                "yandex",
                "Яндекс DNS (77.88.8.8)",
                "77.88.8.8",
                53u16,
                "UDP/TCP 53",
            ),
            (
                "cloudflare",
                "Cloudflare (1.1.1.1)",
                "1.1.1.1",
                443u16,
                "DoH / HTTPS",
            ),
            (
                "google",
                "Google (8.8.8.8)",
                "8.8.8.8",
                443u16,
                "DoH / HTTPS",
            ),
            ("quad9", "Quad9 (9.9.9.9)", "9.9.9.9", 443u16, "DoH / HTTPS"),
            (
                "adguard",
                "AdGuard (94.140.14.14)",
                "94.140.14.14",
                443u16,
                "DoH / HTTPS",
            ),
        ];
        let mut results = Vec::new();
        for (id, name, host, port, proto) in targets {
            let ms = tcp_connect_ms(host, port, 3000).await;
            results.push(json!({
                "id": id,
                "name": name,
                "host": host,
                "proto": proto,
                "ms": ms
            }));
        }
        json!({ "results": results }).to_string()
    }

    pub async fn run_diagnostics_matrix(&self) -> String {
        let probes = [
            (
                "direct_ru",
                "Рунет (Яндекс)",
                "Проверка базового прямого канала",
                "https://ya.ru",
            ),
            (
                "cloudflare",
                "Cloudflare Edge",
                "Зарубежный CDN и DoH-инфраструктура",
                "https://cp.cloudflare.com/generate_204",
            ),
            (
                "youtube",
                "YouTube Web & Video",
                "Доступность видеоплатформы и манифестов",
                "https://www.youtube.com/generate_204",
            ),
            (
                "discord",
                "Discord API & Gateway",
                "Голосовой и текстовый шлюз Discord",
                "https://discord.com/api/v9/experiments",
            ),
            (
                "telegram",
                "Telegram Web",
                "Веб-шлюз и медиасерверы Telegram",
                "https://web.telegram.org/",
            ),
        ];
        let proxy = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };
        let mut items = Vec::new();
        for (id, title, subtitle, url) in probes {
            let sw = Instant::now();
            let probe_proxy = if id == "direct_ru" { None } else { proxy };
            match fetch_url(url, "GET", &[], None, probe_proxy, Duration::from_secs(5)).await {
                Ok(resp) => {
                    let ok = (200..500).contains(&resp.status);
                    items.push(json!({
                        "id": id,
                        "title": title,
                        "subtitle": subtitle,
                        "ok": ok,
                        "status": format!("HTTP {}", resp.status),
                        "ms": sw.elapsed().as_millis() as i64
                    }));
                }
                Err(e) => {
                    items.push(json!({
                        "id": id,
                        "title": title,
                        "subtitle": subtitle,
                        "ok": false,
                        "status": e.kind().to_string(),
                        "ms": -1
                    }));
                }
            }
        }
        json!({ "items": items }).to_string()
    }

    pub fn cancel_speedtest(&self) {
        if let Some(tx) = self
            .speedtest_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = tx.send(true);
        }
    }

    pub async fn run_speedtest(&self, size_mb: u32, provider: &str) -> String {
        self.cancel_speedtest();
        let (tx, rx) = tokio::sync::watch::channel(false);
        *self
            .speedtest_cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tx);

        let size_mb = size_mb.clamp(10, 1000);
        let target_bytes = (size_mb as u64) * 1024 * 1024;
        let ovh_url = if size_mb <= 100 {
            "https://proof.ovh.net/files/100Mb.dat"
        } else {
            "https://proof.ovh.net/files/1Gb.dat"
        };
        let cf_url = format!(
            "https://speed.cloudflare.com/__down?bytes={}",
            target_bytes.min(100 * 1024 * 1024)
        );
        let sel_url = if size_mb <= 100 {
            "https://speedtest.selectel.ru/100MB"
        } else {
            "https://speedtest.selectel.ru/1GB"
        };

        let candidates: Vec<(&str, &str)> = match provider.trim().to_ascii_lowercase().as_str() {
            "ovh" => vec![
                (ovh_url, "OVH Europe"),
                (&cf_url, "Cloudflare Edge"),
                (sel_url, "Selectel РФ"),
            ],
            "cloudflare" => vec![
                (&cf_url, "Cloudflare Edge"),
                (ovh_url, "OVH Europe"),
                (sel_url, "Selectel РФ"),
            ],
            "selectel" => vec![
                (sel_url, "Selectel РФ"),
                (ovh_url, "OVH Europe"),
                (&cf_url, "Cloudflare Edge"),
            ],
            _ => vec![
                (ovh_url, "OVH Europe"),
                (&cf_url, "Cloudflare Edge"),
                (sel_url, "Selectel РФ"),
            ],
        };

        let proxy = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };
        let send_js = self.send_js.clone();

        match run_speedtest_stream(&candidates, size_mb, proxy, rx, move |prog| {
            (send_js)(format!("speedtest:progress:{prog}"));
        })
        .await
        {
            Ok(out) => json!({
                "ok": true,
                "mbps": out.mbps,
                "mbs": out.mbs,
                "peakMbps": out.peak_mbps,
                "ttfbMs": out.ttfb_ms,
                "bytes": out.total_bytes,
                "downloadedMb": out.downloaded_mb,
                "targetMb": out.target_mb,
                "server": out.server,
                "stopped": out.stopped
            })
            .to_string(),
            Err(e) => json!({
                "ok": false,
                "error": e.to_string()
            })
            .to_string(),
        }
    }

    pub async fn run_self_check(&self) {
        let ver = option_env!("TACHYON_CORE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
        let is_running = self.is_running().await;
        let (running_cfg, running_in_proc, running_worker_pid) = {
            let guard = self.engine.lock().await;
            match guard.as_ref() {
                Some(e) => (
                    Some(e.running_config.clone()),
                    e.in_proc.is_some(),
                    e.worker_pid,
                ),
                None => (None, false, None),
            }
        };

        let step1 = json!({
            "id": "core",
            "name": "Ядро VPN",
            "status": "ok",
            "summary": format!(
                "tachyon-core v{ver} · {}",
                if is_running { "активно" } else { "остановлено" }
            )
        });
        self.emit(format!("diag:step:{step1}"));

        #[cfg(target_os = "windows")]
        {
            let (status, summary) = if is_current_process_elevated() {
                ("ok", "Запущено от имени администратора")
            } else if windows_helper::active_mode() == Some("service") {
                ("ok", "Служба Windows активна (TachyonService, без UAC)")
            } else if windows_helper::active_mode() == Some("session")
                || (is_running && !running_in_proc)
            {
                ("ok", "Сессионная служба TUN активна (без повторных UAC)")
            } else if windows_helper::service_status().0 {
                ("ok", "Служба Windows установлена (TachyonService, без UAC)")
            } else {
                (
                    "warn",
                    "Без прав администратора (установите службу Windows в Настройках или потребуется 1 UAC за сессию)",
                )
            };
            let priv_step = json!({
                "id": "privileges",
                "name": "Права администратора",
                "status": status,
                "summary": summary
            });
            self.emit(format!("diag:step:{priv_step}"));
        }

        let has_tun_in_cfg = running_cfg
            .as_ref()
            .and_then(|c| c.get("inbounds"))
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter()
                    .any(|ib| ib.get("type").and_then(Value::as_str) == Some("tun"))
            });
        #[cfg(target_os = "windows")]
        let active_win_tun = is_running && has_tun_in_cfg && windows_has_active_tun_adapter();
        #[cfg(not(target_os = "windows"))]
        let active_win_tun = false;

        let tail = self.get_log_tail_filtered(80, "warn");
        let log_lines: Vec<&str> = tail.lines().collect();
        let err_file = read_core_err_file();
        let mut tun_fail = if is_running && has_tun_in_cfg {
            if active_win_tun && err_file.is_none() {
                None
            } else {
                detect_tun_log_failure(err_file.as_deref(), &log_lines)
            }
        } else {
            None
        };
        if tun_fail.is_none() && is_running && has_tun_in_cfg {
            if running_in_proc {
                if let Some(ref cfg) = running_cfg {
                    tun_fail = detect_passive_tun_error(cfg);
                }
            } else if let Some(pid) = running_worker_pid
                && !is_pid_alive(pid)
            {
                tun_fail = Some("Привилегированный процесс ядра завершился".to_string());
            } else {
                #[cfg(target_os = "windows")]
                if !active_win_tun {
                    tun_fail = Some(
                        "Виртуальный адаптер Wintun не обнаружен среди активных интерфейсов Windows"
                            .to_string(),
                    );
                }
            }
        }
        #[cfg(target_os = "macos")]
        if tun_fail.is_none() && is_running {
            if detect_macos_phys_interface().is_none() {
                tun_fail = Some("Не найден основной сетевой интерфейс macOS".to_string());
            } else if !macos_helper::status().0 {
                tun_fail = Some("Привилегированный помощник macOS не отвечает".to_string());
            }
        }

        let tun_step = if let Some(reason) = tun_fail {
            json!({
                "id": "wintun",
                "name": "Драйвер TUN",
                "status": "fail",
                "summary": reason
            })
        } else {
            json!({
                "id": "wintun",
                "name": "Драйвер TUN",
                "status": "ok",
                "summary": format!(
                    "Интерфейс {} ({})",
                    default_tun_device(),
                    if is_running { "активен" } else { "готов" }
                )
            })
        };
        self.emit(format!("diag:step:{tun_step}"));

        let ping = tcp_connect_ms("1.1.1.1", 443, 3000).await;
        let net_step = if ping > 0 {
            json!({
                "id": "internet",
                "name": "Прямой интернет (вне TUN)",
                "status": "ok",
                "summary": format!("{ping} мс")
            })
        } else {
            json!({
                "id": "internet",
                "name": "Прямой интернет (вне TUN)",
                "status": "fail",
                "summary": "Нет доступа к 1.1.1.1:443"
            })
        };
        self.emit(format!("diag:step:{net_step}"));

        if is_running {
            let https_raw = self.test_https_via_tunnel().await;
            let hdoc = serde_json::from_str::<Value>(&https_raw).unwrap_or_default();
            let h_ok = hdoc.get("ok").and_then(Value::as_bool) == Some(true);
            let https_step = if h_ok {
                let ms = hdoc.get("delay_ms").and_then(Value::as_u64).unwrap_or(0);
                json!({
                    "id": "tunnel_https",
                    "name": "Трафик через туннель (HTTPS)",
                    "status": "ok",
                    "summary": format!("HTTPS {ms} мс")
                })
            } else {
                let err = hdoc
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("Нет ответа через туннель");
                json!({
                    "id": "tunnel_https",
                    "name": "Трафик через туннель (HTTPS)",
                    "status": "fail",
                    "summary": err
                })
            };
            self.emit(format!("diag:step:{https_step}"));
        }

        self.emit("diag:done");
    }

    #[allow(dead_code)]
    pub async fn check_github_update(&self, silent: bool) {
        self.check_github_update_channel(silent, "auto").await;
    }

    pub async fn check_github_update_channel(&self, silent: bool, channel: &str) {
        let current = env!("CARGO_PKG_VERSION")
            .trim_start_matches('v')
            .to_string();
        let core_ver = option_env!("TACHYON_CORE_VERSION")
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .trim_start_matches('v')
            .to_string();
        let pport = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };

        match fetch_latest_github_release(pport, channel).await {
            Ok(rel) => {
                let has_update = is_newer_semver(&rel.version, &current);
                let payload = json!({
                    "current": current,
                    "coreVersion": core_ver,
                    "latest": rel.version,
                    "size": rel.asset_size,
                    "asset": rel.asset_name,
                    "url": rel.html_url,
                    "prerelease": rel.prerelease,
                    "channel": channel,
                    "hasUpdate": has_update,
                    "silent": silent
                });
                if has_update {
                    self.emit(format!("core-update:available:{payload}"));
                } else if !silent {
                    self.emit(format!("core-update:up-to-date:{payload}"));
                }
            }
            Err(e) => {
                if !silent {
                    self.emit(format!("core-update:error:{e}"));
                }
            }
        }
    }

    #[allow(dead_code)]
    pub async fn install_github_update(&self) {
        self.install_github_update_channel("auto").await;
    }

    pub async fn install_github_update_channel(&self, channel: &str) {
        let current = env!("CARGO_PKG_VERSION")
            .trim_start_matches('v')
            .to_string();
        let core_ver = option_env!("TACHYON_CORE_VERSION")
            .unwrap_or(env!("CARGO_PKG_VERSION"))
            .trim_start_matches('v')
            .to_string();
        let pport = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };

        self.emit("core-update:progress:10");
        let rel = match fetch_latest_github_release(pport, channel).await {
            Ok(r) => r,
            Err(e) => {
                self.emit(format!("core-update:error:{e}"));
                return;
            }
        };

        if !is_newer_semver(&rel.version, &current) {
            let payload = json!({ "version": current, "coreVersion": core_ver, "upToDate": true });
            self.emit(format!("core-update:up-to-date:{payload}"));
            return;
        }

        if rel.download_url.is_empty() {
            self.emit("core-update:error:В релизе GitHub не найден бинарный файл для вашей ОС");
            return;
        }

        let Some(ref sums_url) = rel.sha256_url else {
            self.emit("core-update:error:В релизе GitHub отсутствует файл контрольных сумм SHA256SUMS.txt");
            return;
        };

        let target_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                self.emit(format!("core-update:error:Не удалось определить путь: {e}"));
                return;
            }
        };

        self.emit("core-update:progress:15");
        let mut headers = vec![
            ("Accept", "application/octet-stream"),
            ("User-Agent", "Tachyon-Desktop-Updater/1.0"),
        ];
        let token_hdr = std::env::var("TACHYON_GITHUB_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|t| format!("Bearer {}", t.trim()));
        if let Some(ref auth) = token_hdr {
            headers.push(("Authorization", auth.as_str()));
        }

        let expected_size = rel.asset_size as usize;
        let send_prog = self.send_js.clone();
        let report_dl = move |got: usize, total_opt: Option<usize>| {
            let total = total_opt.unwrap_or(expected_size);
            if let Some(scaled) = got.saturating_mul(70).checked_div(total) {
                let pct = 15 + scaled.min(70);
                (send_prog)(format!("core-update:progress:{pct}"));
            }
        };

        let dl_res = match fetch_url_with_progress(
            &rel.download_url,
            "GET",
            &headers,
            None,
            pport,
            Duration::from_secs(180),
            &report_dl,
        )
        .await
        {
            Ok(r) if (200..300).contains(&r.status) => Ok(r.body),
            Ok(_) | Err(_) if pport.is_some() => fetch_url_with_progress(
                &rel.download_url,
                "GET",
                &headers,
                None,
                None,
                Duration::from_secs(180),
                &report_dl,
            )
            .await
            .and_then(|r| {
                if (200..300).contains(&r.status) {
                    Ok(r.body)
                } else {
                    Err(std::io::Error::other(format!("HTTP {}", r.status)))
                }
            }),
            Ok(r) => Err(std::io::Error::other(format!("HTTP {}", r.status))),
            Err(e) => Err(e),
        };

        let bytes = match dl_res {
            Ok(b) => b,
            Err(e) => {
                self.emit(format!("core-update:error:Ошибка скачивания релиза: {e}"));
                return;
            }
        };

        if bytes.len() < 512 * 1024 {
            self.emit("core-update:error:Скачанный файл повреждён или слишком мал");
            return;
        }

        self.emit("core-update:progress:88");
        let sums_res = match fetch_url(
            sums_url,
            "GET",
            &headers,
            None,
            pport,
            Duration::from_secs(15),
        )
        .await
        {
            Ok(r) if (200..300).contains(&r.status) => Ok(r),
            Ok(_) | Err(_) if pport.is_some() => {
                fetch_url(
                    sums_url,
                    "GET",
                    &headers,
                    None,
                    None,
                    Duration::from_secs(15),
                )
                .await
            }
            other => other,
        };
        let sums_resp = match sums_res {
            Ok(r) if (200..300).contains(&r.status) => r,
            Ok(r) => {
                self.emit(format!(
                    "core-update:error:Не удалось загрузить SHA256SUMS.txt (HTTP {})",
                    r.status
                ));
                return;
            }
            Err(e) => {
                self.emit(format!(
                    "core-update:error:Не удалось загрузить SHA256SUMS.txt: {e}"
                ));
                return;
            }
        };
        let sums_text = String::from_utf8_lossy(&sums_resp.body);
        if let Err(err_msg) = verify_asset_sha256(&bytes, &rel.asset_name, &sums_text) {
            self.emit(format!("core-update:error:{err_msg}"));
            return;
        }

        self.emit("core-update:progress:92");
        self.disconnect().await;
        tokio::time::sleep(Duration::from_millis(250)).await;

        match apply_self_binary_update(&target_exe, &bytes, &rel.asset_name, &rel.version) {
            Ok(outcome) => {
                self.emit("core-update:progress:100");
                let restarting = matches!(
                    outcome,
                    UpdateApplyOutcome::RelaunchScheduledBySelf
                        | UpdateApplyOutcome::HandledByMsiInstaller
                );
                let msi_launched = outcome == UpdateApplyOutcome::HandledByMsiInstaller;
                let payload = json!({
                    "version": rel.version,
                    "coreVersion": rel.version,
                    "restarting": restarting,
                    "msiLaunched": msi_launched
                });
                self.emit(format!("core-update:done:{payload}"));
                if outcome == UpdateApplyOutcome::RelaunchScheduledBySelf {
                    tokio::time::sleep(Duration::from_millis(750)).await;
                    schedule_relaunch_and_exit(&target_exe);
                }
            }
            Err(e) => {
                self.emit(format!("core-update:error:{e}"));
            }
        }
    }
}

struct GithubReleaseInfo {
    version: String,
    html_url: String,
    asset_name: String,
    asset_size: u64,
    download_url: String,
    sha256_url: Option<String>,
    prerelease: bool,
}

fn verify_asset_sha256(bytes: &[u8], asset_name: &str, sums_text: &str) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    let target_name = Path::new(asset_name.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if target_name.is_empty() {
        return Err("Не указано имя файла обновления для проверки SHA-256".to_string());
    }
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(expected_hex) = parts.next() else {
            continue;
        };
        let Some(raw_file) = parts.next() else {
            continue;
        };
        let clean_file = raw_file.trim_start_matches('*').trim_start_matches("./");
        if clean_file.eq_ignore_ascii_case(target_name) {
            let mut hasher = Sha256::new();
            hasher.update(bytes);
            let actual_hex = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            if actual_hex.eq_ignore_ascii_case(expected_hex) {
                return Ok(());
            } else {
                return Err(format!(
                    "Ошибка проверки SHA-256 для {target_name} (ожидался {expected_hex}, получен {actual_hex})"
                ));
            }
        }
    }
    Err(format!(
        "В SHA256SUMS.txt не найдена контрольная сумма для {target_name}"
    ))
}

fn parse_semver_with_pre(raw: &str) -> ((u32, u32, u32), Option<(u8, u32)>) {
    let clean = raw
        .trim()
        .trim_start_matches('v')
        .split('+')
        .next()
        .unwrap_or("0.0.0");
    let (core_part, pre_opt) = match clean.split_once('-') {
        Some((a, b)) => (a, Some(b)),
        None => (clean, None),
    };
    let mut it = core_part.split('.').filter_map(|p| p.parse::<u32>().ok());
    let base = (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    );
    let pre = pre_opt.map(|p| {
        let low = p.trim().to_ascii_lowercase();
        let rank = if low.starts_with("rc") {
            3u8
        } else if low.starts_with("beta") {
            2u8
        } else if low.starts_with("alpha") {
            1u8
        } else {
            0u8
        };
        let num = low
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse::<u32>().ok())
            .next()
            .unwrap_or(0);
        (rank, num)
    });
    (base, pre)
}

fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let (c_base, c_pre) = parse_semver_with_pre(candidate);
    let (cur_base, cur_pre) = parse_semver_with_pre(current);
    if c_base != cur_base {
        return c_base > cur_base;
    }
    match (c_pre, cur_pre) {
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (None, None) => false,
        (Some(a), Some(b)) => a > b,
    }
}

fn effective_update_channel(channel: &str) -> &'static str {
    match channel.trim().to_ascii_lowercase().as_str() {
        "stable" => "stable",
        "beta" | "rc" | "prerelease" => "beta",
        _ => {
            let cur = env!("CARGO_PKG_VERSION").to_ascii_lowercase();
            if cur.contains("-beta") || cur.contains("-rc") || cur.contains("-alpha") {
                "beta"
            } else {
                "stable"
            }
        }
    }
}

async fn fetch_latest_github_release(
    proxy_port: Option<u16>,
    channel: &str,
) -> Result<GithubReleaseInfo, String> {
    let eff = effective_update_channel(channel);
    let api_url = if eff == "beta" {
        "https://api.github.com/repos/Dushnilin/tachyon-desktop/releases?per_page=15"
    } else {
        "https://api.github.com/repos/Dushnilin/tachyon-desktop/releases/latest"
    };
    let endpoints = [api_url];

    let mut headers = vec![
        ("Accept", "application/vnd.github+json"),
        ("User-Agent", "Tachyon-Desktop-Updater/1.0"),
    ];
    let token_hdr = std::env::var("TACHYON_GITHUB_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|t| format!("Bearer {}", t.trim()));
    if let Some(ref auth) = token_hdr {
        headers.push(("Authorization", auth.as_str()));
    }

    let mut last_err = String::from("Не удалось связаться с GitHub Releases");
    for api_url in endpoints {
        let resp = match fetch_url(
            api_url,
            "GET",
            &headers,
            None,
            proxy_port,
            Duration::from_secs(12),
        )
        .await
        {
            Ok(r) if (200..300).contains(&r.status) => Ok(r),
            Ok(_) | Err(_) if proxy_port.is_some() => {
                fetch_url(
                    api_url,
                    "GET",
                    &headers,
                    None,
                    None,
                    Duration::from_secs(12),
                )
                .await
            }
            Err(e) => Err(e),
            Ok(r) => Ok(r),
        };

        let Ok(r) = resp else {
            continue;
        };
        if r.status == 404 {
            last_err = "Релизы в репозитории пока не опубликованы".to_string();
            continue;
        }
        if !(200..300).contains(&r.status) {
            last_err = format!("GitHub API вернул HTTP {}", r.status);
            continue;
        }

        let Ok(raw_doc) = serde_json::from_slice::<Value>(&r.body) else {
            last_err = "Некорректный JSON от GitHub API".to_string();
            continue;
        };

        let doc_opt: Option<Value> = if let Some(arr) = raw_doc.as_array() {
            arr.iter()
                .find(|item| {
                    let draft = item.get("draft").and_then(Value::as_bool).unwrap_or(false);
                    let pre = item
                        .get("prerelease")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let tag_ok = item
                        .get("tag_name")
                        .and_then(Value::as_str)
                        .is_some_and(|t| !t.trim().is_empty());
                    !draft && tag_ok && (eff == "beta" || !pre)
                })
                .cloned()
        } else {
            Some(raw_doc)
        };

        let Some(doc) = doc_opt else {
            last_err = "Подходящих релизов не найдено".to_string();
            continue;
        };

        let prerelease = doc
            .get("prerelease")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let tag = doc
            .get("tag_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .trim_start_matches('v')
            .to_string();
        if tag.is_empty() {
            continue;
        }

        let html_url = doc
            .get("html_url")
            .and_then(Value::as_str)
            .unwrap_or("https://github.com/Dushnilin/tachyon-desktop/releases")
            .to_string();

        let mut best_name = String::new();
        let mut best_url = String::new();
        let mut best_size = 0u64;
        let mut best_score = 0i32;
        let mut sha256_url = None;

        if let Some(assets) = doc.get("assets").and_then(Value::as_array) {
            for asset in assets {
                let name = asset.get("name").and_then(Value::as_str).unwrap_or("");
                let dl = asset
                    .get("browser_download_url")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let size = asset.get("size").and_then(Value::as_u64).unwrap_or(0);
                if name.eq_ignore_ascii_case("SHA256SUMS.txt") && !dl.is_empty() {
                    sha256_url = Some(dl.to_string());
                }
                let score = score_release_asset_for_current_os(name);
                if score > best_score && !dl.is_empty() {
                    best_score = score;
                    best_name = name.to_string();
                    best_url = dl.to_string();
                    best_size = size;
                }
            }
        }

        return Ok(GithubReleaseInfo {
            version: tag,
            html_url,
            asset_name: best_name,
            asset_size: best_size,
            download_url: best_url,
            sha256_url,
            prerelease,
        });
    }

    Err(last_err)
}

#[cfg(target_os = "windows")]
fn is_windows_msi_install() -> bool {
    if let Ok(exe) = std::env::current_exe() {
        let low = exe.to_string_lossy().to_ascii_lowercase();
        if low.contains(r"\program files\") || low.contains(r"\program files (x86)\") {
            return true;
        }
    }
    false
}

fn score_release_asset_for_current_os(name: &str) -> i32 {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".sha256") || lower.ends_with(".txt") || lower.ends_with(".sig") {
        return 0;
    }

    let arch_bonus = if cfg!(target_arch = "aarch64") {
        if lower.contains("arm64") || lower.contains("aarch64") {
            20
        } else if lower.contains("x86_64") || lower.contains("amd64") || lower.contains("x64") {
            -40
        } else {
            0
        }
    } else if cfg!(target_arch = "x86_64") {
        if lower.contains("x86_64") || lower.contains("amd64") || lower.contains("x64") {
            20
        } else if lower.contains("arm64") || lower.contains("aarch64") {
            -40
        } else {
            0
        }
    } else {
        0
    };

    #[cfg(target_os = "windows")]
    {
        if lower.contains("darwin") || lower.contains("macos") || lower.contains("linux") {
            return 0;
        }
        let msi_preferred = is_windows_msi_install();
        if lower.ends_with(".msi")
            && (lower.contains("tachyon")
                || lower.contains("windows")
                || lower.contains("x86_64")
                || lower.contains("x64"))
        {
            return (if msi_preferred { 120 } else { 75 }) + arch_bonus;
        }
        if lower.contains("windows")
            || lower.contains("win64")
            || lower.contains("win-")
            || lower.ends_with("-win.exe")
            || lower.contains("setup")
            || lower.contains("install")
        {
            if lower.ends_with(".exe") {
                if lower.contains("setup") || lower.contains("install") {
                    return 70 + arch_bonus;
                }
                return 100 + arch_bonus;
            }
            if lower.ends_with(".zip") {
                return 60 + arch_bonus;
            }
        }
        if lower == "tachyon.exe" || lower == "tachyon-desktop.exe" {
            return 90 + arch_bonus;
        }
        0
    }

    #[cfg(target_os = "linux")]
    {
        if lower.contains("windows") || lower.contains("darwin") || lower.contains("macos") {
            return 0;
        }
        if lower.contains("linux") {
            if !lower.ends_with(".deb")
                && !lower.ends_with(".tar.gz")
                && !lower.ends_with(".rpm")
                && !lower.ends_with(".zip")
            {
                return (100 + arch_bonus).max(1);
            }
            if lower.ends_with(".deb") {
                return (80 + arch_bonus).max(1);
            }
            if lower.ends_with(".tar.gz") {
                return (70 + arch_bonus).max(1);
            }
        }
        0
    }

    #[cfg(target_os = "macos")]
    {
        if lower.contains("windows") || lower.contains("linux") {
            return 0;
        }
        let univ_bonus = if lower.contains("universal") {
            15
        } else {
            arch_bonus
        };
        if lower.contains("macos") || lower.contains("darwin") || lower.contains("mac") {
            if !lower.ends_with(".dmg") && !lower.ends_with(".tar.gz") && !lower.ends_with(".zip") {
                return (100 + univ_bonus).max(1);
            }
            if lower.ends_with(".dmg") {
                return (85 + univ_bonus).max(1);
            }
            if lower.ends_with(".tar.gz") {
                return (75 + univ_bonus).max(1);
            }
        }
        0
    }
}

pub fn detect_tun_log_failure(err_text: Option<&str>, log_lines: &[&str]) -> Option<String> {
    const PATTERNS: [(&str, &str); 6] = [
        (
            "network is unreachable",
            "Ошибка маршрутизации TUN: Network is unreachable (os error 51)",
        ),
        ("os error 51", "Ошибка маршрутизации TUN (os error 51)"),
        (
            "continuing in passive mode",
            "TUN перешёл в пассивный режим без перехвата трафика",
        ),
        ("failed to open utun", "Не удалось открыть интерфейс utun"),
        ("failed to open tun", "Не удалось открыть интерфейс TUN"),
        (
            "operation not permitted",
            "Недостаточно прав для инициализации TUN",
        ),
    ];
    if let Some(err) = err_text {
        let lower = err.to_ascii_lowercase();
        for (pat, msg) in PATTERNS {
            if lower.contains(pat) {
                return Some(msg.to_string());
            }
        }
    }
    for line in log_lines.iter().rev().take(40) {
        let lower = line.to_ascii_lowercase();
        for (pat, msg) in PATTERNS {
            if lower.contains(pat) {
                return Some(msg.to_string());
            }
        }
    }
    None
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn build_icns_from_png_256(png: &[u8]) -> Vec<u8> {
    let elem_len = (8usize + png.len()) as u32;
    let total_len = (8usize + elem_len as usize) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(b"icns");
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(b"ic08");
    out.extend_from_slice(&elem_len.to_be_bytes());
    out.extend_from_slice(png);
    out
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn patch_macos_info_plist(plist_xml: &str, new_version: &str) -> String {
    let ver = new_version.trim().trim_start_matches('v');
    let mut out = plist_xml.to_string();
    for key in ["CFBundleShortVersionString", "CFBundleVersion"] {
        let needle = format!("<key>{key}</key>");
        if let Some(k_pos) = out.find(&needle) {
            let after_key = &out[k_pos + needle.len()..];
            if let Some(s_start_rel) = after_key.find("<string>")
                && let Some(s_end_rel) = after_key[s_start_rel..].find("</string>")
            {
                let abs_start = k_pos + needle.len() + s_start_rel + "<string>".len();
                let abs_end = k_pos + needle.len() + s_start_rel + s_end_rel;
                out.replace_range(abs_start..abs_end, ver);
            }
        }
    }
    if !out.contains("<key>CFBundleIconFile</key>")
        && let Some(pos) = out.rfind("</dict>")
    {
        out.insert_str(
            pos,
            "    <key>CFBundleIconFile</key>\n    <string>AppIcon.icns</string>\n",
        );
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UpdateApplyOutcome {
    RelaunchScheduledBySelf,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    HandledByMsiInstaller,
    ManualInstall,
}

fn apply_self_binary_update(
    exe_path: &Path,
    bytes: &[u8],
    asset_name: &str,
    target_version: &str,
) -> Result<UpdateApplyOutcome, String> {
    let _ = target_version;
    let clean_name = Path::new(asset_name.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let lower = clean_name.to_ascii_lowercase();
    let _ = &lower;

    #[cfg(target_os = "windows")]
    {
        if lower.ends_with(".exe") && bytes.starts_with(b"MZ") {
            let old_path = PathBuf::from(format!("{}.old", exe_path.display()));
            let tmp_path = PathBuf::from(format!("{}.new", exe_path.display()));
            let _ = fs::remove_file(&old_path);
            let _ = fs::remove_file(&tmp_path);
            if fs::write(&tmp_path, bytes).is_ok() && fs::rename(exe_path, &old_path).is_ok() {
                if fs::rename(&tmp_path, exe_path).is_ok() {
                    return Ok(UpdateApplyOutcome::RelaunchScheduledBySelf);
                }
                let _ = fs::rename(&old_path, exe_path);
            }
            let _ = fs::remove_file(&tmp_path);

            let staged = app_data_dir().join("tachyon.update.exe");
            fs::write(&staged, bytes)
                .map_err(|e| format!("Не удалось записать обновление во временный каталог: {e}"))?;
            let expected_sha = compute_sha256_hex(bytes);
            use std::os::windows::fs::OpenOptionsExt;
            use std::os::windows::process::CommandExt;
            // Держим дескриптор с FILE_SHARE_READ до завершения elevated-копирования,
            // чтобы исключить подмену файла между проверкой хэша и запуском.
            let staged_lock = fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&staged)
                .map_err(|e| format!("Не удалось заблокировать файл обновления: {e}"))?;
            let exe_q = exe_path.to_string_lossy().replace('\'', "''");
            let old_q = old_path.to_string_lossy().replace('\'', "''");
            let staged_q = staged.to_string_lossy().replace('\'', "''");
            let inner_cmd =
                build_windows_self_update_script(&exe_q, &old_q, &staged_q, &expected_sha);
            let utf16: Vec<u8> = inner_cmd
                .encode_utf16()
                .flat_map(|c| c.to_le_bytes())
                .collect();
            let encoded = B64.encode(utf16);
            let outer_ps = format!(
                "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile','-WindowStyle','Hidden','-EncodedCommand','{encoded}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
            );
            let status = Command::new("powershell")
                .args([
                    "-NoProfile",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    &outer_ps,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()
                .map_err(|e| format!("Ошибка запроса прав администратора для обновления: {e}"))?;
            drop(staged_lock);
            let _ = fs::remove_file(&staged);
            if status.success() && exe_path.exists() {
                return Ok(UpdateApplyOutcome::RelaunchScheduledBySelf);
            }
            return Err(
                "Не удалось заменить исполняемый файл (отказ UAC или файл заблокирован)"
                    .to_string(),
            );
        }
    }

    #[cfg(target_os = "linux")]
    {
        if bytes.starts_with(b"\x7fELF") {
            use std::os::unix::fs::PermissionsExt;
            let tmp_path = PathBuf::from(format!("{}.new", exe_path.display()));
            if fs::write(&tmp_path, bytes).is_ok() {
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
                if fs::rename(&tmp_path, exe_path).is_ok() {
                    return Ok(UpdateApplyOutcome::RelaunchScheduledBySelf);
                }
                let _ = fs::remove_file(&tmp_path);
            }
            let staged = app_data_dir().join("tachyon.update.bin");
            fs::write(&staged, bytes)
                .map_err(|e| format!("Не удалось сохранить обновление: {e}"))?;
            let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
            let staged_q = staged.to_string_lossy().replace('\'', "'\\''");
            let exe_q = exe_path.to_string_lossy().replace('\'', "'\\''");
            let sh_cmd = format!(
                "install -m 755 '{staged_q}' '{exe_q}' && {{ \
                 SETCAP=$(command -v setcap 2>/dev/null || ([ -x /usr/sbin/setcap ] && echo /usr/sbin/setcap) || ([ -x /sbin/setcap ] && echo /sbin/setcap) || true); \
                 [ -n \"$SETCAP\" ] && \"$SETCAP\" cap_net_admin,cap_net_raw+eip '{exe_q}' || true; }}"
            );
            let status = Command::new("pkexec")
                .args(["sh", "-c", &sh_cmd])
                .status()
                .map_err(|e| format!("Ошибка pkexec при обновлении: {e}"))?;
            let _ = fs::remove_file(&staged);
            if status.success() {
                return Ok(UpdateApplyOutcome::RelaunchScheduledBySelf);
            }
            return Err("Не удалось обновить системный бинарный файл (отказ pkexec)".to_string());
        }
    }

    #[cfg(target_os = "macos")]
    {
        let is_macho = bytes.len() > 4
            && matches!(
                &bytes[..4],
                [0xCF, 0xFA, 0xED, 0xFE]
                    | [0xFE, 0xED, 0xFA, 0xCF]
                    | [0xCA, 0xFE, 0xBA, 0xBE]
                    | [0xBE, 0xBA, 0xFE, 0xCA]
            );
        if is_macho {
            use std::os::unix::fs::PermissionsExt;
            let tmp_path = PathBuf::from(format!("{}.new", exe_path.display()));
            fs::write(&tmp_path, bytes)
                .map_err(|e| format!("Не удалось записать обновление: {e}"))?;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o755));
            fs::rename(&tmp_path, exe_path)
                .map_err(|e| format!("Не удалось обновить Tachyon.app: {e}"))?;
            let sign_target = exe_path
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("app"))
                .unwrap_or(exe_path);
            if sign_target.extension().and_then(|e| e.to_str()) == Some("app") {
                let plist_path = sign_target.join("Contents").join("Info.plist");
                if let Ok(plist_raw) = fs::read_to_string(&plist_path)
                    && plist_raw.contains("<plist")
                {
                    let patched = patch_macos_info_plist(&plist_raw, target_version);
                    let _ = fs::write(&plist_path, patched.as_bytes());
                }
                let res_dir = sign_target.join("Contents").join("Resources");
                let _ = fs::create_dir_all(&res_dir);
                let icns_path = res_dir.join("AppIcon.icns");
                if fs::metadata(&icns_path).map(|m| m.len()).unwrap_or(0) == 0 {
                    let icns_bytes =
                        build_icns_from_png_256(include_bytes!("../assets/AppIcon.png"));
                    let _ = fs::write(&icns_path, &icns_bytes);
                }
            }
            let sign_status = Command::new("/usr/bin/codesign")
                .args(["--force", "--deep", "--sign", "-"])
                .arg(sign_target)
                .status();
            if !matches!(sign_status, Ok(s) if s.success()) {
                return Err("Не удалось подписать обновлённое приложение (codesign)".to_string());
            }
            if sign_target.extension().and_then(|e| e.to_str()) == Some("app") {
                let _ = Command::new("/usr/bin/touch").arg(sign_target).status();
                let _ = Command::new("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister")
                    .args(["-f"])
                    .arg(sign_target)
                    .status();
            }
            return Ok(UpdateApplyOutcome::RelaunchScheduledBySelf);
        }
    }

    let updates_dir = app_data_dir().join("updates");
    let _ = fs::create_dir_all(&updates_dir);
    let safe_name = if clean_name.is_empty() {
        "tachyon-update.bin"
    } else {
        clean_name
    };
    let dest = updates_dir.join(safe_name);
    fs::write(&dest, bytes).map_err(|e| format!("Не удалось сохранить пакет обновления: {e}"))?;
    #[cfg(target_os = "windows")]
    if lower.ends_with(".msi") {
        use std::os::windows::process::CommandExt;
        let script_path = updates_dir.join("apply-msi-update.ps1");
        let log_path = updates_dir.join("msi-update.log");
        let expected_sha = compute_sha256_hex(bytes);
        let script = build_windows_msi_update_script(&dest, exe_path, &log_path, &expected_sha);
        let mut ps_bytes = Vec::with_capacity(3 + script.len());
        ps_bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        ps_bytes.extend_from_slice(script.as_bytes());
        fs::write(&script_path, &ps_bytes)
            .map_err(|e| format!("failed to write MSI updater script: {e}"))?;
        Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
            ])
            .arg(&script_path)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("failed to launch MSI updater: {e}"))?;
        return Ok(UpdateApplyOutcome::HandledByMsiInstaller);
    }
    #[cfg(target_os = "macos")]
    if lower.ends_with(".dmg") {
        let _ = Command::new("/usr/bin/open").arg(&dest).spawn();
    }
    Ok(UpdateApplyOutcome::ManualInstall)
}

fn schedule_relaunch_and_exit(target_exe: &Path) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let escaped_ps = target_exe.to_string_lossy().replace('\'', "''");
        let ps_cmd =
            format!("Start-Sleep -Milliseconds 900; Start-Process -FilePath '{escaped_ps}'");
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }

    #[cfg(not(target_os = "windows"))]
    {
        let escaped = target_exe.to_string_lossy().replace('\'', "'\\''");
        let _ = Command::new("sh")
            .args(["-c", &format!("sleep 1 && exec '{escaped}'")])
            .spawn();
    }

    std::process::exit(0);
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn compute_sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_self_update_script(
    exe_q: &str,
    old_q: &str,
    staged_q: &str,
    expected_sha256: &str,
) -> String {
    let sha_q = expected_sha256.trim().to_ascii_lowercase();
    format!(
        "$ErrorActionPreference='Stop'; \
        try {{ \
            $item = Get-Item -LiteralPath '{staged_q}' -Force; \
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {{ exit 2 }}; \
            $actual = (Get-FileHash -LiteralPath '{staged_q}' -Algorithm SHA256).Hash; \
            if (-not $actual -or $actual -ine '{sha_q}') {{ exit 2 }}; \
            Move-Item -LiteralPath '{exe_q}' -Destination '{old_q}' -Force; \
            Copy-Item -LiteralPath '{staged_q}' -Destination '{exe_q}' -Force; \
            try {{ Unblock-File -LiteralPath '{exe_q}' -ErrorAction SilentlyContinue }} catch {{}}; \
            & icacls.exe '{exe_q}' /reset /Q | Out-Null \
        }} catch {{ \
            if (-not (Test-Path -LiteralPath '{exe_q}') -and (Test-Path -LiteralPath '{old_q}')) {{ \
                Move-Item -LiteralPath '{old_q}' -Destination '{exe_q}' -Force \
            }}; \
            exit 1 \
        }}"
    )
}

#[cfg(any(target_os = "windows", test))]
fn build_windows_msi_update_script(
    msi_path: &Path,
    target_exe: &Path,
    log_path: &Path,
    expected_sha256: &str,
) -> String {
    let msi_q = msi_path.to_string_lossy().replace('\'', "''");
    let exe_q = target_exe.to_string_lossy().replace('\'', "''");
    let log_q = log_path.to_string_lossy().replace('\'', "''");
    let sha_q = expected_sha256.trim().to_ascii_lowercase();
    format!(
        "Start-Sleep -Milliseconds 400\r\n\
         try {{\r\n\
         \x20   $msiItem = Get-Item -LiteralPath '{msi_q}' -Force\r\n\
         \x20   if ($msiItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {{\r\n\
         \x20       Add-Content -LiteralPath '{log_q}' -Value \"$(Get-Date -Format o) msi is a reparse point\" -Encoding UTF8\r\n\
         \x20       exit 2\r\n\
         \x20   }}\r\n\
         \x20   $actualHash = (Get-FileHash -LiteralPath '{msi_q}' -Algorithm SHA256).Hash\r\n\
         \x20   if (-not $actualHash -or $actualHash -ine '{sha_q}') {{\r\n\
         \x20       Add-Content -LiteralPath '{log_q}' -Value \"$(Get-Date -Format o) msi sha256 mismatch\" -Encoding UTF8\r\n\
         \x20       exit 2\r\n\
         \x20   }}\r\n\
         }} catch {{\r\n\
         \x20   try {{ Add-Content -LiteralPath '{log_q}' -Value \"$(Get-Date -Format o) msi verify error: $($_.Exception.Message)\" -Encoding UTF8 }} catch {{}}\r\n\
         \x20   exit 2\r\n\
         }}\r\n\
         $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i', '\"{msi_q}\"', '/passive', '/norestart') -Wait -PassThru\r\n\
         $code = $p.ExitCode\r\n\
         $ts = (Get-Date).ToString('o')\r\n\
         try {{ Add-Content -LiteralPath '{log_q}' -Value \"$ts msiexec exit code: $code\" -Encoding UTF8 }} catch {{}}\r\n\
         if ($code -eq 0 -or $code -eq 3010) {{\r\n\
         \x20   Start-Sleep -Milliseconds 600\r\n\
         \x20   if (-not (Get-Process -Name 'Tachyon' -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath '{exe_q}')) {{\r\n\
         \x20       Start-Process -FilePath '{exe_q}'\r\n\
         \x20   }}\r\n\
         }}\r\n\
         exit $code\r\n"
    )
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct TunReadiness {
    configured: bool,
    ready: bool,
    passive_mode: bool,
    last_error: Option<String>,
}

fn parse_tun_readiness_response(status: u16, body: &str) -> Option<TunReadiness> {
    if !(200..300).contains(&status) {
        return None;
    }
    let doc: Value = serde_json::from_str(body).ok()?;
    let configured = doc.get("configured").and_then(Value::as_bool)?;
    let ready = doc.get("ready").and_then(Value::as_bool).unwrap_or(false);
    let passive_mode = doc
        .get("passive_mode")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let last_error = doc
        .get("last_error")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Some(TunReadiness {
        configured,
        ready,
        passive_mode,
        last_error,
    })
}

async fn query_tun_readiness(secret: &str) -> Option<TunReadiness> {
    let (status, body) = clash_api_request(API_PORT, secret, "GET", "/tachyon/tun/status", None)
        .await
        .ok()?;
    parse_tun_readiness_response(status, &body)
}

fn classify_dns_query_response(
    resp: Result<(u16, String), String>,
) -> crate::recovery::DnsProbeResult {
    match resp {
        Err(_) => crate::recovery::DnsProbeResult::ApiError,
        Ok((200, body)) => {
            let has_answer = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("Answer")
                        .and_then(Value::as_array)
                        .map(|a| !a.is_empty())
                })
                .unwrap_or(false);
            if has_answer {
                crate::recovery::DnsProbeResult::Ok
            } else {
                crate::recovery::DnsProbeResult::NoAnswer
            }
        }
        Ok(_) => crate::recovery::DnsProbeResult::NoAnswer,
    }
}

async fn probe_outbound_tag_delay(secret: &str, tag: &str) -> Result<Option<u64>, ()> {
    let urls = [
        "https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204",
        "https%3A%2F%2Fcp.cloudflare.com%2Fgenerate_204",
    ];
    let enc_tag = core_config::subscription::percent_encode_component(tag);
    let mut api_reachable = false;
    for u in urls {
        let path = format!("/proxies/{enc_tag}/delay?timeout=4000&url={u}");
        if let Ok((status, body)) = clash_api_request(API_PORT, secret, "GET", &path, None).await {
            api_reachable = true;
            if status == 200
                && let Ok(doc) = serde_json::from_str::<Value>(&body)
                && let Some(d) = doc.get("delay").and_then(Value::as_u64)
                && d > 0
            {
                return Ok(Some(d));
            }
        }
    }
    if api_reachable { Ok(None) } else { Err(()) }
}

async fn probe_tunnel_health(
    secret: &str,
    has_primary: bool,
    extra_tags: &[String],
    kill_switch: bool,
) -> crate::recovery::ProbeResult {
    let mut targets: Vec<&str> = Vec::new();
    if has_primary {
        targets.push("PROXY");
    }
    for tag in extra_tags {
        if !tag.is_empty() && !targets.contains(&tag.as_str()) {
            targets.push(tag.as_str());
        }
    }

    if targets.is_empty() {
        if kill_switch {
            return crate::recovery::ProbeResult::Inconclusive;
        }
        let ms = tcp_connect_ms("1.1.1.1", 443, 2500).await;
        return if ms > 0 {
            crate::recovery::ProbeResult::Healthy {
                latency_ms: ms as u64,
            }
        } else {
            crate::recovery::ProbeResult::NoRoute
        };
    }

    let mut any_api_reachable = false;
    let mut primary_latency: Option<u64> = None;
    let mut best_latency: Option<u64> = None;
    let mut failed_tags: Vec<String> = Vec::new();
    for tag in targets {
        match probe_outbound_tag_delay(secret, tag).await {
            Ok(Some(ms)) => {
                any_api_reachable = true;
                if has_primary && tag == "PROXY" {
                    primary_latency = Some(ms);
                }
                best_latency = Some(best_latency.map_or(ms, |cur| cur.min(ms)));
            }
            Ok(None) => {
                any_api_reachable = true;
                failed_tags.push(tag.to_string());
            }
            Err(()) => {
                failed_tags.push(tag.to_string());
            }
        }
    }

    if !any_api_reachable {
        crate::recovery::ProbeResult::LocalApiUnavailable
    } else if failed_tags.is_empty() {
        crate::recovery::ProbeResult::Healthy {
            latency_ms: primary_latency.or(best_latency).unwrap_or(1),
        }
    } else if best_latency.is_some() {
        crate::recovery::ProbeResult::PartialFailure {
            latency_ms: primary_latency.or(best_latency).unwrap_or(1),
            primary_ok: !has_primary || primary_latency.is_some(),
            failed_tags,
        }
    } else {
        crate::recovery::ProbeResult::OutboundFailed
    }
}

async fn probe_proxy_delay(secret: &str) -> Option<u64> {
    probe_outbound_tag_delay(secret, "PROXY")
        .await
        .unwrap_or_default()
}

fn is_current_process_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        #[link(name = "shell32")]
        unsafe extern "system" {
            fn IsUserAnAdmin() -> i32;
        }
        unsafe { IsUserAnAdmin() != 0 }
    }
    #[cfg(target_os = "linux")]
    {
        if unsafe { libc::geteuid() == 0 } {
            return true;
        }
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(hex) = line.strip_prefix("CapEff:")
                    && let Ok(mask) = u64::from_str_radix(hex.trim(), 16)
                {
                    // bit 12 = CAP_NET_ADMIN
                    return (mask & (1u64 << 12)) != 0;
                }
            }
        }
        false
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        unsafe { libc::geteuid() == 0 }
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn is_elevated() -> bool {
    is_current_process_elevated()
}

fn core_pid_path() -> PathBuf {
    app_data_dir().join("core.pid")
}

fn core_err_path() -> PathBuf {
    app_data_dir().join("core.err")
}

fn core_ready_path() -> PathBuf {
    app_data_dir().join("core.ready")
}

fn read_core_pid_file() -> Option<u32> {
    fs::read_to_string(core_pid_path())
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| pid != 0 && pid != std::process::id())
}

fn read_core_err_file() -> Option<String> {
    fs::read_to_string(core_err_path())
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, GetLastError};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE_CODE: u32 = 259;
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return unsafe { GetLastError() } == ERROR_ACCESS_DENIED;
        }
        let mut exit_code: u32 = 0;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe {
            CloseHandle(handle);
        }
        ok != 0 && exit_code == STILL_ACTIVE_CODE
    }
    #[cfg(unix)]
    {
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            true
        } else {
            std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
    }
}

fn terminate_pid(pid: u32) {
    if pid == 0 || pid == std::process::id() {
        return;
    }
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if !handle.is_null() {
            unsafe {
                let _ = TerminateProcess(handle, 1);
                CloseHandle(handle);
            }
        }
    }
    #[cfg(unix)]
    {
        unsafe {
            let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
    }
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn is_tachyon_wintun_iface_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    low.starts_with("tachyon") || low.starts_with("wintun")
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
const MIB_IF_ROW2_FILTER_INTERFACE: u8 = 0x02;

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn is_windows_ndis_filter_name(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    if [
        "lightweight filter",
        "ndis 6 filter",
        "ndis filter",
        "packet scheduler",
        "npcap",
        "winpcap",
        "kaspersky",
        "wfp native mac",
        "wfp 802.3",
        "filter-00",
    ]
    .iter()
    .any(|needle| low.contains(needle))
    {
        return true;
    }
    let bytes = low.as_bytes();
    bytes.len() >= 5
        && bytes[bytes.len() - 5] == b'-'
        && bytes[bytes.len() - 4..].iter().all(u8::is_ascii_digit)
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn is_tachyon_wintun_iface(alias: &str, description: &str) -> bool {
    if is_windows_ndis_filter_name(alias) || is_windows_ndis_filter_name(description) {
        return false;
    }
    let a = alias.trim().to_ascii_lowercase();
    let d = description.trim().to_ascii_lowercase();
    a.starts_with("tachyon")
        || a.starts_with("wintun")
        || d.contains("tachyon tunnel")
        || d.contains("wintun")
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct WindowsTunCandidate {
    if_index: u32,
    luid: u64,
    alias: String,
    description: String,
    oper_up: bool,
    is_filter: bool,
    has_ipv4_if: bool,
    has_expected_ip: bool,
    has_route_0: bool,
    has_route_128: bool,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn select_best_windows_tun_candidate(
    candidates: &[WindowsTunCandidate],
    auto_route: bool,
) -> Option<WindowsTunCandidate> {
    candidates
        .iter()
        .filter(|c| !c.is_filter && is_tachyon_wintun_iface(&c.alias, &c.description))
        .max_by_key(|c| {
            let desc = c.description.trim().to_ascii_lowercase();
            let fully_configured =
                c.has_expected_ip && (!auto_route || (c.has_route_0 && c.has_route_128));
            let exact_desc = desc == "tachyon tunnel" || desc == "wintun userspace tunnel";
            let desc_has_tachyon = desc.contains("tachyon");
            let exact_alias = c.alias.trim().eq_ignore_ascii_case("tachyon");
            (
                fully_configured,
                c.has_expected_ip,
                c.has_ipv4_if,
                c.oper_up,
                exact_desc,
                desc_has_tachyon,
                exact_alias,
            )
        })
        .cloned()
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExpectedWindowsTunV4 {
    ip: std::net::Ipv4Addr,
    prefix_len: u8,
    mtu: u32,
    auto_route: bool,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WindowsTunMissing {
    ip: bool,
    route_0: bool,
    route_128: bool,
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
impl WindowsTunMissing {
    fn is_empty(&self) -> bool {
        !self.ip && !self.route_0 && !self.route_128
    }
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn prefix_to_ipv4_netmask(prefix: u8) -> std::net::Ipv4Addr {
    let bits = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix.min(32))
    };
    std::net::Ipv4Addr::from(bits)
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn parse_ipv4_cidr_str(raw: &str) -> Option<(std::net::Ipv4Addr, u8)> {
    let (ip_s, pfx_s) = raw.trim().split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_s.trim().parse().ok()?;
    let pfx: u8 = pfx_s.trim().parse().ok()?;
    if pfx > 32 {
        return None;
    }
    Some((ip, pfx))
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn extract_expected_windows_tun_v4(cfg: &Value) -> Option<ExpectedWindowsTunV4> {
    let inbounds = cfg.get("inbounds")?.as_array()?;
    let tun = inbounds
        .iter()
        .find(|inb| inb.get("type").and_then(Value::as_str) == Some("tun"))?;
    let mut found = None;
    if let Some(arr) = tun.get("address").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str()
                && let Some(cidr) = parse_ipv4_cidr_str(s)
            {
                found = Some(cidr);
                break;
            }
        }
    }
    if found.is_none() {
        if let Some(s) = tun.get("inet4_address").and_then(Value::as_str) {
            found = parse_ipv4_cidr_str(s);
        } else if let Some(arr) = tun.get("inet4_address").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str()
                    && let Some(cidr) = parse_ipv4_cidr_str(s)
                {
                    found = Some(cidr);
                    break;
                }
            }
        }
    }
    let (ip, prefix_len) = found?;
    let mtu = tun
        .get("mtu")
        .and_then(Value::as_u64)
        .map(|v| (v as u32).clamp(1280, 9000))
        .unwrap_or(1500);
    let auto_route = tun
        .get("auto_route")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    Some(ExpectedWindowsTunV4 {
        ip,
        prefix_len,
        mtu,
        auto_route,
    })
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn windows_tun_missing_requirements(
    has_expected_ip: bool,
    has_route_0: bool,
    has_route_128: bool,
    auto_route: bool,
) -> WindowsTunMissing {
    WindowsTunMissing {
        ip: !has_expected_ip,
        route_0: auto_route && !has_route_0,
        route_128: auto_route && !has_route_128,
    }
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn build_windows_tun_repair_netsh_commands(
    if_index: u32,
    expected: &ExpectedWindowsTunV4,
    missing: WindowsTunMissing,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let idx_str = if_index.to_string();
    if missing.ip {
        let mask = prefix_to_ipv4_netmask(expected.prefix_len);
        cmds.push(vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "set".to_string(),
            "address".to_string(),
            format!("name={if_index}"),
            "source=static".to_string(),
            format!("addr={}", expected.ip),
            format!("mask={mask}"),
        ]);
        cmds.push(vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "set".to_string(),
            "subinterface".to_string(),
            idx_str.clone(),
            format!("mtu={}", expected.mtu),
            "store=active".to_string(),
        ]);
    }
    let gw_str = expected.ip.to_string();
    if missing.route_0 {
        cmds.push(vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "add".to_string(),
            "route".to_string(),
            "0.0.0.0/1".to_string(),
            idx_str.clone(),
            gw_str.clone(),
            "metric=1".to_string(),
            "store=active".to_string(),
        ]);
    }
    if missing.route_128 {
        cmds.push(vec![
            "interface".to_string(),
            "ipv4".to_string(),
            "add".to_string(),
            "route".to_string(),
            "128.0.0.0/1".to_string(),
            idx_str,
            gw_str,
            "metric=1".to_string(),
            "store=active".to_string(),
        ]);
    }
    cmds
}

#[cfg(target_os = "windows")]
fn decode_utf16_nul_local(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[cfg(target_os = "windows")]
#[derive(Clone, Debug)]
struct WindowsTunRuntimeState {
    if_index: u32,
    #[allow(dead_code)]
    luid: u64,
    alias: String,
    #[allow(dead_code)]
    description: String,
    #[allow(dead_code)]
    oper_up: bool,
    has_expected_ip: bool,
    has_route_0: bool,
    has_route_128: bool,
}

#[cfg(target_os = "windows")]
fn inspect_windows_tun_state(expected: &ExpectedWindowsTunV4) -> Option<WindowsTunRuntimeState> {
    use core::ffi::c_void;
    use std::collections::{HashMap, HashSet};
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetIpForwardTable2, GetIpInterfaceTable,
        GetUnicastIpAddressTable, MIB_IF_TABLE2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_TABLE,
        MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    let mut if_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIfTable2(&mut if_ptr) } != NO_ERROR || if_ptr.is_null() {
        return None;
    }
    let mut candidates: Vec<WindowsTunCandidate> = Vec::new();
    let mut luid_to_idx: HashMap<u64, usize> = HashMap::new();
    let count = unsafe { (*if_ptr).NumEntries as usize };
    let rows = unsafe { std::slice::from_raw_parts((*if_ptr).Table.as_ptr(), count) };
    for row in rows {
        let is_filter =
            (row.InterfaceAndOperStatusFlags._bitfield & MIB_IF_ROW2_FILTER_INTERFACE) != 0;
        if is_filter {
            continue;
        }
        let alias = decode_utf16_nul_local(&row.Alias);
        let desc = decode_utf16_nul_local(&row.Description);
        if !is_tachyon_wintun_iface(&alias, &desc) {
            continue;
        }
        let luid = unsafe { row.InterfaceLuid.Value };
        let oper_up = row.OperStatus == IfOperStatusUp;
        let idx = candidates.len();
        luid_to_idx.insert(luid, idx);
        candidates.push(WindowsTunCandidate {
            if_index: row.InterfaceIndex,
            luid,
            alias,
            description: desc,
            oper_up,
            is_filter: false,
            has_ipv4_if: false,
            has_expected_ip: false,
            has_route_0: false,
            has_route_128: false,
        });
    }
    unsafe { FreeMibTable(if_ptr.cast::<c_void>()) };

    if candidates.is_empty() {
        return None;
    }

    let mut ipv4_if_luids: HashSet<u64> = HashSet::new();
    let mut ip_if_ptr: *mut MIB_IPINTERFACE_TABLE = std::ptr::null_mut();
    if unsafe { GetIpInterfaceTable(AF_INET, &mut ip_if_ptr) } == NO_ERROR && !ip_if_ptr.is_null() {
        let icount = unsafe { (*ip_if_ptr).NumEntries as usize };
        let irows = unsafe { std::slice::from_raw_parts((*ip_if_ptr).Table.as_ptr(), icount) };
        for row in irows {
            let luid = unsafe { row.InterfaceLuid.Value };
            if luid_to_idx.contains_key(&luid) {
                ipv4_if_luids.insert(luid);
            }
        }
        unsafe { FreeMibTable(ip_if_ptr.cast::<c_void>()) };
    }
    for c in &mut candidates {
        c.has_ipv4_if = ipv4_if_luids.contains(&c.luid);
    }

    let mut uni_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    if unsafe { GetUnicastIpAddressTable(AF_INET, &mut uni_ptr) } == NO_ERROR && !uni_ptr.is_null()
    {
        let ucount = unsafe { (*uni_ptr).NumEntries as usize };
        let urows = unsafe { std::slice::from_raw_parts((*uni_ptr).Table.as_ptr(), ucount) };
        for row in urows {
            let luid = unsafe { row.InterfaceLuid.Value };
            let Some(&idx) = luid_to_idx.get(&luid) else {
                continue;
            };
            if unsafe { row.Address.si_family } == AF_INET {
                let raw = unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr };
                let ip = Ipv4Addr::from(raw.to_ne_bytes());
                if ip == expected.ip && row.OnLinkPrefixLength == expected.prefix_len {
                    candidates[idx].has_expected_ip = true;
                }
            }
        }
        unsafe { FreeMibTable(uni_ptr.cast::<c_void>()) };
    }

    let mut fwd_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut fwd_ptr) } == NO_ERROR && !fwd_ptr.is_null() {
        let fcount = unsafe { (*fwd_ptr).NumEntries as usize };
        let frows = unsafe { std::slice::from_raw_parts((*fwd_ptr).Table.as_ptr(), fcount) };
        for row in frows {
            let luid = unsafe { row.InterfaceLuid.Value };
            let Some(&idx) = luid_to_idx.get(&luid) else {
                continue;
            };
            if row.DestinationPrefix.PrefixLength != 1 {
                continue;
            }
            if unsafe { row.DestinationPrefix.Prefix.si_family } == AF_INET {
                let raw = unsafe { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr };
                let net = Ipv4Addr::from(raw.to_ne_bytes());
                if net == Ipv4Addr::new(0, 0, 0, 0) {
                    candidates[idx].has_route_0 = true;
                } else if net == Ipv4Addr::new(128, 0, 0, 0) {
                    candidates[idx].has_route_128 = true;
                }
            }
        }
        unsafe { FreeMibTable(fwd_ptr.cast::<c_void>()) };
    }

    let best = select_best_windows_tun_candidate(&candidates, expected.auto_route)?;
    Some(WindowsTunRuntimeState {
        if_index: best.if_index,
        luid: best.luid,
        alias: best.alias,
        description: best.description,
        oper_up: best.oper_up,
        has_expected_ip: best.has_expected_ip,
        has_route_0: best.has_route_0,
        has_route_128: best.has_route_128,
    })
}

#[cfg(target_os = "windows")]
fn wait_for_windows_wintun_teardown(timeout: Duration) {
    use core::ffi::c_void;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, MIB_IF_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    let deadline = Instant::now() + timeout;
    loop {
        let mut still_up = false;
        let mut if_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut if_ptr) } == NO_ERROR && !if_ptr.is_null() {
            let count = unsafe { (*if_ptr).NumEntries as usize };
            let rows = unsafe { std::slice::from_raw_parts((*if_ptr).Table.as_ptr(), count) };
            for row in rows {
                if row.OperStatus != IfOperStatusUp {
                    continue;
                }
                if (row.InterfaceAndOperStatusFlags._bitfield & MIB_IF_ROW2_FILTER_INTERFACE) != 0 {
                    continue;
                }
                let alias = decode_utf16_nul_local(&row.Alias);
                let desc = decode_utf16_nul_local(&row.Description);
                if is_tachyon_wintun_iface(&alias, &desc) {
                    still_up = true;
                    break;
                }
            }
            unsafe { FreeMibTable(if_ptr.cast::<c_void>()) };
        }
        if !still_up || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(75));
    }
}

#[cfg(target_os = "windows")]
fn run_netsh_windows_retry(args: &[String], attempts: usize, delay_ms: u64) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let mut last_err = String::new();
    for attempt in 0..attempts.max(1) {
        match Command::new("netsh")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) if out.status.success() => return Ok(()),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let detail = if !stderr.is_empty() {
                    stderr
                } else if !stdout.is_empty() {
                    stdout
                } else {
                    format!("exit {}", out.status)
                };
                last_err = format!("netsh {} failed: {detail}", args.join(" "));
            }
            Err(e) => {
                last_err = format!("netsh {} spawn error: {e}", args.join(" "));
            }
        }
        if attempt + 1 < attempts.max(1) {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
    }
    Err(last_err)
}

#[cfg(target_os = "windows")]
fn ensure_windows_tun_configured(cfg: &Value) -> Result<Option<String>, String> {
    let Some(expected) = extract_expected_windows_tun_v4(cfg) else {
        return Ok(None);
    };
    let mut state = None;
    for attempt in 0..6 {
        state = inspect_windows_tun_state(&expected);
        if state.is_some() {
            break;
        }
        if attempt + 1 < 6 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    let Some(initial) = state else {
        return Ok(None);
    };
    let missing = windows_tun_missing_requirements(
        initial.has_expected_ip,
        initial.has_route_0,
        initial.has_route_128,
        expected.auto_route,
    );
    if missing.is_empty() {
        return Ok(None);
    }
    let cmds = build_windows_tun_repair_netsh_commands(initial.if_index, &expected, missing);
    for cmd in cmds {
        if let Err(err) = run_netsh_windows_retry(&cmd, 5, 150) {
            let _ = err;
        }
    }
    let mut after = initial.clone();
    for attempt in 0..3 {
        if let Some(st) = inspect_windows_tun_state(&expected) {
            after = st;
            let rem = windows_tun_missing_requirements(
                after.has_expected_ip,
                after.has_route_0,
                after.has_route_128,
                expected.auto_route,
            );
            if rem.is_empty() {
                return Ok(Some(format!(
                    "windows_tun: repaired missing IP/routes on if_index={} alias='{}'",
                    after.if_index, after.alias
                )));
            }
        }
        if attempt + 1 < 3 {
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    Err(format!(
        "Wintun-адаптер (if_index={}, alias='{}') остался без IPv4/маршрутов после настройки",
        after.if_index, after.alias
    ))
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn is_orphaned_tachyon_route(
    prefix_len: u8,
    dest: IpAddr,
    next_hop: IpAddr,
    iface_name: Option<&str>,
) -> bool {
    let _ = prefix_len;
    if dest.is_loopback() {
        return false;
    }
    let is_tun_gw = match next_hop {
        IpAddr::V4(v4) => v4 == std::net::Ipv4Addr::new(172, 19, 0, 1),
        IpAddr::V6(v6) => v6 == std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1),
    };
    if is_tun_gw {
        return true;
    }
    iface_name.is_some_and(is_tachyon_wintun_iface_name)
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn should_reset_tcp_row_on_tun_stop(
    local_ip: std::net::Ipv4Addr,
    remote_ip: std::net::Ipv4Addr,
    state: u32,
) -> bool {
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    if state != MIB_TCP_STATE_ESTAB || local_ip.is_loopback() || remote_ip.is_loopback() {
        return false;
    }
    let lo = local_ip.octets();
    let ro = remote_ip.octets();
    let local_on_tun = lo[0] == 172 && lo[1] == 19 && lo[2] == 0;
    let remote_in_fakeip = ro[0] == 198 && (ro[1] == 18 || ro[1] == 19);
    local_on_tun || remote_in_fakeip
}

#[cfg(target_os = "windows")]
fn cleanup_orphaned_wintun_routes_native() -> bool {
    use core::ffi::c_void;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        DeleteIpForwardEntry2, FreeMibTable, GetIfTable2, GetIpForwardTable2, MIB_IF_TABLE2,
        MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

    fn decode_addr(sa: &SOCKADDR_INET) -> Option<IpAddr> {
        let family = unsafe { sa.si_family };
        if family == AF_INET {
            let raw = unsafe { sa.Ipv4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(raw.to_ne_bytes())))
        } else if family == AF_INET6 {
            let octets = unsafe { sa.Ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        } else {
            None
        }
    }

    let mut if_names: HashMap<u64, (String, String)> = HashMap::new();
    let mut if_ptr: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIfTable2(&mut if_ptr) } == NO_ERROR && !if_ptr.is_null() {
        let count = unsafe { (*if_ptr).NumEntries as usize };
        let rows = unsafe { std::slice::from_raw_parts((*if_ptr).Table.as_ptr(), count) };
        for row in rows {
            if (row.InterfaceAndOperStatusFlags._bitfield & MIB_IF_ROW2_FILTER_INTERFACE) != 0 {
                continue;
            }
            let luid = unsafe { row.InterfaceLuid.Value };
            let alias = decode_utf16_nul_local(&row.Alias);
            let desc = decode_utf16_nul_local(&row.Description);
            if_names.insert(luid, (alias, desc));
        }
        unsafe { FreeMibTable(if_ptr.cast::<c_void>()) };
    }

    let mut fwd_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut fwd_ptr) } != NO_ERROR || fwd_ptr.is_null() {
        return false;
    }
    let count = unsafe { (*fwd_ptr).NumEntries as usize };
    let rows = unsafe { std::slice::from_raw_parts((*fwd_ptr).Table.as_ptr(), count) };
    for row in rows {
        let Some(dest) = decode_addr(&row.DestinationPrefix.Prefix) else {
            continue;
        };
        let Some(next_hop) = decode_addr(&row.NextHop) else {
            continue;
        };
        let luid = unsafe { row.InterfaceLuid.Value };
        let entry = if_names.get(&luid);
        let alias = entry.map(|(a, _)| a.as_str());
        let matches_desc = entry.is_some_and(|(a, d)| is_tachyon_wintun_iface(a, d));
        if is_orphaned_tachyon_route(row.DestinationPrefix.PrefixLength, dest, next_hop, alias)
            || (!dest.is_loopback() && matches_desc)
        {
            unsafe {
                let _ = DeleteIpForwardEntry2(row);
            }
        }
    }
    unsafe { FreeMibTable(fwd_ptr.cast::<c_void>()) };
    true
}

#[cfg(target_os = "windows")]
fn reset_stale_tun_tcp_connections_windows() {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_LH, MIB_TCPROW_LH_0, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, SetTcpEntry, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;

    const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

    let mut size: u32 = 0;
    let _ = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            u32::from(AF_INET),
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return;
    }
    for _ in 0..3 {
        let mut buf = vec![0u8; size as usize];
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER {
            continue;
        }
        if rc != NO_ERROR || buf.len() < std::mem::size_of::<u32>() {
            return;
        }
        let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
        let count = table.dwNumEntries as usize;
        let header_size = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let needed = header_size.saturating_add(count.saturating_mul(row_size));
        if needed > buf.len() {
            return;
        }
        let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
        for row in rows {
            let local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            if should_reset_tcp_row_on_tun_stop(local_ip, remote_ip, row.dwState) {
                let del_row = MIB_TCPROW_LH {
                    Anonymous: MIB_TCPROW_LH_0 {
                        dwState: MIB_TCP_STATE_DELETE_TCB,
                    },
                    dwLocalAddr: row.dwLocalAddr,
                    dwLocalPort: row.dwLocalPort,
                    dwRemoteAddr: row.dwRemoteAddr,
                    dwRemotePort: row.dwRemotePort,
                };
                unsafe {
                    let _ = SetTcpEntry(&del_row);
                }
            }
        }
        return;
    }
}

fn cleanup_orphaned_wintun_routes() {
    #[cfg(target_os = "windows")]
    {
        if read_core_pid_file().is_some_and(is_pid_alive) {
            return;
        }
        if !cleanup_orphaned_wintun_routes_native() {
            use std::os::windows::process::CommandExt;
            for prefix in [("0.0.0.0", "128.0.0.0"), ("128.0.0.0", "128.0.0.0")] {
                let _ = Command::new("route")
                    .args(["delete", prefix.0, "mask", prefix.1, "172.19.0.1"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        }
        reset_stale_tun_tcp_connections_windows();
    }
}

fn cleanup_orphaned_macos_routes() {
    #[cfg(target_os = "macos")]
    {
        if read_core_pid_file().is_some_and(is_pid_alive) {
            return;
        }
        if let Ok(out) = Command::new("/usr/sbin/netstat")
            .args(["-rn", "-f", "inet"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let has_utun_split = text.lines().any(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                cols.len() >= 4
                    && (cols[0] == "0/1" || cols[0] == "128.0/1")
                    && cols.iter().any(|c| c.starts_with("utun"))
            });
            if has_utun_split {
                if macos_helper::status().0 {
                    macos_helper::stop_tunnel();
                } else {
                    for net in ["0.0.0.0/1", "128.0.0.0/1", "198.18.0.0/15"] {
                        let _ = Command::new("/sbin/route")
                            .args(["-n", "delete", "-net", net])
                            .status();
                    }
                }
            }
        }
    }
}

async fn stop_worker_process(mut child_opt: Option<Child>, pid_opt: Option<u32>) {
    let stop_file = app_data_dir().join("config.stop");
    let _ = fs::write(&stop_file, b"1");

    // Ждём штатного завершения `--run-core` (`bx.shutdown_wait` с watchdog до 20 с).
    // Файл `config.stop` не удаляется, пока процесс не завершится.
    let mut exited = false;
    for _ in 0..220 {
        let child_done = match child_opt.as_mut() {
            Some(c) => matches!(c.try_wait(), Ok(Some(_))),
            None => true,
        };
        let pid_done = match pid_opt {
            Some(pid) => !is_pid_alive(pid),
            None => true,
        };
        if child_done && pid_done {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    if !exited {
        if let Some(pid) = pid_opt {
            terminate_pid(pid);
        }
        if let Some(mut c) = child_opt.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        for _ in 0..20 {
            if pid_opt.is_none_or(|p| !is_pid_alive(p)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    } else if let Some(mut c) = child_opt.take() {
        let _ = c.wait();
    }

    let still_alive = pid_opt.is_some_and(is_pid_alive);
    if !still_alive {
        let _ = fs::remove_file(&stop_file);
        let _ = fs::remove_file(core_pid_path());
    }
}

fn is_fakeip_pool_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 198 && (o[1] == 18 || o[1] == 19)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            (first & 0xffc0) == 0xfc00
        }
    }
}

async fn detect_upstream_fakeip() -> bool {
    for host in ["cloudflare.com", "google.com"] {
        if let Ok(Ok(addrs)) = tokio::time::timeout(
            Duration::from_millis(350),
            tokio::net::lookup_host((host, 443)),
        )
        .await
            && addrs.into_iter().any(|sa| is_fakeip_pool_addr(sa.ip()))
        {
            return true;
        }
    }
    false
}

pub fn parse_log_level_rank(level: &str) -> u8 {
    match level.trim().to_ascii_lowercase().as_str() {
        "all" | "trace" => 0,
        "debug" => 1,
        "info" => 2,
        "warn" | "warning" => 3,
        "error" | "err" => 4,
        "fatal" | "panic" => 5,
        _ => 2,
    }
}

pub fn extract_log_line_rank(line: &str) -> Option<u8> {
    for (tag, rank) in [
        ("[TRACE]", 0u8),
        ("[DEBUG]", 1u8),
        ("[INFO]", 2u8),
        ("[WARNING]", 3u8),
        ("[WARN]", 3u8),
        ("[ERROR]", 4u8),
        ("[FATAL]", 5u8),
    ] {
        if line.contains(tag) {
            return Some(rank);
        }
    }
    None
}

fn normalize_log_dedupe_key(line: &str) -> &str {
    let trimmed = line.trim();
    if let Some(bracket_idx) = trimmed.find('[') {
        let prefix = trimmed[..bracket_idx].trim();
        if !prefix.is_empty()
            && prefix.chars().any(|c| c.is_ascii_digit())
            && prefix.chars().all(|c| {
                c.is_ascii_digit()
                    || matches!(c, '-' | ':' | '.' | '/' | 'T' | 'Z' | '+' | ' ' | ',')
            })
        {
            return &trimmed[bracket_idx..];
        }
    }
    trimmed
}

fn is_noisy_reject_line(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("rejected by rule") || lower.contains("dropped by rule")
}

pub fn collapse_repeated_log_lines(lines: &[&str]) -> Vec<String> {
    enum Entry<'a> {
        Normal {
            line: &'a str,
            key: &'a str,
            count: usize,
        },
        NoisySlot(Option<usize>),
    }

    struct NoisyGroup<'a> {
        line: &'a str,
        count: usize,
        last_slot_idx: usize,
    }

    let mut entries: Vec<Entry<'_>> = Vec::with_capacity(lines.len());
    let mut noisy_map: HashMap<&str, usize> = HashMap::new();
    let mut noisy_groups: Vec<NoisyGroup<'_>> = Vec::new();

    for &raw_line in lines {
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        let key = normalize_log_dedupe_key(line);
        if is_noisy_reject_line(key) {
            let slot_idx = entries.len();
            if let Some(&gid) = noisy_map.get(key) {
                let prev_slot = noisy_groups[gid].last_slot_idx;
                if let Some(Entry::NoisySlot(s)) = entries.get_mut(prev_slot) {
                    *s = None;
                }
                noisy_groups[gid].line = line;
                noisy_groups[gid].count += 1;
                noisy_groups[gid].last_slot_idx = slot_idx;
                entries.push(Entry::NoisySlot(Some(gid)));
            } else {
                let gid = noisy_groups.len();
                noisy_groups.push(NoisyGroup {
                    line,
                    count: 1,
                    last_slot_idx: slot_idx,
                });
                noisy_map.insert(key, gid);
                entries.push(Entry::NoisySlot(Some(gid)));
            }
        } else if let Some(Entry::Normal {
            line: prev_line,
            key: prev_key,
            count,
        }) = entries.last_mut()
            && *prev_key == key
        {
            *prev_line = line;
            *count += 1;
        } else {
            entries.push(Entry::Normal {
                line,
                key,
                count: 1,
            });
        }
    }

    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        match entry {
            Entry::Normal { line, count, .. } => {
                if count > 1 {
                    out.push(format!("{line} (×{count})"));
                } else {
                    out.push(line.to_string());
                }
            }
            Entry::NoisySlot(Some(gid)) => {
                let g = &noisy_groups[gid];
                if g.count > 1 {
                    out.push(format!("{} (×{})", g.line, g.count));
                } else {
                    out.push(g.line.to_string());
                }
            }
            Entry::NoisySlot(None) => {}
        }
    }
    out
}

pub fn filter_log_lines(lines: &[&str], max_lines: usize, min_level: &str) -> String {
    let min_rank = parse_log_level_rank(min_level);
    let kept: Vec<&str> = if min_rank == 0 {
        lines.to_vec()
    } else {
        let mut v = Vec::new();
        let mut last_rank: Option<u8> = None;
        for &line in lines {
            if let Some(r) = extract_log_line_rank(line) {
                last_rank = Some(r);
                if r >= min_rank {
                    v.push(line);
                }
            } else if last_rank.is_none_or(|r| r >= min_rank) {
                v.push(line);
            }
        }
        v
    };
    let collapsed = collapse_repeated_log_lines(&kept);
    let start = collapsed.len().saturating_sub(max_lines);
    collapsed[start..].join("\n")
}

fn merge_log_tail_with_core_err(
    lines: &[&str],
    core_err: Option<&str>,
    max_lines: usize,
    min_level: &str,
) -> String {
    let err_trimmed = core_err.map(str::trim).filter(|s| !s.is_empty());
    if let Some(err) = err_trimmed
        && !lines.iter().any(|l| l.contains(err))
    {
        let worker_line = format_client_log_line("ERROR", &format!("worker: {err}"));
        let mut all_lines = Vec::with_capacity(lines.len() + 1);
        all_lines.extend_from_slice(lines);
        all_lines.push(worker_line.as_str());
        return filter_log_lines(&all_lines, max_lines, min_level);
    }
    filter_log_lines(lines, max_lines, min_level)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn extract_windows_tun_warn_detail(recent_warns: &[String]) -> Option<String> {
    const MARKERS: &[&str] = &[
        "wintun",
        "swdevice",
        "setupcopy",
        "failed to open tun",
        "continuing in passive mode",
        "tun-in",
        "wintun.sys",
    ];
    for line in recent_warns.iter().rev().take(32) {
        let lower = line.to_ascii_lowercase();
        if MARKERS.iter().any(|m| lower.contains(m)) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub fn detect_passive_tun_error(root: &Value) -> Option<String> {
    let has_tun = root
        .get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter()
                .any(|ib| ib.get("type").and_then(Value::as_str) == Some("tun"))
        });
    if !has_tun {
        return None;
    }

    #[cfg(target_os = "windows")]
    if core_runtime::inbound::tun::active_win_outbound_if_index().is_none() {
        let recent_warns = core_runtime::logging::recent(core_runtime::logging::Level::Warn);
        if let Some(detail) = extract_windows_tun_warn_detail(&recent_warns) {
            return Some(format!(
                "Не удалось открыть виртуальный адаптер Wintun ({detail})"
            ));
        }
        return Some(
            "Не удалось открыть виртуальный адаптер Wintun (ошибка драйвера или прав)".to_string(),
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        let recent_warns = core_runtime::logging::recent(core_runtime::logging::Level::Warn);
        for line in recent_warns.iter().rev().take(24) {
            let lower = line.to_ascii_lowercase();
            if lower.contains("failed to open utun")
                || lower.contains("failed to open tun")
                || lower.contains("failed to register utun")
                || lower.contains("continuing in passive mode")
            {
                return Some(format!(
                    "Нет прав на создание виртуального TUN-интерфейса ({line}). Выдайте права администратора / установите службу или переключитесь в режим «Системный прокси»."
                ));
            }
        }
    }

    None
}

struct SpawnedWorker {
    child: Option<Child>,
    pid: Option<u32>,
    macos_helper: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_helper: bool,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    windows_helper: bool,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn is_core_runtime_owned_filename(name: &str) -> bool {
    matches!(
        name,
        "core.pid" | "core.err" | "config.stop" | "tachyon-core.log" | "cache.db"
    ) || name.starts_with("cache.db.")
        || name.starts_with("cache.db-")
        || name.starts_with("tachyon-core.log.")
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn is_ephemeral_lock_or_marker_filename(name: &str) -> bool {
    matches!(
        name,
        "cache.db.lock" | "core.pid" | "core.err" | "config.stop"
    )
}

#[cfg(unix)]
pub fn fix_data_dir_files_ownership(data_dir: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Ok(c_dir) = CString::new(data_dir.as_os_str().as_bytes()) else {
        return;
    };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(c_dir.as_ptr(), &mut st) } != 0 || st.st_uid == 0 {
        return;
    }
    let Ok(entries) = fs::read_dir(data_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_core_runtime_owned_filename(name_str) {
            continue;
        }
        let p = entry.path();
        if let Ok(c_file) = CString::new(p.as_os_str().as_bytes()) {
            unsafe {
                let _ = libc::chown(c_file.as_ptr(), st.st_uid, st.st_gid);
            }
        }
    }
}

/// Self-heal leftover root-owned runtime/cache files in a user-owned data directory
/// before starting `tachyon-core` in unprivileged mode (e.g. after upgrading from a
/// release where the TUN helper left `cache.db.lock`, `.ephemeral`, or `.volatile`
/// owned by root).
#[cfg(unix)]
fn reclaim_unwritable_runtime_files_for_user(data_dir: &Path) {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let my_uid = unsafe { libc::geteuid() };
    if my_uid == 0 {
        return;
    }
    let Ok(dir_meta) = fs::metadata(data_dir) else {
        return;
    };
    if dir_meta.uid() != my_uid {
        return;
    }
    let Ok(entries) = fs::read_dir(data_dir) else {
        return;
    };
    let pid = std::process::id();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !is_core_runtime_owned_filename(name_str) {
            continue;
        }
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.uid() == my_uid {
            continue;
        }
        let needs_reclaim = fs::OpenOptions::new()
            .write(true)
            .open(&p)
            .err()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        if !needs_reclaim {
            continue;
        }
        if is_ephemeral_lock_or_marker_filename(name_str) {
            let _ = fs::remove_file(&p);
            continue;
        }
        match fs::read(&p) {
            Ok(bytes) => {
                let tmp = data_dir.join(format!(".reclaim-{pid}-{name_str}"));
                let _ = fs::remove_file(&tmp);
                let write_ok = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp)
                    .and_then(|mut f| std::io::Write::write_all(&mut f, &bytes))
                    .is_ok();
                if write_ok {
                    if fs::rename(&tmp, &p).is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                } else {
                    let _ = fs::remove_file(&tmp);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let _ = fs::remove_file(&p);
            }
            Err(_) => {}
        }
    }
}

#[cfg_attr(not(any(unix, target_os = "windows")), allow(dead_code))]
fn sanitize_helper_root_config(root: &mut Value, base_dir: &Path) -> Result<(), String> {
    let is_under_base = |raw: &str| -> bool {
        let p = Path::new(raw);
        if p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return false;
        }
        p.starts_with(base_dir)
    };
    if let Some(log_obj) = root.get_mut("log").and_then(Value::as_object_mut) {
        let safe_log = base_dir.join("tachyon-core.log");
        let keep = log_obj
            .get("output")
            .and_then(Value::as_str)
            .is_some_and(is_under_base);
        if !keep {
            log_obj.insert("output".to_string(), json!(safe_log.to_string_lossy()));
        }
    }
    if let Some(exp) = root.get_mut("experimental").and_then(Value::as_object_mut) {
        if let Some(ca) = exp.get_mut("clash_api").and_then(Value::as_object_mut) {
            let port = ca
                .get("external_controller")
                .and_then(Value::as_str)
                .and_then(|s| s.rsplit_once(':'))
                .and_then(|(_, p)| p.parse::<u16>().ok())
                .filter(|&p| p >= 1024)
                .unwrap_or(API_PORT);
            ca.insert(
                "external_controller".to_string(),
                json!(format!("127.0.0.1:{port}")),
            );
        }
        if let Some(cf) = exp.get_mut("cache_file").and_then(Value::as_object_mut) {
            let safe_cache = base_dir.join("cache.db");
            let keep = cf
                .get("path")
                .and_then(Value::as_str)
                .is_some_and(is_under_base);
            if !keep {
                cf.insert("path".to_string(), json!(safe_cache.to_string_lossy()));
            }
        }
    }
    if let Some(inbounds) = root.get_mut("inbounds").and_then(Value::as_array_mut) {
        for ib in inbounds {
            if let Some(obj) = ib.as_object_mut()
                && obj.get("type").and_then(Value::as_str) != Some("tun")
            {
                let port = obj.get("listen_port").and_then(Value::as_u64).unwrap_or(0);
                if !(1024..=65535).contains(&port) {
                    return Err("Недопустимый порт прослушивания в конфиге".to_string());
                }
                let listen = obj
                    .get("listen")
                    .and_then(Value::as_str)
                    .unwrap_or("127.0.0.1");
                if listen != "127.0.0.1" && listen != "0.0.0.0" {
                    obj.insert("listen".to_string(), json!("127.0.0.1"));
                }
            }
        }
    }
    Ok(())
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn service_ipc_dir_sddl() -> &'static str {
    // Полный доступ только SYSTEM и Administrators; интерактивный пользователь — только чтение.
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;IU)"
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn service_ipc_file_sddl() -> &'static str {
    "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;IU)"
}

#[cfg(target_os = "windows")]
fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(target_os = "windows")]
fn apply_path_sddl(path: &Path, sddl: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err("ConvertStringSecurityDescriptorToSecurityDescriptorW failed".to_string());
    }

    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl_ptr: *mut ACL = std::ptr::null_mut();
    let dacl_ok = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl_ptr, &mut dacl_defaulted)
    };
    if dacl_ok == 0 || dacl_present == 0 || dacl_ptr.is_null() {
        unsafe {
            let _ = LocalFree(sd);
        }
        return Err("GetSecurityDescriptorDacl failed".to_string());
    }

    let path_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let rc = unsafe {
        SetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl_ptr,
            std::ptr::null(),
        )
    };
    unsafe {
        let _ = LocalFree(sd);
    }
    if rc != ERROR_SUCCESS {
        return Err(format!("SetNamedSecurityInfoW error={rc}"));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn load_and_validate_windows_helper_config(cfg_str: &str) -> Result<(Value, PathBuf), String> {
    use std::ffi::OsStr;
    let raw_path = Path::new(cfg_str);
    if is_reparse_point(raw_path) {
        return Err("Файл конфигурации не должен быть символьной ссылкой".to_string());
    }
    if let Some(parent) = raw_path.parent()
        && is_reparse_point(parent)
    {
        return Err("Каталог конфигурации не должен быть символьной ссылкой".to_string());
    }
    let canon = fs::canonicalize(cfg_str)
        .map_err(|e| format!("Не найден файл конфигурации {cfg_str}: {e}"))?;
    if canon.file_name() != Some(OsStr::new("config.json")) {
        return Err("Недопустимое имя файла конфигурации".to_string());
    }
    let meta = fs::metadata(&canon)
        .map_err(|e| format!("Не удалось прочитать метаданные конфига: {e}"))?;
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return Err("Некорректный размер файла конфигурации".to_string());
    }
    let raw = fs::read_to_string(&canon).map_err(|e| format!("Ошибка чтения конфигурации: {e}"))?;
    core_config::check_str(&raw).map_err(|e| format!("Ошибка валидации конфигурации: {e}"))?;
    let mut root: Value =
        serde_json::from_str(&raw).map_err(|e| format!("Ошибка разбора JSON конфигурации: {e}"))?;
    let base_dir = canon
        .parent()
        .ok_or_else(|| "Некорректный каталог конфигурации".to_string())?
        .to_path_buf();
    sanitize_helper_root_config(&mut root, &base_dir)?;
    let sanitized = serde_json::to_string(&root)
        .map_err(|e| format!("Ошибка сериализации конфигурации: {e}"))?;
    core_config::check_str(&sanitized)
        .map_err(|e| format!("Ошибка валидации конфигурации: {e}"))?;
    Ok((root, base_dir))
}

#[cfg(target_os = "windows")]
mod windows_helper {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use core_runtime::BoxInstance;
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
    use tokio::net::TcpListener;

    pub const SERVICE_NAME: &str = "TachyonService";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct HelperEndpoint {
        port: u16,
        token: String,
        pid: u32,
        version: String,
        mode: String,
    }

    pub fn service_ipc_path() -> PathBuf {
        let base = std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        PathBuf::from(base).join("Tachyon").join("service-ipc.json")
    }

    pub fn session_ipc_path() -> PathBuf {
        super::app_data_dir().join(format!("win-helper-{}.json", std::process::id()))
    }

    pub fn cleanup_stale_session_files() {
        let dir = super::app_data_dir();
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s
                .strip_prefix("win-helper-")
                .and_then(|r| r.strip_suffix(".json"))
                && let Ok(pid) = rest.parse::<u32>()
                && !super::is_pid_alive(pid)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    fn read_endpoint(path: &Path) -> Option<HelperEndpoint> {
        if super::is_reparse_point(path) {
            return None;
        }
        if let Some(parent) = path.parent()
            && super::is_reparse_point(parent)
        {
            return None;
        }
        let raw = fs::read_to_string(path).ok()?;
        let ep: HelperEndpoint = serde_json::from_str(raw.trim()).ok()?;
        if ep.port == 0 || ep.token.is_empty() {
            return None;
        }
        Some(ep)
    }

    fn write_endpoint_atomic(
        path: &Path,
        ep: &HelperEndpoint,
        harden_acl: bool,
    ) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            if super::is_reparse_point(parent) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "IPC directory must not be a reparse point",
                ));
            }
            fs::create_dir_all(parent)?;
            if harden_acl {
                let _ = super::apply_path_sddl(parent, super::service_ipc_dir_sddl());
            }
        }
        if super::is_reparse_point(path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "IPC file must not be a reparse point",
            ));
        }
        let body = serde_json::to_string(ep).unwrap_or_default();
        let tmp = path.with_extension("json.tmp");
        if super::is_reparse_point(&tmp) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "IPC temp file must not be a reparse point",
            ));
        }
        fs::write(&tmp, body.as_bytes())?;
        if fs::rename(&tmp, path).is_err() {
            fs::write(path, body.as_bytes())?;
            let _ = fs::remove_file(&tmp);
        }
        if harden_acl {
            let _ = super::apply_path_sddl(path, super::service_ipc_file_sddl());
        }
        Ok(())
    }

    fn endpoint_request(
        ep: &HelperEndpoint,
        mut req: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        if let Some(obj) = req.as_object_mut() {
            obj.insert("token".to_string(), json!(ep.token));
        }
        let addr: SocketAddr = format!("127.0.0.1:{}", ep.port)
            .parse()
            .map_err(|e| format!("Некорректный адрес службы Windows: {e}"))?;
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .map_err(|e| format!("Служба Windows не отвечает ({e})"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let line = format!("{req}\n");
        stream
            .write_all(line.as_bytes())
            .map_err(|e| format!("Ошибка записи в IPC службы Windows: {e}"))?;
        let _ = stream.flush();

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .by_ref()
            .take(64 * 1024)
            .read_line(&mut resp_line)
            .map_err(|e| format!("Таймаут ответа службы Windows: {e}"))?;
        serde_json::from_str::<Value>(resp_line.trim())
            .map_err(|e| format!("Некорректный ответ службы Windows: {e}"))
    }

    fn ping_endpoint(path: &Path, timeout: Duration) -> Option<(HelperEndpoint, Option<String>)> {
        let ep = read_endpoint(path)?;
        let resp = endpoint_request(&ep, json!({ "cmd": "ping" }), timeout).ok()?;
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let ver = resp
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_string)
                .or_else(|| (!ep.version.is_empty()).then(|| ep.version.clone()));
            Some((ep, ver))
        } else {
            None
        }
    }

    fn active_endpoint() -> Option<(HelperEndpoint, bool)> {
        if let Some((ep, _)) = ping_endpoint(&service_ipc_path(), Duration::from_millis(450)) {
            return Some((ep, true));
        }
        if let Some((ep, _)) = ping_endpoint(&session_ipc_path(), Duration::from_millis(450)) {
            return Some((ep, false));
        }
        None
    }

    pub fn service_status() -> (bool, Option<String>) {
        if let Some((_, ver)) = ping_endpoint(&service_ipc_path(), Duration::from_millis(450)) {
            (true, ver)
        } else {
            (false, None)
        }
    }

    pub fn active_mode() -> Option<&'static str> {
        match active_endpoint() {
            Some((_, true)) => Some("service"),
            Some((_, false)) => Some("session"),
            None => None,
        }
    }

    pub fn ensure_running() -> Result<(), String> {
        if active_endpoint().is_some() {
            return Ok(());
        }
        let ipc_path = session_ipc_path();
        let _ = fs::remove_file(&ipc_path);

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let params = format!(
            "--windows-helper --ipc-file \"{}\" --parent-pid {}",
            super::escape_win_cmd_arg(&ipc_path.to_string_lossy()),
            std::process::id()
        );
        let launched_pid = super::launch_windows_elevated_with_params_sync(&exe, &params, false)?;

        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline {
            if ping_endpoint(&ipc_path, Duration::from_millis(450)).is_some() {
                return Ok(());
            }
            if let Some(pid) = launched_pid
                && !super::is_pid_alive(pid)
                && Instant::now() + Duration::from_secs(22) < deadline
            {
                return Err("Сессионная служба TUN завершилась при запуске".to_string());
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        Err("Таймаут запуска сессионной службы Windows".to_string())
    }

    pub fn start_tunnel(cfg_path: &Path) -> Result<Option<u32>, String> {
        let Some((ep, _)) = active_endpoint() else {
            return Err("Привилегированная служба Windows не запущена".to_string());
        };
        let resp = endpoint_request(
            &ep,
            json!({
                "cmd": "start",
                "config_path": cfg_path.to_string_lossy()
            }),
            Duration::from_secs(35),
        )?;
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            let pid = resp
                .get("pid")
                .and_then(Value::as_u64)
                .map(|p| p as u32)
                .or(Some(ep.pid));
            Ok(pid)
        } else {
            Err(resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Не удалось запустить туннель через службу Windows")
                .to_string())
        }
    }

    pub fn reload_tunnel(cfg_path: &Path) -> bool {
        let Some((ep, _)) = active_endpoint() else {
            return false;
        };
        matches!(
            endpoint_request(
                &ep,
                json!({
                    "cmd": "reload",
                    "config_path": cfg_path.to_string_lossy()
                }),
                Duration::from_secs(20),
            ),
            Ok(doc) if doc.get("ok").and_then(Value::as_bool) == Some(true)
        )
    }

    pub fn stop_tunnel() {
        if let Some((ep, _)) = active_endpoint() {
            let _ = endpoint_request(&ep, json!({ "cmd": "stop" }), Duration::from_secs(12));
        }
    }

    pub fn send_kill_switch(enable: bool, allowed: &[String]) -> bool {
        let Some((ep, _)) = active_endpoint() else {
            return false;
        };
        matches!(
            endpoint_request(
                &ep,
                json!({
                    "cmd": "kill_switch",
                    "enable": enable,
                    "allowed": allowed
                }),
                Duration::from_secs(10),
            ),
            Ok(doc) if doc.get("ok").and_then(Value::as_bool) == Some(true)
        )
    }

    pub fn shutdown_session_daemon() {
        let path = session_ipc_path();
        if let Some(ep) = read_endpoint(&path) {
            let _ = endpoint_request(&ep, json!({ "cmd": "shutdown" }), Duration::from_secs(6));
            let _ = fs::remove_file(&path);
        }
    }

    async fn start_or_reload_from_path(
        cfg_str: &str,
        allow_in_place: bool,
        engine: &Arc<tokio::sync::Mutex<Option<BoxInstance>>>,
    ) -> Result<(), String> {
        let (root, _base_dir) = super::load_and_validate_windows_helper_config(cfg_str)?;

        if allow_in_place {
            let mut guard = engine.lock().await;
            if let Some(bx) = guard.as_mut()
                && bx.reload_in_place(&root).await.is_ok()
            {
                super::flush_os_dns();
                return Ok(());
            }
        }

        let prev = engine.lock().await.take();
        if let Some(mut old) = prev {
            old.shutdown_wait().await;
            super::cleanup_orphaned_wintun_routes();
            let _ = tokio::task::spawn_blocking(|| {
                super::wait_for_windows_wintun_teardown(Duration::from_millis(1200));
            })
            .await;
        }

        let mut bx = core_runtime::start(&root)
            .await
            .map_err(|e| format!("{e:#}"))?;
        if let Some(msg) = super::detect_passive_tun_error(&root) {
            bx.shutdown_wait().await;
            super::cleanup_orphaned_wintun_routes();
            return Err(msg);
        }
        let root_for_check = root.clone();
        match tokio::task::spawn_blocking(move || {
            super::ensure_windows_tun_configured(&root_for_check)
        })
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(msg)) => {
                bx.shutdown_wait().await;
                super::cleanup_orphaned_wintun_routes();
                return Err(msg);
            }
            Err(join_err) => {
                bx.shutdown_wait().await;
                super::cleanup_orphaned_wintun_routes();
                return Err(format!("Ошибка проверки Wintun-адаптера: {join_err}"));
            }
        }
        super::flush_os_dns();
        *engine.lock().await = Some(bx);
        Ok(())
    }

    async fn handle_client(
        stream: tokio::net::TcpStream,
        expected_token: Arc<String>,
        is_service: bool,
        engine: Arc<tokio::sync::Mutex<Option<BoxInstance>>>,
        op_lock: Arc<tokio::sync::Mutex<()>>,
        shutdown_tx: tokio::sync::watch::Sender<bool>,
    ) {
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = TokioBufReader::new(read_half);
        let mut line = String::new();
        let read_res = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = Vec::with_capacity(512);
            loop {
                let mut byte = [0u8; 1];
                let n = reader.read(&mut byte).await?;
                if n == 0 || byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > 16 * 1024 {
                    return Err(std::io::Error::other("request too large"));
                }
            }
            line = String::from_utf8_lossy(&buf).into_owned();
            Ok::<(), std::io::Error>(())
        })
        .await;

        let Ok(Ok(())) = read_res else {
            return;
        };
        let Ok(req) = serde_json::from_str::<Value>(line.trim()) else {
            let _ = write_half
                .write_all(b"{\"ok\":false,\"error\":\"invalid json\"}\n")
                .await;
            return;
        };

        let req_token = req.get("token").and_then(Value::as_str).unwrap_or("");
        if !crate::ipc::constant_time_eq(req_token.as_bytes(), expected_token.as_bytes()) {
            let _ = write_half
                .write_all(b"{\"ok\":false,\"error\":\"unauthorized\"}\n")
                .await;
            return;
        }

        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        let mut stop_daemon = false;

        let reply = match cmd {
            "ping" => {
                let running = engine.lock().await.is_some();
                json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "running": running,
                    "pid": std::process::id(),
                    "mode": if is_service { "service" } else { "session" }
                })
            }
            "start" | "reload" => {
                let _op = op_lock.lock().await;
                let cfg_str = req.get("config_path").and_then(Value::as_str).unwrap_or("");
                let allow_in_place = cmd == "reload";
                match start_or_reload_from_path(cfg_str, allow_in_place, &engine).await {
                    Ok(()) => json!({ "ok": true, "pid": std::process::id() }),
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            }
            "stop" => {
                let _op = op_lock.lock().await;
                let prev = engine.lock().await.take();
                if let Some(mut bx) = prev {
                    bx.shutdown_wait().await;
                }
                super::apply_kill_switch_with_allowed_local(false, &[]);
                super::cleanup_orphaned_wintun_routes();
                super::flush_os_dns();
                json!({ "ok": true })
            }
            "kill_switch" => {
                let _op = op_lock.lock().await;
                let enable = req.get("enable").and_then(Value::as_bool).unwrap_or(false);
                let allowed: Vec<String> = req
                    .get("allowed")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                super::apply_kill_switch_with_allowed_local(enable, &allowed);
                json!({ "ok": true })
            }
            "shutdown" => {
                if is_service {
                    json!({ "ok": false, "error": "service cannot be shut down via IPC" })
                } else {
                    let _op = op_lock.lock().await;
                    let prev = engine.lock().await.take();
                    if let Some(mut bx) = prev {
                        bx.shutdown_wait().await;
                    }
                    super::apply_kill_switch_with_allowed_local(false, &[]);
                    super::cleanup_orphaned_wintun_routes();
                    super::flush_os_dns();
                    stop_daemon = true;
                    json!({ "ok": true })
                }
            }
            _ => json!({ "ok": false, "error": "unknown command" }),
        };

        let _ = write_half.write_all(format!("{reply}\n").as_bytes()).await;
        let _ = write_half.flush().await;
        if stop_daemon {
            let _ = shutdown_tx.send(true);
        }
    }

    pub fn run_ipc_server(
        ipc_path: PathBuf,
        is_service: bool,
        parent_pid: Option<u32>,
        mut external_stop_rx: tokio::sync::watch::Receiver<bool>,
    ) -> i32 {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime for Windows helper");

        rt.block_on(async move {
            let mut rnd = [0u8; 32];
            if getrandom::fill(&mut rnd).is_err() {
                return 1;
            }
            let token = Arc::new(rnd.iter().map(|b| format!("{b:02x}")).collect::<String>());

            let listener = match TcpListener::bind("127.0.0.1:0").await {
                Ok(l) => l,
                Err(_) => return 1,
            };
            let Ok(local_addr) = listener.local_addr() else {
                return 1;
            };

            let ep = HelperEndpoint {
                port: local_addr.port(),
                token: (*token).clone(),
                pid: std::process::id(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                mode: if is_service {
                    "service".to_string()
                } else {
                    "session".to_string()
                },
            };
            let harden_acl = is_service && super::is_current_process_elevated();
            if write_endpoint_atomic(&ipc_path, &ep, harden_acl).is_err() {
                return 1;
            }

            let engine: Arc<tokio::sync::Mutex<Option<BoxInstance>>> =
                Arc::new(tokio::sync::Mutex::new(None));
            let op_lock: Arc<tokio::sync::Mutex<()>> = Arc::new(tokio::sync::Mutex::new(()));
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
            let mut parent_tick = tokio::time::interval(Duration::from_millis(500));

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = external_stop_rx.changed() => {
                        if *external_stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = parent_tick.tick(), if parent_pid.is_some() => {
                        if let Some(ppid) = parent_pid
                            && !super::is_pid_alive(ppid)
                        {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let (stream, _) = match accept_res {
                            Ok(pair) => pair,
                            Err(_) => continue,
                        };
                        let tok = Arc::clone(&token);
                        let eng = Arc::clone(&engine);
                        let op = Arc::clone(&op_lock);
                        let stx = shutdown_tx.clone();
                        tokio::spawn(async move {
                            handle_client(stream, tok, is_service, eng, op, stx).await;
                        });
                    }
                }
            }

            let _op = op_lock.lock().await;
            let prev = engine.lock().await.take();
            if let Some(mut bx) = prev {
                bx.shutdown_wait().await;
            }
            if !cfg!(test) {
                super::apply_kill_switch_with_allowed_local(false, &[]);
                super::cleanup_orphaned_wintun_routes();
                super::flush_os_dns();
            }
            let _ = fs::remove_file(&ipc_path);
            0
        })
    }

    pub fn run_helper_daemon(args: &[String]) -> i32 {
        let mut ipc_path: Option<PathBuf> = None;
        let mut parent_pid: Option<u32> = None;
        let mut i = 0usize;
        while i < args.len() {
            match args[i].as_str() {
                "--ipc-file" if i + 1 < args.len() => {
                    ipc_path = Some(PathBuf::from(&args[i + 1]));
                    i += 2;
                }
                "--parent-pid" if i + 1 < args.len() => {
                    parent_pid = args[i + 1].trim().parse::<u32>().ok().filter(|&p| p > 0);
                    i += 2;
                }
                _ => i += 1,
            }
        }
        let Some(ipc_path) = ipc_path else {
            return 2;
        };
        let (_tx, rx) = tokio::sync::watch::channel(false);
        run_ipc_server(ipc_path, false, parent_pid, rx)
    }

    // Windows Service Control Manager (SCM) FFI
    const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
    const SERVICE_STOPPED: u32 = 1;
    const SERVICE_START_PENDING: u32 = 2;
    const SERVICE_STOP_PENDING: u32 = 3;
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
    const SERVICE_ACCEPT_SHUTDOWN: u32 = 0x0000_0004;
    const SERVICE_CONTROL_STOP: u32 = 1;
    const SERVICE_CONTROL_INTERROGATE: u32 = 4;
    const SERVICE_CONTROL_SHUTDOWN: u32 = 5;
    const NO_ERROR: u32 = 0;

    type ServiceStatusHandle = *mut std::ffi::c_void;

    #[repr(C)]
    struct ServiceTableEntryW {
        lp_service_name: *const u16,
        lp_service_proc: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
    }

    #[repr(C)]
    struct ServiceStatus {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn StartServiceCtrlDispatcherW(lp_service_start_table: *const ServiceTableEntryW) -> i32;
        fn RegisterServiceCtrlHandlerExW(
            lp_service_name: *const u16,
            lp_handler_proc: unsafe extern "system" fn(
                u32,
                u32,
                *mut std::ffi::c_void,
                *mut std::ffi::c_void,
            ) -> u32,
            lp_context: *mut std::ffi::c_void,
        ) -> ServiceStatusHandle;
        fn SetServiceStatus(
            h_service_status: ServiceStatusHandle,
            lp_service_status: *const ServiceStatus,
        ) -> i32;
    }

    static SVC_STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static SVC_STOP_TX: OnceLock<Mutex<Option<tokio::sync::watch::Sender<bool>>>> = OnceLock::new();

    fn report_service_status(state: u32, exit_code: u32, wait_hint: u32) {
        let raw = SVC_STATUS_HANDLE.load(Ordering::Acquire);
        if raw == 0 {
            return;
        }
        let controls = if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        };
        let status = ServiceStatus {
            dw_service_type: SERVICE_WIN32_OWN_PROCESS,
            dw_current_state: state,
            dw_controls_accepted: controls,
            dw_win32_exit_code: exit_code,
            dw_service_specific_exit_code: 0,
            dw_check_point: if state == SERVICE_RUNNING || state == SERVICE_STOPPED {
                0
            } else {
                1
            },
            dw_wait_hint: wait_hint,
        };
        unsafe {
            let _ = SetServiceStatus(raw as ServiceStatusHandle, &status);
        }
    }

    unsafe extern "system" fn service_ctrl_handler(
        dw_control: u32,
        _dw_event_type: u32,
        _lp_event_data: *mut std::ffi::c_void,
        _lp_context: *mut std::ffi::c_void,
    ) -> u32 {
        match dw_control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report_service_status(SERVICE_STOP_PENDING, NO_ERROR, 5000);
                if let Some(lock) = SVC_STOP_TX.get()
                    && let Ok(guard) = lock.lock()
                    && let Some(tx) = guard.as_ref()
                {
                    let _ = tx.send(true);
                }
                NO_ERROR
            }
            SERVICE_CONTROL_INTERROGATE => NO_ERROR,
            _ => NO_ERROR,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let name_w: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            RegisterServiceCtrlHandlerExW(
                name_w.as_ptr(),
                service_ctrl_handler,
                std::ptr::null_mut(),
            )
        };
        if handle.is_null() {
            return;
        }
        SVC_STATUS_HANDLE.store(handle as usize, Ordering::Release);
        report_service_status(SERVICE_START_PENDING, NO_ERROR, 3000);

        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let lock = SVC_STOP_TX.get_or_init(|| Mutex::new(None));
        if let Ok(mut g) = lock.lock() {
            *g = Some(stop_tx);
        }

        report_service_status(SERVICE_RUNNING, NO_ERROR, 0);
        let code = run_ipc_server(service_ipc_path(), true, None, stop_rx);
        let exit_code = if code == 0 { NO_ERROR } else { 1 };
        report_service_status(SERVICE_STOPPED, exit_code, 0);
    }

    pub fn run_service_daemon() -> i32 {
        let name_w: Vec<u16> = SERVICE_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let table = [
            ServiceTableEntryW {
                lp_service_name: name_w.as_ptr(),
                lp_service_proc: Some(service_main),
            },
            ServiceTableEntryW {
                lp_service_name: std::ptr::null(),
                lp_service_proc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 { 1 } else { 0 }
    }

    fn run_sc(args: &[&str]) -> bool {
        Command::new("sc.exe")
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .is_ok_and(|s| s.success())
    }

    pub fn run_install_service_cli() -> i32 {
        let Ok(exe) = std::env::current_exe() else {
            return 1;
        };
        let bin_path = format!("\"{}\" --windows-service", exe.display());
        let _ = run_sc(&["stop", SERVICE_NAME]);
        for _ in 0..20 {
            if !service_status().0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        let _ = run_sc(&["delete", SERVICE_NAME]);
        std::thread::sleep(Duration::from_millis(300));

        if !run_sc(&[
            "create",
            SERVICE_NAME,
            "binPath=",
            &bin_path,
            "start=",
            "auto",
            "DisplayName=",
            "Tachyon Network Service",
            "obj=",
            "LocalSystem",
        ]) {
            return 1;
        }
        let _ = run_sc(&[
            "description",
            SERVICE_NAME,
            "Tachyon privileged TUN and routing service",
        ]);
        let _ = run_sc(&[
            "failure",
            SERVICE_NAME,
            "reset=",
            "86400",
            "actions=",
            "restart/3000/restart/5000/restart/10000",
        ]);
        let _ = run_sc(&["failureflag", SERVICE_NAME, "1"]);
        if !run_sc(&["start", SERVICE_NAME]) {
            return 1;
        }
        let mut started_ok = false;
        for _ in 0..10 {
            if service_status().0 {
                started_ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        if !started_ok {
            return 1;
        }
        0
    }

    pub fn run_uninstall_service_cli() -> i32 {
        let _ = run_sc(&["stop", SERVICE_NAME]);
        for _ in 0..20 {
            if !service_status().0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        let ok = run_sc(&["delete", SERVICE_NAME]);
        let _ = fs::remove_file(service_ipc_path());
        if ok { 0 } else { 1 }
    }

    pub fn install_service() -> Result<(), String> {
        if super::is_current_process_elevated() {
            if run_install_service_cli() != 0 {
                return Err("Не удалось установить службу Windows (sc.exe)".to_string());
            }
        } else {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            super::launch_windows_elevated_with_params_sync(
                &exe,
                "--install-windows-service",
                true,
            )?;
        }
        for _ in 0..35 {
            if service_status().0 {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        Err("Служба Windows установлена, но не отвечает на IPC".to_string())
    }

    pub fn uninstall_service() -> Result<(), String> {
        if super::is_current_process_elevated() {
            let _ = run_uninstall_service_cli();
        } else {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            super::launch_windows_elevated_with_params_sync(
                &exe,
                "--uninstall-windows-service",
                true,
            )?;
        }
        let _ = fs::remove_file(service_ipc_path());
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub fn windows_service_status() -> (bool, Option<String>) {
    windows_helper::service_status()
}

#[cfg(target_os = "windows")]
pub fn install_windows_service() -> Result<(), String> {
    windows_helper::install_service()
}

#[cfg(target_os = "windows")]
pub fn uninstall_windows_service() -> Result<(), String> {
    windows_helper::uninstall_service()
}

pub fn shutdown_windows_session_helper() {
    #[cfg(target_os = "windows")]
    windows_helper::shutdown_session_daemon();
}

#[cfg(target_os = "windows")]
pub fn run_windows_helper_daemon(args: &[String]) -> i32 {
    windows_helper::run_helper_daemon(args)
}

#[cfg(target_os = "windows")]
pub fn run_windows_service_daemon() -> i32 {
    windows_helper::run_service_daemon()
}

#[cfg(target_os = "windows")]
pub fn run_install_windows_service_cli() -> i32 {
    windows_helper::run_install_service_cli()
}

#[cfg(target_os = "windows")]
pub fn run_uninstall_windows_service_cli() -> i32 {
    windows_helper::run_uninstall_service_cli()
}

#[cfg(unix)]
fn load_and_validate_helper_config(
    cfg_str: &str,
    peer_uid: u32,
) -> Result<(Value, PathBuf), String> {
    use std::ffi::OsStr;
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let canon = fs::canonicalize(cfg_str)
        .map_err(|e| format!("Не найден файл конфигурации {cfg_str}: {e}"))?;
    if canon.file_name() != Some(OsStr::new("config.json")) {
        return Err("Недопустимое имя файла конфигурации".to_string());
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&canon)
        .map_err(|e| format!("Не удалось открыть файл конфигурации: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("Не удалось прочитать метаданные конфига: {e}"))?;
    if !meta.is_file() || meta.len() > 2 * 1024 * 1024 {
        return Err("Некорректный размер файла конфигурации".to_string());
    }
    if peer_uid != 0 && meta.uid() != peer_uid {
        return Err("Доступ к файлу конфигурации запрещён".to_string());
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| format!("Ошибка чтения конфигурации: {e}"))?;
    core_config::check_str(&raw).map_err(|e| format!("Ошибка валидации конфигурации: {e}"))?;
    let mut root: Value =
        serde_json::from_str(&raw).map_err(|e| format!("Ошибка разбора JSON конфигурации: {e}"))?;
    let base_dir = canon
        .parent()
        .ok_or_else(|| "Некорректный каталог конфигурации".to_string())?
        .to_path_buf();
    sanitize_helper_root_config(&mut root, &base_dir)?;
    let sanitized = serde_json::to_string(&root)
        .map_err(|e| format!("Ошибка сериализации конфигурации: {e}"))?;
    core_config::check_str(&sanitized)
        .map_err(|e| format!("Ошибка валидации конфигурации: {e}"))?;
    Ok((root, base_dir))
}

#[cfg(target_os = "macos")]
mod macos_helper {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use core_runtime::BoxInstance;
    use serde_json::{Value, json};
    use tokio::io::{AsyncWriteExt, BufReader as TokioBufReader};
    use tokio::net::UnixListener;

    type HelperEngine = Arc<tokio::sync::Mutex<Option<(BoxInstance, PathBuf)>>>;

    pub const HELPER_BIN: &str = "/Library/PrivilegedHelperTools/io.tachyon.desktop.helper";
    pub const HELPER_PLIST: &str = "/Library/LaunchDaemons/io.tachyon.desktop.helper.plist";
    pub const HELPER_SOCK: &str = "/var/run/tachyon-helper.sock";
    pub const HELPER_LABEL: &str = "io.tachyon.desktop.helper";

    fn helper_request(req: &Value, timeout: Duration) -> Result<Value, String> {
        let mut stream = UnixStream::connect(HELPER_SOCK)
            .map_err(|e| format!("Служба macOS не отвечает ({e})"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let line = format!("{req}\n");
        stream
            .write_all(line.as_bytes())
            .map_err(|e| format!("Ошибка записи в сокет службы: {e}"))?;
        let _ = stream.flush();

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .by_ref()
            .take(64 * 1024)
            .read_line(&mut resp_line)
            .map_err(|e| format!("Таймаут ответа службы macOS: {e}"))?;
        serde_json::from_str::<Value>(resp_line.trim())
            .map_err(|e| format!("Некорректный ответ службы macOS: {e}"))
    }

    pub fn status() -> (bool, Option<String>) {
        match helper_request(&json!({ "cmd": "ping" }), Duration::from_millis(800)) {
            Ok(doc) if doc.get("ok").and_then(Value::as_bool) == Some(true) => {
                let ver = doc
                    .get("version")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                (true, ver)
            }
            _ => (false, None),
        }
    }

    pub fn stop_tunnel() {
        let _ = helper_request(&json!({ "cmd": "stop" }), Duration::from_secs(12));
    }

    pub fn sysproxy(enable: bool, port: u16) -> bool {
        matches!(
            helper_request(
                &json!({ "cmd": "sysproxy", "enable": enable, "port": port }),
                Duration::from_secs(6)
            ),
            Ok(doc) if doc.get("ok").and_then(Value::as_bool) == Some(true)
        )
    }

    pub fn start_tunnel(cfg_path: &Path) -> Result<Option<u32>, String> {
        let resp = helper_request(
            &json!({
                "cmd": "start",
                "config_path": cfg_path.to_string_lossy()
            }),
            Duration::from_secs(20),
        )?;
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(resp.get("pid").and_then(Value::as_u64).map(|p| p as u32))
        } else {
            let err = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Неизвестная ошибка службы macOS");
            Err(err.to_string())
        }
    }

    pub fn install() -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let plist_content = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{HELPER_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{HELPER_BIN}</string>
        <string>--macos-helper</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>SoftResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
    <key>HardResourceLimits</key>
    <dict>
        <key>NumberOfFiles</key>
        <integer>65536</integer>
    </dict>
</dict>
</plist>
"#
        );
        let tmp_plist = super::app_data_dir().join(format!("{HELPER_LABEL}.plist.tmp"));
        super::write_private_file(&tmp_plist, plist_content.as_bytes())
            .map_err(|e| format!("Не удалось записать временный plist: {e}"))?;

        let exe_q = exe.to_string_lossy().replace('\'', "'\\''");
        let tmp_q = tmp_plist.to_string_lossy().replace('\'', "'\\''");
        let shell_cmd = format!(
            "mkdir -p /Library/PrivilegedHelperTools /Library/LaunchDaemons && \
cp -f '{exe_q}' '{HELPER_BIN}' && \
chown root:wheel '{HELPER_BIN}' && \
chmod 755 '{HELPER_BIN}' && \
(codesign -v '{HELPER_BIN}' >/dev/null 2>&1 || codesign --force --sign - '{HELPER_BIN}' >/dev/null 2>&1 || true) && \
cp -f '{tmp_q}' '{HELPER_PLIST}' && \
chown root:wheel '{HELPER_PLIST}' && \
chmod 644 '{HELPER_PLIST}' && \
launchctl bootout system/{HELPER_LABEL} >/dev/null 2>&1 || true; \
launchctl unload -w '{HELPER_PLIST}' >/dev/null 2>&1 || true; \
launchctl bootstrap system '{HELPER_PLIST}' || launchctl load -w '{HELPER_PLIST}'"
        );
        let osa_script = format!(
            "do shell script \"{}\" with administrator privileges",
            shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let osa_status = Command::new("osascript")
            .args(["-e", &osa_script])
            .status()
            .map_err(|e| format!("osascript error: {e}"))?;
        let _ = fs::remove_file(&tmp_plist);

        if !osa_status.success() {
            return Err("Установка службы macOS отменена или завершилась с ошибкой".to_string());
        }

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let (alive, ver) = status();
            if alive && ver.as_deref() == Some(env!("CARGO_PKG_VERSION")) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        Err("Служба macOS установлена, но не ответила на проверочный запрос".to_string())
    }

    pub fn uninstall() -> Result<(), String> {
        let _ = helper_request(&json!({ "cmd": "uninstall" }), Duration::from_secs(6));
        let shell_cmd = format!(
            "launchctl bootout system/{HELPER_LABEL} >/dev/null 2>&1 || true; \
launchctl unload -w '{HELPER_PLIST}' >/dev/null 2>&1 || true; \
rm -f '{HELPER_PLIST}' '{HELPER_BIN}' '{HELPER_SOCK}'"
        );
        let osa_script = format!(
            "do shell script \"{}\" with administrator privileges",
            shell_cmd.replace('\\', "\\\\").replace('"', "\\\"")
        );
        let status = Command::new("osascript")
            .args(["-e", &osa_script])
            .status()
            .map_err(|e| format!("osascript error: {e}"))?;
        if !status.success() {
            return Err("Удаление службы macOS отменено или завершилось с ошибкой".to_string());
        }
        Ok(())
    }

    pub fn run_daemon() -> i32 {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime for macOS helper");

        rt.block_on(async move {
            let _ = fs::remove_file(HELPER_SOCK);
            let listener = match UnixListener::bind(HELPER_SOCK) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("macos-helper: bind {HELPER_SOCK} failed: {e}");
                    return 1;
                }
            };
            if let Ok(c_sock) = std::ffi::CString::new(HELPER_SOCK) {
                unsafe {
                    let _ = libc::chmod(c_sock.as_ptr(), 0o666);
                }
            }
            let engine: HelperEngine = Arc::new(tokio::sync::Mutex::new(None));
            let op_lock: Arc<tokio::sync::Mutex<()>> = Arc::new(tokio::sync::Mutex::new(()));
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

            loop {
                tokio::select! {
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        let _op = op_lock.lock().await;
                        let prev = engine.lock().await.take();
                        if let Some((mut bx, base_dir)) = prev {
                            bx.shutdown_wait().await;
                            super::fix_data_dir_files_ownership(&base_dir);
                        }
                        super::flush_os_dns();
                        let _ = fs::remove_file(HELPER_SOCK);
                        return 0;
                    }
                    accept_res = listener.accept() => {
                        let (stream, _) = match accept_res {
                            Ok(pair) => pair,
                            Err(_) => continue,
                        };
                        let eng = Arc::clone(&engine);
                        let op = Arc::clone(&op_lock);
                        tokio::spawn(async move {
                            let exit_now = handle_client(stream, eng, op).await;
                            if exit_now {
                                std::process::exit(0);
                            }
                        });
                    }
                }
            }
        })
    }

    fn verify_peer_identity(fd: std::os::unix::io::RawFd) -> Result<libc::uid_t, String> {
        let mut peer_uid: libc::uid_t = u32::MAX;
        let mut peer_gid: libc::gid_t = u32::MAX;
        if unsafe { libc::getpeereid(fd, &mut peer_uid, &mut peer_gid) } != 0 {
            return Err("getpeereid failed".to_string());
        }
        let _ = peer_gid;

        if peer_uid != 0 {
            if let Ok(console_meta) = fs::metadata("/dev/console") {
                let console_uid = console_meta.uid();
                if console_uid != 0 && peer_uid != console_uid {
                    return Err("peer uid does not match console user".to_string());
                }
            } else if peer_uid < 500 {
                return Err("peer uid not authorized".to_string());
            }
        }

        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 2;
        let mut peer_pid: libc::pid_t = 0;
        let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                &mut peer_pid as *mut _ as *mut libc::c_void,
                &mut pid_len,
            )
        } != 0
            || peer_pid <= 0
        {
            return Err("LOCAL_PEERPID unavailable".to_string());
        }

        unsafe extern "C" {
            fn proc_pidpath(
                pid: libc::c_int,
                buffer: *mut libc::c_void,
                buffersize: u32,
            ) -> libc::c_int;
        }
        let mut path_buf = [0u8; 4096];
        let rc = unsafe {
            proc_pidpath(
                peer_pid,
                path_buf.as_mut_ptr() as *mut libc::c_void,
                path_buf.len() as u32,
            )
        };
        if rc <= 0 {
            return Err("proc_pidpath failed".to_string());
        }
        let peer_path = String::from_utf8_lossy(&path_buf[..rc as usize]);
        let allowed_path = peer_path == HELPER_BIN
            || peer_path.ends_with("/Contents/MacOS/tachyon")
            || peer_path.ends_with("/tachyon");
        if !allowed_path {
            return Err("peer executable is not Tachyon".to_string());
        }
        Ok(peer_uid)
    }

    async fn handle_client(
        stream: tokio::net::UnixStream,
        engine: HelperEngine,
        op_lock: Arc<tokio::sync::Mutex<()>>,
    ) -> bool {
        let peer_auth = verify_peer_identity(stream.as_raw_fd());

        let (read_half, mut write_half) = stream.into_split();
        let mut reader = TokioBufReader::new(read_half);
        let mut line = String::new();
        let read_res = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = Vec::with_capacity(512);
            loop {
                let mut byte = [0u8; 1];
                let n = tokio::io::AsyncReadExt::read(&mut reader, &mut byte).await?;
                if n == 0 || byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > 8192 {
                    return Err(std::io::Error::other("request too large"));
                }
            }
            line = String::from_utf8_lossy(&buf).into_owned();
            Ok::<(), std::io::Error>(())
        })
        .await;

        let Ok(Ok(())) = read_res else {
            return false;
        };
        let Ok(req) = serde_json::from_str::<Value>(line.trim()) else {
            let _ = write_half
                .write_all(b"{\"ok\":false,\"error\":\"invalid json\"}\n")
                .await;
            return false;
        };
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        let mut exit_after = false;

        let reply = match cmd {
            "ping" => {
                let running = engine.lock().await.is_some();
                json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "running": running,
                    "pid": std::process::id()
                })
            }
            "start" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(peer_uid) => {
                    if let Some(cfg_str) = req.get("config_path").and_then(Value::as_str) {
                        let _op = op_lock.lock().await;
                        match start_from_path(cfg_str, peer_uid, &engine).await {
                            Ok(()) => json!({ "ok": true, "pid": std::process::id() }),
                            Err(err) => json!({ "ok": false, "error": err }),
                        }
                    } else {
                        json!({ "ok": false, "error": "missing config_path" })
                    }
                }
            },
            "stop" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(_) => {
                    let _op = op_lock.lock().await;
                    let prev = engine.lock().await.take();
                    if let Some((mut bx, base_dir)) = prev {
                        bx.shutdown_wait().await;
                        super::fix_data_dir_files_ownership(&base_dir);
                    }
                    super::flush_os_dns();
                    json!({ "ok": true })
                }
            },
            "sysproxy" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(_) => {
                    let enable = req.get("enable").and_then(Value::as_bool).unwrap_or(false);
                    let port = req.get("port").and_then(Value::as_u64).unwrap_or(0) as u16;
                    if !(1024..=65535).contains(&port) {
                        json!({ "ok": false, "error": "invalid proxy port" })
                    } else if super::apply_macos_system_proxy_direct(enable, port) {
                        json!({ "ok": true })
                    } else {
                        json!({ "ok": false, "error": "networksetup failed" })
                    }
                }
            },
            "uninstall" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(_) => {
                    let _op = op_lock.lock().await;
                    let prev = engine.lock().await.take();
                    if let Some((mut bx, base_dir)) = prev {
                        bx.shutdown_wait().await;
                        super::fix_data_dir_files_ownership(&base_dir);
                    }
                    super::flush_os_dns();
                    let _ = fs::remove_file(HELPER_PLIST);
                    let _ = fs::remove_file(HELPER_BIN);
                    let _ = fs::remove_file(HELPER_SOCK);
                    exit_after = true;
                    json!({ "ok": true })
                }
            },
            _ => json!({ "ok": false, "error": "unknown command" }),
        };

        let _ = write_half.write_all(format!("{reply}\n").as_bytes()).await;
        let _ = write_half.flush().await;
        exit_after
    }

    async fn start_from_path(
        cfg_str: &str,
        peer_uid: u32,
        engine: &HelperEngine,
    ) -> Result<(), String> {
        let (root, base_dir) = super::load_and_validate_helper_config(cfg_str, peer_uid)?;

        let prev = engine.lock().await.take();
        if let Some((mut old, old_dir)) = prev {
            old.shutdown_wait().await;
            super::fix_data_dir_files_ownership(&old_dir);
        }

        let mut bx = match core_runtime::start(&root).await {
            Ok(bx) => bx,
            Err(e) => {
                super::fix_data_dir_files_ownership(&base_dir);
                return Err(format!("{e:#}"));
            }
        };
        super::fix_data_dir_files_ownership(&base_dir);
        if let Some(msg) = super::detect_passive_tun_error(&root) {
            bx.shutdown_wait().await;
            super::fix_data_dir_files_ownership(&base_dir);
            return Err(msg);
        }
        *engine.lock().await = Some((bx, base_dir));
        Ok(())
    }
}

#[cfg(any(target_os = "linux", test))]
const LINUX_INSTALLED_BIN: &str = "/usr/bin/tachyon-desktop";

#[cfg(any(target_os = "linux", test))]
fn resolve_linux_helper_exe(current_exe: &Path, installed_bin_exists: bool) -> PathBuf {
    if installed_bin_exists && current_exe.starts_with("/usr/bin") {
        PathBuf::from(LINUX_INSTALLED_BIN)
    } else {
        current_exe.to_path_buf()
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
struct LinuxHelperArgs {
    socket_path: PathBuf,
    owner_uid: u32,
    parent_pid: u32,
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_helper_args(args: &[String]) -> Result<LinuxHelperArgs, String> {
    let mut socket_path: Option<PathBuf> = None;
    let mut owner_uid: Option<u32> = None;
    let mut parent_pid: Option<u32> = None;
    let mut i = 0;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--socket" => {
                socket_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--owner-uid" => {
                owner_uid = args[i + 1].trim().parse::<u32>().ok();
                i += 2;
            }
            "--parent-pid" => {
                parent_pid = args[i + 1].trim().parse::<u32>().ok().filter(|&p| p > 0);
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    let sock = socket_path
        .filter(|p| p.is_absolute() && p.file_name().is_some())
        .ok_or_else(|| "missing or invalid --socket".to_string())?;
    let uid = owner_uid.ok_or_else(|| "missing or invalid --owner-uid".to_string())?;
    let ppid = parent_pid.ok_or_else(|| "missing or invalid --parent-pid".to_string())?;
    Ok(LinuxHelperArgs {
        socket_path: sock,
        owner_uid: uid,
        parent_pid: ppid,
    })
}

#[cfg(target_os = "linux")]
mod linux_helper {
    use std::ffi::CString;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use core_runtime::BoxInstance;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader as TokioBufReader};
    use tokio::net::UnixListener;

    type HelperEngine = Arc<tokio::sync::Mutex<Option<(BoxInstance, PathBuf)>>>;

    pub fn helper_socket_path() -> PathBuf {
        super::app_data_dir().join(format!("linux-helper-{}.sock", std::process::id()))
    }

    pub fn cleanup_stale_sockets() {
        let dir = super::app_data_dir();
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s
                .strip_prefix("linux-helper-")
                .and_then(|r| r.strip_suffix(".sock"))
                && let Ok(pid) = rest.parse::<u32>()
                && !super::is_pid_alive(pid)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    fn helper_request(sock: &Path, req: &Value, timeout: Duration) -> Result<Value, String> {
        let mut stream =
            UnixStream::connect(sock).map_err(|e| format!("Служба Linux не отвечает ({e})"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let line = format!("{req}\n");
        stream
            .write_all(line.as_bytes())
            .map_err(|e| format!("Ошибка записи в сокет службы Linux: {e}"))?;
        let _ = stream.flush();

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .by_ref()
            .take(64 * 1024)
            .read_line(&mut resp_line)
            .map_err(|e| format!("Таймаут ответа службы Linux: {e}"))?;
        serde_json::from_str::<Value>(resp_line.trim())
            .map_err(|e| format!("Некорректный ответ службы Linux: {e}"))
    }

    pub fn is_alive(sock: &Path) -> bool {
        matches!(
            helper_request(sock, &json!({ "cmd": "ping" }), Duration::from_millis(600)),
            Ok(doc) if doc.get("ok").and_then(Value::as_bool) == Some(true)
        )
    }

    pub fn ensure_running() -> Result<(), String> {
        let sock = helper_socket_path();
        if is_alive(&sock) {
            return Ok(());
        }
        let _ = fs::remove_file(&sock);

        let current_exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = super::resolve_linux_helper_exe(
            &current_exe,
            Path::new(super::LINUX_INSTALLED_BIN).is_file(),
        );
        let owner_uid = unsafe { libc::geteuid() }.to_string();
        let parent_pid = std::process::id().to_string();
        let mut child = Command::new("pkexec")
            .arg(&exe)
            .arg("--linux-helper")
            .arg("--socket")
            .arg(&sock)
            .arg("--owner-uid")
            .arg(&owner_uid)
            .arg("--parent-pid")
            .arg(&parent_pid)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("pkexec error: {e}"))?;

        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if is_alive(&sock) {
                std::thread::spawn(move || {
                    let _ = child.wait();
                });
                return Ok(());
            }
            if let Ok(Some(st)) = child.try_wait() {
                if is_alive(&sock) {
                    return Ok(());
                }
                return Err(format!("pkexec завершился с кодом {st}"));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        let _ = child.kill();
        let _ = child.wait();
        Err("Таймаут ожидания авторизации pkexec".to_string())
    }

    pub fn start_tunnel(cfg_path: &Path) -> Result<Option<u32>, String> {
        let sock = helper_socket_path();
        let resp = helper_request(
            &sock,
            &json!({
                "cmd": "start",
                "config_path": cfg_path.to_string_lossy()
            }),
            Duration::from_secs(20),
        )?;
        if resp.get("ok").and_then(Value::as_bool) == Some(true) {
            Ok(resp.get("pid").and_then(Value::as_u64).map(|p| p as u32))
        } else {
            let err = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Неизвестная ошибка службы Linux");
            Err(err.to_string())
        }
    }

    pub fn reload_tunnel(cfg_path: &Path) -> bool {
        let sock = helper_socket_path();
        matches!(
            helper_request(
                &sock,
                &json!({
                    "cmd": "reload",
                    "config_path": cfg_path.to_string_lossy()
                }),
                Duration::from_secs(20),
            ),
            Ok(doc) if doc.get("ok").and_then(Value::as_bool) == Some(true)
        )
    }

    pub fn stop_tunnel() {
        let sock = helper_socket_path();
        if sock.exists() {
            let _ = helper_request(&sock, &json!({ "cmd": "stop" }), Duration::from_secs(12));
        }
    }

    pub fn shutdown_daemon() {
        let sock = helper_socket_path();
        if sock.exists() {
            let _ = helper_request(&sock, &json!({ "cmd": "shutdown" }), Duration::from_secs(6));
            let _ = fs::remove_file(&sock);
        }
    }

    fn verify_peer_identity(
        fd: std::os::unix::io::RawFd,
        owner_uid: u32,
        parent_pid: u32,
    ) -> Result<u32, String> {
        let mut ucred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut ucred as *mut _ as *mut libc::c_void,
                &mut len,
            )
        } != 0
            || ucred.pid <= 0
        {
            return Err("SO_PEERCRED unavailable".to_string());
        }
        let peer_uid = ucred.uid as u32;
        if peer_uid != owner_uid && peer_uid != 0 {
            return Err("peer uid does not match owner user".to_string());
        }
        let peer_pid = ucred.pid as u32;
        if peer_pid != parent_pid {
            let my_exe = std::env::current_exe().ok();
            let peer_exe = fs::read_link(format!("/proc/{peer_pid}/exe")).ok();
            if my_exe.is_none() || peer_exe != my_exe {
                return Err("peer executable is not Tachyon".to_string());
            }
        }
        Ok(peer_uid)
    }

    async fn start_or_reload_from_path(
        cfg_str: &str,
        peer_uid: u32,
        allow_in_place: bool,
        engine: &HelperEngine,
    ) -> Result<(), String> {
        let (root, base_dir) = super::load_and_validate_helper_config(cfg_str, peer_uid)?;

        if allow_in_place {
            let mut guard = engine.lock().await;
            if let Some((bx, prev_dir)) = guard.as_mut()
                && bx.reload_in_place(&root).await.is_ok()
            {
                *prev_dir = base_dir.clone();
                super::fix_data_dir_files_ownership(&base_dir);
                super::flush_os_dns();
                return Ok(());
            }
        }

        let prev = engine.lock().await.take();
        if let Some((mut old, old_dir)) = prev {
            old.shutdown_wait().await;
            super::fix_data_dir_files_ownership(&old_dir);
        }

        let mut bx = match core_runtime::start(&root).await {
            Ok(bx) => bx,
            Err(e) => {
                super::fix_data_dir_files_ownership(&base_dir);
                return Err(format!("{e:#}"));
            }
        };
        super::fix_data_dir_files_ownership(&base_dir);
        if let Some(msg) = super::detect_passive_tun_error(&root) {
            bx.shutdown_wait().await;
            super::fix_data_dir_files_ownership(&base_dir);
            return Err(msg);
        }
        super::flush_os_dns();
        *engine.lock().await = Some((bx, base_dir));
        Ok(())
    }

    async fn handle_client(
        stream: tokio::net::UnixStream,
        owner_uid: u32,
        parent_pid: u32,
        engine: HelperEngine,
        op_lock: Arc<tokio::sync::Mutex<()>>,
        shutdown_tx: tokio::sync::watch::Sender<bool>,
    ) {
        let peer_auth = verify_peer_identity(stream.as_raw_fd(), owner_uid, parent_pid);
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = TokioBufReader::new(read_half);
        let mut line = String::new();
        let read_res = tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = Vec::with_capacity(512);
            loop {
                let mut byte = [0u8; 1];
                let n = reader.read(&mut byte).await?;
                if n == 0 || byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
                if buf.len() > 8192 {
                    return Err(std::io::Error::other("request too large"));
                }
            }
            line = String::from_utf8_lossy(&buf).into_owned();
            Ok::<(), std::io::Error>(())
        })
        .await;

        let Ok(Ok(())) = read_res else {
            return;
        };
        let Ok(req) = serde_json::from_str::<Value>(line.trim()) else {
            let _ = write_half
                .write_all(b"{\"ok\":false,\"error\":\"invalid json\"}\n")
                .await;
            return;
        };
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        let mut stop_daemon = false;

        let reply = match cmd {
            "ping" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(_) => {
                    let running = engine.lock().await.is_some();
                    json!({
                        "ok": true,
                        "version": env!("CARGO_PKG_VERSION"),
                        "running": running,
                        "pid": std::process::id()
                    })
                }
            },
            "start" | "reload" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(peer_uid) => {
                    if let Some(cfg_str) = req.get("config_path").and_then(Value::as_str) {
                        let _op = op_lock.lock().await;
                        match start_or_reload_from_path(cfg_str, peer_uid, cmd == "reload", &engine)
                            .await
                        {
                            Ok(()) => json!({ "ok": true, "pid": std::process::id() }),
                            Err(err) => json!({ "ok": false, "error": err }),
                        }
                    } else {
                        json!({ "ok": false, "error": "missing config_path" })
                    }
                }
            },
            "stop" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(_) => {
                    let _op = op_lock.lock().await;
                    let prev = engine.lock().await.take();
                    if let Some((mut bx, base_dir)) = prev {
                        bx.shutdown_wait().await;
                        super::fix_data_dir_files_ownership(&base_dir);
                    }
                    super::flush_os_dns();
                    json!({ "ok": true })
                }
            },
            "shutdown" => match peer_auth {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(_) => {
                    let _op = op_lock.lock().await;
                    let prev = engine.lock().await.take();
                    if let Some((mut bx, base_dir)) = prev {
                        bx.shutdown_wait().await;
                        super::fix_data_dir_files_ownership(&base_dir);
                    }
                    super::flush_os_dns();
                    stop_daemon = true;
                    json!({ "ok": true })
                }
            },
            _ => json!({ "ok": false, "error": "unknown command" }),
        };

        let _ = write_half.write_all(format!("{reply}\n").as_bytes()).await;
        let _ = write_half.flush().await;
        if stop_daemon {
            let _ = shutdown_tx.send(true);
        }
    }

    pub fn run_daemon(args: &[String]) -> i32 {
        let parsed = match super::parse_linux_helper_args(args) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("linux-helper: {e}");
                return 2;
            }
        };
        if let Some(parent) = parsed.socket_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime for Linux helper");

        rt.block_on(async move {
            let _ = fs::remove_file(&parsed.socket_path);
            let listener = match UnixListener::bind(&parsed.socket_path) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!(
                        "linux-helper: bind {} failed: {e}",
                        parsed.socket_path.display()
                    );
                    return 1;
                }
            };
            if let Ok(c_sock) = CString::new(parsed.socket_path.as_os_str().as_bytes()) {
                let owner_gid = parsed
                    .socket_path
                    .parent()
                    .and_then(|p| CString::new(p.as_os_str().as_bytes()).ok())
                    .and_then(|c_dir| {
                        let mut st: libc::stat = unsafe { std::mem::zeroed() };
                        (unsafe { libc::stat(c_dir.as_ptr(), &mut st) } == 0).then_some(st.st_gid)
                    })
                    .unwrap_or(parsed.owner_uid);
                unsafe {
                    let _ = libc::chown(c_sock.as_ptr(), parsed.owner_uid, owner_gid);
                    let _ = libc::chmod(c_sock.as_ptr(), 0o600);
                }
            }

            let engine: HelperEngine = Arc::new(tokio::sync::Mutex::new(None));
            let op_lock: Arc<tokio::sync::Mutex<()>> = Arc::new(tokio::sync::Mutex::new(()));
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            let mut parent_tick = tokio::time::interval(Duration::from_millis(500));

            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => break,
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = parent_tick.tick() => {
                        if !super::is_pid_alive(parsed.parent_pid) {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let (stream, _) = match accept_res {
                            Ok(pair) => pair,
                            Err(_) => continue,
                        };
                        let eng = Arc::clone(&engine);
                        let op = Arc::clone(&op_lock);
                        let stx = shutdown_tx.clone();
                        tokio::spawn(async move {
                            handle_client(
                                stream,
                                parsed.owner_uid,
                                parsed.parent_pid,
                                eng,
                                op,
                                stx,
                            )
                            .await;
                        });
                    }
                }
            }

            let _op = op_lock.lock().await;
            let prev = engine.lock().await.take();
            if let Some((mut bx, base_dir)) = prev {
                bx.shutdown_wait().await;
                super::fix_data_dir_files_ownership(&base_dir);
            }
            super::flush_os_dns();
            let _ = fs::remove_file(&parsed.socket_path);
            0
        })
    }
}

#[cfg(target_os = "linux")]
pub fn run_linux_helper_daemon(args: &[String]) -> i32 {
    linux_helper::run_daemon(args)
}

pub fn shutdown_linux_helper() {
    #[cfg(target_os = "linux")]
    linux_helper::shutdown_daemon();
}

#[cfg(target_os = "macos")]
pub fn run_macos_helper_daemon() -> i32 {
    macos_helper::run_daemon()
}

#[cfg(target_os = "macos")]
pub fn macos_helper_status() -> (bool, Option<String>) {
    macos_helper::status()
}

#[cfg(target_os = "macos")]
pub fn install_macos_helper() -> Result<(), String> {
    macos_helper::install()
}

#[cfg(target_os = "macos")]
pub fn uninstall_macos_helper() -> Result<(), String> {
    macos_helper::uninstall()
}

#[cfg(target_os = "macos")]
fn stop_macos_helper_tunnel() {
    macos_helper::stop_tunnel();
}

pub fn cleanup_stale_state_on_startup() {
    #[cfg(target_os = "macos")]
    {
        if macos_helper::status().0 {
            macos_helper::stop_tunnel();
        }
    }
    #[cfg(target_os = "linux")]
    linux_helper::cleanup_stale_sockets();
    #[cfg(target_os = "windows")]
    {
        windows_helper::cleanup_stale_session_files();
        if windows_helper::service_status().0 {
            windows_helper::stop_tunnel();
        }
    }
    if let Some(stale_pid) = read_core_pid_file()
        && is_pid_alive(stale_pid)
    {
        let stop_file = app_data_dir().join("config.stop");
        let _ = fs::write(&stop_file, b"1");
        for _ in 0..60 {
            if !is_pid_alive(stale_pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if is_pid_alive(stale_pid) {
            terminate_pid(stale_pid);
        }
    }
    let _ = fs::remove_file(app_data_dir().join("config.stop"));
    let _ = fs::remove_file(core_pid_path());
    let _ = fs::remove_file(core_err_path());
    let _ = fs::remove_file(core_ready_path());
    cleanup_orphaned_wintun_routes();
    cleanup_orphaned_macos_routes();
    if proxy_points_to_us() {
        set_system_proxy(false);
    }
    apply_kill_switch(false);
    flush_os_dns();
}

pub fn emergency_cleanup_on_panic() {
    #[cfg(target_os = "windows")]
    {
        windows_helper::stop_tunnel();
        windows_helper::shutdown_session_daemon();
    }
    let stop_file = app_data_dir().join("config.stop");
    let _ = fs::write(&stop_file, b"1");
    if proxy_points_to_us() {
        set_system_proxy(false);
    }
    apply_kill_switch(false);
    flush_os_dns();
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn escape_win_cmd_arg(raw: &str) -> String {
    let mut escaped = raw.replace('"', "\\\"");
    if escaped.ends_with('\\') {
        escaped.push('\\');
    }
    escaped
}

#[cfg(test)]
fn format_win_worker_params(cfg_path: &str, parent_pid: &str) -> String {
    let escaped = escape_win_cmd_arg(cfg_path);
    format!("--run-core \"{escaped}\" --parent-pid {parent_pid}")
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn format_powershell_runas_params(
    exe_path: &str,
    work_dir: Option<&str>,
    params: &str,
    wait_exit: bool,
) -> String {
    let esc_ps = |s: &str| s.replace('\'', "''");
    let wd_arg = work_dir
        .filter(|d| !d.is_empty())
        .map(|d| format!(" -WorkingDirectory '{}'", esc_ps(d)))
        .unwrap_or_default();
    let wait_arg = if wait_exit { " -Wait" } else { "" };
    format!(
        "$p = Start-Process -FilePath '{}' -ArgumentList '{}'{wd_arg} -Verb RunAs -WindowStyle Hidden{wait_arg} -PassThru; if ($p) {{ Write-Output $p.Id }} else {{ exit 1 }}",
        esc_ps(exe_path),
        esc_ps(params),
    )
}

#[cfg(test)]
fn format_powershell_runas_command(
    exe_path: &str,
    work_dir: Option<&str>,
    cfg_path: &str,
    parent_pid: &str,
) -> String {
    let params = format_win_worker_params(cfg_path, parent_pid);
    format_powershell_runas_params(exe_path, work_dir, &params, false)
}

#[cfg(target_os = "windows")]
fn run_powershell_runas_params_sync(
    exe: &Path,
    params_str: &str,
    wait_exit: bool,
    primary_win_err: u32,
) -> Result<Option<u32>, String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;

    let work_dir = exe
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty());
    let ps_cmd = format_powershell_runas_params(
        &exe.to_string_lossy(),
        work_dir.as_deref(),
        params_str,
        wait_exit,
    );

    let mut launcher = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &ps_cmd,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            format!(
                "Ошибка повышения прав (ShellExecuteExW: код {primary_win_err}; PowerShell: {e})"
            )
        })?;

    let uac_deadline = Instant::now() + Duration::from_secs(45);
    let mut status_opt = None;
    while Instant::now() < uac_deadline {
        match launcher.try_wait() {
            Ok(Some(st)) => {
                status_opt = Some(st);
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(format!("Ошибка ожидания UAC через PowerShell: {e}")),
        }
    }

    let Some(status) = status_opt else {
        let _ = launcher.kill();
        let _ = launcher.wait();
        return Err("Превышено время ожидания подтверждения прав администратора".to_string());
    };

    if !status.success() {
        let mut err_str = String::new();
        if let Some(mut err_pipe) = launcher.stderr.take() {
            let _ = err_pipe.read_to_string(&mut err_str);
        }
        let err_trim = err_str.trim();
        let err_low = err_trim.to_ascii_lowercase();
        if err_low.contains("cancel") || err_low.contains("отмен") || err_low.contains("1223")
        {
            return Err("Запрос прав администратора отклонён".to_string());
        }
        let ps_detail = if err_trim.is_empty() {
            format!("exit {status}")
        } else {
            err_trim.chars().take(240).collect()
        };
        return Err(format!(
            "Ошибка запуска с правами администратора (ShellExecuteExW: код {primary_win_err}; PowerShell: {ps_detail})"
        ));
    }

    let mut out_str = String::new();
    if let Some(mut out_pipe) = launcher.stdout.take() {
        let _ = out_pipe.read_to_string(&mut out_str);
    }
    let ps_pid = out_str
        .lines()
        .find_map(|l| l.trim().parse::<u32>().ok())
        .filter(|&p| p != 0);
    Ok(ps_pid)
}

#[cfg(target_os = "windows")]
fn launch_windows_elevated_with_params_sync(
    exe: &Path,
    params_str: &str,
    wait_exit: bool,
) -> Result<Option<u32>, String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HINSTANCE, HWND};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessId, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::SEE_MASK_NOCLOSEPROCESS;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const COINIT_DISABLE_OLE1DDE: u32 = 0x4;
    const SEE_MASK_NOASYNC: u32 = 0x0000_0100;
    const ERROR_CANCELLED: u32 = 1223;

    #[cfg_attr(target_arch = "x86", repr(C, packed(1)))]
    #[cfg_attr(not(target_arch = "x86"), repr(C))]
    struct ShellExecuteInfoW {
        cb_size: u32,
        f_mask: u32,
        hwnd: HWND,
        lp_verb: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show: i32,
        h_inst_app: HINSTANCE,
        lp_id_list: *mut std::ffi::c_void,
        lp_class: *const u16,
        hkey_class: *mut std::ffi::c_void,
        dw_hot_key: u32,
        h_icon_or_monitor: HANDLE,
        h_process: HANDLE,
    }

    #[cfg(target_arch = "x86_64")]
    const _: () = assert!(std::mem::size_of::<ShellExecuteInfoW>() == 112);

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteExW(p_exec_info: *mut ShellExecuteInfoW) -> i32;
    }

    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(pv_reserved: *const std::ffi::c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
    }

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    let co_hr = unsafe {
        CoInitializeEx(
            std::ptr::null(),
            COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE,
        )
    };
    let _com_guard = ComGuard(co_hr == 0 || co_hr == 1);

    let to_wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let verb_w = to_wide("runas");
    let file_w = to_wide(&exe.to_string_lossy());
    let params_w = to_wide(params_str);
    let dir_w = exe
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .map(|s| to_wide(&s));

    let mut sei: ShellExecuteInfoW = unsafe { std::mem::zeroed() };
    sei.cb_size = std::mem::size_of::<ShellExecuteInfoW>() as u32;
    sei.f_mask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
    sei.lp_verb = verb_w.as_ptr();
    sei.lp_file = file_w.as_ptr();
    sei.lp_parameters = params_w.as_ptr();
    sei.lp_directory = dir_w.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    sei.n_show = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let win_err = unsafe { GetLastError() };
        if win_err == ERROR_CANCELLED {
            return Err("Запрос прав администратора отклонён".to_string());
        }
        return run_powershell_runas_params_sync(exe, params_str, wait_exit, win_err);
    }

    let spawned_pid = if !sei.h_process.is_null() {
        let p = unsafe { GetProcessId(sei.h_process) };
        if wait_exit {
            unsafe {
                let _ = WaitForSingleObject(sei.h_process, 45_000);
            }
            let mut code = 0u32;
            let got = unsafe { GetExitCodeProcess(sei.h_process, &mut code) } != 0;
            unsafe {
                let _ = CloseHandle(sei.h_process);
            }
            if got && code != 0 {
                return Err(format!(
                    "Привилегированная команда завершилась с кодом {code}"
                ));
            }
        } else {
            unsafe {
                let _ = CloseHandle(sei.h_process);
            }
        }
        (p != 0).then_some(p)
    } else {
        None
    };
    Ok(spawned_pid)
}

async fn spawn_elevated_worker(cfg_path: &Path, secret: &str) -> Result<SpawnedWorker, String> {
    #[cfg(target_os = "macos")]
    {
        let cfg_owned = cfg_path.to_path_buf();
        let pid = tokio::task::spawn_blocking(move || -> Result<Option<u32>, String> {
            let (alive, ver) = macos_helper::status();
            if !alive || ver.as_deref() != Some(env!("CARGO_PKG_VERSION")) {
                macos_helper::install()?;
            }
            macos_helper::start_tunnel(&cfg_owned)
        })
        .await
        .map_err(|e| format!("Ошибка задачи службы macOS: {e}"))??;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok((200, _)) =
                clash_api_request(API_PORT, secret, "GET", "/connections", None).await
            {
                return Ok(SpawnedWorker {
                    child: None,
                    pid,
                    macos_helper: true,
                    linux_helper: false,
                    windows_helper: false,
                });
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let _ = tokio::task::spawn_blocking(macos_helper::stop_tunnel).await;
        Err("Таймаут запуска ядра через службу macOS".to_string())
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(stale_pid) = read_core_pid_file()
            && is_pid_alive(stale_pid)
        {
            stop_worker_process(None, Some(stale_pid)).await;
        }
        let _ = fs::remove_file(app_data_dir().join("config.stop"));
        let _ = fs::remove_file(core_pid_path());
        let _ = fs::remove_file(core_err_path());
        let _ = fs::remove_file(core_ready_path());

        let cfg_owned = cfg_path.to_path_buf();
        let pid = tokio::task::spawn_blocking(move || -> Result<Option<u32>, String> {
            linux_helper::ensure_running()?;
            linux_helper::start_tunnel(&cfg_owned)
        })
        .await
        .map_err(|e| format!("Ошибка задачи службы Linux: {e}"))??;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok((200, _)) =
                clash_api_request(API_PORT, secret, "GET", "/connections", None).await
            {
                return Ok(SpawnedWorker {
                    child: None,
                    pid,
                    macos_helper: false,
                    linux_helper: true,
                    windows_helper: false,
                });
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let _ = tokio::task::spawn_blocking(linux_helper::stop_tunnel).await;
        Err("Таймаут запуска ядра через службу Linux".to_string())
    }

    #[cfg(target_os = "windows")]
    {
        let _ = fs::remove_file(app_data_dir().join("config.stop"));
        let _ = fs::remove_file(core_pid_path());
        let _ = fs::remove_file(core_err_path());
        let _ = fs::remove_file(core_ready_path());

        let cfg_owned = cfg_path.to_path_buf();
        let pid = tokio::task::spawn_blocking(move || -> Result<Option<u32>, String> {
            windows_helper::ensure_running()?;
            windows_helper::start_tunnel(&cfg_owned)
        })
        .await
        .map_err(|e| format!("Ошибка задачи службы Windows: {e}"))??;

        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok((200, _)) =
                clash_api_request(API_PORT, secret, "GET", "/connections", None).await
            {
                return Ok(SpawnedWorker {
                    child: None,
                    pid,
                    macos_helper: false,
                    linux_helper: false,
                    windows_helper: true,
                });
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        let _ = tokio::task::spawn_blocking(windows_helper::stop_tunnel).await;
        Err("Таймаут запуска ядра через службу Windows".to_string())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (cfg_path, secret);
        Err("Привилегированный запуск на этой платформе не поддерживается".to_string())
    }
}

pub fn median_ping_samples(samples: &[i64]) -> i64 {
    let mut valid: Vec<i64> = samples.iter().copied().filter(|&v| v > 0).collect();
    if valid.is_empty() {
        return -1;
    }
    valid.sort_unstable();
    let n = valid.len();
    if n % 2 == 1 {
        valid[n / 2]
    } else {
        (valid[n / 2 - 1] + valid[n / 2]) / 2
    }
}

pub async fn probe_endpoint_median_ms(host: &str, port: u16, is_udp_proto: bool) -> i64 {
    let first = if is_udp_proto {
        icmp_ping_ms(host, 1800).await
    } else {
        tcp_connect_ms(host, port, 1800).await
    };
    let mut samples = Vec::with_capacity(3);
    if first > 0 {
        samples.push(first);
    } else {
        let retry = if is_udp_proto {
            icmp_ping_ms(host, 1200).await
        } else {
            tcp_connect_ms(host, port, 1200).await
        };
        if retry <= 0 {
            return -1;
        }
        samples.push(retry);
    }
    for _ in 0..2 {
        tokio::time::sleep(Duration::from_millis(35)).await;
        let next = if is_udp_proto {
            icmp_ping_ms(host, 1500).await
        } else {
            tcp_connect_ms(host, port, 1500).await
        };
        if next > 0 {
            samples.push(next);
        }
    }
    median_ping_samples(&samples)
}

async fn run_urltest_chunk(
    chunk: &[(String, String)],
    probe_url: &str,
    timeout_ms: u64,
) -> Result<HashMap<String, i64>, ()> {
    let mut endpoints = Vec::new();
    let mut outbounds = Vec::new();
    let mut member_tags = Vec::new();
    let mut id_by_tag: Vec<(String, String)> = Vec::new();
    let mut results = HashMap::new();

    for (idx, (id, uri)) in chunk.iter().enumerate() {
        let tag = format!("p_{idx}");
        match VpnManager::prepare_parsed_node(uri, &tag, false, None) {
            Ok((is_ep, val, _)) => {
                if is_ep {
                    endpoints.push(val);
                } else {
                    outbounds.push(val);
                }
                member_tags.push(tag.clone());
                id_by_tag.push((id.clone(), tag));
            }
            Err(_) => {
                results.insert(id.clone(), -1);
            }
        }
    }

    if member_tags.is_empty() {
        return Ok(results);
    }

    let url = if probe_url.trim().is_empty() {
        "https://www.gstatic.com/generate_204"
    } else {
        probe_url.trim()
    };
    outbounds.push(json!({
        "type": "urltest",
        "tag": "PROBE",
        "outbounds": member_tags,
        "url": url,
        "interval": "1h"
    }));
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    #[cfg_attr(not(target_os = "macos"), allow(unused_mut))]
    let mut route_obj = json!({
        "final": "direct",
        "auto_detect_interface": true,
        "default_domain_resolver": "dns_probe"
    });
    #[cfg(target_os = "macos")]
    if let Some(phys_iface) = detect_macos_phys_interface() {
        route_obj["default_interface"] = json!(phys_iface);
    }

    let cfg = json!({
        "log": { "level": "error" },
        "dns": {
            "servers": [{ "tag": "dns_probe", "type": "udp", "server": "1.1.1.1" }],
            "final": "dns_probe"
        },
        "inbounds": [],
        "endpoints": endpoints,
        "outbounds": outbounds,
        "route": route_obj
    });

    let Ok(router) = core_runtime::route::Router::new_isolated(&cfg) else {
        return Err(());
    };

    let probe_target = router.inner().outbound_table().find_map(|(_, tag, ob)| {
        if tag == "PROBE"
            && let core_runtime::route::Outbound::Urltest(u) = ob
        {
            Some(u.clone())
        } else {
            None
        }
    });

    if let Some(u) = probe_target {
        let dur = Duration::from_millis(timeout_ms.clamp(2500, 15_000));
        let _ = tokio::time::timeout(dur, u.probe_now(&router)).await;
        let snap = u.telemetry_snapshot();
        for (id, tag) in id_by_tag {
            let ms = snap
                .get(&tag)
                .and_then(|v| v.get("rtt_ms"))
                .and_then(Value::as_u64)
                .filter(|&d| d > 0)
                .map(|d| d as i64)
                .unwrap_or(-1);
            results.insert(id, ms);
        }
    } else {
        for (id, _) in id_by_tag {
            results.insert(id, -1);
        }
    }

    router.inner().shutdown_endpoints().await;
    drop(router);
    Ok(results)
}

/// Замеряет реальную сквозную HTTPS-задержку через протокол каждого узла с помощью `Urltest::probe_now`.
pub async fn probe_nodes_urltest_batch(
    targets: Vec<(String, String)>,
    probe_url: &str,
    timeout_ms: u64,
) -> HashMap<String, i64> {
    let mut all_results = HashMap::new();
    let mut urltest_targets = Vec::new();
    let mut mtproto_targets = Vec::new();

    for (id, uri) in targets {
        if uri.trim().starts_with(BALANCER_URI_PREFIX) {
            continue;
        }
        if is_mtproto_uri(&uri) {
            mtproto_targets.push((id, uri));
        } else {
            urltest_targets.push((id, uri));
        }
    }

    for (id, uri) in mtproto_targets {
        let ms = if let Some((host, port)) = crate::state::extract_host_port_from_uri(&uri) {
            tcp_connect_ms(&host, port, timeout_ms.min(3000)).await
        } else {
            -1
        };
        all_results.insert(id, ms);
    }

    for chunk in urltest_targets.chunks(16) {
        if let Ok(chunk_res) = run_urltest_chunk(chunk, probe_url, timeout_ms).await {
            all_results.extend(chunk_res);
        } else {
            for single in chunk {
                let slice = std::slice::from_ref(single);
                if let Ok(res) = run_urltest_chunk(slice, probe_url, timeout_ms).await {
                    all_results.extend(res);
                } else {
                    all_results.insert(single.0.clone(), -1);
                }
            }
        }
    }

    all_results
}

pub async fn probe_node_urltest_ms(uri: &str, probe_url: &str, timeout_ms: u64) -> i64 {
    let map = probe_nodes_urltest_batch(
        vec![("single".to_string(), uri.to_string())],
        probe_url,
        timeout_ms,
    )
    .await;
    map.get("single").copied().unwrap_or(-1)
}

pub async fn icmp_ping_ms(host: &str, timeout_ms: u64) -> i64 {
    let host_owned = host.trim().trim_matches(['[', ']']).to_string();
    #[cfg(target_os = "windows")]
    {
        let h = host_owned.clone();
        if let Some(ms) = tokio::task::spawn_blocking(move || windows_icmp_ping_ms(&h, timeout_ms))
            .await
            .ok()
            .flatten()
        {
            return ms;
        }
    }
    #[cfg(unix)]
    {
        let h = host_owned;
        if let Some(ms) = tokio::task::spawn_blocking(move || unix_icmp_ping_ms(&h, timeout_ms))
            .await
            .ok()
            .flatten()
        {
            return ms;
        }
    }
    -1
}

fn bind_std_udp_bypassing_tun(sock: &std::net::UdpSocket) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Some(ifname) = default_linux_phys_interface()
            && let Ok(cstr) = std::ffi::CString::new(ifname)
        {
            unsafe {
                let _ = libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    cstr.as_ptr() as *const libc::c_void,
                    cstr.as_bytes_with_nul().len() as libc::socklen_t,
                );
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        if let Some(ifidx) = core_runtime::inbound::tun::active_macos_outbound_if_index()
            .or_else(default_macos_phys_ifindex)
        {
            const IP_BOUND_IF: libc::c_int = 25;
            unsafe {
                let _ = libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_IP,
                    IP_BOUND_IF,
                    &ifidx as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                );
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        let if_idx = core_runtime::inbound::tun::active_win_outbound_if_index()
            .or_else(|| {
                let cached = CACHED_WIN_PHYS_IFINDEX.load(std::sync::atomic::Ordering::Relaxed);
                (cached != 0).then_some(cached)
            })
            .or_else(default_windows_phys_ifindex);
        if let Some(idx) = if_idx {
            #[link(name = "ws2_32")]
            unsafe extern "system" {
                fn setsockopt(
                    s: usize,
                    level: i32,
                    optname: i32,
                    optval: *const u8,
                    optlen: i32,
                ) -> i32;
            }
            let val = idx.to_be_bytes();
            unsafe {
                let _ = setsockopt(
                    sock.as_raw_socket() as usize,
                    0,  // IPPROTO_IP
                    31, // IP_UNICAST_IF
                    val.as_ptr(),
                    val.len() as i32,
                );
            }
        }
    }
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0u8;
    while offset < packet.len() {
        let len = packet[offset];
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if len == 0 {
            return Some(offset + 1);
        }
        if len > 63 || jumps > 32 {
            return None;
        }
        jumps += 1;
        offset = offset.checked_add(1 + usize::from(len))?;
    }
    None
}

fn resolve_ipv4_bypassing_tun(host: &str, timeout_ms: u64) -> Option<std::net::Ipv4Addr> {
    let clean = host.trim().trim_matches(['[', ']']).trim_end_matches('.');
    if clean.is_empty() {
        return None;
    }
    if let Ok(ip) = clean.parse::<std::net::Ipv4Addr>() {
        return (!is_fake_or_tun_ip(IpAddr::V4(ip))).then_some(ip);
    }
    if let Ok(addrs) = (clean, 0u16).to_socket_addrs() {
        for addr in addrs {
            if let IpAddr::V4(v4) = addr.ip()
                && !is_fake_or_tun_ip(IpAddr::V4(v4))
            {
                return Some(v4);
            }
        }
    }

    let mut txid = [0u8; 2];
    let _ = getrandom::fill(&mut txid);
    if txid == [0, 0] {
        txid = [0x54, 0x41];
    }
    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[
        txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in clean.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        req.push(label.len() as u8);
        req.extend_from_slice(label.as_bytes());
    }
    req.push(0);
    req.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    let timeout = Duration::from_millis(timeout_ms.clamp(300, 1500));
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    bind_std_udp_bypassing_tun(&sock);

    let mut buf = [0u8; 512];
    for dns_srv in ["1.1.1.1:53", "8.8.8.8:53"] {
        let Ok(expected_addr) = dns_srv.parse::<SocketAddr>() else {
            continue;
        };
        if sock.send_to(&req, expected_addr).is_err() {
            continue;
        }
        let Ok((n, from_addr)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if from_addr != expected_addr {
            continue;
        }
        let pkt = &buf[..n];
        if pkt.len() < 12 || pkt[0..2] != req[0..2] || (pkt[2] & 0x80) == 0 || (pkt[3] & 0x0F) != 0
        {
            continue;
        }
        let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
        let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
        let mut off = 12usize;
        for _ in 0..qdcount {
            off = skip_dns_name(pkt, off)?;
            off = off.checked_add(4)?;
            if off > pkt.len() {
                return None;
            }
        }
        for _ in 0..ancount {
            let Some(next) = skip_dns_name(pkt, off) else {
                break;
            };
            off = next;
            if off + 10 > pkt.len() {
                break;
            }
            let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
            let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
            off += 10;
            if off + rdlen > pkt.len() {
                break;
            }
            if rtype == 1 && rclass == 1 && rdlen == 4 {
                let ip =
                    std::net::Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
                if !is_fake_or_tun_ip(IpAddr::V4(ip)) {
                    return Some(ip);
                }
            }
            off += rdlen;
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn windows_phys_ipv4() -> Option<u32> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, border: i32) -> u32;
    }

    let if_idx = core_runtime::inbound::tun::active_win_outbound_if_index()
        .or_else(|| {
            let cached = CACHED_WIN_PHYS_IFINDEX.load(std::sync::atomic::Ordering::Relaxed);
            (cached != 0).then_some(cached)
        })
        .or_else(default_windows_phys_ifindex)?;

    let mut size: u32 = 0;
    let _ = unsafe { GetIpAddrTable(std::ptr::null_mut(), &mut size, 0) };
    if !(4..=1024 * 1024).contains(&size) {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut size, 0) };
    if rc != 0 || buf.len() < 4 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibIpAddrRow>();
    let max_rows = (buf.len() - 4) / row_size;
    for i in 0..count.min(max_rows) {
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(4 + i * row_size) as *const MibIpAddrRow)
        };
        if row.dw_index == if_idx && row.dw_addr != 0 {
            let ip = std::net::Ipv4Addr::from(row.dw_addr.to_ne_bytes());
            if !ip.is_loopback() && !ip.is_unspecified() && !is_fake_or_tun_ip(IpAddr::V4(ip)) {
                return Some(row.dw_addr);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn windows_icmp_ping_ms(host: &str, timeout_ms: u64) -> Option<i64> {
    use std::ffi::c_void;
    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }
    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn IcmpCreateFile() -> *mut c_void;
        fn IcmpCloseHandle(icmp_handle: *mut c_void) -> i32;
        fn IcmpSendEcho(
            icmp_handle: *mut c_void,
            destination_address: u32,
            request_data: *const u8,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
        fn IcmpSendEcho2Ex(
            icmp_handle: *mut c_void,
            event: *mut c_void,
            apc_routine: *mut c_void,
            apc_context: *mut c_void,
            source_address: u32,
            destination_address: u32,
            request_data: *const u8,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    let ipv4 = resolve_ipv4_bypassing_tun(host, timeout_ms.min(1200))?;
    let dest_in_addr = u32::from_ne_bytes(ipv4.octets());
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle == (-1isize as *mut c_void) {
        return None;
    }
    let payload = b"tachyon";
    let mut reply_buf = vec![0u8; std::mem::size_of::<IcmpEchoReply>() + payload.len() + 64];
    let timeout_clamped = timeout_ms.clamp(200, 5000) as u32;
    let src_in_addr = windows_phys_ipv4();
    let sw = Instant::now();
    let count = unsafe {
        if let Some(src) = src_in_addr {
            IcmpSendEcho2Ex(
                handle,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                src,
                dest_in_addr,
                payload.as_ptr(),
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr(),
                reply_buf.len() as u32,
                timeout_clamped,
            )
        } else {
            IcmpSendEcho(
                handle,
                dest_in_addr,
                payload.as_ptr(),
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr(),
                reply_buf.len() as u32,
                timeout_clamped,
            )
        }
    };
    let elapsed_ms = sw.elapsed().as_millis() as i64;
    unsafe {
        IcmpCloseHandle(handle);
    }
    if count > 0 {
        let reply = unsafe { std::ptr::read_unaligned(reply_buf.as_ptr() as *const IcmpEchoReply) };
        if reply.status == 0 && reply.address == dest_in_addr {
            let rtt = (reply.round_trip_time as i64).max(elapsed_ms).max(1);
            return Some(rtt);
        }
    }
    None
}

#[cfg(unix)]
fn unix_icmp_ping_ms(host: &str, timeout_ms: u64) -> Option<i64> {
    struct FdGuard(libc::c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    let ipv4 = resolve_ipv4_bypassing_tun(host, timeout_ms.min(1200))?;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
    if fd < 0 {
        return None;
    }
    let _guard = FdGuard(fd);

    #[cfg(target_os = "linux")]
    if let Some(ifname) = default_linux_phys_interface()
        && let Ok(cstr) = std::ffi::CString::new(ifname)
    {
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                cstr.as_ptr() as *const libc::c_void,
                cstr.as_bytes_with_nul().len() as libc::socklen_t,
            );
        }
    }

    #[cfg(target_os = "macos")]
    if let Some(ifidx) = core_runtime::inbound::tun::active_macos_outbound_if_index()
        .or_else(default_macos_phys_ifindex)
    {
        const IP_BOUND_IF: libc::c_int = 25;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                IP_BOUND_IF,
                &ifidx as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        }
    }

    let tv = libc::timeval {
        tv_sec: (timeout_ms / 1000) as libc::time_t,
        tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
    };
    unsafe {
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let mut pkt = [0u8; 16];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0;
    let pid = (std::process::id() & 0xFFFF) as u16;
    pkt[4..6].copy_from_slice(&pid.to_be_bytes());
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
    pkt[8..16].copy_from_slice(b"tachyon!");
    let mut sum = 0u32;
    for chunk in pkt.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let dest = libc::sockaddr_in {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ipv4.octets()),
        },
        sin_zero: [0; 8],
    };

    let sw = Instant::now();
    let sent = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr() as *const libc::c_void,
            pkt.len(),
            0,
            &dest as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return None;
    }

    let mut recv_buf = [0u8; 256];
    let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(200, 5000));
    while Instant::now() < deadline {
        let n = unsafe {
            libc::recvfrom(
                fd,
                recv_buf.as_mut_ptr() as *mut libc::c_void,
                recv_buf.len(),
                0,
                &mut from as *mut libc::sockaddr_in as *mut libc::sockaddr,
                &mut from_len,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error().raw_os_error();
            if err == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        let elapsed_ms = sw.elapsed().as_millis() as i64;
        let len = n as usize;
        if len < 8 {
            continue;
        }
        let from_ip = std::net::Ipv4Addr::from(from.sin_addr.s_addr.to_ne_bytes());
        if from_ip != ipv4 {
            continue;
        }
        let icmp = if (recv_buf[0] >> 4) == 4 {
            let ihl = ((recv_buf[0] & 0x0F) * 4) as usize;
            if len >= ihl + 8 {
                &recv_buf[ihl..len]
            } else {
                continue;
            }
        } else {
            &recv_buf[..len]
        };
        if icmp[0] == 0 && icmp[1] == 0 {
            return Some(elapsed_ms.max(1));
        }
    }
    None
}

pub async fn tcp_connect_ms(host: &str, port: u16, timeout_ms: u64) -> i64 {
    let host = host.trim().trim_matches(['[', ']']).to_string();
    let timeout = Duration::from_millis(timeout_ms);

    let addr_res = tokio::task::spawn_blocking(move || {
        if let Ok(resolved) = (host.as_str(), port).to_socket_addrs() {
            let addrs: Vec<SocketAddr> = resolved.filter(|a| !is_fake_or_tun_ip(a.ip())).collect();
            if let Some(v4) = addrs.iter().copied().find(|a| a.is_ipv4()) {
                return Some(v4);
            }
            if let Some(any) = addrs.into_iter().next() {
                return Some(any);
            }
        }
        resolve_ipv4_bypassing_tun(&host, 1200).map(|v4| SocketAddr::new(IpAddr::V4(v4), port))
    })
    .await
    .ok()
    .flatten();

    let Some(target_addr) = addr_res else {
        return -1;
    };

    let sw = Instant::now();
    match tokio::time::timeout(timeout, connect_bypassing_tun(target_addr)).await {
        Ok(Ok(_)) => (sw.elapsed().as_millis() as i64).max(1),
        _ => -1,
    }
}

fn is_fake_or_tun_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 10 && o[1] == 255)
                || (o[0] == 172 && o[1] == 19 && o[2] == 0)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfdfe && s[1] == 0xdcba
        }
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn is_virtual_or_tun_adapter_name(desc: &str) -> bool {
    let lower = desc.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const MARKERS: [&str; 13] = [
        "wintun",
        "wireguard",
        "amneziawg",
        "tachyon",
        "tap-windows",
        "tap-",
        "openvpn",
        "loopback",
        "utun",
        "tailscale",
        "zerotier",
        "vethernet (wsl)",
        "sing-box",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn is_virtual_macos_iface(iface: &str) -> bool {
    let name = iface.trim();
    if name.is_empty() {
        return true;
    }
    name == "lo"
        || name.starts_with("lo0")
        || name.starts_with("lo1")
        || name.starts_with("utun")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("gif")
        || name.starts_with("stf")
        || name.starts_with("awdl")
        || name.starts_with("llw")
        || name.starts_with("anpi")
        || name.starts_with("bridge")
        || name.starts_with("tailscale")
        || name.starts_with("wg")
        || name.starts_with("tachyon")
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_macos_route_default(output: &str) -> Option<String> {
    for line in output.lines() {
        if let Some(rest) = line.trim().strip_prefix("interface:") {
            let iface = rest.trim();
            if !is_virtual_macos_iface(iface) {
                return Some(iface.to_string());
            }
        }
    }
    None
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_macos_netstat_default(output: &str) -> Option<String> {
    let mut fallback: Option<String> = None;
    for line in output.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[0] == "default" {
            let iface = cols[3];
            if !is_virtual_macos_iface(iface) {
                if iface.starts_with("en") {
                    return Some(iface.to_string());
                }
                if fallback.is_none() {
                    fallback = Some(iface.to_string());
                }
            }
        }
    }
    fallback
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn parse_macos_scutil_nwi(output: &str) -> Option<String> {
    let mut in_ipv4 = false;
    let mut fallback: Option<String> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("IPv4 network interface information") {
            in_ipv4 = true;
            continue;
        }
        if trimmed.starts_with("IPv6 network interface information") {
            in_ipv4 = false;
            continue;
        }
        if !in_ipv4 && output.contains("IPv4 network interface information") {
            continue;
        }
        if let Some((left, right)) = trimmed.split_once(':') {
            let cand = left.trim();
            if !cand.contains(' ') && right.contains("flags") && !is_virtual_macos_iface(cand) {
                if cand.starts_with("en") {
                    return Some(cand.to_string());
                }
                if fallback.is_none() {
                    fallback = Some(cand.to_string());
                }
            }
        }
    }
    fallback
}

#[cfg(target_os = "macos")]
fn detect_macos_phys_interface() -> Option<String> {
    if let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        && let Some(iface) = parse_macos_route_default(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(iface);
    }
    if let Ok(out) = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
        && let Some(iface) = parse_macos_netstat_default(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(iface);
    }
    if let Ok(out) = Command::new("/usr/sbin/scutil").args(["--nwi"]).output()
        && let Some(iface) = parse_macos_scutil_nwi(&String::from_utf8_lossy(&out.stdout))
    {
        return Some(iface);
    }
    None
}

async fn connect_bypassing_tun(addr: SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Some(ifname) = default_linux_phys_interface() {
            let cstr = std::ffi::CString::new(ifname).unwrap_or_default();
            unsafe {
                let _ = libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    cstr.as_ptr() as *const libc::c_void,
                    cstr.as_bytes_with_nul().len() as libc::socklen_t,
                );
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        if let Some(ifidx) = core_runtime::inbound::tun::active_macos_outbound_if_index()
            .or_else(default_macos_phys_ifindex)
        {
            const IP_BOUND_IF: libc::c_int = 25;
            const IPV6_BOUND_IF: libc::c_int = 125;
            unsafe {
                let (level, opt) = if addr.is_ipv6() {
                    (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
                } else {
                    (libc::IPPROTO_IP, IP_BOUND_IF)
                };
                let _ = libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    opt,
                    &ifidx as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                );
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        if !addr.ip().is_loopback() {
            let active_tun_if = core_runtime::inbound::tun::active_win_outbound_if_index();
            let cached_phys = CACHED_WIN_PHYS_IFINDEX.load(std::sync::atomic::Ordering::Relaxed);
            let if_idx = active_tun_if
                .filter(|&idx| windows_if_is_eligible_phys(idx))
                .or_else(|| {
                    (cached_phys != 0 && windows_if_is_eligible_phys(cached_phys))
                        .then_some(cached_phys)
                })
                .or_else(default_windows_phys_ifindex);
            let worker_alive = read_core_pid_file().is_some_and(is_pid_alive);
            if if_idx.is_none() && (worker_alive || active_tun_if.is_some()) {
                return Err(std::io::Error::other(
                    "physical outbound interface unavailable while TUN is active",
                ));
            }
            if let Some(idx) = if_idx {
                #[link(name = "ws2_32")]
                unsafe extern "system" {
                    fn setsockopt(
                        s: usize,
                        level: i32,
                        optname: i32,
                        optval: *const u8,
                        optlen: i32,
                    ) -> i32;
                }
                if addr.is_ipv4() {
                    let val = idx.to_be_bytes();
                    unsafe {
                        let _ = setsockopt(
                            socket.as_raw_socket() as usize,
                            0,  // IPPROTO_IP
                            31, // IP_UNICAST_IF
                            val.as_ptr(),
                            val.len() as i32,
                        );
                    }
                } else {
                    let val = idx.to_ne_bytes();
                    unsafe {
                        let _ = setsockopt(
                            socket.as_raw_socket() as usize,
                            41, // IPPROTO_IPV6
                            31, // IPV6_UNICAST_IF
                            val.as_ptr(),
                            val.len() as i32,
                        );
                    }
                }
            }
        }
    }

    let res = socket.connect(addr).await;
    #[cfg(target_os = "windows")]
    if res.is_err() {
        refresh_cached_windows_phys_ifindex();
    }
    res
}

#[cfg(target_os = "windows")]
static CACHED_WIN_PHYS_IFINDEX: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(target_os = "windows")]
pub fn refresh_cached_windows_phys_ifindex() {
    if let Some(idx) = default_windows_phys_ifindex()
        && windows_if_is_eligible_phys(idx)
    {
        CACHED_WIN_PHYS_IFINDEX.store(idx, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(target_os = "windows")]
fn windows_if_has_valid_phys_ipv4(if_idx: u32) -> bool {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpAddrRow {
        dw_addr: u32,
        dw_index: u32,
        dw_mask: u32,
        dw_bcast_addr: u32,
        dw_reasm_size: u32,
        unused1: u16,
        w_type: u16,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpAddrTable(p_ip_addr_table: *mut u8, pdw_size: *mut u32, border: i32) -> u32;
    }

    let mut size: u32 = 0;
    let _ = unsafe { GetIpAddrTable(std::ptr::null_mut(), &mut size, 0) };
    if !(4..=1024 * 1024).contains(&size) {
        return false;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut size, 0) };
    if rc != 0 || buf.len() < 4 {
        return false;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibIpAddrRow>();
    let max_rows = (buf.len() - 4) / row_size;
    for i in 0..count.min(max_rows) {
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(4 + i * row_size) as *const MibIpAddrRow)
        };
        if row.dw_index == if_idx && row.dw_addr != 0 {
            let ip = std::net::Ipv4Addr::from(row.dw_addr.to_ne_bytes());
            let o = ip.octets();
            if !ip.is_loopback()
                && !ip.is_unspecified()
                && !(o[0] == 169 && o[1] == 254)
                && !is_fake_or_tun_ip(IpAddr::V4(ip))
            {
                return true;
            }
        }
    }
    false
}

#[cfg(target_os = "windows")]
#[repr(C)]
struct MibIfRow {
    wsz_name: [u16; 256],
    dw_index: u32,
    dw_type: u32,
    dw_mtu: u32,
    dw_speed: u32,
    dw_phys_addr_len: u32,
    b_phys_addr: [u8; 8],
    dw_admin_status: u32,
    dw_oper_status: u32,
    dw_last_change: u32,
    dw_in_octets: u32,
    dw_in_ucast_pkts: u32,
    dw_in_nucast_pkts: u32,
    dw_in_discards: u32,
    dw_in_errors: u32,
    dw_in_unknown_protos: u32,
    dw_out_octets: u32,
    dw_out_ucast_pkts: u32,
    dw_out_nucast_pkts: u32,
    dw_out_discards: u32,
    dw_out_errors: u32,
    dw_out_qlen: u32,
    dw_descr_len: u32,
    b_descr: [u8; 256],
}

#[cfg(target_os = "windows")]
fn windows_if_is_non_virtual(if_idx: u32) -> bool {
    const MIB_IF_TYPE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_CONNECTED: u32 = 4;
    const IF_OPER_STATUS_OPERATIONAL: u32 = 5;
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIfEntry(p_if_row: *mut MibIfRow) -> u32;
    }
    if if_idx == 0 {
        return false;
    }
    let mut row: MibIfRow = unsafe { std::mem::zeroed() };
    row.dw_index = if_idx;
    if unsafe { GetIfEntry(&mut row) } != 0 {
        return false;
    }
    if row.dw_type == MIB_IF_TYPE_LOOPBACK {
        return false;
    }
    if row.dw_oper_status != IF_OPER_STATUS_CONNECTED
        && row.dw_oper_status != IF_OPER_STATUS_OPERATIONAL
    {
        return false;
    }
    let len = (row.dw_descr_len as usize).min(row.b_descr.len());
    let descr = String::from_utf8_lossy(&row.b_descr[..len]);
    !is_virtual_or_tun_adapter_name(&descr)
}

#[cfg(target_os = "windows")]
fn windows_has_active_tun_adapter() -> bool {
    const IF_OPER_STATUS_CONNECTED: u32 = 4;
    const IF_OPER_STATUS_OPERATIONAL: u32 = 5;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIfTable(p_if_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
    }
    let mut size: u32 = 0;
    let rc = unsafe { GetIfTable(std::ptr::null_mut(), &mut size, 0) };
    if rc != ERROR_INSUFFICIENT_BUFFER || size < 4 {
        return false;
    }
    let mut buf = vec![0u8; size as usize];
    if unsafe { GetIfTable(buf.as_mut_ptr(), &mut size, 0) } != 0 {
        return false;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibIfRow>();
    let avail = buf.len().saturating_sub(4) / row_size;
    let n = count.min(avail);
    let rows_ptr = unsafe { buf.as_ptr().add(4) as *const MibIfRow };
    for i in 0..n {
        let row = unsafe { std::ptr::read_unaligned(rows_ptr.add(i)) };
        if row.dw_oper_status != IF_OPER_STATUS_CONNECTED
            && row.dw_oper_status != IF_OPER_STATUS_OPERATIONAL
        {
            continue;
        }
        let len = (row.dw_descr_len as usize).min(row.b_descr.len());
        let descr = String::from_utf8_lossy(&row.b_descr[..len]).to_ascii_lowercase();
        if descr.contains("wintun") || descr.contains("tachyon") {
            return true;
        }
    }
    false
}

#[cfg(target_os = "windows")]
fn windows_if_is_eligible_phys(if_idx: u32) -> bool {
    if_idx != 0 && windows_if_has_valid_phys_ipv4(if_idx) && windows_if_is_non_virtual(if_idx)
}

#[cfg(target_os = "windows")]
fn default_windows_phys_ifindex() -> Option<u32> {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpForwardRow {
        dw_forward_dest: u32,
        dw_forward_mask: u32,
        dw_forward_policy: u32,
        dw_forward_next_hop: u32,
        dw_forward_if_index: u32,
        dw_forward_type: u32,
        dw_forward_proto: u32,
        dw_forward_age: u32,
        dw_forward_next_hop_as: u32,
        dw_forward_metric1: u32,
        dw_forward_metric2: u32,
        dw_forward_metric3: u32,
        dw_forward_metric4: u32,
        dw_forward_metric5: u32,
    }
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetIpForwardTable(p_ip_forward_table: *mut u8, pdw_size: *mut u32, b_order: i32) -> u32;
        fn GetBestInterface(dw_dest_addr: u32, pdw_best_if_index: *mut u32) -> u32;
    }

    if let Some(core_idx) = core_runtime::inbound::tun::active_win_outbound_if_index()
        && windows_if_is_eligible_phys(core_idx)
    {
        return Some(core_idx);
    }

    let mut size: u32 = 0;
    let _ = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 1) };
    if (4..=2 * 1024 * 1024).contains(&size) {
        let mut buf = vec![0u8; size as usize];
        if unsafe { GetIpForwardTable(buf.as_mut_ptr(), &mut size, 1) } == 0 && buf.len() >= 4 {
            let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
            let row_size = std::mem::size_of::<MibIpForwardRow>();
            let max_rows = (buf.len() - 4) / row_size;
            let mut candidates: Vec<(u32, u32)> = Vec::new();
            for i in 0..count.min(max_rows) {
                let row = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr().add(4 + i * row_size) as *const MibIpForwardRow
                    )
                };
                if row.dw_forward_dest == 0
                    && row.dw_forward_mask == 0
                    && row.dw_forward_if_index != 0
                {
                    candidates.push((row.dw_forward_metric1, row.dw_forward_if_index));
                }
            }
            candidates.sort_by_key(|c| c.0);
            for (_, idx) in candidates {
                if windows_if_is_eligible_phys(idx) {
                    return Some(idx);
                }
            }
        }
    }

    let mut best_if: u32 = 0;
    let rc = unsafe { GetBestInterface(0x0808_0808, &mut best_if) };
    if rc == 0 && windows_if_is_eligible_phys(best_if) {
        Some(best_if)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn default_linux_phys_interface() -> Option<String> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 {
            let iface = cols[0];
            let dest = cols[1];
            let gw = cols[2];
            if dest == "00000000"
                && gw != "00000000"
                && !iface.starts_with("tachyon")
                && !iface.starts_with("tun")
                && !iface.starts_with("wg")
            {
                return Some(iface.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn default_macos_phys_ifindex() -> Option<libc::c_uint> {
    if let Some(iface) = detect_macos_phys_interface()
        && let Ok(cstr) = std::ffi::CString::new(iface)
    {
        let idx = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
        if idx != 0 {
            return Some(idx);
        }
    }
    for idx_num in 0..=9 {
        let candidate = format!("en{idx_num}");
        if let Ok(cstr) = std::ffi::CString::new(candidate) {
            let idx = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
            if idx != 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn proxy_points_to_us() -> bool {
    let our_host = "127.0.0.1";
    let our_port = PROXY_PORT.to_string();
    #[allow(unused_variables)]
    let our_addr = format!("{our_host}:{our_port}");

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const REG_PATH: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let enabled = Command::new("reg")
            .args(["query", REG_PATH, "/v", "ProxyEnable"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .is_some_and(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                s.contains("0x1") || s.trim().ends_with(" 1")
            });
        if !enabled {
            return false;
        }
        if let Ok(out) = Command::new("reg")
            .args(["query", REG_PATH, "/v", "ProxyServer"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return text.contains(&our_addr);
        }
        false
    }

    #[cfg(target_os = "macos")]
    {
        for service in list_macos_network_services() {
            if let Ok(out) = Command::new("/usr/sbin/networksetup")
                .args(["-getwebproxy", &service])
                .output()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                if text.contains("Enabled: Yes")
                    && text.contains(our_host)
                    && text.contains(&our_port)
                {
                    return true;
                }
            }
        }
        false
    }

    #[cfg(target_os = "linux")]
    {
        let _ = our_addr;
        if let Ok(mode_out) = Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", "mode"])
            .output()
            && String::from_utf8_lossy(&mode_out.stdout).contains("manual")
            && let Ok(host_out) = Command::new("gsettings")
                .args(["get", "org.gnome.system.proxy.http", "host"])
                .output()
            && String::from_utf8_lossy(&host_out.stdout).contains(our_host)
            && let Ok(port_out) = Command::new("gsettings")
                .args(["get", "org.gnome.system.proxy.http", "port"])
                .output()
            && String::from_utf8_lossy(&port_out.stdout).contains(&our_port)
        {
            return true;
        }
        for kread in ["kreadconfig6", "kreadconfig5"] {
            if let Ok(pt) = Command::new(kread)
                .args([
                    "--file",
                    "kioslaverc",
                    "--group",
                    "Proxy Settings",
                    "--key",
                    "ProxyType",
                ])
                .output()
                && pt.status.success()
                && String::from_utf8_lossy(&pt.stdout).trim() == "1"
                && let Ok(hp) = Command::new(kread)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "httpProxy",
                    ])
                    .output()
                && String::from_utf8_lossy(&hp.stdout).contains(&our_addr)
            {
                return true;
            }
        }
        false
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = (our_host, our_port, our_addr);
        false
    }
}

#[cfg(target_os = "windows")]
fn notify_wininet_proxy_changed() {
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    #[link(name = "wininet")]
    unsafe extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut std::ffi::c_void,
            dw_option: u32,
            lp_buffer: *const std::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    unsafe {
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}

#[cfg(target_os = "macos")]
fn list_macos_network_services() -> Vec<String> {
    let Ok(out) = Command::new("/usr/sbin/networksetup")
        .arg("-listallnetworkservices")
        .output()
    else {
        return vec![
            "Wi-Fi".to_string(),
            "Ethernet".to_string(),
            "USB 10/100/1000 LAN".to_string(),
        ];
    };
    let services: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_string)
        .collect();
    if services.is_empty() {
        vec![
            "Wi-Fi".to_string(),
            "Ethernet".to_string(),
            "USB 10/100/1000 LAN".to_string(),
        ]
    } else {
        services
    }
}

#[cfg(target_os = "macos")]
fn apply_macos_system_proxy_direct(enable: bool, port: u16) -> bool {
    let p = port.to_string();
    let mut any_ok = false;
    let mut all_ok = true;
    for service in list_macos_network_services() {
        if enable {
            let s1 = Command::new("/usr/sbin/networksetup")
                .args(["-setwebproxy", &service, "127.0.0.1", &p])
                .status()
                .is_ok_and(|s| s.success());
            let s2 = Command::new("/usr/sbin/networksetup")
                .args(["-setwebproxystate", &service, "on"])
                .status()
                .is_ok_and(|s| s.success());
            let s3 = Command::new("/usr/sbin/networksetup")
                .args(["-setsecurewebproxy", &service, "127.0.0.1", &p])
                .status()
                .is_ok_and(|s| s.success());
            let s4 = Command::new("/usr/sbin/networksetup")
                .args(["-setsecurewebproxystate", &service, "on"])
                .status()
                .is_ok_and(|s| s.success());
            let s5 = Command::new("/usr/sbin/networksetup")
                .args(["-setsocksfirewallproxy", &service, "127.0.0.1", &p])
                .status()
                .is_ok_and(|s| s.success());
            let s6 = Command::new("/usr/sbin/networksetup")
                .args(["-setsocksfirewallproxystate", &service, "on"])
                .status()
                .is_ok_and(|s| s.success());
            let _ = Command::new("/usr/sbin/networksetup")
                .args([
                    "-setproxybypassdomains",
                    &service,
                    "127.0.0.1",
                    "localhost",
                    "*.local",
                ])
                .status();
            if s1 && s2 && s3 && s4 && s5 && s6 {
                any_ok = true;
            } else {
                all_ok = false;
            }
        } else {
            let s1 = Command::new("/usr/sbin/networksetup")
                .args(["-setwebproxystate", &service, "off"])
                .status()
                .is_ok_and(|s| s.success());
            let s2 = Command::new("/usr/sbin/networksetup")
                .args(["-setsecurewebproxystate", &service, "off"])
                .status()
                .is_ok_and(|s| s.success());
            let s3 = Command::new("/usr/sbin/networksetup")
                .args(["-setsocksfirewallproxystate", &service, "off"])
                .status()
                .is_ok_and(|s| s.success());
            if s1 && s2 && s3 {
                any_ok = true;
            } else {
                all_ok = false;
            }
        }
    }
    any_ok && all_ok
}

#[cfg(target_os = "windows")]
fn query_reg_sz_or_dword(reg_path: &str, name: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let out = Command::new("reg")
        .args(["query", reg_path, "/v", name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with(name) {
            let parts: Vec<&str> = trimmed.splitn(3, "    ").collect();
            if parts.len() >= 3 {
                return Some(parts[2].trim().to_string());
            }
            if let Some((_, val)) = trimmed
                .rsplit_once("REG_SZ")
                .or_else(|| trimmed.rsplit_once("REG_DWORD"))
            {
                return Some(val.trim().to_string());
            }
        }
    }
    None
}

pub fn set_system_proxy(enable: bool) {
    #[cfg(target_os = "linux")]
    {
        let p_str = PROXY_PORT.to_string();
        if enable {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "manual"])
                .status();
            for proto in ["http", "https", "socks"] {
                let schema = format!("org.gnome.system.proxy.{proto}");
                let _ = Command::new("gsettings")
                    .args(["set", &schema, "host", "127.0.0.1"])
                    .status();
                let _ = Command::new("gsettings")
                    .args(["set", &schema, "port", &p_str])
                    .status();
            }
            for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
                if Command::new(kwrite)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                        "1",
                    ])
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    let http_val = format!("http://127.0.0.1:{p_str}");
                    let socks_val = format!("socks://127.0.0.1:{p_str}");
                    let _ = Command::new(kwrite)
                        .args([
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            "httpProxy",
                            &http_val,
                        ])
                        .status();
                    let _ = Command::new(kwrite)
                        .args([
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            "httpsProxy",
                            &http_val,
                        ])
                        .status();
                    let _ = Command::new(kwrite)
                        .args([
                            "--file",
                            "kioslaverc",
                            "--group",
                            "Proxy Settings",
                            "--key",
                            "socksProxy",
                            &socks_val,
                        ])
                        .status();
                    break;
                }
            }
        } else {
            let _ = Command::new("gsettings")
                .args(["set", "org.gnome.system.proxy", "mode", "none"])
                .status();
            for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
                if Command::new(kwrite)
                    .args([
                        "--file",
                        "kioslaverc",
                        "--group",
                        "Proxy Settings",
                        "--key",
                        "ProxyType",
                        "0",
                    ])
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    break;
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if !apply_macos_system_proxy_direct(enable, PROXY_PORT) && macos_helper::status().0 {
            let _ = macos_helper::sysproxy(enable, PROXY_PORT);
        }
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const REG_PATH: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        const PROXY_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
        let backup_path = app_data_dir().join("prev_proxy.json");

        if enable {
            if !proxy_points_to_us() && !backup_path.exists() {
                let prev_enable =
                    query_reg_sz_or_dword(REG_PATH, "ProxyEnable").unwrap_or_default();
                let prev_server =
                    query_reg_sz_or_dword(REG_PATH, "ProxyServer").unwrap_or_default();
                let prev_override =
                    query_reg_sz_or_dword(REG_PATH, "ProxyOverride").unwrap_or_default();
                if !prev_server.is_empty() || prev_enable == "0x1" || prev_enable == "1" {
                    let snap = json!({
                        "enable": prev_enable,
                        "server": prev_server,
                        "override": prev_override,
                    });
                    let _ = write_private_file(&backup_path, snap.to_string().as_bytes());
                }
            }
            let _ = Command::new("reg")
                .args([
                    "add",
                    REG_PATH,
                    "/v",
                    "ProxyEnable",
                    "/t",
                    "REG_DWORD",
                    "/d",
                    "1",
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("reg")
                .args([
                    "add",
                    REG_PATH,
                    "/v",
                    "ProxyServer",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &format!("127.0.0.1:{PROXY_PORT}"),
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
            let _ = Command::new("reg")
                .args([
                    "add",
                    REG_PATH,
                    "/v",
                    "ProxyOverride",
                    "/t",
                    "REG_SZ",
                    "/d",
                    PROXY_BYPASS,
                    "/f",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        } else {
            let restored = if let Ok(raw) = fs::read_to_string(&backup_path)
                && let Ok(doc) = serde_json::from_str::<Value>(&raw)
            {
                let _ = fs::remove_file(&backup_path);
                let prev_en = doc.get("enable").and_then(Value::as_str).unwrap_or("0");
                let prev_en_num = if prev_en == "0x1" || prev_en == "1" {
                    "1"
                } else {
                    "0"
                };
                let _ = Command::new("reg")
                    .args([
                        "add",
                        REG_PATH,
                        "/v",
                        "ProxyEnable",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        prev_en_num,
                        "/f",
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
                if let Some(srv) = doc
                    .get("server")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let _ = Command::new("reg")
                        .args([
                            "add",
                            REG_PATH,
                            "/v",
                            "ProxyServer",
                            "/t",
                            "REG_SZ",
                            "/d",
                            srv,
                            "/f",
                        ])
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                } else {
                    let _ = Command::new("reg")
                        .args(["delete", REG_PATH, "/v", "ProxyServer", "/f"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                }
                if let Some(ov) = doc
                    .get("override")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    let _ = Command::new("reg")
                        .args([
                            "add",
                            REG_PATH,
                            "/v",
                            "ProxyOverride",
                            "/t",
                            "REG_SZ",
                            "/d",
                            ov,
                            "/f",
                        ])
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                }
                true
            } else {
                false
            };

            if !restored {
                let _ = Command::new("reg")
                    .args([
                        "add",
                        REG_PATH,
                        "/v",
                        "ProxyEnable",
                        "/t",
                        "REG_DWORD",
                        "/d",
                        "0",
                        "/f",
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
                if proxy_points_to_us() {
                    let _ = Command::new("reg")
                        .args(["delete", REG_PATH, "/v", "ProxyServer", "/f"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .status();
                }
            }
        }
        notify_wininet_proxy_changed();
    }
}

pub fn flush_os_dns() {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("resolvectl")
            .args(["--no-ask-password", "flush-caches"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("/usr/bin/dscacheutil")
            .arg("-flushcache")
            .status();
        let _ = Command::new("/usr/bin/killall")
            .args(["-HUP", "mDNSResponder"])
            .status();
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("ipconfig")
            .arg("/flushdns")
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn subtract_ipv4_cidr(
    cur_net: u32,
    cur_pfx: u8,
    ex_net: u32,
    ex_pfx: u8,
    out: &mut Vec<(u32, u8)>,
) {
    let mask = |p: u8| -> u32 { if p == 0 { 0 } else { u32::MAX << (32 - p) } };
    let c_net = cur_net & mask(cur_pfx);
    let e_net = ex_net & mask(ex_pfx);
    if cur_pfx <= ex_pfx {
        if (e_net & mask(cur_pfx)) != c_net {
            out.push((c_net, cur_pfx));
            return;
        }
        if cur_pfx == ex_pfx {
            return;
        }
        let bit = 1u32 << (31 - cur_pfx);
        let left = c_net;
        let right = c_net | bit;
        if (e_net & bit) == 0 {
            out.push((right, cur_pfx + 1));
            subtract_ipv4_cidr(left, cur_pfx + 1, e_net, ex_pfx, out);
        } else {
            out.push((left, cur_pfx + 1));
            subtract_ipv4_cidr(right, cur_pfx + 1, e_net, ex_pfx, out);
        }
    } else if (c_net & mask(ex_pfx)) != e_net {
        out.push((c_net, cur_pfx));
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn compute_ipv4_complement_cidrs(excluded: &[(std::net::Ipv4Addr, u8)]) -> Vec<String> {
    let mut cur: Vec<(u32, u8)> = vec![(0, 0)];
    for &(ip, raw_pfx) in excluded {
        let pfx = raw_pfx.min(32);
        let ex_net = u32::from(ip);
        let mut next = Vec::new();
        for (c_net, c_pfx) in cur {
            subtract_ipv4_cidr(c_net, c_pfx, ex_net, pfx, &mut next);
        }
        cur = next;
    }
    cur.into_iter()
        .map(|(n, p)| format!("{}/{p}", std::net::Ipv4Addr::from(n)))
        .collect()
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn compute_kill_switch_windows_local_cidrs() -> Vec<String> {
    compute_ipv4_complement_cidrs(&[
        (std::net::Ipv4Addr::new(127, 0, 0, 0), 8),
        (std::net::Ipv4Addr::new(172, 19, 0, 0), 30),
    ])
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
pub fn compute_kill_switch_windows_remote_cidrs(allowed_ips: &[String]) -> Vec<String> {
    let mut excluded = vec![
        (std::net::Ipv4Addr::new(127, 0, 0, 0), 8),
        (std::net::Ipv4Addr::new(10, 0, 0, 0), 8),
        (std::net::Ipv4Addr::new(172, 16, 0, 0), 12),
        (std::net::Ipv4Addr::new(192, 168, 0, 0), 16),
        (std::net::Ipv4Addr::new(169, 254, 0, 0), 16),
        (std::net::Ipv4Addr::new(100, 64, 0, 0), 10),
        (std::net::Ipv4Addr::new(198, 18, 0, 0), 15),
        (std::net::Ipv4Addr::new(224, 0, 0, 0), 4),
        (std::net::Ipv4Addr::new(255, 255, 255, 255), 32),
    ];
    for ip_str in allowed_ips {
        if let Ok(IpAddr::V4(v4)) = ip_str.parse::<IpAddr>() {
            excluded.push((v4, 32));
        }
    }
    compute_ipv4_complement_cidrs(&excluded)
}

#[derive(Debug, Default, Clone)]
struct KillSwitchAllowlist {
    ips: Vec<String>,
    unresolved_server_hosts: Vec<String>,
}

fn kill_switch_host_ip_cache() -> &'static Mutex<HashMap<String, Vec<String>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_kill_switch_host_ips(host: &str, ips: &[String]) {
    let key = host.trim().to_ascii_lowercase();
    if key.is_empty() || ips.is_empty() {
        return;
    }
    let mut cache = kill_switch_host_ip_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry = cache.entry(key).or_default();
    for ip in ips {
        if !entry.contains(ip) {
            entry.push(ip.clone());
        }
    }
    if entry.len() > 8 {
        let excess = entry.len() - 8;
        entry.drain(0..excess);
    }
}

fn cached_kill_switch_host_ips(host: &str) -> Vec<String> {
    let key = host.trim().to_ascii_lowercase();
    if key.is_empty() {
        return Vec::new();
    }
    kill_switch_host_ip_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .cloned()
        .unwrap_or_default()
}

fn build_dns_a_query(host: &str, txid: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

fn parse_dns_a_response(resp: &[u8], expected_txid: u16) -> Vec<IpAddr> {
    if resp.len() < 12 {
        return Vec::new();
    }
    let txid = u16::from_be_bytes([resp[0], resp[1]]);
    if txid != expected_txid {
        return Vec::new();
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x8000) == 0 || (flags & 0x000F) != 0 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, off) else {
            return Vec::new();
        };
        if next + 4 > resp.len() {
            return Vec::new();
        }
        off = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(resp, off) else {
            break;
        };
        if next + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[next], resp[next + 1]]);
        let rclass = u16::from_be_bytes([resp[next + 2], resp[next + 3]]);
        let rdlen = u16::from_be_bytes([resp[next + 8], resp[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > resp.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                resp[rdata_start],
                resp[rdata_start + 1],
                resp[rdata_start + 2],
                resp[rdata_start + 3],
            ));
            if !is_fake_or_tun_ip(ip) && !out.contains(&ip) {
                out.push(ip);
            }
        }
        off = rdata_end;
    }
    out
}

fn resolve_ipv4_via_udp_dns(host: &str, dns_server_ip: IpAddr, timeout: Duration) -> Vec<IpAddr> {
    let txid = ((std::process::id() as u16) ^ 0x5A3C).wrapping_add(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| (d.subsec_nanos() & 0xFFFF) as u16)
            .unwrap_or(1),
    );
    let Some(query) = build_dns_a_query(host, txid) else {
        return Vec::new();
    };
    let bind_addr = match dns_server_ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let Ok(sock) = std::net::UdpSocket::bind(bind_addr) else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let target = SocketAddr::new(dns_server_ip, 53);
    if sock.send_to(&query, target).is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 512];
    let Ok((n, _)) = sock.recv_from(&mut buf) else {
        return Vec::new();
    };
    parse_dns_a_response(&buf[..n], txid)
}

fn extract_host_only(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let host = trimmed
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(rest))
        .unwrap_or(trimmed);
    host.strip_prefix('[')
        .and_then(|s| s.split_once(']').map(|(ip, _)| ip))
        .unwrap_or_else(|| host.split(':').next().unwrap_or(host))
        .trim()
        .to_string()
}

fn collect_server_hosts(cfg: &Value) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut push = |raw: &str| {
        let host = extract_host_only(raw);
        if host.is_empty() || host.eq_ignore_ascii_case("localhost") {
            return;
        }
        if !hosts.iter().any(|h: &String| h.eq_ignore_ascii_case(&host)) {
            hosts.push(host);
        }
    };
    if let Some(obs) = cfg.get("outbounds").and_then(Value::as_array) {
        for ob in obs {
            let ob_type = ob.get("type").and_then(Value::as_str).unwrap_or("");
            if matches!(
                ob_type,
                "direct" | "block" | "dns" | "selector" | "urltest" | "xray_balancer"
            ) {
                continue;
            }
            if let Some(srv) = ob.get("server").and_then(Value::as_str) {
                push(srv);
            }
            if let Some(addr) = ob.get("address").and_then(Value::as_str) {
                push(addr);
            }
            if let Some(dl) = ob.get("transport").and_then(|t| t.get("download_settings")) {
                if let Some(srv) = dl.get("server").and_then(Value::as_str) {
                    push(srv);
                }
                if let Some(addr) = dl.get("address").and_then(Value::as_str) {
                    push(addr);
                }
            }
            if let Some(addr) = ob
                .get("transport")
                .and_then(|t| t.get("extra"))
                .and_then(|e| e.get("downloadSettings"))
                .and_then(|dl| dl.get("address"))
                .and_then(Value::as_str)
            {
                push(addr);
            }
        }
    }
    if let Some(eps) = cfg.get("endpoints").and_then(Value::as_array) {
        for ep in eps {
            if let Some(peers) = ep.get("peers").and_then(Value::as_array) {
                for p in peers {
                    if let Some(addr) = p.get("address").and_then(Value::as_str) {
                        push(addr);
                    }
                    if let Some(srv) = p.get("server").and_then(Value::as_str) {
                        push(srv);
                    }
                }
            }
        }
    }
    hosts
}

fn warm_kill_switch_host_cache_fast(cfg: &Value) {
    for host in collect_server_hosts(cfg) {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if !is_fake_or_tun_ip(ip) {
                cache_kill_switch_host_ips(trimmed, &[ip.to_string()]);
            }
            continue;
        }
        let mut fresh = Vec::new();
        if let Ok(addrs) = (trimmed, 443).to_socket_addrs() {
            for sa in addrs.take(8) {
                if !is_fake_or_tun_ip(sa.ip()) {
                    let s_ip = sa.ip().to_string();
                    if !fresh.contains(&s_ip) {
                        fresh.push(s_ip);
                    }
                }
            }
        }
        if !fresh.is_empty() {
            cache_kill_switch_host_ips(trimmed, &fresh);
        }
    }
}

fn resolve_host_for_kill_switch(host: &str, dns_bootstrap: &str) -> Vec<String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if !is_fake_or_tun_ip(ip) {
            return vec![ip.to_string()];
        }
        return Vec::new();
    }
    let mut fresh = Vec::new();
    if let Ok(addrs) = (trimmed, 443).to_socket_addrs() {
        for sa in addrs.take(8) {
            if !is_fake_or_tun_ip(sa.ip()) {
                let s_ip = sa.ip().to_string();
                if !fresh.contains(&s_ip) {
                    fresh.push(s_ip);
                }
            }
        }
    }
    if fresh.is_empty() {
        let mut fallback_dns: Vec<IpAddr> = Vec::new();
        let boot_host = extract_host_only(dns_bootstrap);
        if let Ok(ip) = boot_host.parse::<IpAddr>()
            && !is_fake_or_tun_ip(ip)
        {
            fallback_dns.push(ip);
        }
        for def in ["1.1.1.1", "8.8.8.8"] {
            if let Ok(ip) = def.parse::<IpAddr>()
                && !fallback_dns.contains(&ip)
            {
                fallback_dns.push(ip);
            }
        }
        for dns_ip in fallback_dns {
            for ip in resolve_ipv4_via_udp_dns(trimmed, dns_ip, Duration::from_millis(800)) {
                let s_ip = ip.to_string();
                if !fresh.contains(&s_ip) {
                    fresh.push(s_ip);
                }
            }
            if !fresh.is_empty() {
                break;
            }
        }
    }
    if !fresh.is_empty() {
        cache_kill_switch_host_ips(trimmed, &fresh);
    }
    let mut merged = fresh;
    for cached in cached_kill_switch_host_ips(trimmed) {
        if !merged.contains(&cached) {
            merged.push(cached);
        }
    }
    merged
}

fn collect_kill_switch_allowlist(cfg: &Value, dns_bootstrap: &str) -> KillSwitchAllowlist {
    let mut out = KillSwitchAllowlist::default();
    let mut push_ip = |ip_str: String| {
        if !out.ips.contains(&ip_str) {
            out.ips.push(ip_str);
        }
    };
    for ip_str in resolve_host_for_kill_switch(dns_bootstrap, dns_bootstrap) {
        push_ip(ip_str);
    }
    if let Some(dns_servers) = cfg
        .get("dns")
        .and_then(|d| d.get("servers"))
        .and_then(Value::as_array)
    {
        for ds in dns_servers {
            let raw = ds
                .get("server")
                .or_else(|| ds.get("address"))
                .and_then(Value::as_str);
            if let Some(addr_str) = raw {
                let trimmed = addr_str.trim();
                if trimmed == "local" || trimmed == "fakeip" || trimmed.starts_with("rcode://") {
                    continue;
                }
                let host = extract_host_only(trimmed);
                for ip_str in resolve_host_for_kill_switch(&host, dns_bootstrap) {
                    push_ip(ip_str);
                }
            }
        }
    }
    for host in collect_server_hosts(cfg) {
        let resolved = resolve_host_for_kill_switch(&host, dns_bootstrap);
        if resolved.is_empty() {
            out.unresolved_server_hosts.push(host);
        } else {
            for ip_str in resolved {
                push_ip(ip_str);
            }
        }
    }
    out
}

fn merge_kill_switch_allowlists(
    cfg: &Value,
    pre: &KillSwitchAllowlist,
    post: &KillSwitchAllowlist,
) -> (Vec<String>, Vec<String>) {
    let mut merged = pre.ips.clone();
    for ip in &post.ips {
        if !merged.contains(ip) {
            merged.push(ip.clone());
        }
    }
    let mut unresolved = Vec::new();
    for host in collect_server_hosts(cfg) {
        if host.parse::<IpAddr>().is_ok() {
            continue;
        }
        let still_unresolved = pre.unresolved_server_hosts.contains(&host)
            && post.unresolved_server_hosts.contains(&host)
            && cached_kill_switch_host_ips(&host).is_empty();
        if still_unresolved {
            unresolved.push(host);
        }
    }
    (merged, unresolved)
}

fn cfg_has_any_resolved_server_ip(cfg: &Value, allowed_ips: &[String]) -> bool {
    let hosts = collect_server_hosts(cfg);
    if hosts.is_empty() {
        return true;
    }
    for host in &hosts {
        if let Ok(ip) = host.parse::<IpAddr>()
            && !is_fake_or_tun_ip(ip)
            && allowed_ips.contains(&ip.to_string())
        {
            return true;
        }
        if cached_kill_switch_host_ips(host)
            .iter()
            .any(|ip| allowed_ips.contains(ip))
        {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum KillSwitchApplyDecision {
    Disable,
    Enable {
        allowed_ips: Vec<String>,
        unresolved_hosts: Vec<String>,
    },
    SkipUnresolved {
        unresolved_hosts: Vec<String>,
    },
}

fn decide_kill_switch_apply(
    cfg_val: &Value,
    kill_switch: bool,
    has_node: bool,
    pre: Option<&KillSwitchAllowlist>,
    post: &KillSwitchAllowlist,
) -> KillSwitchApplyDecision {
    if !kill_switch {
        return KillSwitchApplyDecision::Disable;
    }
    let pre_eff = pre.unwrap_or(post);
    let (merged_ips, unresolved_hosts) = merge_kill_switch_allowlists(cfg_val, pre_eff, post);
    if has_node && !cfg_has_any_resolved_server_ip(cfg_val, &merged_ips) {
        KillSwitchApplyDecision::SkipUnresolved { unresolved_hosts }
    } else {
        KillSwitchApplyDecision::Enable {
            allowed_ips: merged_ips,
            unresolved_hosts,
        }
    }
}

#[allow(dead_code)]
fn collect_kill_switch_allowed_ips(cfg: &Value, dns_bootstrap: &str) -> Vec<String> {
    collect_kill_switch_allowlist(cfg, dns_bootstrap).ips
}

pub fn apply_kill_switch_with_allowed(enable: bool, allowed_ips: &[String]) {
    #[cfg(target_os = "windows")]
    if !is_current_process_elevated() && windows_helper::send_kill_switch(enable, allowed_ips) {
        return;
    }
    apply_kill_switch_with_allowed_local(enable, allowed_ips);
}

pub fn apply_kill_switch_with_allowed_local(enable: bool, allowed_ips: &[String]) {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "tachyon_ks"])
            .status();
        if enable {
            let mut script = String::from(
                "table inet tachyon_ks {\n\
                 chain output {\n\
                   type filter hook output priority 0; policy drop;\n\
                   oifname \"lo\" accept\n\
                   oifname \"tachyon*\" accept\n\
                   ct state established,related accept\n\
                   ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n\
                   udp dport { 67, 68 } accept\n",
            );
            for ip in allowed_ips {
                if ip.contains(':') {
                    script.push_str(&format!("  ip6 daddr {ip} accept\n"));
                } else {
                    script.push_str(&format!("  ip daddr {ip} accept\n"));
                }
            }
            script.push_str("}\n}\n");
            if let Ok(mut child) = Command::new("nft")
                .arg("-f")
                .arg("-")
                .stdin(Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(script.as_bytes());
                }
                let _ = child.wait();
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        for name in [
            "Tachyon_KS_Block",
            "Tachyon_KS_Allow_Loopback",
            "Tachyon_KS_Allow_LAN",
            "Tachyon_KS_Allow_DHCP",
            "Tachyon_KS_Allow_Nodes",
        ] {
            let rule_arg = format!("name={name}");
            let _ = Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &rule_arg])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        for idx in 0..16 {
            let rule_arg = format!("name=Tachyon_KS_Block_{idx}");
            let _ = Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &rule_arg])
                .creation_flags(CREATE_NO_WINDOW)
                .status();
        }
        if enable {
            let local_arg = format!(
                "localip={}",
                compute_kill_switch_windows_local_cidrs().join(",")
            );
            let block_cidrs = compute_kill_switch_windows_remote_cidrs(allowed_ips);
            for (idx, chunk) in block_cidrs.chunks(40).take(16).enumerate() {
                let name_arg = format!("name=Tachyon_KS_Block_{idx}");
                let remote_arg = format!("remoteip={}", chunk.join(","));
                let _ = Command::new("netsh")
                    .args([
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        &name_arg,
                        "dir=out",
                        "action=block",
                        &local_arg,
                        &remote_arg,
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if !enable {
            let _ = Command::new("/sbin/pfctl")
                .args(["-a", "tachyon_ks", "-F", "all"])
                .status();
        } else {
            let mut rules = String::from("pass out quick on lo0 all\n");
            for i in 0..16 {
                rules.push_str(&format!("pass out quick on utun{i} all\n"));
            }
            rules.push_str(
                "pass out quick proto udp from any port {67, 68} to any port {67, 68}\n\
                 pass out quick to { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }\n",
            );
            for ip in allowed_ips {
                rules.push_str(&format!("pass out quick to {ip}\n"));
            }
            rules.push_str("block drop out all\n");
            if let Ok(mut child) = Command::new("/sbin/pfctl")
                .args(["-a", "tachyon_ks", "-f", "-"])
                .stdin(std::process::Stdio::piped())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    use std::io::Write;
                    let _ = stdin.write_all(rules.as_bytes());
                }
                let _ = child.wait();
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        let _ = (enable, allowed_ips);
    }
}

pub fn apply_kill_switch(enable: bool) {
    apply_kill_switch_with_allowed(enable, &[]);
}

fn detect_country_code(name: &str) -> String {
    crate::state::detect_country_code(name)
}

#[derive(Serialize, Deserialize)]
pub struct RunningApp {
    pub binary: String,
    pub name: String,
    pub proc: String,
    pub icon: Option<String>,
    pub running: bool,
}

pub fn enumerate_apps() -> Vec<RunningApp> {
    let mut apps: Vec<RunningApp> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const SYSTEM_PROCS: &[&str] = &[
            "system",
            "system idle process",
            "registry",
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "lsass.exe",
            "svchost.exe",
            "fontdrvhost.exe",
            "winlogon.exe",
            "dwm.exe",
            "conhost.exe",
            "sihost.exe",
            "taskhostw.exe",
            "explorer.exe",
            "runtimebroker.exe",
            "searchhost.exe",
            "startmenuexperiencehost.exe",
            "textinputhost.exe",
            "dllhost.exe",
            "ctfmon.exe",
            "spoolsv.exe",
            "wmiprvse.exe",
            "audiodg.exe",
            "securityhealthsystray.exe",
            "securityhealthservice.exe",
            "msedgewebview2.exe",
            "smartscreen.exe",
            "tasklist.exe",
            "tachyon.exe",
            "tachyon-core.exe",
        ];

        if let Ok(out) = Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let Some(rest) = line.strip_prefix('"') else {
                    continue;
                };
                let Some((proc_name, _)) = rest.split_once('"') else {
                    continue;
                };
                let proc_trimmed = proc_name.trim();
                let lower = proc_trimmed.to_ascii_lowercase();
                if !lower.ends_with(".exe") || SYSTEM_PROCS.contains(&lower.as_str()) {
                    continue;
                }
                if seen.insert(lower) {
                    apps.push(RunningApp {
                        binary: proc_trimmed.to_string(),
                        name: friendly_windows_app_name(proc_trimmed),
                        proc: proc_trimmed.to_string(),
                        icon: None,
                        running: true,
                    });
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/usr/share/applications") {
            for entry in entries.flatten() {
                if let Ok(text) = fs::read_to_string(entry.path()) {
                    let mut name = String::new();
                    let mut exec = String::new();
                    let mut no_display = false;
                    for line in text.lines() {
                        if let Some(n) = line.strip_prefix("Name=") {
                            if name.is_empty() {
                                name = n.trim().to_string();
                            }
                        } else if let Some(e) = line.strip_prefix("Exec=") {
                            if exec.is_empty() {
                                exec = e
                                    .split_whitespace()
                                    .next()
                                    .unwrap_or("")
                                    .trim_matches('"')
                                    .rsplit('/')
                                    .next()
                                    .unwrap_or("")
                                    .to_string();
                            }
                        } else if line.trim() == "NoDisplay=true" {
                            no_display = true;
                        }
                    }
                    if !no_display
                        && !name.is_empty()
                        && !exec.is_empty()
                        && seen.insert(exec.clone())
                    {
                        apps.push(RunningApp {
                            binary: exec.clone(),
                            name,
                            proc: exec,
                            icon: None,
                            running: false,
                        });
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(entries) = fs::read_dir("/Applications") {
            for entry in entries.flatten() {
                let fname = entry.file_name().to_string_lossy().into_owned();
                if let Some(app_name) = fname.strip_suffix(".app") {
                    if seen.insert(app_name.to_string()) {
                        apps.push(RunningApp {
                            binary: app_name.to_string(),
                            name: app_name.to_string(),
                            proc: app_name.to_string(),
                            icon: None,
                            running: false,
                        });
                    }
                }
            }
        }
    }

    apps.sort_by_key(|a| a.name.to_lowercase());
    apps
}

fn is_tls_cert_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        return false;
    }
    [
        "cert",
        "tls",
        "unknownissuer",
        "unknown issuer",
        "badcertificate",
        "bad certificate",
        "invalidcertificate",
        "invalid certificate",
        "self-signed",
        "self signed",
        "notvalidforname",
        "not valid for name",
        "notvalidyet",
        "badsignature",
        "bad signature",
        "webpki",
        "handshake",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
}

pub fn is_remote_subscription_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        return false;
    }
    let low = trimmed.to_ascii_lowercase();
    const REMOTE_PREFIXES: &[&str] = &[
        "http://",
        "https://",
        "happ://",
        "sub://",
        "ssconf://",
        "v2raytun://",
        "incy://",
        "clash://",
        "clashmeta://",
        "mihomo://",
        "flclash://",
        "karing://",
        "sing-box://",
        "hiddify://",
        "v2rayn://",
        "v2rayng://",
        "shadowrocket://",
        "streisand://",
        "nekobox://",
        "tachyon://import",
        "tachyon://add",
        "tachyon://sub",
    ];
    REMOTE_PREFIXES.iter().any(|p| low.starts_with(p))
}

fn load_or_create_device_hwid() -> String {
    let path = app_data_dir().join("device.hwid");
    if let Ok(existing) = fs::read_to_string(&path) {
        let trimmed = existing.trim();
        if (16..=64).contains(&trimmed.len()) && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return trimmed.to_string();
        }
    }
    let mut rnd = [0u8; 16];
    if getrandom::fill(&mut rnd).is_err() {
        return HardwareIdentity::detect().hwid.clone();
    }
    let generated: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let _ = write_private_file(&path, generated.as_bytes());
    generated
}

pub fn desktop_device_hwid() -> String {
    if let Ok(env_hwid) = std::env::var("TACHYON_HWID") {
        let trimmed = env_hwid.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    #[cfg(target_os = "windows")]
    {
        load_or_create_device_hwid()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let detected = &HardwareIdentity::detect().hwid;
        if !detected.trim().is_empty() {
            detected.clone()
        } else {
            load_or_create_device_hwid()
        }
    }
}

fn is_informative_sub_error(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    low.contains("403")
        || low.contains("429")
        || low.contains("401")
        || low.contains("404")
        || low.contains("limit")
        || low.contains("device")
        || low.contains("hwid")
}

fn should_try_http_sub_fallback(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    low.contains("unsupported url scheme")
        || low.contains("429")
        || low.contains("timed out")
        || low.contains("timeout")
}

fn parse_subscription_http_response(
    headers: &[(String, String)],
    raw_body: &[u8],
    hwid: &str,
    user_agent: &str,
) -> Option<AdaptiveFetchResult> {
    let text = String::from_utf8_lossy(raw_body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let resolved_body = resolve_subscription_input(trimmed, Some(hwid), Some(hwid))
        .unwrap_or_else(|_| trimmed.to_string());
    let nodes =
        parse_subscription_payload_with_hwid(&resolved_body, Some(hwid), Some(hwid)).ok()?;
    let mut metadata = extract_subscription_metadata(&resolved_body, Some(hwid), Some(hwid));
    let mut user_info = None;
    for (k, v) in headers {
        let kl = k.to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match kl.as_str() {
            "subscription-userinfo" => {
                metadata
                    .user_info_raw
                    .get_or_insert_with(|| val.to_string());
                user_info = core_runtime::subscription::SubscriptionUserInfo::parse(val);
            }
            "profile-title" if metadata.profile_title.is_none() => {
                metadata.profile_title =
                    Some(core_config::subscription::decode_metadata_value(val));
            }
            "support-url" if metadata.support_url.is_none() => {
                metadata.support_url = Some(val.to_string());
            }
            "profile-web-page-url" if metadata.web_page_url.is_none() => {
                metadata.web_page_url = Some(val.to_string());
            }
            "announce" if metadata.announce.is_none() => {
                metadata.announce = Some(core_config::subscription::decode_metadata_value(val));
            }
            _ => {}
        }
    }
    Some(AdaptiveFetchResult {
        body: resolved_body,
        nodes,
        user_info,
        user_agent: user_agent.to_string(),
        metadata,
    })
}

async fn fetch_subscription_http_fallback(
    url: &str,
    hwid: &str,
    proxy_port: Option<u16>,
) -> Option<AdaptiveFetchResult> {
    for ua in ["Happ/3.0", "v2rayNG/1.9.39"] {
        let hdrs = [("User-Agent", ua), ("X-HWID", hwid)];
        match fetch_url(url, "GET", &hdrs, None, proxy_port, Duration::from_secs(12)).await {
            Ok(resp) if (200..300).contains(&resp.status) => {
                if let Some(parsed) =
                    parse_subscription_http_response(&resp.headers, &resp.body, hwid, ua)
                {
                    return Some(parsed);
                }
            }
            Err(e) => {
                let msg = e.to_string();
                if let Some(loc) = msg.strip_prefix("NON_HTTP_REDIRECT:") {
                    let unwrapped = resolve_subscription_input(loc.trim(), Some(hwid), Some(hwid))
                        .unwrap_or_else(|_| loc.trim().to_string());
                    let u_trim = unwrapped.trim();
                    let u_low = u_trim.to_ascii_lowercase();
                    if (u_low.starts_with("http://") || u_low.starts_with("https://"))
                        && !u_trim.contains('\n')
                    {
                        if let Ok(resp2) = fetch_url(
                            u_trim,
                            "GET",
                            &hdrs,
                            None,
                            proxy_port,
                            Duration::from_secs(12),
                        )
                        .await
                            && (200..300).contains(&resp2.status)
                            && let Some(parsed) = parse_subscription_http_response(
                                &resp2.headers,
                                &resp2.body,
                                hwid,
                                ua,
                            )
                        {
                            return Some(parsed);
                        }
                    } else if let Some(parsed) =
                        parse_subscription_http_response(&[], u_trim.as_bytes(), hwid, ua)
                    {
                        return Some(parsed);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

async fn fetch_subscription_attempt_with_tls_fallback(
    url: &str,
    hwid: &str,
    proxy_url: Option<&str>,
) -> Result<AdaptiveFetchResult, String> {
    match fetch_url_standalone_with_options(url, None, true, Some(hwid), false, proxy_url, &[])
        .await
    {
        Ok(res) => Ok(res),
        Err(err) if is_tls_cert_error(&err) => {
            fetch_url_standalone_with_options(url, None, true, Some(hwid), true, proxy_url, &[])
                .await
        }
        Err(err) => Err(err),
    }
}

pub fn managed_binding(url: &str) -> Option<String> {
    #[cfg(target_os = "macos")]
    if crate::vps::managed_ip(url).is_some() {
        return crate::vps::binding(
            &app_data_dir().join("vps"),
            &VpnManager::sha256_hex(url.as_bytes()),
        );
    }
    let _ = url;
    None
}

#[cfg(target_os = "macos")]
async fn fetch_vps_feed(url: &str, backup: bool) -> Result<AdaptiveFetchResult, String> {
    let url = url.to_owned();
    let error = "VPS: HTTPS subscription unavailable or invalid";
    let ip = crate::vps::managed_ip(&url).ok_or(error)?;
    let data = tokio::task::spawn_blocking(move || crate::vps::download(&url))
        .await
        .map_err(|_| error)?
        .map_err(|_| error)?;
    parse_vps_feed(ip, &data, backup)
}

#[cfg(target_os = "macos")]
fn parse_vps_feed(
    ip: std::net::Ipv4Addr,
    data: &[u8],
    backup: bool,
) -> Result<AdaptiveFetchResult, String> {
    let error = "VPS: invalid subscription";
    let raw = B64.decode(data).map_err(|_| error)?;
    let text = std::str::from_utf8(&raw).map_err(|_| error)?;
    if !crate::vps::valid_feed(text, ip, backup) {
        return Err(error.into());
    }
    let ip = ip.to_string();
    let feed = parse_subscription_http_response(&[], &raw, "", "Tachyon").ok_or(error)?;
    if feed.nodes.len() != text.lines().count()
        || feed
            .nodes
            .iter()
            .any(|node| node_to_share_link(node).is_none())
        || feed
            .nodes
            .iter()
            .any(|node| node.get("server").and_then(Value::as_str) != Some(ip.as_str()))
    {
        return Err(error.into());
    }
    Ok(feed)
}

#[cfg(target_os = "macos")]
pub async fn run_vps_wizard(en: bool) -> String {
    use crate::vps::{Failure, Outcome};
    let error = |ru: &str, english: &str| format!("vps:error:{}", if en { english } else { ru });
    match tokio::task::spawn_blocking(move || crate::vps::wizard(en, app_data_dir().join("vps")))
        .await
    {
        Ok(Ok(Outcome::Qr(url))) => format!("vps:qr:{url}"),
        Ok(Err(Failure::NoBackup)) => error(
            "Сначала сохраните список гостей на исходном VPS",
            "Back up the guest list from the source VPS first",
        ),
        Ok(Ok(Outcome::Done)) => "vps:done".into(),
        Ok(Err(Failure::Cancel)) => "vps:cancel".into(),
        Ok(Err(Failure::Address)) => error(
            "Проверьте адрес VPS или имя гостя (оно должно быть уникальным)",
            "Check the VPS address or guest name (must be unique)",
        ),
        Ok(Err(Failure::Ssh)) => error(
            "SSH: проверьте адрес, ключ сервера и авторизацию",
            "SSH: check address, host key and credentials",
        ),
        Ok(Err(Failure::Server)) => error(
            "Проверьте ОС, права sudo, порты и состояние VPS",
            "Check OS, sudo permissions, ports and VPS status",
        ),
        Ok(Ok(Outcome::Import {
            title,
            url,
            anchor,
            previous,
            backup,
        })) => {
            let Ok(feed) = fetch_vps_feed(&url, backup).await else {
                return error(
                    "Не удалось проверить HTTPS или состав подписки. Старые узлы сохранены.",
                    "HTTPS or subscription validation failed. Existing nodes are unchanged.",
                );
            };
            let role = if backup { "Hysteria2" } else { "Tachyon" };
            let handle = format!("{title} · {role}");
            let servers = build_subscription_servers_list(&feed.nodes, &handle);
            if servers.is_empty() {
                return error("Нет поддерживаемых узлов", "No supported nodes");
            }
            let binding =
                VpnManager::sha256_hex(format!("tachyon-v1:{backup}:{anchor}").as_bytes());
            if crate::vps::bind(
                &app_data_dir().join("vps"),
                &VpnManager::sha256_hex(url.as_bytes()),
                &binding,
            )
            .is_err()
            {
                return error(
                    "Не удалось сохранить привязку VPS",
                    "Could not save VPS binding",
                );
            }
            let payload = json!({"handle":handle, "url":url, "previous":previous,
                "isRemoteSub":true, "servers":servers});
            format!("vps:import:{payload}")
        }
        _ => error(
            "Ошибка мастера VPS или неожиданный ответ",
            "VPS wizard failed or unexpected reply",
        ),
    }
}

async fn fetch_subscription_with_tls_fallback(
    url: &str,
    hwid: &str,
    proxy_url: Option<&str>,
) -> Result<AdaptiveFetchResult, String> {
    #[cfg(target_os = "macos")]
    if let Some(binding) = managed_binding(url) {
        // A backup is its own stable anchor; the primary uses the backup as anchor.
        let backup = binding == VpnManager::sha256_hex(format!("tachyon-v1:true:{url}").as_bytes());
        return fetch_vps_feed(url, backup).await;
    }
    if let Some(px) = proxy_url {
        match fetch_subscription_attempt_with_tls_fallback(url, hwid, Some(px)).await {
            Ok(res) => Ok(res),
            Err(first_err) => {
                if should_try_http_sub_fallback(&first_err)
                    && let Some(fb) =
                        fetch_subscription_http_fallback(url, hwid, Some(PROXY_PORT)).await
                {
                    return Ok(fb);
                }
                match fetch_subscription_attempt_with_tls_fallback(url, hwid, None).await {
                    Ok(res) => Ok(res),
                    Err(second_err) => {
                        if should_try_http_sub_fallback(&second_err)
                            && let Some(fb) =
                                fetch_subscription_http_fallback(url, hwid, None).await
                        {
                            return Ok(fb);
                        }
                        if is_informative_sub_error(&first_err)
                            && !is_informative_sub_error(&second_err)
                        {
                            Err(first_err)
                        } else {
                            Err(second_err)
                        }
                    }
                }
            }
        }
    } else {
        match fetch_subscription_attempt_with_tls_fallback(url, hwid, None).await {
            Ok(res) => Ok(res),
            Err(err) => {
                if should_try_http_sub_fallback(&err)
                    && let Some(fb) = fetch_subscription_http_fallback(url, hwid, None).await
                {
                    return Ok(fb);
                }
                Err(err)
            }
        }
    }
}

pub fn build_subscription_servers_list(nodes: &[Value], handle: &str) -> Vec<Value> {
    let mut leaf_by_tag: HashMap<String, BalancerMember> = HashMap::new();
    let mut leaf_entries: Vec<(String, String, String, bool, String)> = Vec::new();

    for (idx, node) in nodes.iter().enumerate() {
        let ty = node
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if ty == "urltest" || is_stub_or_dummy_outbound(node) {
            continue;
        }
        let Some(share_link) = node_to_share_link(node) else {
            continue;
        };
        let raw_name = node
            .get("tag")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Узел #{}", idx + 1));
        let country = detect_country_code(&raw_name);
        let name = crate::state::clean_node_display_name(&raw_name);
        let is_hidden = node
            .get("__tachyon_hidden")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let server_host = node
            .get("server")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        leaf_by_tag.insert(
            raw_name.clone(),
            BalancerMember {
                name: name.clone(),
                vless: share_link.clone(),
                country: country.clone(),
            },
        );
        leaf_by_tag.insert(
            name.clone(),
            BalancerMember {
                name: name.clone(),
                vless: share_link.clone(),
                country: country.clone(),
            },
        );
        leaf_entries.push((name, share_link, country, is_hidden, server_host));
    }

    let mut servers = Vec::new();
    let mut explicit_balancer_count = 0usize;

    for node in nodes {
        let ty = node
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_lowercase();
        if ty != "urltest" {
            continue;
        }
        let Some(member_tags) = node.get("outbounds").and_then(Value::as_array) else {
            continue;
        };
        let mut members = Vec::new();
        for mt in member_tags {
            if let Some(t_str) = mt.as_str()
                && let Some(m) = leaf_by_tag.get(t_str)
                && !is_mtproto_uri(&m.vless)
            {
                members.push(m.clone());
            }
        }
        if members.is_empty() {
            continue;
        }
        explicit_balancer_count += 1;
        let group_name = node
            .get("remark")
            .or_else(|| node.get("tag"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Балансировщик #{explicit_balancer_count}"));
        let mode = node
            .get("mode")
            .and_then(Value::as_str)
            .map(normalize_balancer_mode)
            .unwrap_or("stability")
            .to_string();
        let url = node
            .get("url")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(default_balancer_url);
        let interval = node
            .get("interval")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(default_balancer_interval);
        let tolerance = node
            .get("tolerance")
            .and_then(Value::as_u64)
            .map(|v| v as u32)
            .unwrap_or_else(default_balancer_tolerance);

        let mut group_country = detect_country_code(&group_name);
        if group_country == "xx" {
            let first_cc = members[0].country.as_str();
            if first_cc != "xx" && members.iter().all(|m| m.country == first_cc) {
                group_country = first_cc.to_string();
            }
        }

        let payload = BalancerPayload {
            name: group_name.clone(),
            mode: mode.clone(),
            url,
            interval,
            tolerance,
            pool: default_balancer_pool(),
            pool_tolerance: default_balancer_pool_tolerance(),
            sticky_hash: default_balancer_sticky_hash(),
            quota_mib: default_balancer_quota_mib(),
            members: members.clone(),
        };
        let bal_uri = encode_balancer_uri(&payload);
        servers.push(json!({
            "id": format!("sub-bal-{explicit_balancer_count}"),
            "name": group_name,
            "vless": bal_uri,
            "country": group_country,
            "isBalancer": true,
            "balancerMode": mode,
            "memberCount": members.len()
        }));
    }

    if explicit_balancer_count == 0 && leaf_entries.len() >= 2 {
        let valid_members: Vec<BalancerMember> = leaf_entries
            .iter()
            .filter(|(_, vless, _, _, host)| {
                let h = host.trim();
                !is_mtproto_uri(vless)
                    && !h.is_empty()
                    && h != "0.0.0.0"
                    && h != "127.0.0.1"
                    && !h.eq_ignore_ascii_case("localhost")
                    && !h.starts_with("127.")
            })
            .map(|(name, vless, country, _, _)| BalancerMember {
                name: name.clone(),
                vless: vless.clone(),
                country: country.clone(),
            })
            .collect();

        if valid_members.len() >= 2 {
            let auto_name = if handle.trim().is_empty() || handle.trim() == "Подписка" {
                "Автобалансировщик".to_string()
            } else {
                format!("Автобалансировщик · {}", handle.trim())
            };
            let payload = BalancerPayload {
                name: auto_name.clone(),
                mode: "stability".to_string(),
                url: default_balancer_url(),
                interval: default_balancer_interval(),
                tolerance: default_balancer_tolerance(),
                pool: default_balancer_pool(),
                pool_tolerance: default_balancer_pool_tolerance(),
                sticky_hash: default_balancer_sticky_hash(),
                quota_mib: default_balancer_quota_mib(),
                members: valid_members.clone(),
            };
            let bal_uri = encode_balancer_uri(&payload);
            servers.push(json!({
                "id": "sub-bal-auto",
                "name": auto_name,
                "vless": bal_uri,
                "country": "xx",
                "isBalancer": true,
                "balancerMode": "stability",
                "memberCount": valid_members.len()
            }));
        }
    }

    for (idx, (name, share_link, country, is_hidden, _)) in leaf_entries.into_iter().enumerate() {
        if explicit_balancer_count > 0 && is_hidden {
            continue;
        }
        servers.push(json!({
            "id": format!("sub-{}", idx + 1),
            "name": name,
            "vless": share_link,
            "country": country
        }));
    }

    servers
}

#[cfg(target_os = "windows")]
fn friendly_windows_app_name(exe: &str) -> String {
    let lower = exe.trim().to_ascii_lowercase();
    match lower.as_str() {
        "chrome.exe" => "Google Chrome".to_string(),
        "msedge.exe" => "Microsoft Edge".to_string(),
        "firefox.exe" => "Mozilla Firefox".to_string(),
        "brave.exe" => "Brave Browser".to_string(),
        "opera.exe" => "Opera".to_string(),
        "yandex.exe" | "browser.exe" => "Яндекс Браузер".to_string(),
        "discord.exe" => "Discord".to_string(),
        "telegram.exe" => "Telegram Desktop".to_string(),
        "spotify.exe" => "Spotify".to_string(),
        "steam.exe" => "Steam".to_string(),
        "epicgameslauncher.exe" => "Epic Games".to_string(),
        "code.exe" => "Visual Studio Code".to_string(),
        "obs64.exe" => "OBS Studio".to_string(),
        "qbittorrent.exe" => "qBittorrent".to_string(),
        _ => {
            let stem = exe
                .strip_suffix(".exe")
                .or_else(|| exe.strip_suffix(".EXE"))
                .unwrap_or(exe);
            let mut chars = stem.chars();
            match chars.next() {
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
                None => exe.to_string(),
            }
        }
    }
}

impl VpnManager {
    pub async fn sync_enrolled_device_profile(&self, force: bool) {
        let mut store = crate::device_enroll::load_device_enroll_store();
        let (Some(keys), Some(session)) = (store.keys.clone(), store.session.clone()) else {
            if force {
                self.emit(format!(
                    "device:sync:result:{}",
                    json!({ "ok": false, "error": "Устройство не привязано", "manual": true })
                ));
            }
            return;
        };

        if crate::device_enroll::normalize_delivery_mode(&session.delivery_mode)
            == crate::device_enroll::DELIVERY_TG_ONLY
        {
            if force {
                self.emit(format!(
                    "device:sync:result:{}",
                    json!({
                        "ok": false,
                        "error": "Режим Только Telegram: импортируйте новый .tachyon-bundle",
                        "manual": true
                    })
                ));
            }
            return;
        }

        let proxy_port = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };

        if session.access_token.trim().is_empty() {
            if !session.panel_url.trim().is_empty()
                && !store.last_bundle_id.trim().is_empty()
                && session.installed_version > 0
                && session.last_sync_channel != "https"
            {
                let now = crate::device_enroll::now_unix_i64();
                if let Ok(built) = crate::device_enroll::build_offline_version_ack(
                    &keys,
                    &session.device_id,
                    session.installed_version,
                    &store.last_bundle_id,
                    now,
                ) {
                    match crate::device_enroll::send_offline_ack_http(
                        &session.panel_url,
                        &built.ack,
                        proxy_port,
                    )
                    .await
                    {
                        Ok(()) => {
                            if let Some(ref mut s) = store.session {
                                s.last_sync_at = now;
                                s.last_sync_channel = "https".to_string();
                                s.last_error.clear();
                            }
                            let _ = crate::device_enroll::save_device_enroll_store(&store);
                            self.emit(format!(
                                "device:sync:result:{}",
                                json!({
                                    "ok": true,
                                    "up_to_date": true,
                                    "version": session.installed_version,
                                    "manual": force
                                })
                            ));
                            return;
                        }
                        Err(e) => {
                            if let Some(ref mut s) = store.session {
                                s.last_error = e.clone();
                            }
                            let _ = crate::device_enroll::save_device_enroll_store(&store);
                            if force {
                                self.emit(format!(
                                    "device:sync:result:{}",
                                    json!({ "ok": false, "error": e, "manual": true })
                                ));
                            }
                            return;
                        }
                    }
                }
            }
            if force {
                self.emit(format!(
                    "device:sync:result:{}",
                    json!({
                        "ok": false,
                        "error": "Нет токена DPoP; выполните онлайн-привязку или импортируйте .tachyon-bundle",
                        "manual": true
                    })
                ));
            }
            return;
        }

        match crate::device_enroll::fetch_device_profile(&session, &keys, proxy_port).await {
            Err(err) => {
                if let Some(ref mut s) = store.session {
                    s.last_error = err.clone();
                }
                let _ = crate::device_enroll::save_device_enroll_store(&store);
                self.emit(format!(
                    "device:sync:result:{}",
                    json!({ "ok": false, "error": err, "manual": force })
                ));
            }
            Ok(crate::device_enroll::FetchDeviceProfileResult::UpToDate) => {
                let now = crate::device_enroll::now_unix_i64();
                if session.last_sync_channel != "https" && session.installed_version > 0 {
                    let vpn_on = self.is_running().await;
                    let _ = crate::device_enroll::send_device_ack(
                        &session,
                        &keys,
                        session.installed_version,
                        "applied",
                        "https",
                        vpn_on,
                        proxy_port,
                    )
                    .await;
                }
                if let Some(ref mut s) = store.session {
                    s.last_sync_at = now;
                    s.last_sync_channel = "https".to_string();
                    s.last_error.clear();
                }
                let _ = crate::device_enroll::save_device_enroll_store(&store);
                self.emit(format!(
                    "device:sync:result:{}",
                    json!({
                        "ok": true,
                        "up_to_date": true,
                        "version": session.installed_version,
                        "manual": force
                    })
                ));
            }
            Ok(crate::device_enroll::FetchDeviceProfileResult::Profile {
                profile_version,
                delivery_mode,
                bundle_id,
                sub_remark,
                payload,
            }) => {
                if !force
                    && session.installed_version > 0
                    && profile_version <= session.installed_version
                {
                    let now = crate::device_enroll::now_unix_i64();
                    if session.last_sync_channel != "https" {
                        let vpn_on = self.is_running().await;
                        let _ = crate::device_enroll::send_device_ack(
                            &session,
                            &keys,
                            session.installed_version,
                            "applied",
                            "https",
                            vpn_on,
                            proxy_port,
                        )
                        .await;
                        if let Some(ref mut s) = store.session {
                            s.last_sync_at = now;
                            s.last_sync_channel = "https".to_string();
                            s.last_error.clear();
                        }
                        let _ = crate::device_enroll::save_device_enroll_store(&store);
                    }
                    self.emit(format!(
                        "device:sync:result:{}",
                        json!({
                            "ok": true,
                            "up_to_date": true,
                            "version": session.installed_version,
                            "manual": false
                        })
                    ));
                    return;
                }

                match crate::device_enroll::extract_nodes_and_routing_from_device_profile(&payload)
                {
                    Ok(extracted) => {
                        let remark = if !sub_remark.is_empty() {
                            sub_remark
                        } else if !store.sub_remark.is_empty() {
                            store.sub_remark.clone()
                        } else {
                            "Telegram-подписка".to_string()
                        };
                        let ev = json!({
                            "device_id": if !extracted.device_id.is_empty() { extracted.device_id } else { session.device_id },
                            "sub_id": if !extracted.sub_id.is_empty() { extracted.sub_id } else { session.sub_id },
                            "sub_remark": remark,
                            "profile_version": profile_version,
                            "delivery_mode": delivery_mode,
                            "bundle_id": bundle_id,
                            "channel": "https",
                            "servers": extracted.servers,
                            "manual": force,
                        });
                        self.emit(format!("device:profile:apply:{ev}"));
                    }
                    Err(err) => {
                        if let Some(ref mut s) = store.session {
                            s.last_error = err.clone();
                        }
                        let _ = crate::device_enroll::save_device_enroll_store(&store);
                        self.emit(format!(
                            "device:sync:result:{}",
                            json!({ "ok": false, "error": err, "manual": force })
                        ));
                    }
                }
            }
        }
    }

    pub async fn send_device_ack_after_apply(&self, applied_version: u64, channel: String) {
        let mut store = crate::device_enroll::load_device_enroll_store();
        let (Some(keys), Some(session)) = (store.keys.clone(), store.session.clone()) else {
            return;
        };
        if crate::device_enroll::normalize_delivery_mode(&session.delivery_mode)
            == crate::device_enroll::DELIVERY_TG_ONLY
        {
            return;
        }
        let proxy_port = if self.is_running().await {
            Some(PROXY_PORT)
        } else {
            None
        };
        if session.access_token.trim().is_empty() {
            if !session.panel_url.trim().is_empty() && !store.last_bundle_id.trim().is_empty() {
                let now = crate::device_enroll::now_unix_i64();
                if let Ok(built) = crate::device_enroll::build_offline_version_ack(
                    &keys,
                    &session.device_id,
                    applied_version,
                    &store.last_bundle_id,
                    now,
                ) && crate::device_enroll::send_offline_ack_http(
                    &session.panel_url,
                    &built.ack,
                    proxy_port,
                )
                .await
                .is_ok()
                {
                    if let Some(ref mut s) = store.session {
                        s.last_sync_at = now;
                        s.last_sync_channel = "https".to_string();
                        s.last_error.clear();
                    }
                    let _ = crate::device_enroll::save_device_enroll_store(&store);
                }
            }
            return;
        }

        let vpn_on = self.is_running().await;
        match crate::device_enroll::send_device_ack(
            &session,
            &keys,
            applied_version,
            "applied",
            &channel,
            vpn_on,
            proxy_port,
        )
        .await
        {
            Ok(_) => {
                if let Some(ref mut s) = store.session {
                    s.last_sync_at = crate::device_enroll::now_unix_i64();
                    s.last_sync_channel = "https".to_string();
                    s.last_error.clear();
                }
                let _ = crate::device_enroll::save_device_enroll_store(&store);
            }
            Err(err) => {
                if let Some(ref mut s) = store.session {
                    s.last_error = err;
                }
                let _ = crate::device_enroll::save_device_enroll_store(&store);
            }
        }
    }
}

fn is_datagram_protocol_type(node_type: &str) -> bool {
    matches!(
        node_type.trim().to_ascii_lowercase().as_str(),
        "hysteria2" | "hysteria" | "tuic" | "wireguard" | "amneziawg" | "awg" | "juicity"
    )
}

/// Ставит на первую резервную позицию (`index 1`) узел другого класса транспорта
/// (datagram <-> stream), чтобы при недоступности основного пути первым проверялся
/// альтернативный протокол вместо повторов того же класса.
fn diversify_failover_member_order(members: &mut Vec<(String, String)>) {
    if members.len() < 3 {
        return;
    }
    let first_dgram = is_datagram_protocol_type(&members[0].1);
    if let Some(idx) = members
        .iter()
        .enumerate()
        .skip(1)
        .find_map(|(i, (_, t))| (is_datagram_protocol_type(t) != first_dgram).then_some(i))
        && idx > 1
    {
        let item = members.remove(idx);
        members.insert(1, item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn vps_desktop_import() {
        let data = crate::vps::tests::synthetic_feeds();
        let (primary, backup) = data.split_at(data.find("hysteria2://").unwrap());
        let ip = std::net::Ipv4Addr::new(8, 8, 4, 4);
        for (text, role, count) in [(primary, false, 4), (backup, true, 1)] {
            let encoded = B64.encode(text);
            let parsed = parse_vps_feed(ip, encoded.as_bytes(), role).unwrap();
            let servers = build_subscription_servers_list(&parsed.nodes, "VPS test");
            let leaves = servers
                .iter()
                .filter(|s| s["isBalancer"].as_bool() != Some(true));
            assert_eq!(leaves.count(), count);
            assert!(parse_vps_feed(ip, encoded.as_bytes(), !role).is_err());
        }
    }

    #[test]
    fn balancer_uri_round_trip_and_config_generation() {
        let m1 = BalancerMember {
            name: "NL-1 Amsterdam".to_string(),
            vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=tcp&sni=nl1.example.com#NL-1".to_string(),
            country: "nl".to_string(),
        };
        let m2 = BalancerMember {
            name: "DE-1 Frankfurt".to_string(),
            vless: "vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=tls&type=tcp&sni=de1.example.com#DE-1".to_string(),
            country: "de".to_string(),
        };
        let payload = BalancerPayload {
            name: "EU Smart Balancer".to_string(),
            mode: "stability".to_string(),
            url: default_balancer_url(),
            interval: default_balancer_interval(),
            tolerance: 50,
            pool: 4,
            pool_tolerance: 80,
            sticky_hash: default_balancer_sticky_hash(),
            quota_mib: 256,
            members: vec![m1, m2],
        };
        let uri = encode_balancer_uri(&payload);
        assert!(uri.starts_with(BALANCER_URI_PREFIX));

        let decoded = decode_balancer_uri(&uri).expect("decode balancer uri");
        assert_eq!(decoded.name, "EU Smart Balancer");
        assert_eq!(decoded.members.len(), 2);

        let mgr = VpnManager::new(Arc::new(|_| {}));
        for mode in [
            "stability",
            "least_test",
            "sticky",
            "least_load",
            "weighted",
            "passive",
            "priority",
            "hedged",
            "throughput",
            "quota",
            "failover",
            "round_robin",
        ] {
            let req = json!({
                "vless": uri,
                "mode": "proxy",
                "route": "all",
                "balancerMode": mode,
                "balancer": {
                    "pool": 4,
                    "poolTolerance": 80,
                    "stickyHash": ["domain", "dest_ip", "process"],
                    "quotaMib": 512
                }
            });
            let opts = ConnectOptions::parse(&req.to_string()).expect("parse options");
            let (cfg, has_node) = mgr.build_config(&opts).expect("build config");
            assert!(has_node);
            let cfg_str = serde_json::to_string(&cfg).expect("serialize config");
            core_config::check_str(&cfg_str)
                .unwrap_or_else(|e| panic!("core_config::check_str failed for mode {mode}: {e}"));
        }
    }

    #[test]
    fn subscription_balancers_hide_internal_members_and_auto_synthesize() {
        let raw_two_nodes = "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=tcp#NL-1\nvless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=tls&type=tcp#DE-1";
        let parsed = parse_subscription_payload_with_hwid(raw_two_nodes, None, None)
            .expect("parse two nodes");
        let list = build_subscription_servers_list(&parsed, "TestSub");
        assert_eq!(list.len(), 3);
        assert_eq!(list[0]["isBalancer"], json!(true));
        assert_eq!(list[0]["memberCount"], json!(2));
    }

    #[test]
    fn subscription_tls_cert_error_detection_and_singbox_json_nodes() {
        for err in [
            "invalid peer certificate: UnknownIssuer",
            "invalid peer certificate: NotValidForName",
            "received fatal alert: BadCertificate",
            "InvalidCertificate(Self-signed)",
            "tls handshake failed: unknown issuer",
            "webpki verification failed",
        ] {
            assert!(is_tls_cert_error(err), "expected TLS cert error for: {err}");
        }
        for err in [
            "TLS handshake to 48.102.165.41:2053 timed out",
            "connect timeout",
            "HTTP 404 (UA: Tachyon/0.4.0)",
            "connection refused",
            "failed to lookup address information",
        ] {
            assert!(
                !is_tls_cert_error(err),
                "expected non-TLS-cert error for: {err}"
            );
        }

        // Typical tachyon-ui sing-box subscription JSON with selector/urltest + vless/hy2 + direct/block
        let tachyon_ui_singbox = json!({
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "proxy",
                    "outbounds": ["auto", "DE-VLESS", "DE-HY2"],
                    "default": "auto"
                },
                {
                    "type": "urltest",
                    "tag": "auto",
                    "outbounds": ["DE-VLESS", "DE-HY2"],
                    "url": "https://www.gstatic.com/generate_204",
                    "interval": "300s",
                    "tolerance": 50
                },
                {
                    "type": "vless",
                    "tag": "DE-VLESS",
                    "server": "48.102.165.41",
                    "server_port": 443,
                    "uuid": "11111111-1111-1111-1111-111111111111",
                    "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true,
                        "server_name": "www.microsoft.com",
                        "utls": { "enabled": true, "fingerprint": "chrome" },
                        "reality": {
                            "enabled": true,
                            "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                            "short_id": "01234567"
                        }
                    }
                },
                {
                    "type": "hysteria2",
                    "tag": "DE-HY2",
                    "server": "48.102.165.41",
                    "server_port": 8443,
                    "password": "secret-password",
                    "tls": {
                        "enabled": true,
                        "server_name": "48.102.165.41",
                        "insecure": true
                    }
                },
                { "type": "direct", "tag": "direct" },
                { "type": "block", "tag": "block" }
            ]
        })
        .to_string();

        let parsed = parse_subscription_payload_with_hwid(&tachyon_ui_singbox, None, None)
            .expect("parse tachyon-ui sing-box JSON");
        let leaf_nodes: Vec<&Value> = parsed
            .iter()
            .filter(|node| {
                !matches!(
                    node.get("type")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str(),
                    "urltest" | "selector" | "fallback" | "loadbalance"
                )
            })
            .collect();
        assert_eq!(
            leaf_nodes.len(),
            2,
            "must extract both vless and hysteria2 nodes"
        );
        let list = build_subscription_servers_list(&parsed, "TachyonPanel");
        assert!(!list.is_empty());
        assert_eq!(list[0]["isBalancer"], json!(true));
        assert_eq!(list[0]["memberCount"], json!(2));
        let bal_payload =
            decode_balancer_uri(list[0]["vless"].as_str().expect("balancer uri")).expect("decode");
        let member_names: Vec<&str> = bal_payload
            .members
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(member_names, vec!["DE-VLESS", "DE-HY2"]);
        if list.len() > 1 {
            let names: Vec<&str> = list
                .iter()
                .skip(1)
                .filter_map(|v| v["name"].as_str())
                .collect();
            assert_eq!(names, vec!["DE-VLESS", "DE-HY2"]);
        }
    }

    #[test]
    fn github_updater_semver_scoring_and_sha256_verification() {
        assert!(is_newer_semver("v0.3.4", "0.3.3"));
        assert!(is_newer_semver("0.4.0", "0.3.9"));
        assert!(!is_newer_semver("0.3.3", "0.3.3"));
        assert!(!is_newer_semver("0.3.2", "0.3.3"));

        #[cfg(target_os = "windows")]
        {
            assert!(score_release_asset_for_current_os("Tachyon-windows-x86_64.exe") >= 100);
            assert!(score_release_asset_for_current_os("Tachyon-0.4.0-x86_64.msi") >= 75);
            assert!(
                score_release_asset_for_current_os("Tachyon-0.4.0-x86_64.msi")
                    > score_release_asset_for_current_os("Tachyon-windows-x86_64.zip")
            );
            assert!(
                score_release_asset_for_current_os("Tachyon-windows-x86_64.exe")
                    > score_release_asset_for_current_os("Tachyon-windows-x86_64.zip")
            );
            #[cfg(target_arch = "x86_64")]
            assert!(
                score_release_asset_for_current_os("Tachyon-windows-x86_64.exe")
                    > score_release_asset_for_current_os("Tachyon-windows-arm64.exe")
            );
            assert_eq!(score_release_asset_for_current_os("SHA256SUMS.txt"), 0);
        }

        use sha2::{Digest, Sha256};
        let payload = b"MZ-tachyon-test-binary";
        let expected_hex = Sha256::digest(payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let sums = format!("{expected_hex}  Tachyon-windows-x86_64.exe\n");
        assert!(verify_asset_sha256(payload, "Tachyon-windows-x86_64.exe", &sums).is_ok());

        let bad_sums = "0000000000000000000000000000000000000000000000000000000000000000  Tachyon-windows-x86_64.exe\n";
        assert!(verify_asset_sha256(payload, "Tachyon-windows-x86_64.exe", bad_sums).is_err());
    }

    #[test]
    fn tachyon_core_0_4_0_protocols_and_containers_roundtrip() {
        let mgr = VpnManager::new(Arc::new(|_| {}));

        // 1. Test new 0.4.0 share links (wdtt, tewfai, mieru, tuic, anytls, naive)
        let uris = [
            "wdtt://mywdttpass@198.51.100.10:56000?mode=wg&obfs=audio&hashes=0123456789abcdef#WDTT-1",
            "tewfai://secretpass@198.51.100.11:443?sni=example.com&pqc=true&fec=true#Tewfai-PQC",
            "mieru://alice:pa55@198.51.100.12:8443?transport=TCP&multiplexing=MULTIPLEXING_HIGH#Mieru-1",
            "tuic://11111111-1111-1111-1111-111111111111:secret@198.51.100.13:443?congestion_control=bbr&sni=example.com#TUIC-1",
            "anytls://secret@198.51.100.14:443?sni=example.com#AnyTLS-1",
            "naive+https://user:pass@198.51.100.15:443#Naive-1",
        ];

        for uri in uris {
            let opts =
                ConnectOptions::parse(uri).expect("ConnectOptions::parse should accept 0.4.0 URI");
            let (cfg, has_node) = mgr.build_config(&opts).expect("build_config for 0.4.0 URI");
            assert!(has_node);
            let cfg_str = serde_json::to_string(&cfg).expect("serialize config");
            core_config::check_str(&cfg_str)
                .unwrap_or_else(|e| panic!("core_config::check_str failed for {uri}: {e}"));
        }

        // 2. Test inline node URI fallback (fptn / sudoku / ssh)
        let fptn_node = json!({
            "type": "fptn",
            "tag": "FPTN-NL",
            "server": "198.51.100.50",
            "server_port": 443,
            "sni": "fptn.example.com",
            "md5_fingerprint": "0123456789abcdef0123456789abcdef"
        });
        let inline_link = node_to_share_link(&fptn_node).expect("node_to_share_link for fptn");
        assert!(inline_link.starts_with(INLINE_NODE_URI_PREFIX));
        let parsed_back = parse_node_uri(&inline_link).expect("parse_node_uri for inline fptn");
        assert_eq!(parsed_back["type"], json!("fptn"));
        assert_eq!(parsed_back["server"], json!("198.51.100.50"));

        // 3. Test happ://add redirect resolution & stub filtering
        let resolved = resolve_subscription_input(
            "happ://add/https://example.com/sub",
            Some("0123456789abcdef"),
            None,
        )
        .expect("resolve happ://add");
        assert_eq!(resolved, "https://example.com/sub");

        let stub_and_real = vec![
            json!({
                "type": "vless",
                "tag": "⏳ Тариф закончился",
                "server": "127.0.0.1",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000000"
            }),
            fptn_node,
        ];
        let srv_list = build_subscription_servers_list(&stub_and_real, "Test040");
        assert_eq!(srv_list.len(), 1);
        assert_eq!(srv_list[0]["name"], json!("FPTN-NL"));
    }

    #[test]
    fn test_awg_all_versions_and_formats() {
        use base64::Engine as _;
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write as _;

        let mgr = VpnManager::new(Arc::new(|_| {}));
        let priv_k = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
        let pub_k = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
        let hpk = "aGVsbG8td29ybGQtaGVsbG8td29ybGQtaGVsbG8td28=";

        // 1. AWG 1.0 / 1.5 / 2.0 / 3.x full .conf (multiline)
        let awg2_conf = format!(
            "[Interface]\n\
             PrivateKey = {priv_k}\n\
             Address = 10.8.1.2/32\n\
             MTU = 1360\n\
             Jc = 5\n\
             Jmin = 50\n\
             Jmax = 1000\n\
             S1 = 24\n\
             S2 = 32\n\
             S3 = 16\n\
             S4 = 20\n\
             H1 = 100-200\n\
             H2 = 300-400\n\
             H3 = 500-600\n\
             H4 = 700-800\n\
             I1 = <b 0xc000000001><rc 8>\n\
             ID = example.com\n\
             IP = quic\n\
             HeaderProtectionKey = {hpk}\n\
             ContentPaddingAddition = 0-64\n\
             RandomTrailers = true\n\
             DisableCookies = 1\n\
             \n\
             [Peer]\n\
             PublicKey = {pub_k}\n\
             Endpoint = 198.51.100.77:51820\n\
             AllowedIPs = 0.0.0.0/0, ::/0\n\
             PersistentKeepalive = 25\n"
        );

        let nodes =
            parse_subscription_payload_with_hwid(&awg2_conf, None, None).expect("parse awg2 conf");
        assert_eq!(nodes.len(), 1);
        let share_link = node_to_share_link(&nodes[0]).expect("awg2 node_to_share_link");
        assert!(
            share_link.starts_with("awg://"),
            "expected awg:// scheme, got {share_link}"
        );

        let opts = ConnectOptions::parse(&share_link).expect("ConnectOptions::parse awg2 link");
        let (cfg, _) = mgr.build_config(&opts).expect("build_config awg2 link");
        core_config::check_str(&cfg.to_string()).expect("core_config::check_str awg2");

        // 2. Single-line pasted .conf (when browser <input> strips newlines)
        let single_line_conf = awg2_conf.replace('\n', " ");
        let sl_nodes = parse_subscription_payload_with_hwid(&single_line_conf, None, None)
            .expect("parse single-line pasted .conf");
        assert_eq!(sl_nodes.len(), 1);
        let sl_link = node_to_share_link(&sl_nodes[0]).expect("sl_link");
        assert!(sl_link.starts_with("awg://"));

        // 3. Direct ConnectOptions::parse with raw .conf
        let raw_conf_opts =
            ConnectOptions::parse(&awg2_conf).expect("ConnectOptions::parse raw .conf");
        let (raw_conf_cfg, _) = mgr
            .build_config(&raw_conf_opts)
            .expect("build_config raw .conf");
        core_config::check_str(&raw_conf_cfg.to_string()).expect("check_str raw .conf");

        // 4. Amnezia `vpn://` Qt qCompress container with `amnezia-awg2`
        let amnezia_json = json!({
            "containers": [{
                "container": "amnezia-awg2",
                "awg": {
                    "last_config": awg2_conf
                }
            }],
            "defaultContainer": "amnezia-awg2",
            "description": "Amnezia AWG 2.0 Server",
            "hostName": "198.51.100.77"
        })
        .to_string();
        let raw_bytes = amnezia_json.as_bytes();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_bytes).unwrap();
        let compressed = enc.finish().unwrap();
        let mut qcompress_buf = Vec::with_capacity(4 + compressed.len());
        qcompress_buf.extend_from_slice(&(raw_bytes.len() as u32).to_be_bytes());
        qcompress_buf.extend_from_slice(&compressed);
        let vpn_uri = format!(
            "vpn://{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&qcompress_buf)
        );

        let vpn_nodes =
            parse_subscription_payload_with_hwid(&vpn_uri, None, None).expect("parse vpn://");
        assert_eq!(vpn_nodes.len(), 1);
        let vpn_link = node_to_share_link(&vpn_nodes[0]).expect("vpn:// node_to_share_link");
        assert!(vpn_link.starts_with("awg://"));
        let vpn_opts = ConnectOptions::parse(&vpn_link).expect("ConnectOptions vpn_link");
        let (vpn_cfg, _) = mgr.build_config(&vpn_opts).expect("build_config vpn_link");
        core_config::check_str(&vpn_cfg.to_string()).expect("check_str vpn_link");

        // 5. Legacy `amneziawg://...?pub=...&ip=172.16.0.2/32` URI (must not collide with AWG masque `ip`)
        let legacy_warp_uri = format!(
            "amneziawg://{}@162.159.192.1:2408?pub={}&ip=172.16.0.2/32&mtu=1280&jc=4&jmin=40&jmax=70&s1=0&s2=0&h1=1&h2=2&h3=3&h4=4#WARP",
            core_config::subscription::percent_encode_component(priv_k),
            core_config::subscription::percent_encode_component(pub_k),
        );
        let warp_opts =
            ConnectOptions::parse(&legacy_warp_uri).expect("ConnectOptions legacy_warp_uri");
        let (warp_cfg, _) = mgr
            .build_config(&warp_opts)
            .expect("build_config legacy_warp_uri");
        core_config::check_str(&warp_cfg.to_string()).expect("check_str legacy_warp_uri");
        assert!(warp_cfg["endpoints"][0].get("ip").is_none());

        // 6. End-to-end integration test: PersistedState::build_connect_payload -> ConnectOptions::parse -> build_config
        let mut st = crate::state::PersistedState::default();
        st.servers.push(crate::state::ServerNode {
            id: "node-awg-1".to_string(),
            name: "Cloudflare WARP (AWG)".to_string(),
            vless: share_link.clone(),
            country: "us".to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: Some(18),
            ping_at: None,
            alive: Some(true),
        });
        st.active_id = "node-awg-1".to_string();
        st.vpn_prefs.mode = "tun".to_string();
        st.vpn_prefs.route = "all".to_string();
        st.desync_prefs.enabled = true;
        st.desync_prefs.preset = "auto".to_string();
        let json_payload = st.build_connect_payload(None);
        let parsed_opts =
            ConnectOptions::parse(&json_payload).expect("ConnectOptions from PersistedState");
        assert!(!parsed_opts.proxy_mode && !parsed_opts.block_only);
        assert_eq!(parsed_opts.route, RouteMode::All);
        assert!(parsed_opts.desync.enabled);
        let (state_cfg, _) = mgr
            .build_config(&parsed_opts)
            .expect("build_config from PersistedState");
        core_config::check_str(&state_cfg.to_string()).expect("check_str from PersistedState");
        assert_eq!(state_cfg["endpoints"][0]["type"], "wireguard");
        // Verify TUN MTU is clamped down to the AWG endpoint MTU (1360)
        assert_eq!(state_cfg["inbounds"][0]["mtu"], 1360);

        // 7. Desync-only mode WITHOUT any subscription or server nodes
        let empty_st = crate::state::PersistedState::default();
        assert!(empty_st.servers.is_empty());
        assert!(empty_st.subscriptions.is_empty());
        let desync_only_payload = empty_st.build_connect_payload(None);
        let desync_only_opts = ConnectOptions::parse(&desync_only_payload)
            .expect("ConnectOptions for desync-only without servers");
        assert_eq!(desync_only_opts.route, RouteMode::DesyncOnly);
        assert!(desync_only_opts.vless.is_empty());
        assert!(desync_only_opts.desync.enabled);
        let (desync_only_cfg, has_main_node) = mgr
            .build_config(&desync_only_opts)
            .expect("build_config for desync-only without servers");
        assert!(!has_main_node);
        core_config::check_str(&desync_only_cfg.to_string())
            .expect("check_str for desync-only without servers");
        assert_eq!(desync_only_cfg["route"]["final"], "DESYNC");
        assert!(
            desync_only_cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == "DESYNC")
        );
    }

    #[test]
    fn test_tachyon_core_0_5_3_desync_wscale_anticheat_order_and_csqtt_v2() {
        let mgr = VpnManager::new(Arc::new(|_| {}));

        // 1. wsize=1, wscale=1 и lists_override_game_bypass=true (по умолчанию)
        let mut st = crate::state::PersistedState::default();
        st.desync_prefs.enabled = true;
        st.desync_prefs.wsize = 1;
        st.desync_prefs.wscale = Some(1);
        st.desync_prefs.anticheat_bypass = true;
        st.desync_prefs.lists_override_game_bypass = true;
        st.custom_rules.push(crate::state::CustomRule {
            id: "r-cdn".to_string(),
            rule_type: "domain".to_string(),
            value: "cloudfront.net".to_string(),
            action: "desync".to_string(),
            ..Default::default()
        });

        let payload_on = st.build_connect_payload(None);
        let opts_on = ConnectOptions::parse(&payload_on).expect("parse opts lists_override=true");
        assert_eq!(opts_on.desync.wsize, 1);
        assert_eq!(opts_on.desync.wscale, Some(1));
        assert!(opts_on.desync.lists_override_game_bypass);

        let (cfg_on, _) = mgr
            .build_config(&opts_on)
            .expect("build_config lists_override=true");
        core_config::check_str(&cfg_on.to_string()).expect("check_str lists_override=true");

        let desync_ob = cfg_on["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "DESYNC")
            .expect("DESYNC outbound");
        assert_eq!(desync_ob["wsize"], json!(1));
        assert_eq!(desync_ob["wscale"], json!(1));

        let rules_on = cfg_on["route"]["rules"].as_array().unwrap();
        let idx_auth_domain = rules_on
            .iter()
            .position(|r| {
                r.get("domain_suffix")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.iter().any(|x| x == "demonware.net"))
            })
            .expect("anticheat auth domain rule");
        let idx_ac_udp = rules_on
            .iter()
            .position(|r| {
                r.get("network") == Some(&json!("udp"))
                    && r.get("process_name").is_some()
                    && r.get("outbound") == Some(&json!("direct"))
            })
            .expect("anticheat UDP rule");
        let idx_custom_cdn = rules_on
            .iter()
            .position(|r| {
                r.get("outbound") == Some(&json!("DESYNC"))
                    && r.get("domain_suffix")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|x| x == "cloudfront.net"))
            })
            .expect("custom cloudfront desync rule");
        let idx_ac_full = rules_on
            .iter()
            .position(|r| {
                r.get("network").is_none()
                    && r.get("process_name")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|x| x == "cod.exe"))
            })
            .expect("full anticheat process rule");

        assert!(idx_auth_domain < idx_custom_cdn);
        assert!(idx_ac_udp < idx_custom_cdn);
        assert!(idx_custom_cdn < idx_ac_full);

        // Discord Voice UDP range 19294:19344 включён в DESYNC
        assert!(rules_on.iter().any(|r| {
            r.get("network") == Some(&json!("udp"))
                && r.get("outbound") == Some(&json!("DESYNC"))
                && r.get("port_range")
                    .and_then(|v| v.as_array())
                    .is_some_and(|a| a.iter().any(|x| x == "19294:19344"))
        }));

        // 2. lists_override_game_bypass = false: полное правило античита идёт ДО списков
        st.desync_prefs.lists_override_game_bypass = false;
        let payload_off = st.build_connect_payload(None);
        let opts_off =
            ConnectOptions::parse(&payload_off).expect("parse opts lists_override=false");
        let (cfg_off, _) = mgr
            .build_config(&opts_off)
            .expect("build_config lists_override=false");
        core_config::check_str(&cfg_off.to_string()).expect("check_str lists_override=false");
        let rules_off = cfg_off["route"]["rules"].as_array().unwrap();
        let idx_ac_full_off = rules_off
            .iter()
            .position(|r| {
                r.get("network").is_none()
                    && r.get("process_name")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|x| x == "cod.exe"))
            })
            .expect("full anticheat process rule when override=false");
        let idx_custom_cdn_off = rules_off
            .iter()
            .position(|r| {
                r.get("outbound") == Some(&json!("DESYNC"))
                    && r.get("domain_suffix")
                        .and_then(|v| v.as_array())
                        .is_some_and(|a| a.iter().any(|x| x == "cloudfront.net"))
            })
            .expect("custom cloudfront desync rule when override=false");
        assert!(idx_ac_full_off < idx_custom_cdn_off);

        // 3. csqtt:// v2 (AES-256-GCM) из tachyon-core 0.5.3
        let csqtt_v2_uri = "csqtt://GNANVH0fhD6MisDFiWP_P0Bm_FHr-frawgfwur3Zx4ipjJx8gk-M6ZZbnDr_2clwPmzO-QS8AkiHLaMXyYO1RHyPeehXPqTc6jJi_iw72fRQJ9AR918ne5XsBRg#V2Vec";
        assert_eq!(crate::state::detect_protocol_badge(csqtt_v2_uri), "CSQTT");
        let parsed_csqtt = parse_node_uri(csqtt_v2_uri).expect("parse csqtt v2");
        assert_eq!(parsed_csqtt["type"], json!("wdtt"));
        assert_eq!(parsed_csqtt["mode"], json!("csqtt"));
        assert_eq!(parsed_csqtt["workers"], json!(36));
        let reexported = node_to_share_link(&parsed_csqtt).expect("re-export csqtt v2");
        assert!(reexported.starts_with("csqtt://"));
        let opts_csqtt = ConnectOptions::parse(&reexported).expect("ConnectOptions csqtt v2");
        let (cfg_csqtt, has_node) = mgr
            .build_config(&opts_csqtt)
            .expect("build_config csqtt v2");
        assert!(has_node);
        core_config::check_str(&cfg_csqtt.to_string()).expect("check_str csqtt v2");
    }

    #[test]
    fn desync_advanced_fields_and_sni_pool_validate() {
        let mgr = VpnManager::new(Arc::new(|_| {}));

        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "desync".to_string();
        st.desync_prefs.preset = "custom".to_string();
        st.desync_prefs.mode = "fake_split".to_string();
        st.desync_prefs.fake_sni = "www.google.com, ya.ru, vk.com".to_string();
        st.desync_prefs.host_fake = true;
        st.desync_prefs.fake_payload = "0x1603010005".to_string();
        st.desync_prefs.udp_fake_payload = "0x000100002112a442".to_string();
        st.desync_prefs.udp_out_range = "1-3".to_string();
        st.desync_prefs.udp_keep_socket = true;
        st.desync_prefs.quic_fake = true;
        st.desync_prefs.quic_repeats = 5;

        let payload = st.build_connect_payload(None);
        let opts = ConnectOptions::parse(&payload).expect("parse adv desync");
        let (cfg, has_node) = mgr.build_config(&opts).expect("build adv desync config");
        assert!(!has_node);
        core_config::check_str(&cfg.to_string()).expect("check_str adv desync");

        let desync_ob = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "DESYNC")
            .expect("DESYNC outbound");
        assert_eq!(desync_ob["fake_sni"], json!("www.google.com"));
        assert_eq!(
            desync_ob["sni_pool"],
            json!(["www.google.com", "ya.ru", "vk.com"])
        );
        assert_eq!(desync_ob["host_fake"], json!(true));
        assert_eq!(desync_ob["udp_out_range"], json!("1-3"));
        assert_eq!(desync_ob["udp_keep_socket"], json!(true));
        assert_eq!(desync_ob["quic_desync"], json!(true));
        assert_eq!(desync_ob["quic_repeats"], json!(5));
    }

    #[test]
    fn endpoint_vs_outbound_routing_for_wg_ts_ovpn_and_openconnect() {
        let wg_node = json!({
            "type": "wireguard",
            "address": ["10.0.0.2/32"],
            "private_key": "cO0+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY=",
            "peers": [{
                "address": "198.51.100.1",
                "port": 51820,
                "public_key": "dO0+AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY=",
                "allowed_ips": ["0.0.0.0/0"]
            }]
        });
        let (wg_ep, wg_val, _) =
            VpnManager::prepare_parsed_node(&encode_inline_node_uri(&wg_node), "WG", false, None)
                .expect("wg node");
        assert!(wg_ep);
        assert_eq!(wg_val["type"], json!("wireguard"));

        let ts_node = json!({
            "type": "tailscale",
            "control_url": "https://controlplane.tailscale.com",
            "auth_key": "tskey-auth-dummy"
        });
        let (ts_ep, ts_val, host) =
            VpnManager::prepare_parsed_node(&encode_inline_node_uri(&ts_node), "TS", false, None)
                .expect("ts node");
        assert!(ts_ep);
        assert_eq!(ts_val["type"], json!("tailscale"));
        assert_eq!(host.as_deref(), Some("controlplane.tailscale.com"));

        let ovpn_node = json!({
            "type": "openvpn",
            "server": "198.51.100.5",
            "server_port": 1194,
            "tls": {
                "certificate": "-----BEGIN CERTIFICATE-----\nMIIBRjCB7qADAgECAhQH9Vr8fWuip/rOWYKeozPEichRSjAKBggqhkjOPQQDAjAU\nMRIwEAYDVQQDDAlsb2NhbGhvc3QwHhcNMjYwOTIyMTkwNDM5WhcNMzYwOTIwMTkw\nNDM5WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB\nBwNCAASd8JJPvCrfrRP7JOZcbn30AzTYmfpgN0WxquuVIPbMbFMYARGvmSUHh+DE\nu3KR+CHCkJRurp4b+cbQn14M+ZVmox4wHDAaBgNVHREEEzARgglsb2NhbGhvc3SH\nBH8AAAEwCgYIKoZIzj0EAwIDRwAwRAIgfwHG/s+ea0AknE0TTE0cpJlngSFUMWsN\nk3fPLif9HHYCICbBbJOH0nhIxC50+OHBGLQpy2R50rct6tQ+lv7eWCnh\n-----END CERTIFICATE-----\n"
            }
        });
        let (ovpn_ep, ovpn_val, _) = VpnManager::prepare_parsed_node(
            &encode_inline_node_uri(&ovpn_node),
            "OVPN",
            false,
            None,
        )
        .expect("ovpn node");
        assert!(ovpn_ep);
        assert_eq!(ovpn_val["type"], json!("openvpn-client"));

        let oc_node = json!({
            "type": "openconnect",
            "server": "198.51.100.6",
            "server_port": 443,
            "cookie": "webvpn=1"
        });
        let (oc_ep, oc_val, _) =
            VpnManager::prepare_parsed_node(&encode_inline_node_uri(&oc_node), "OC", false, None)
                .expect("openconnect node");
        assert!(!oc_ep);
        assert_eq!(oc_val["type"], json!("openconnect"));
    }

    #[test]
    fn config_transports_ipv6_ntp_sniff_dialer_and_rules_validate() {
        let mgr = VpnManager::new(Arc::new(|_| {}));

        let vless_uri = "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=tcp&sni=example.com#Node";
        for transport in ["https", "h3", "quic", "tls", "udp"] {
            let mut st = crate::state::PersistedState::default();
            st.servers.push(crate::state::ServerNode {
                id: "n1".to_string(),
                name: "Node".to_string(),
                country: "nl".to_string(),
                vless: vless_uri.to_string(),
                sub_id: None,
                group_id: None,
                is_balancer: false,
                balancer_mode: None,
                member_count: None,
                ping_ms: None,
                ping_at: None,
                alive: None,
            });
            st.active_id = "n1".to_string();
            st.vpn_prefs.dns = "cloudflare".to_string();
            st.vpn_prefs.dns_transport = transport.to_string();
            st.vpn_prefs.ipv6_enabled = true;
            st.vpn_prefs.ntp_enabled = true;
            st.vpn_prefs.ntp_server = "time.cloudflare.com".to_string();
            st.vpn_prefs.sniff = false;
            st.vpn_prefs.tcp_fast_open = true;
            st.vpn_prefs.tcp_multi_path = true;
            st.custom_rules = vec![
                crate::state::CustomRule {
                    id: "r1".to_string(),
                    rule_type: "domain_regex".to_string(),
                    value: "^.*\\.internal\\.example$".to_string(),
                    action: "direct".to_string(),
                    time_window: "mon-fri 09:00-18:00".to_string(),
                    ..Default::default()
                },
                crate::state::CustomRule {
                    id: "r2".to_string(),
                    rule_type: "port".to_string(),
                    value: "8000-8080".to_string(),
                    action: "vpn".to_string(),
                    ..Default::default()
                },
                crate::state::CustomRule {
                    id: "r3".to_string(),
                    rule_type: "process".to_string(),
                    value: r"C:\Apps\tool.exe".to_string(),
                    action: "direct".to_string(),
                    ..Default::default()
                },
            ];

            let payload = st.build_connect_payload(None);
            let opts = ConnectOptions::parse(&payload).expect("parse opts");
            let (cfg, has_node) = mgr.build_config(&opts).expect("build_config");
            assert!(has_node);
            core_config::check_str(&cfg.to_string())
                .unwrap_or_else(|e| panic!("transport {transport} failed check_str: {e}"));

            let remote_dns = cfg["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["tag"] == "dns_remote")
                .unwrap();
            assert_eq!(remote_dns["type"], json!(transport));
            assert_eq!(
                cfg["inbounds"][0]["address"],
                json!(["172.19.0.1/30", "fdfe:dcba:9876::1/126"])
            );
            let fakeip_srv = cfg["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|s| s["tag"] == "dns-fakeip")
                .unwrap();
            assert_eq!(fakeip_srv["inet6_range"], json!("fc00::/18"));
            assert_eq!(cfg["ntp"]["enabled"], json!(true));
            assert_eq!(cfg["ntp"]["server"], json!("time.cloudflare.com"));
            let rules_arr = cfg["route"]["rules"].as_array().unwrap();
            assert!(
                !rules_arr
                    .iter()
                    .any(|r| r.get("action") == Some(&json!("sniff")))
            );
            assert!(rules_arr.iter().any(|r| r.get("domain_regex").is_some()
                && r.get("time_window") == Some(&json!("mon-fri 09:00-18:00"))));
            assert!(
                rules_arr
                    .iter()
                    .any(|r| r.get("port_range") == Some(&json!(["8000:8080"])))
            );
            assert!(
                rules_arr
                    .iter()
                    .any(|r| r.get("process_path") == Some(&json!([r"C:\Apps\tool.exe"])))
            );
        }

        // anytls must NOT get tcp_fast_open
        let anytls_ob = json!({
            "type": "anytls",
            "server": "198.51.100.30",
            "server_port": 443,
            "password": "secret",
            "tls": { "enabled": true, "server_name": "any.example.com" }
        });
        let mut st_any = crate::state::PersistedState::default();
        st_any.servers.push(crate::state::ServerNode {
            id: "any1".to_string(),
            name: "AnyTLS".to_string(),
            country: "nl".to_string(),
            vless: encode_inline_node_uri(&anytls_ob),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st_any.active_id = "any1".to_string();
        st_any.vpn_prefs.tcp_fast_open = true;
        let opts_any = ConnectOptions::parse(&st_any.build_connect_payload(None)).unwrap();
        let (cfg_any, _) = mgr.build_config(&opts_any).unwrap();
        core_config::check_str(&cfg_any.to_string()).expect("anytls with tfo global pref");
        let proxy_ob = cfg_any["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "PROXY")
            .unwrap();
        assert!(proxy_ob.get("tcp_fast_open").is_none());
    }

    #[test]
    fn upstream_fakeip_detection_and_override_disables_local_fakeip() {
        assert!(is_fakeip_pool_addr("198.18.0.69".parse().unwrap()));
        assert!(is_fakeip_pool_addr("198.19.255.1".parse().unwrap()));
        assert!(is_fakeip_pool_addr("fc00::1".parse().unwrap()));
        assert!(!is_fakeip_pool_addr("1.1.1.1".parse().unwrap()));
        assert!(!is_fakeip_pool_addr("10.255.0.1".parse().unwrap()));

        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.mode = "tun".to_string();
        st.vpn_prefs.route = "desync".to_string();
        st.vpn_prefs.fake_ip = true;
        st.desync_prefs.enabled = true;

        let mgr = VpnManager::new(Arc::new(|_| {}));
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).expect("parse opts");

        let (cfg_normal, _) = mgr
            .build_config_with_fakeip_override(&opts, false)
            .expect("normal build");
        assert!(
            cfg_normal["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["tag"] == "dns-fakeip")
        );
        assert_eq!(
            cfg_normal["experimental"]["cache_file"]["store_fakeip"],
            json!(true)
        );

        let (cfg_suppressed, _) = mgr
            .build_config_with_fakeip_override(&opts, true)
            .expect("suppressed build");
        assert!(
            !cfg_suppressed["dns"]["servers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["tag"] == "dns-fakeip")
        );
        assert_eq!(
            cfg_suppressed["experimental"]["cache_file"]["store_fakeip"],
            json!(false)
        );
        core_config::check_str(&cfg_suppressed.to_string()).expect("check_str suppressed fakeip");
    }
    #[test]
    fn balancer_filter_excludes_countries_protocols_and_regex() {
        let o = BalancerOptions {
            excluded_countries: vec!["RU".to_string()],
            ..Default::default()
        };
        let ru_flag = regional_indicator_flag("RU").unwrap();
        let nl_flag = regional_indicator_flag("NL").unwrap();
        assert!(!balancer_node_passes_filter(
            &format!("{ru_flag} Moscow"),
            "1.2.3.4",
            "",
            "vless",
            &o
        ));
        assert!(balancer_node_passes_filter(
            &format!("{nl_flag} Amsterdam"),
            "5.6.7.8",
            "",
            "vless",
            &o
        ));

        let o = BalancerOptions {
            excluded_protocols: vec!["ss".to_string()],
            ..Default::default()
        };
        assert!(!balancer_node_passes_filter(
            "n",
            "h",
            "",
            "shadowsocks",
            &o
        ));
        assert!(balancer_node_passes_filter("n", "h", "", "vless", &o));

        let o = BalancerOptions {
            include_regex: "LTE|Whitelist".to_string(),
            exclude_regex: "expired".to_string(),
            ..Default::default()
        };
        assert!(balancer_node_passes_filter(
            "LTE node", "h", "", "vless", &o
        ));
        assert!(!balancer_node_passes_filter(
            "LTE expired",
            "h",
            "",
            "vless",
            &o
        ));
        assert!(!balancer_node_passes_filter("plain", "h", "", "vless", &o));

        // Некорректный RegExp откатывается к поиску подстроки
        let o = BalancerOptions {
            exclude_regex: "([".to_string(),
            ..Default::default()
        };
        assert!(balancer_node_passes_filter("n", "h", "", "vless", &o));
    }

    #[test]
    fn balancer_service_probe_urls_cover_multi_url_catalog() {
        for id in ["youtube", "telegram", "discord", "instagram", "openai"] {
            assert!(balancer_service_probe_url(id).is_some(), "{id}");
        }
        assert!(balancer_service_probe_url("https").is_none());
    }

    #[test]
    fn balancer_prefs_override_and_multi_url_pass_core_config_check() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let payload = BalancerPayload {
            name: "AutoPool".to_string(),
            mode: "stability".to_string(),
            url: "https://frozen.example/204".to_string(),
            interval: "10m".to_string(),
            tolerance: 150,
            pool: 2,
            pool_tolerance: 90,
            sticky_hash: vec!["domain".to_string()],
            quota_mib: 512,
            members: vec![
                BalancerMember {
                    name: "NL-1".to_string(),
                    vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.11:443?security=tls&type=tcp&sni=nl1.example#NL1".to_string(),
                    country: "nl".to_string(),
                },
                BalancerMember {
                    name: "DE-2".to_string(),
                    vless: "vless://22222222-2222-2222-2222-222222222222@198.51.100.12:443?security=tls&type=tcp&sni=de2.example#DE2".to_string(),
                    country: "de".to_string(),
                },
            ],
        };
        let bal_uri = encode_balancer_uri(&payload);
        let mut st = crate::state::PersistedState::default();
        st.servers.push(crate::state::ServerNode {
            id: "bal-1".to_string(),
            name: "AutoPool".to_string(),
            country: "xx".to_string(),
            vless: bal_uri,
            sub_id: None,
            group_id: None,
            is_balancer: true,
            balancer_mode: Some("stability".to_string()),
            member_count: Some(2),
            ping_ms: None,
            ping_at: None,
            alive: Some(true),
        });
        st.active_id = "bal-1".to_string();
        st.vpn_prefs.balancer_mode = "least_test".to_string();
        st.vpn_prefs.balancer_tolerance = 30;
        st.vpn_prefs.balancer_quota_mib = 0;
        st.vpn_prefs.balancer_interval = "2m".to_string();
        st.vpn_prefs.balancer_url = "https://www.gstatic.com/generate_204".to_string();
        st.vpn_prefs.balancer_multi_service = true;
        st.vpn_prefs.balancer_multi_services = vec!["youtube".to_string(), "telegram".to_string()];
        st.list_modes
            .insert("youtube".to_string(), "vpn".to_string());
        st.list_modes
            .insert("telegram".to_string(), "vpn".to_string());

        let opts = ConnectOptions::parse(&st.build_connect_payload(None))
            .expect("ConnectOptions from balancer prefs");
        assert!(opts.balancer.from_prefs);
        let (cfg, _) = mgr.build_config(&opts).expect("build_config balancer");
        core_config::check_str(&cfg.to_string()).expect("check_str balancer multi-url");

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let proxy = outbounds.iter().find(|o| o["tag"] == "PROXY").unwrap();
        assert_eq!(proxy["type"], "urltest");
        assert_eq!(proxy["tolerance"], 30);
        assert_eq!(proxy["interval"], "2m");
        assert!(proxy.get("quota_mib").is_none());
        assert!(outbounds.iter().any(|o| o["tag"] == "urltest-svc-youtube"));
        assert!(outbounds.iter().any(|o| o["tag"] == "urltest-svc-telegram"));
    }

    #[test]
    fn build_config_inbound_self_rules_pass_core_config_check() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.servers.push(crate::state::ServerNode {
            id: "s1".to_string(),
            name: "DE".to_string(),
            country: "de".to_string(),
            vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.20:443?security=tls&type=tcp&sni=de.example#DE".to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.active_id = "s1".to_string();
        st.vpn_prefs.mode = "tun".to_string();
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr
            .build_config(&opts)
            .expect("build_config tun self rules");
        core_config::check_str(&cfg.to_string()).expect("check_str tun self rules");

        let rules = cfg["route"]["rules"].as_array().unwrap();
        let has_mixed_global = rules.iter().any(|r| {
            r["inbound"] == json!(["mixed-in"])
                && r["outbound"] == "GLOBAL"
                && r["process_name"].as_array().is_some_and(|a| !a.is_empty())
        });
        let has_tun_direct = rules.iter().any(|r| {
            r["inbound"] == json!(["tun-in"])
                && r["outbound"] == "direct"
                && r["process_name"].as_array().is_some_and(|a| !a.is_empty())
        });
        assert!(has_mixed_global, "missing mixed-in -> GLOBAL self rule");
        assert!(has_tun_direct, "missing tun-in -> direct self rule");
    }

    #[test]
    fn filter_log_lines_respects_levels() {
        let lines = [
            "12:00:00 [DEBUG] trace packet",
            "12:00:01 [INFO] core started",
            "12:00:02 [WARN] urltest degraded",
            "12:00:03 [ERROR] handshake failed",
        ];
        let err_only = filter_log_lines(&lines, 50, "error");
        assert!(!err_only.contains("[WARN]"));
        assert!(!err_only.contains("[INFO]"));
        assert!(err_only.contains("[ERROR] handshake failed"));

        let warn_up = filter_log_lines(&lines, 50, "warn");
        assert!(!warn_up.contains("[INFO]"));
        assert!(warn_up.contains("[WARN] urltest degraded"));
        assert!(warn_up.contains("[ERROR] handshake failed"));

        let all = filter_log_lines(&lines, 2, "all");
        assert!(!all.contains("[INFO]"));
        assert!(all.contains("[WARN]"));
        assert!(all.contains("[ERROR]"));
    }

    #[test]
    fn median_and_dns_wire_helpers() {
        assert_eq!(median_ping_samples(&[]), -1);
        assert_eq!(median_ping_samples(&[-1, 0]), -1);
        assert_eq!(median_ping_samples(&[90, 20, 45]), 45);
        assert_eq!(median_ping_samples(&[80, 20, -1, 40]), 40);
        assert_eq!(median_ping_samples(&[10, 30, 50, 70]), 40);

        let mut pkt = vec![
            7u8, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0, 1,
        ];
        assert_eq!(skip_dns_name(&pkt, 0), Some(13));
        pkt[0] = 0xC0;
        pkt[1] = 0x0C;
        assert_eq!(skip_dns_name(&pkt[..2], 0), Some(2));
        assert_eq!(skip_dns_name(&[0xC0], 0), None);
        assert_eq!(skip_dns_name(&[10, b'a'], 0), None);
    }

    #[test]
    fn remote_dns_preserves_transport_for_cloudflare_and_adguard_ips() {
        let cf = VpnManager::build_remote_dns_server("1.1.1.1", "https", "GLOBAL");
        assert_eq!(cf["type"], "https");
        assert_eq!(cf["server"], "1.1.1.1");
        assert_eq!(cf["server_port"], 443);

        let ag = VpnManager::build_remote_dns_server("94.140.14.14", "quic", "GLOBAL");
        assert_eq!(ag["type"], "quic");
        assert_eq!(ag["server"], "94.140.14.14");
        assert_eq!(ag["server_port"], 853);
    }

    #[test]
    fn remote_dns_parses_tdns_uri() {
        let psk = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let kid = "0123456789abcdef";
        let uri = format!(
            "tdns://{kid}:{psk}@dns.example.com:8443/api/v2/telemetry/collect?mode=h2&codec=json&sni=cdn.example.com&fp=chrome&pad=512&batch=6#TDNS"
        );
        let tdns = VpnManager::build_remote_dns_server(&uri, "https", "GLOBAL");
        assert_eq!(tdns["type"], "tdns");
        assert_eq!(tdns["server"], "dns.example.com");
        assert_eq!(tdns["server_port"], 8443);
        assert_eq!(tdns["path"], "/api/v2/telemetry/collect");
        assert_eq!(tdns["mode"], "h2");
        assert_eq!(tdns["codec"], "json");
        assert_eq!(tdns["key_id"], kid);
        assert_eq!(tdns["psk"], psk);
        assert_eq!(tdns["padding"], 512);
        assert_eq!(tdns["batch_ms"], 6);
        assert_eq!(tdns["domain_resolver"], "dns_direct");
        assert_eq!(tdns["tls"]["server_name"], "cdn.example.com");
        assert_eq!(tdns["tls"]["utls"]["fingerprint"], "chrome");

        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.dns = "custom".to_string();
        st.vpn_prefs.custom_dns = uri;
        st.vpn_prefs.route = "desync".to_string();
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr.build_config(&opts).expect("build_config tdns");
        core_config::check_str(&cfg.to_string()).expect("check_str tdns");
        assert_eq!(cfg["dns"]["final"], "dns_remote");
    }

    #[test]
    fn bypass_lan_toggle_controls_private_routes_and_tun_excludes() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "desync".to_string();
        st.vpn_prefs.mode = "tun".to_string();

        st.vpn_prefs.bypass_lan = true;
        let opts_on = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg_on, _) = mgr.build_config(&opts_on).expect("build_config lan on");
        core_config::check_str(&cfg_on.to_string()).expect("check_str lan on");
        let excl_on = cfg_on["inbounds"][0]["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(excl_on.iter().any(|v| v == "192.168.0.0/16"));
        assert!(excl_on.iter().any(|v| v == "100.64.0.0/10"));
        assert!(
            cfg_on["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.get("ip_is_private") == Some(&json!(true)))
        );

        st.vpn_prefs.bypass_lan = false;
        let opts_off = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg_off, _) = mgr.build_config(&opts_off).expect("build_config lan off");
        core_config::check_str(&cfg_off.to_string()).expect("check_str lan off");
        let excl_off = cfg_off["inbounds"][0]["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(!excl_off.iter().any(|v| v == "192.168.0.0/16"));
        assert!(excl_off.iter().any(|v| v == "127.0.0.0/8"));
        assert!(
            !cfg_off["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r.get("ip_is_private") == Some(&json!(true)))
        );
    }

    #[test]
    fn desync_outbound_maps_compound_fooling_and_fad_mode_and_validates() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "desync".to_string();
        st.desync_prefs.preset = "custom".to_string();
        st.desync_prefs.mode = "fad".to_string();
        st.desync_prefs.fooling = "md5sig+badsum".to_string();
        st.desync_prefs.stun_fake = true;

        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr.build_config(&opts).expect("build_config desync fad");
        core_config::check_str(&cfg.to_string()).expect("check_str desync fad");
        let desync = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "DESYNC")
            .unwrap();
        assert_eq!(desync["mode"], "fake_disorder");
        assert_eq!(desync["fooling"], "md5_badack");
    }

    #[test]
    fn custom_ipv6_cidr_and_semver_helpers() {
        assert!(is_newer_semver("0.4.2", "0.4.1"));
        assert!(!is_newer_semver("0.4.1", "0.4.1"));
        assert!(!is_newer_semver("0.4.0", "0.4.1"));

        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "desync".to_string();
        st.custom_rules.push(crate::state::CustomRule {
            id: "r1".to_string(),
            rule_type: "cidr".to_string(),
            value: "2001:db8::1".to_string(),
            action: "direct".to_string(),
            ..Default::default()
        });
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr.build_config(&opts).expect("build_config ipv6 cidr");
        core_config::check_str(&cfg.to_string()).expect("check_str ipv6 cidr");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["ip_cidr"] == json!(["2001:db8::1/128"]))
        );
    }

    #[test]
    fn tun_ip_and_virtual_adapter_filters() {
        use std::net::{IpAddr, Ipv4Addr};
        assert!(is_fake_or_tun_ip(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1))));
        assert!(is_fake_or_tun_ip(IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2))));
        assert!(!is_fake_or_tun_ip(IpAddr::V4(Ipv4Addr::new(172, 20, 0, 1))));
        assert!(is_fake_or_tun_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(is_fake_or_tun_ip(IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))));
        assert!(!is_fake_or_tun_ip(IpAddr::V4(Ipv4Addr::new(
            192, 168, 1, 10
        ))));

        assert!(is_virtual_or_tun_adapter_name("Wintun Userspace Tunnel"));
        assert!(is_virtual_or_tun_adapter_name("WireGuard Tunnel"));
        assert!(is_virtual_or_tun_adapter_name(
            "Software Loopback Interface 1"
        ));
        assert!(!is_virtual_or_tun_adapter_name(
            "Intel(R) Wi-Fi 6 AX201 160MHz"
        ));
        assert!(!is_virtual_or_tun_adapter_name(
            "Realtek PCIe GbE Family Controller"
        ));

        #[cfg(target_os = "windows")]
        {
            // Проверяем, что структура MIB_IFROW имеет точный размер Win32 (860 байт),
            // а поиск физического интерфейса на хосте не возвращает ошибку/панику.
            assert_eq!(std::mem::size_of::<MibIfRow>(), 860);
            let _ = default_windows_phys_ifindex();
        }
    }

    #[test]
    fn macos_phys_interface_parsers_skip_utun() {
        let route_utun_first = "   route to: default\n destination: default\n   interface: utun4\n";
        assert_eq!(parse_macos_route_default(route_utun_first), None);

        let route_en0 = "   route to: default\n destination: default\n   gateway: 192.168.1.1\n   interface: en0\n";
        assert_eq!(parse_macos_route_default(route_en0).as_deref(), Some("en0"));

        let netstat_out = "\
Routing tables\n\
Internet:\n\
Destination        Gateway            Flags               Netif Expire\n\
0/1                link#22            UCSg                utun4\n\
default            192.168.1.1        UGScg                 en0\n";
        assert_eq!(
            parse_macos_netstat_default(netstat_out).as_deref(),
            Some("en0")
        );

        let scutil_out = "\
IPv4 network interface information\n\
   en0 : flags      : 0x7 (IPv4,IPv6,DNS)\n\
   utun4 : flags    : 0x5 (IPv4,DNS)\n";
        assert_eq!(parse_macos_scutil_nwi(scutil_out).as_deref(), Some("en0"));
    }

    #[test]
    fn bypass_lan_splits_172_16_without_overlapping_tun_subnet() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "desync".to_string();
        st.vpn_prefs.mode = "tun".to_string();
        st.vpn_prefs.bypass_lan = true;
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr.build_config(&opts).expect("build_config");
        let excl = cfg["inbounds"][0]["route_exclude_address"]
            .as_array()
            .unwrap();
        assert!(!excl.iter().any(|v| v == "172.16.0.0/12"));
        assert!(excl.iter().any(|v| v == "172.16.0.0/15"));
        assert!(excl.iter().any(|v| v == "172.19.1.0/24"));
        assert!(excl.iter().any(|v| v == "172.20.0.0/14"));
    }

    #[test]
    fn mtproto_excluded_from_auto_and_explicit_balancers() {
        assert!(is_mtproto_uri(
            "tg://proxy?server=1.2.3.4&port=443&secret=dd1122"
        ));
        assert!(is_mtproto_uri(
            "https://t.me/proxy?server=1.2.3.4&port=443&secret=00"
        ));
        assert!(!is_mtproto_uri(
            "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#NL"
        ));

        let nodes = vec![
            json!({
                "type": "socks",
                "tag": "SOCKS #1",
                "server": "198.51.100.1",
                "server_port": 1080
            }),
            json!({
                "type": "mtproto",
                "tag": "MTProto #1",
                "server": "198.51.100.2",
                "server_port": 443,
                "secret": "00112233445566778899aabbccddeeff"
            }),
            json!({
                "type": "vless",
                "tag": "VLESS #1",
                "server": "198.51.100.3",
                "server_port": 443,
                "uuid": "11111111-1111-1111-1111-111111111111"
            }),
        ];
        let srvs = build_subscription_servers_list(&nodes, "TestSub");
        let bal_uri = srvs[0]["vless"].as_str().unwrap();
        let bal = decode_balancer_uri(bal_uri).unwrap();
        assert!(!bal.members.iter().any(|m| is_mtproto_uri(&m.vless)));

        let poisoned = encode_balancer_uri(&BalancerPayload {
            name: "Mixed".to_string(),
            mode: "stability".to_string(),
            url: default_balancer_url(),
            interval: default_balancer_interval(),
            tolerance: 50,
            pool: 4,
            pool_tolerance: 80,
            sticky_hash: default_balancer_sticky_hash(),
            quota_mib: 0,
            members: vec![
                BalancerMember {
                    name: "TG".to_string(),
                    vless: "tg://proxy?server=198.51.100.2&port=443&secret=00112233445566778899aabbccddeeff".to_string(),
                    country: "xx".to_string(),
                },
                BalancerMember {
                    name: "VLESS".to_string(),
                    vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.3:443#NL".to_string(),
                    country: "nl".to_string(),
                },
            ],
        });
        let mut used = HashSet::new();
        let (_, obs, _) = VpnManager::expand_parsed_target(
            &poisoned,
            "PROXY",
            false,
            None,
            &BalancerOptions::default(),
            &mut used,
        )
        .expect("expand_parsed_target filters mtproto");
        assert!(!obs.iter().any(|o| o["type"] == "mtproto"));
    }

    #[test]
    fn per_service_and_custom_rule_node_action_builds_valid_config() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "selective".to_string();
        st.servers.push(crate::state::ServerNode {
            id: "srv-main".to_string(),
            name: "Main NL".to_string(),
            vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&sni=example.com#Main".to_string(),
            country: "nl".to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.servers.push(crate::state::ServerNode {
            id: "srv-de".to_string(),
            name: "Special DE".to_string(),
            vless: "vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=tls&sni=de.example.com#DE".to_string(),
            country: "de".to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.active_id = "srv-main".to_string();
        st.list_modes
            .insert("youtube".to_string(), "NODE_srv-de".to_string());
        st.custom_rules.push(crate::state::CustomRule {
            id: "r-node".to_string(),
            rule_type: "domain".to_string(),
            value: "custom-site.org".to_string(),
            action: "NODE_srv-de".to_string(),
            ..Default::default()
        });

        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr.build_config(&opts).expect("build_config NODE_<id>");
        core_config::check_str(&cfg.to_string()).expect("check_str NODE_<id>");
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| o["tag"] == "NODE_SRV-DE"));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["domain_suffix"] == json!(["custom-site.org"]) && r["outbound"] == "NODE_SRV-DE"
        }));
        assert!(rules.iter().any(|r| {
            r["outbound"] == "NODE_SRV-DE"
                && r["rule_set"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "rs-youtube"))
        }));
    }

    #[test]
    fn conf_comment_plist_icns_and_tun_log_helpers() {
        let wg_conf = "\
# Generated by AmneziaWG\n\
# NL Amsterdam #1\n\
# DNS = 1.1.1.1\n\
[Interface]\n\
PrivateKey = AAAA\n\
[Peer]\n\
Endpoint = 198.51.100.1:51820\n";
        assert_eq!(
            extract_conf_comment_name(wg_conf).as_deref(),
            Some("NL Amsterdam #1")
        );
        assert_eq!(
            extract_conf_comment_name("[Interface]\nPrivateKey=A\n"),
            None
        );

        let plist = "<plist><dict>\n\
            <key>CFBundleShortVersionString</key>\n<string>0.4.0</string>\n\
            <key>CFBundleVersion</key>\n<string>0.4.0</string>\n\
            </dict></plist>";
        let patched = patch_macos_info_plist(plist, "v0.4.5");
        assert!(patched.contains("<key>CFBundleShortVersionString</key>\n<string>0.4.5</string>"));
        assert!(patched.contains("<key>CFBundleVersion</key>\n<string>0.4.5</string>"));
        assert!(patched.contains("<key>CFBundleIconFile</key>"));

        let fake_png = [0x89u8, b'P', b'N', b'G', 1, 2, 3, 4];
        let icns = build_icns_from_png_256(&fake_png);
        assert_eq!(&icns[0..4], b"icns");
        assert_eq!(u32::from_be_bytes([icns[4], icns[5], icns[6], icns[7]]), 24);
        assert_eq!(&icns[8..12], b"ic08");
        assert_eq!(
            u32::from_be_bytes([icns[12], icns[13], icns[14], icns[15]]),
            16
        );
        assert_eq!(&icns[16..], &fake_png);

        assert!(
            detect_tun_log_failure(
                None,
                &["inbound tun-in: tcp failed: Network is unreachable (os error 51)"]
            )
            .is_some()
        );
        assert_eq!(
            detect_tun_log_failure(None, &["INFO core started cleanly"]),
            None
        );
    }

    #[test]
    fn urltest_batch_handles_mtproto_and_invalid_gracefully() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let res = rt.block_on(probe_nodes_urltest_batch(
            vec![("bad".to_string(), "not-a-valid-uri".to_string())],
            "https://www.gstatic.com/generate_204",
            2500,
        ));
        assert_eq!(res.get("bad").copied(), Some(-1));
    }

    #[test]
    fn runtime_snapshot_and_linux_helper_args_work() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        assert_eq!(mgr.runtime_snapshot().status, "disconnected");

        mgr.emit_vpn(json!({ "state": "connecting", "stage": "tun" }));
        assert_eq!(mgr.runtime_snapshot().status, "connecting");

        mgr.emit_vpn(json!({
            "state": "connected",
            "mode": "tun",
            "proxyAddr": "127.0.0.1:7897",
            "device": "tachyon0"
        }));
        let snap = mgr.runtime_snapshot();
        assert_eq!(snap.status, "connected");
        assert_eq!(snap.mode, "tun");
        assert!(snap.connected_since.is_some());

        mgr.emit_vpn(json!({ "state": "error", "error": "boom" }));
        let err_snap = mgr.runtime_snapshot();
        assert_eq!(err_snap.status, "disconnected");
        assert_eq!(err_snap.last_error, "boom");
        assert!(err_snap.connected_since.is_none());

        #[cfg(unix)]
        let valid_sock = "/tmp/linux-helper-123.sock";
        #[cfg(windows)]
        let valid_sock = r"C:\Temp\linux-helper-123.sock";
        let parsed = parse_linux_helper_args(&[
            "--socket".to_string(),
            valid_sock.to_string(),
            "--owner-uid".to_string(),
            "1000".to_string(),
            "--parent-pid".to_string(),
            "4321".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.owner_uid, 1000);
        assert_eq!(parsed.parent_pid, 4321);
        assert!(
            parse_linux_helper_args(&["--socket".to_string(), "relative.sock".to_string()])
                .is_err()
        );
    }

    #[test]
    fn direct_dns_servers_builder_and_config_validation() {
        let def = VpnManager::build_direct_dns_servers("");
        assert_eq!(def.len(), 1);
        assert_eq!(def[0]["tag"], json!("dns_direct"));
        assert_eq!(def[0]["server"], json!("77.88.8.8"));
        assert_eq!(def[0]["server_port"], json!(53));

        let custom_port = VpnManager::build_direct_dns_servers("192.168.1.1:5353");
        assert_eq!(custom_port.len(), 1);
        assert_eq!(custom_port[0]["type"], json!("udp"));
        assert_eq!(custom_port[0]["server"], json!("192.168.1.1"));
        assert_eq!(custom_port[0]["server_port"], json!(5353));

        let doh_ip = VpnManager::build_direct_dns_servers("https://1.1.1.1/dns-query");
        assert_eq!(doh_ip.len(), 1);
        assert_eq!(doh_ip[0]["type"], json!("https"));
        assert_eq!(doh_ip[0]["server"], json!("1.1.1.1"));

        let doh_domain = VpnManager::build_direct_dns_servers("https://dns.google/dns-query");
        assert_eq!(doh_domain.len(), 2);
        assert_eq!(doh_domain[0]["domain_resolver"], json!("dns_bootstrap"));
        assert_eq!(doh_domain[1]["tag"], json!("dns_bootstrap"));

        let mgr = VpnManager::new(Arc::new(|_| {}));
        let payload = json!({
            "vless": "",
            "blockOnly": true,
            "route": "desync",
            "dnsBootstrap": "https://dns.google/dns-query"
        })
        .to_string();
        let opts = ConnectOptions::parse(&payload).expect("parse direct dns opts");
        let (cfg, _) = mgr
            .build_config(&opts)
            .expect("build_config with doh direct dns");
        let cfg_str = serde_json::to_string(&cfg).expect("serialize config");
        core_config::check_str(&cfg_str).expect("core_config::check_str should pass");
    }

    #[test]
    fn semver_prerelease_precedence_works() {
        assert!(is_newer_semver("0.5.0-beta.2", "0.5.0-beta.1"));
        assert!(is_newer_semver("0.5.0-rc.1", "0.5.0-beta.9"));
        assert!(is_newer_semver("0.5.0", "0.5.0-rc.3"));
        assert!(!is_newer_semver("0.5.0-rc.1", "0.5.0"));
        assert!(!is_newer_semver("0.4.9", "0.4.9"));
    }

    #[test]
    fn dns_overrides_and_svcb_strip_pass_core_config_check() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let payload = json!({
            "vless": "",
            "blockOnly": true,
            "route": "desync",
            "dnsDesyncDohDot": true,
            "dnsStripSvcbHints": true,
            "dnsOverrides": ["my.internal=192.168.1.50", "10.0.0.5 corp.lan"]
        })
        .to_string();
        let opts = ConnectOptions::parse(&payload).expect("parse dns overrides opts");
        let (cfg, _) = mgr
            .build_config(&opts)
            .expect("build_config with dns overrides and svcb strip");
        let cfg_str = serde_json::to_string(&cfg).expect("serialize config");
        core_config::check_str(&cfg_str).expect("core_config::check_str should pass");
    }

    #[test]
    fn windows_elevated_worker_command_formatting_handles_spaces_and_quotes() {
        let params = format_win_worker_params(
            r"C:\Users\Иван O'Connor\AppData\Local\Tachyon\config.json",
            "4242",
        );
        assert_eq!(
            params,
            r#"--run-core "C:\Users\Иван O'Connor\AppData\Local\Tachyon\config.json" --parent-pid 4242"#
        );

        let trailing_slash = format_win_worker_params(r"C:\Temp dir\", "7");
        assert_eq!(
            trailing_slash,
            r#"--run-core "C:\Temp dir\\" --parent-pid 7"#
        );

        let ps = format_powershell_runas_command(
            r"C:\Program Files\O'Tachyon\tachyon.exe",
            Some(r"C:\Program Files\O'Tachyon"),
            r"C:\Users\O'Connor\config.json",
            "1001",
        );
        assert!(ps.contains("-FilePath 'C:\\Program Files\\O''Tachyon\\tachyon.exe'"));
        assert!(ps.contains("-WorkingDirectory 'C:\\Program Files\\O''Tachyon'"));
        assert!(ps.contains(
            r#"-ArgumentList '--run-core "C:\Users\O''Connor\config.json" --parent-pid 1001'"#
        ));
        assert!(ps.contains("-Verb RunAs -WindowStyle Hidden -PassThru"));
    }

    #[test]
    fn extract_windows_tun_warn_detail_returns_latest_wintun_error() {
        let unrelated = vec![
            "WARN dns lookup slow".to_string(),
            "WARN socks timeout".to_string(),
        ];
        assert_eq!(extract_windows_tun_warn_detail(&unrelated), None);

        let logs = vec![
            "WARN SwDeviceCreate failed: 0x80070005".to_string(),
            "WARN unrelated dns warning".to_string(),
            "WARN inbound tun-in failed to open tun: SetupCopyOEMInfW failed; continuing in passive mode".to_string(),
        ];
        assert_eq!(
            extract_windows_tun_warn_detail(&logs).as_deref(),
            Some(
                "WARN inbound tun-in failed to open tun: SetupCopyOEMInfW failed; continuing in passive mode"
            )
        );
    }

    #[test]
    fn disabling_ai_all_bundle_keeps_openai_ruleset_in_selective_and_all_modes() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        for route_mode in ["selective", "all"] {
            let mut st = crate::state::PersistedState::default();
            st.servers.push(crate::state::ServerNode {
                id: "srv-ai".to_string(),
                name: "NL-AI".to_string(),
                vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.30:443?security=tls&sni=ai.example.com#NL".to_string(),
                country: "nl".to_string(),
                sub_id: None,
                group_id: None,
                is_balancer: false,
                balancer_mode: None,
                member_count: None,
                ping_ms: None,
                ping_at: None,
                alive: None,
            });
            st.active_id = "srv-ai".to_string();
            st.vpn_prefs.route = route_mode.to_string();
            st.list_modes
                .insert("openai".to_string(), "vpn".to_string());
            st.list_modes
                .insert("ai_all".to_string(), "vpn".to_string());
            // Отключаем сводный пакет `ai_all`, оставляя `openai = "vpn"`.
            st.list_modes
                .insert("ai_all".to_string(), "off".to_string());

            let opts = ConnectOptions::parse(&st.build_connect_payload(None))
                .expect("parse connect options");
            assert!(
                opts.community_lists
                    .iter()
                    .any(|c| c.name == "openai" && c.action == "vpn"),
                "route={route_mode}: openai must be present in community_lists"
            );
            assert!(
                !opts.community_lists.iter().any(|c| c.name == "ai_all"),
                "route={route_mode}: ai_all must be omitted when off"
            );

            let (cfg, has_node) = mgr.build_config(&opts).expect("build_config");
            assert!(has_node);
            core_config::check_str(&cfg.to_string()).expect("core_config::check_str");

            let rule_sets = cfg["route"]["rule_set"].as_array().unwrap();
            assert!(
                rule_sets.iter().any(|rs| rs["tag"] == "rs-openai"),
                "route={route_mode}: rs-openai must be registered in route.rule_set"
            );
            assert!(
                !rule_sets.iter().any(|rs| rs["tag"] == "rs-ai_all"),
                "route={route_mode}: rs-ai_all must not be registered when off"
            );

            let rules = cfg["route"]["rules"].as_array().unwrap();
            assert!(
                rules.iter().any(|r| {
                    r["outbound"] == "GLOBAL"
                        && r["rule_set"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|v| v == "rs-openai"))
                }),
                "route={route_mode}: rs-openai must route through GLOBAL/PROXY"
            );
        }
    }

    #[test]
    fn missing_or_stub_rulesets_detects_empty_trs_stub_and_missing_files() {
        let mut mgr = VpnManager::new(Arc::new(|_| {}));
        let tmp_dir = std::env::temp_dir().join(format!(
            "tachyon-trs-stub-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&tmp_dir);
        mgr.data_dir = tmp_dir.clone();

        // 1) `openai` — пустой 96-байтовый stub
        mgr.ensure_trs_stub("openai");
        let stub_path = mgr.ruleset_file_path("openai");
        assert!(VpnManager::is_valid_trs_file(&stub_path, false));
        assert!(!VpnManager::is_valid_trs_file(&stub_path, true));

        // 2) `claude` — валидный непустой `.trs` (> 96 байт, с заголовком TSRS)
        let mut populated = EMPTY_TRS_STUB.to_vec();
        populated.extend_from_slice(&[1u8; 32]);
        fs::write(mgr.ruleset_file_path("claude"), &populated).unwrap();
        assert!(VpnManager::is_valid_trs_file(
            &mgr.ruleset_file_path("claude"),
            true
        ));

        // 3) `gemini` — файла вообще нет
        let mut st = crate::state::PersistedState::default();
        st.servers.push(crate::state::ServerNode {
            id: "srv-stub".to_string(),
            name: "NL-Stub".to_string(),
            vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.31:443?security=tls&sni=stub.example.com#NL".to_string(),
            country: "nl".to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.active_id = "srv-stub".to_string();
        st.vpn_prefs.route = "selective".to_string();
        st.list_modes.clear();
        st.list_modes
            .insert("openai".to_string(), "vpn".to_string());
        st.list_modes
            .insert("claude".to_string(), "vpn".to_string());
        st.list_modes
            .insert("gemini".to_string(), "vpn".to_string());
        st.list_modes
            .insert("ru_domains".to_string(), "direct".to_string());
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        assert_eq!(opts.route, RouteMode::Selective);

        let missing = mgr.missing_or_stub_rulesets(&opts);
        assert_eq!(missing, vec!["gemini".to_string(), "openai".to_string()]);

        let (bg_missing, bg_expired) = mgr.rulesets_needing_background_sync(&opts);
        assert_eq!(bg_missing, vec!["gemini".to_string(), "openai".to_string()]);
        assert!(bg_expired.is_empty());

        // Populated non-expired `openai` does not require background sync at startup.
        fs::write(mgr.ruleset_file_path("openai"), &populated).unwrap();
        let (bg_missing2, bg_expired2) = mgr.rulesets_needing_background_sync(&opts);
        assert_eq!(bg_missing2, vec!["gemini".to_string()]);
        assert!(bg_expired2.is_empty());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn resolve_linux_helper_exe_prefers_usr_bin_tachyon_desktop_with_fallback() {
        assert_eq!(
            resolve_linux_helper_exe(Path::new("/usr/bin/tachyon-desktop"), true),
            PathBuf::from("/usr/bin/tachyon-desktop")
        );
        assert_eq!(
            resolve_linux_helper_exe(Path::new("/usr/bin/tachyon"), true),
            PathBuf::from("/usr/bin/tachyon-desktop")
        );
        assert_eq!(
            resolve_linux_helper_exe(Path::new("/opt/tachyon/tachyon"), true),
            PathBuf::from("/opt/tachyon/tachyon")
        );
        assert_eq!(
            resolve_linux_helper_exe(Path::new("/usr/bin/tachyon"), false),
            PathBuf::from("/usr/bin/tachyon")
        );
    }

    #[test]
    fn remote_trs_slug_maps_legacy_aliases_and_preserves_canonical_names() {
        let aliases = [
            ("claude", "anthropic"),
            ("gemini", "google_ai"),
            ("grok", "xai"),
            ("reestr", "ru_blocked_all"),
            ("figma", "figma_adobe"),
            ("notion", "gitlab_notion"),
            ("torrents", "torrent"),
            ("ads_all", "ads_hagezi_pro"),
            ("adguard", "android_ads_block"),
            ("win_telemetry", "win_spy"),
        ];
        for (alias, expected) in aliases {
            assert_eq!(remote_trs_slug(alias), expected);
        }
        for direct in [
            "openai",
            "youtube",
            "os_updates_cdn",
            "ru_banks_gov",
            "kz_inside",
            "aws",
            "gcp",
            "akamai",
            "cdn_web_assets",
            "ads_hagezi_light",
            "oisd_big",
        ] {
            assert_eq!(remote_trs_slug(direct), direct);
        }
    }

    #[test]
    fn priority_direct_ru_list_includes_ru_banks_gov() {
        for id in [
            "ru_whitelist",
            "ru_only_inside",
            "russia_outside",
            "ru_banks_gov",
        ] {
            assert!(
                is_priority_direct_ru_list(id),
                "{id} must be priority direct"
            );
        }
        for id in ["ru_domains", "kz_inside", "os_updates_cdn", "openai"] {
            assert!(
                !is_priority_direct_ru_list(id),
                "{id} must not be priority direct"
            );
        }
    }

    #[test]
    fn tdlt_catalog_parsing_and_verified_delta_apply_and_fallback() {
        use core_runtime::route::mmap_set::RuleSetCompiler;
        use core_runtime::route::mmap_set::delta::OP_ADD_DOMAIN;
        use sha2::{Digest, Sha256};

        let mut base_c = RuleSetCompiler::new();
        for idx in 0..16 {
            base_c.add_domain(&format!("host-{idx}.alpha.example"));
        }
        base_c.add_suffix("beta.example");
        let base_trs = base_c.finish();
        assert!(base_trs.len() > 96);
        assert_eq!(&base_trs[0..4], b"TSRS");

        let mut target_c = RuleSetCompiler::new();
        for idx in 0..16 {
            target_c.add_domain(&format!("host-{idx}.alpha.example"));
        }
        target_c.add_suffix("beta.example");
        target_c.add_domain("gamma.example");
        let target_trs = target_c.finish();

        let base_sha_raw: [u8; 32] = Sha256::digest(&base_trs).into();
        let target_sha_raw: [u8; 32] = Sha256::digest(&target_trs).into();
        let base_hex = VpnManager::sha256_hex(&base_trs);
        let target_hex = VpnManager::sha256_hex(&target_trs);

        let mut patch = Vec::new();
        patch.extend_from_slice(b"TDLT");
        patch.extend_from_slice(&1u32.to_le_bytes());
        patch.extend_from_slice(&base_sha_raw);
        patch.extend_from_slice(&target_sha_raw);
        patch.push(OP_ADD_DOMAIN);
        let added = b"gamma.example";
        patch.extend_from_slice(&(added.len() as u16).to_le_bytes());
        patch.extend_from_slice(added);
        let patch_hex = VpnManager::sha256_hex(&patch);

        let catalog_json = json!({
            "schema_version": 1,
            "lists": [
                {
                    "id": "openai",
                    "files": {
                        "trs": "tachyon/openai.trs",
                        "trs_delta": "tachyon/openai.trs.delta"
                    },
                    "sha256_trs": target_hex,
                    "base_sha256_trs_delta": base_hex,
                    "sha256_trs_delta": patch_hex
                }
            ]
        });
        let entries =
            parse_lists_catalog(catalog_json.to_string().as_bytes()).expect("catalog should parse");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "openai");
        assert_eq!(entries[0].trs_delta_rel, "tachyon/openai.trs.delta");
        assert_eq!(entries[0].base_sha256_trs_delta, base_hex);
        assert_eq!(entries[0].sha256_trs, target_hex);

        let rebuilt = VpnManager::apply_tdlt_delta_verified(
            &base_trs,
            &patch,
            Some(&entries[0].base_sha256_trs_delta),
            Some(&entries[0].sha256_trs),
        )
        .expect("verified TDLT apply must succeed");
        assert_eq!(VpnManager::sha256_hex(&rebuilt), target_hex);

        let mismatch_err = VpnManager::apply_tdlt_delta_verified(
            &base_trs,
            &patch,
            Some("0000000000000000000000000000000000000000000000000000000000000000"),
            Some(&target_hex),
        )
        .unwrap_err();
        assert!(mismatch_err.contains("base sha256 mismatch"));

        let bad_magic_err =
            VpnManager::apply_tdlt_delta_verified(&base_trs, b"NOPE_SHORT", None, None)
                .unwrap_err();
        assert!(bad_magic_err.contains("TDLT"));
    }

    #[test]
    fn dns_optimistic_stale_rdrc_match_response_split_dns_and_rules_validate() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "selective".to_string();
        st.vpn_prefs.dns_optimistic = true;
        st.vpn_prefs.dns_serve_stale = true;
        st.vpn_prefs.cache_store_rdrc = true;
        st.vpn_prefs.dns_match_response_fallback = true;
        st.vpn_prefs.dns_response_spoof_ips = vec!["127.0.0.1/32".to_string()];
        st.vpn_prefs.dns_corp_domains =
            vec!["corp.local".to_string(), "intranet.local".to_string()];
        st.vpn_prefs.clash_mode = "gaming".to_string();
        st.vpn_prefs.custom_clash_modes = vec!["work".to_string()];

        let ts_node = json!({
            "type": "tailscale",
            "control_url": "https://controlplane.tailscale.com",
            "auth_key": "tskey-auth-dummy"
        });
        let ovpn_node = json!({
            "type": "openvpn",
            "server": "198.51.100.5",
            "server_port": 1194,
            "tls": {
                "certificate": "-----BEGIN CERTIFICATE-----\nMIIBRjCB7qADAgECAhQH9Vr8fWuip/rOWYKeozPEichRSjAKBggqhkjOPQQDAjAU\nMRIwEAYDVQQDDAlsb2NhbGhvc3QwHhcNMjYwOTIyMTkwNDM5WhcNMzYwOTIwMTkw\nNDM5WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjOPQMB\nBwNCAASd8JJPvCrfrRP7JOZcbn30AzTYmfpgN0WxquuVIPbMbFMYARGvmSUHh+DE\nu3KR+CHCkJRurp4b+cbQn14M+ZVmox4wHDAaBgNVHREEEzARgglsb2NhbGhvc3SH\nBH8AAAEwCgYIKoZIzj0EAwIDRwAwRAIgfwHG/s+ea0AknE0TTE0cpJlngSFUMWsN\nk3fPLif9HHYCICbBbJOH0nhIxC50+OHBGLQpy2R50rct6tQ+lv7eWCnh\n-----END CERTIFICATE-----\n"
            }
        });

        st.servers.push(crate::state::ServerNode {
            id: "srv-main".to_string(),
            name: "Main VLESS".to_string(),
            country: "nl".to_string(),
            vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=tcp&sni=example.com#Main".to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.servers.push(crate::state::ServerNode {
            id: "srv-ts".to_string(),
            name: "TS Mesh".to_string(),
            country: "xx".to_string(),
            vless: encode_inline_node_uri(&ts_node),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.servers.push(crate::state::ServerNode {
            id: "srv-ovpn".to_string(),
            name: "Corp OVPN".to_string(),
            country: "xx".to_string(),
            vless: encode_inline_node_uri(&ovpn_node),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.servers.push(crate::state::ServerNode {
            id: "srv-oc".to_string(),
            name: "Corp GP".to_string(),
            country: "xx".to_string(),
            vless: "openconnect://webvpn%3D1@198.51.100.6:443?flavor=globalprotect#CorpGP"
                .to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.active_id = "srv-main".to_string();

        st.custom_rules.push(crate::state::CustomRule {
            id: "r-ts".to_string(),
            rule_type: "cidr".to_string(),
            value: "100.64.0.0/10".to_string(),
            action: "NODE_srv-ts".to_string(),
            ..Default::default()
        });
        st.custom_rules.push(crate::state::CustomRule {
            id: "r-ovpn".to_string(),
            rule_type: "domain".to_string(),
            value: "portal.corp.local".to_string(),
            action: "NODE_srv-ovpn".to_string(),
            ..Default::default()
        });
        st.custom_rules.push(crate::state::CustomRule {
            id: "r-oc".to_string(),
            rule_type: "domain".to_string(),
            value: "api.corp.local".to_string(),
            action: "NODE_srv-oc".to_string(),
            clash_mode: "work".to_string(),
            override_address: "10.10.0.5".to_string(),
            override_port: Some(8443),
            udp_timeout: "45s".to_string(),
            ..Default::default()
        });
        st.custom_rules.push(crate::state::CustomRule {
            id: "r-game".to_string(),
            rule_type: "process_path_regex".to_string(),
            value: "Steam/steamapps/common/.*".to_string(),
            action: "direct".to_string(),
            clash_mode: "gaming".to_string(),
            ..Default::default()
        });

        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).expect("parse options");
        let (cfg, has_node) = mgr.build_config(&opts).expect("build_config");
        assert!(has_node);

        let cfg_str = serde_json::to_string(&cfg).expect("serialize config");
        core_config::check_str(&cfg_str)
            .unwrap_or_else(|e| panic!("core_config::check_str failed: {e}\nconfig={cfg_str}"));

        assert_eq!(cfg["dns"]["optimistic"], json!(true));
        assert_eq!(cfg["dns"]["serve_stale"], json!(true));
        assert_eq!(cfg["experimental"]["cache_file"]["store_rdrc"], json!(true));
        assert_eq!(
            cfg["experimental"]["clash_api"]["default_mode"],
            json!("gaming")
        );

        let dns_servers = cfg["dns"]["servers"].as_array().unwrap();
        assert!(
            dns_servers
                .iter()
                .any(|s| s["type"] == "openvpn" && s["accept_default_resolvers"] == json!(true))
        );
        assert!(
            dns_servers
                .iter()
                .any(|s| s["type"] == "openconnect" && s["accept_default_resolvers"] == json!(true))
        );
        assert!(dns_servers.iter().any(|s| s["type"] == "tailscale"));

        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(dns_rules.iter().any(|r| {
            r["domain_suffix"] == json!(["corp.local", "intranet.local"])
                && r["server"] == json!("dns_ep_NODE_SRV-OVPN")
        }));
        assert!(dns_rules.iter().any(|r| {
            r["preferred_by"] == json!(["NODE_SRV-TS"])
                && r["server"] == json!("dns_ep_NODE_SRV-TS")
        }));
        assert!(
            dns_rules
                .iter()
                .any(|r| r["action"] == "evaluate" && r["server"] == "dns_direct")
        );
        assert!(dns_rules.iter().any(|r| {
            r["match_response"] == json!(true)
                && r["response_rcode"] == json!(["NXDOMAIN", "SERVFAIL"])
                && r["server"] == "dns_remote"
        }));
        assert!(dns_rules.iter().any(|r| {
            r["match_response"] == json!(true)
                && r["ip_cidr"] == json!(["127.0.0.1/32"])
                && r["server"] == "dns_remote"
        }));

        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(outbounds.iter().any(|o| {
            o["tag"] == "NODE_SRV-OC"
                && o["type"] == "openconnect"
                && o["flavor"] == "globalprotect"
        }));
        let endpoints = cfg["endpoints"].as_array().unwrap();
        assert!(endpoints.iter().any(|e| e["type"] == "openvpn-client"));
        assert!(endpoints.iter().any(|e| e["type"] == "tailscale"));

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(route_rules.iter().any(|r| {
            r["process_path_regex"] == json!(["Steam/steamapps/common/.*"])
                && r["clash_mode"] == "gaming"
                && r["outbound"] == "direct"
        }));
        assert!(route_rules.iter().any(|r| {
            r["domain_suffix"] == json!(["api.corp.local"])
                && r["clash_mode"] == "work"
                && r["outbound"] == "NODE_SRV-OC"
                && r["override_address"] == "10.10.0.5"
                && r["override_port"] == json!(8443)
                && r["udp_timeout"] == "45s"
        }));
    }

    #[test]
    fn reload_plan_preview_and_clash_mode_and_connections_snapshot() {
        assert_eq!(sanitize_clash_mode_slug(" Gaming "), Some("gaming".into()));
        assert_eq!(
            sanitize_clash_mode_slug("work_vpn-1"),
            Some("work_vpn-1".into())
        );
        assert_eq!(sanitize_clash_mode_slug("bad space"), None);
        assert_eq!(normalize_duration_str("45"), Some("45s".into()));
        assert_eq!(normalize_duration_str("2M"), Some("2m".into()));

        let parsed_plan = VpnManager::parse_reload_plan_value(&json!({
            "changed": true,
            "mode": "in_place",
            "in_place": true,
            "direct_proxy_changed": false,
            "reasons": [],
            "changed_sections": ["route"]
        }));
        assert!(parsed_plan.changed);
        assert!(parsed_plan.in_place);
        assert!(!parsed_plan.direct_proxy_changed);
        assert_eq!(parsed_plan.changed_sections, vec!["route"]);

        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.servers.push(crate::state::ServerNode {
            id: "srv-1".to_string(),
            name: "NL".to_string(),
            country: "nl".to_string(),
            vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=tcp&sni=example.com#NL".to_string(),
            sub_id: None,
            group_id: None,
            is_balancer: false,
            balancer_mode: None,
            member_count: None,
            ping_ms: None,
            ping_at: None,
            alive: None,
        });
        st.active_id = "srv-1".to_string();

        let opts_a = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg_a, _) = mgr.build_config(&opts_a).unwrap();

        st.custom_rules.push(crate::state::CustomRule {
            id: "r1".to_string(),
            rule_type: "domain".to_string(),
            value: "example.org".to_string(),
            action: "direct".to_string(),
            ..Default::default()
        });
        let opts_b = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg_b, _) = mgr.build_config(&opts_b).unwrap();
        assert!(core_runtime::can_reload_in_place(&cfg_a, &cfg_b));

        let snap = VpnManager::format_connections_snapshot(&json!({
            "downloadTotal": 1234,
            "uploadTotal": 567,
            "connections": [
                {
                    "id": "c1",
                    "metadata": { "host": "example.org", "destinationPort": "443", "network": "tcp" },
                    "upload": 100,
                    "download": 200,
                    "chains": ["PROXY"],
                    "rule": "domain_suffix"
                }
            ]
        }));
        let parsed: Value = serde_json::from_str(&snap).unwrap();
        assert_eq!(parsed["down"], json!(1234));
        assert_eq!(parsed["up"], json!(567));
        assert_eq!(parsed["conns"][0]["host"], json!("example.org"));
        assert_eq!(parsed["conns"][0]["port"], json!("443"));
    }

    #[test]
    fn is_remote_subscription_url_recognizes_wrappers_uppercase_and_rejects_multiline() {
        assert!(is_remote_subscription_url("HTTPS://example.com/sub"));
        assert!(is_remote_subscription_url(
            "  sub://aHR0cHM6Ly9leGFtcGxlLmNvbQ==  "
        ));
        assert!(is_remote_subscription_url(
            "V2RAYTUN://import/https://example.com/s"
        ));
        assert!(is_remote_subscription_url("incy://crypt1/abc"));
        assert!(is_remote_subscription_url(
            "clash://install-config?url=https://a.b"
        ));
        assert!(is_remote_subscription_url(
            "sing-box://import-remote-profile?url=https://a.b"
        ));
        assert!(is_remote_subscription_url("hiddify://import/https://a.b"));
        assert!(!is_remote_subscription_url("vless://uuid@1.2.3.4:443#n"));
        assert!(!is_remote_subscription_url("https://a.com\nhttps://b.com"));
    }

    #[test]
    fn custom_clash_mode_without_rules_passes_core_config_check() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "desync".to_string();
        st.vpn_prefs.custom_clash_modes = vec!["stream".to_string()];
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr.build_config(&opts).unwrap();
        let cfg_str = serde_json::to_string(&cfg).unwrap();
        core_config::check_str(&cfg_str).expect("custom clash_mode must pass check_str");
    }

    #[test]
    fn split_ru_fakeip_match_response_keeps_ru_terminal_on_dns_direct() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let mut st = crate::state::PersistedState::default();
        st.vpn_prefs.route = "desync".to_string();
        st.vpn_prefs.mode = "tun".to_string();
        st.vpn_prefs.fake_ip = true;
        st.vpn_prefs.dns_route_mode = "split_ru".to_string();
        st.vpn_prefs.dns_match_response_fallback = true;
        let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
        let (cfg, _) = mgr.build_config(&opts).unwrap();
        core_config::check_str(&serde_json::to_string(&cfg).unwrap())
            .expect("split_ru + fake_ip + match_response config must pass core_config::check_str");
        let dns_rules = cfg["dns"]["rules"].as_array().unwrap();
        assert!(
            dns_rules.iter().any(|r| {
                r.get("domain_suffix")
                    .is_some_and(|s| s.to_string().contains(".ru"))
                    && r.get("action") == Some(&json!("evaluate"))
                    && r.get("server") == Some(&json!("dns_direct"))
            }),
            "must evaluate .ru rule via dns_direct before match_response"
        );
        let terminal_ru_idx = dns_rules
            .iter()
            .position(|r| {
                r.get("domain_suffix")
                    .is_some_and(|s| s.to_string().contains(".ru"))
                    && r.get("action").is_none()
                    && r.get("server") == Some(&json!("dns_direct"))
            })
            .expect("must have terminal .ru dns_direct rule before fakeip");
        let fakeip_idx = dns_rules
            .iter()
            .position(|r| r.get("server") == Some(&json!("dns-fakeip")))
            .expect("must have dns-fakeip rule");
        assert!(
            terminal_ru_idx < fakeip_idx,
            "terminal .ru rule ({terminal_ru_idx}) must precede dns-fakeip ({fakeip_idx})"
        );
    }

    #[test]
    fn compute_ipv4_complement_cidrs_excludes_loopback_lan_and_server_ip() {
        let excluded = vec![
            (std::net::Ipv4Addr::new(127, 0, 0, 0), 8),
            (std::net::Ipv4Addr::new(10, 0, 0, 0), 8),
            (std::net::Ipv4Addr::new(172, 16, 0, 0), 12),
            (std::net::Ipv4Addr::new(192, 168, 0, 0), 16),
            (std::net::Ipv4Addr::new(198, 51, 100, 7), 32),
        ];
        let cidrs = compute_ipv4_complement_cidrs(&excluded);
        assert!(!cidrs.is_empty());
        assert!(!cidrs.iter().any(|c| c == "0.0.0.0/0"));
        assert!(!cidrs.iter().any(|c| c == "198.51.100.7/32"));
        assert!(!cidrs.iter().any(|c| c == "127.0.0.0/8"));
    }

    #[test]
    fn kill_switch_windows_cidrs_allow_tun_local_fakeip_and_node_ips() {
        let ipv4_in_cidrs = |ip: std::net::Ipv4Addr, cidrs: &[String]| -> bool {
            let val = u32::from(ip);
            cidrs.iter().any(|c| {
                let Some((net_s, pfx_s)) = c.split_once('/') else {
                    return false;
                };
                let Ok(net) = net_s.parse::<std::net::Ipv4Addr>() else {
                    return false;
                };
                let Ok(pfx) = pfx_s.parse::<u32>() else {
                    return false;
                };
                let mask = if pfx == 0 { 0u32 } else { !0u32 << (32 - pfx) };
                (val & mask) == (u32::from(net) & mask)
            })
        };

        let local_cidrs = compute_kill_switch_windows_local_cidrs();
        assert!(!local_cidrs.is_empty());
        assert!(local_cidrs.len() <= 40);
        assert!(!ipv4_in_cidrs(
            std::net::Ipv4Addr::new(172, 19, 0, 1),
            &local_cidrs
        ));
        assert!(!ipv4_in_cidrs(
            std::net::Ipv4Addr::new(127, 0, 0, 1),
            &local_cidrs
        ));
        assert!(ipv4_in_cidrs(
            std::net::Ipv4Addr::new(192, 168, 1, 10),
            &local_cidrs
        ));
        assert!(ipv4_in_cidrs(
            std::net::Ipv4Addr::new(10, 0, 0, 5),
            &local_cidrs
        ));

        let remote_cidrs = compute_kill_switch_windows_remote_cidrs(&["203.0.113.10".to_string()]);
        assert!(!ipv4_in_cidrs(
            std::net::Ipv4Addr::new(198, 18, 0, 1),
            &remote_cidrs
        ));
        assert!(!ipv4_in_cidrs(
            std::net::Ipv4Addr::new(127, 0, 0, 1),
            &remote_cidrs
        ));
        assert!(!ipv4_in_cidrs(
            std::net::Ipv4Addr::new(192, 168, 1, 1),
            &remote_cidrs
        ));
        assert!(!ipv4_in_cidrs(
            std::net::Ipv4Addr::new(203, 0, 113, 10),
            &remote_cidrs
        ));
        assert!(ipv4_in_cidrs(
            std::net::Ipv4Addr::new(1, 1, 1, 1),
            &remote_cidrs
        ));
        assert!(ipv4_in_cidrs(
            std::net::Ipv4Addr::new(8, 8, 8, 8),
            &remote_cidrs
        ));
    }

    #[test]
    fn desync_gen_modes_and_fooling_produce_valid_core_config() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        for (mode, fooling, exp_mode, exp_fool) in [
            ("faked_split", "ip6_routing", "faked_split", "ip6_routing"),
            ("first_byte", "past_seq", "first_byte", "past_seq"),
            ("faked_split", "rand_seq", "faked_split", "rand_seq"),
            ("first_byte", "tcb_teardown", "first_byte", "tcb_teardown"),
        ] {
            let mut st = crate::state::PersistedState::default();
            st.vpn_prefs.route = "desync".to_string();
            st.desync_prefs.preset = "custom".to_string();
            st.desync_prefs.mode = mode.to_string();
            st.desync_prefs.fooling = fooling.to_string();
            let opts = ConnectOptions::parse(&st.build_connect_payload(None)).unwrap();
            let (cfg, _) = mgr.build_config(&opts).unwrap();
            let desync = cfg["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "DESYNC")
                .unwrap();
            assert_eq!(desync["mode"], json!(exp_mode));
            assert_eq!(desync["fooling"], json!(exp_fool));
            let cfg_str = serde_json::to_string(&cfg).unwrap();
            core_config::check_str(&cfg_str).expect("desync mode/fooling must validate");
        }
    }

    #[test]
    fn merge_log_tail_with_core_err_surfaces_worker_error_without_duplicates() {
        let err = "Не удалось открыть виртуальный адаптер Wintun (timeout)";
        let merged_all = merge_log_tail_with_core_err(&[], Some(err), 200, "all");
        assert!(merged_all.contains("[ERROR] worker: "));
        assert!(merged_all.contains(err));

        let merged_err = merge_log_tail_with_core_err(&[], Some(err), 200, "error");
        assert!(merged_err.contains("[ERROR] worker: "));
        assert!(merged_err.contains(err));

        let existing = vec!["[ERROR] Не удалось открыть виртуальный адаптер Wintun (timeout)"];
        let dedup = merge_log_tail_with_core_err(&existing, Some(err), 200, "all");
        assert_eq!(dedup.lines().count(), 1);
        assert!(!dedup.contains("worker:"));

        let info_lines = vec!["[INFO] core started", "[ERROR] bind failed"];
        let no_err = merge_log_tail_with_core_err(&info_lines, None, 200, "error");
        assert_eq!(no_err, "[ERROR] bind failed");
    }

    #[test]
    fn collapse_repeated_log_lines_dedupes_netbios_bursts_and_recognizes_warning() {
        assert_eq!(extract_log_line_rank("[WARNING] test"), Some(3));
        let lines = vec![
            "[INFO] core started",
            "2026-12-08T12:00:01Z [WARNING] inbound tun-in 172.19.0.1:137 -> 172.19.0.3:137 udp failed: rejected by rule",
            "2026-12-08T12:00:02Z [WARNING] inbound tun-in 172.19.0.1:138 -> 172.19.0.3:138 udp failed: rejected by rule",
            "2026-12-08T12:00:03Z [WARNING] inbound tun-in 172.19.0.1:137 -> 172.19.0.3:137 udp failed: rejected by rule",
            "2026-12-08T12:00:04Z [WARNING] inbound tun-in 172.19.0.1:138 -> 172.19.0.3:138 udp failed: rejected by rule",
            "2026-12-08T12:00:05Z [WARNING] inbound tun-in 172.19.0.1:137 -> 172.19.0.3:137 udp failed: rejected by rule",
            "[ERROR] connection reset",
        ];
        let out_warn = filter_log_lines(&lines, 10, "warn");
        let warn_lines: Vec<&str> = out_warn.lines().collect();
        assert_eq!(warn_lines.len(), 3, "got:\n{out_warn}");
        assert!(warn_lines[0].contains(":138") && warn_lines[0].contains("(×2)"));
        assert!(warn_lines[1].contains(":137") && warn_lines[1].contains("(×3)"));
        assert_eq!(warn_lines[2], "[ERROR] connection reset");

        let out_all = filter_log_lines(&lines, 10, "all");
        assert!(out_all.contains("[INFO] core started"));
    }

    #[test]
    fn sanitize_helper_root_config_enforces_local_paths_and_loopback() {
        let dir =
            std::env::temp_dir().join(format!("tachyon_sanitize_cfg_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let safe_log = dir.join("tachyon-core.log");
        let traversal = dir.join("..").join("evil.db");
        let mut root = json!({
            "log": { "level": "info", "output": safe_log.to_string_lossy() },
            "inbounds": [
                { "type": "tun", "interface_name": "tachyon0" },
                { "type": "mixed", "listen": "0.0.0.0", "listen_port": 7897 },
                { "type": "mixed", "listen": "192.168.1.50", "listen_port": 7898 }
            ],
            "experimental": {
                "clash_api": { "external_controller": "0.0.0.0:9090" },
                "cache_file": { "path": traversal.to_string_lossy() }
            }
        });

        sanitize_helper_root_config(&mut root, &dir).expect("sanitize must succeed");
        assert_eq!(
            root["log"]["output"],
            json!(safe_log.to_string_lossy().to_string())
        );
        assert_eq!(
            root["experimental"]["clash_api"]["external_controller"],
            json!(format!("127.0.0.1:{API_PORT}"))
        );
        let cache_out = root["experimental"]["cache_file"]["path"].as_str().unwrap();
        assert!(Path::new(cache_out).starts_with(&dir));
        assert!(!cache_out.contains(".."));
        assert_eq!(root["inbounds"][1]["listen"], json!("0.0.0.0"));
        assert_eq!(root["inbounds"][2]["listen"], json!("127.0.0.1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_helper_ipc_auth_and_service_shutdown_guard() {
        let dir = std::env::temp_dir().join(format!(
            "tachyon_win_helper_ipc_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Session mode: wrong token rejected, ping ok, shutdown stops daemon
        let session_ipc = dir.join("session-ipc.json");
        let (_tx1, rx1) = tokio::sync::watch::channel(false);
        let ipc_c = session_ipc.clone();
        let h1 = std::thread::spawn(move || {
            windows_helper::run_ipc_server(ipc_c, false, Some(std::process::id()), rx1)
        });

        let mut ep1 = None;
        for _ in 0..40 {
            if let Ok(raw) = fs::read_to_string(&session_ipc)
                && let Ok(v) = serde_json::from_str::<Value>(raw.trim())
            {
                ep1 = Some(v);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let ep1 = ep1.expect("session IPC file should be written");
        let port1 = ep1["port"].as_u64().unwrap() as u16;
        let tok1 = ep1["token"].as_str().unwrap().to_string();

        let send_raw = |port: u16, req: &Value| -> Value {
            use std::io::{BufRead, BufReader, Write};
            let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            writeln!(s, "{req}").unwrap();
            s.flush().unwrap();
            let mut r = BufReader::new(s);
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            serde_json::from_str(line.trim()).unwrap()
        };

        let unauth = send_raw(port1, &json!({ "cmd": "ping", "token": "bad-token" }));
        assert_eq!(unauth["ok"], json!(false));

        let ping1 = send_raw(port1, &json!({ "cmd": "ping", "token": tok1 }));
        assert_eq!(ping1["ok"], json!(true));
        assert_eq!(ping1["mode"], json!("session"));

        let sd1 = send_raw(port1, &json!({ "cmd": "shutdown", "token": tok1 }));
        assert_eq!(sd1["ok"], json!(true));
        assert_eq!(h1.join().unwrap(), 0);
        assert!(!session_ipc.exists());

        // 2. Service mode: shutdown over IPC is rejected, external stop stops cleanly
        let svc_ipc = dir.join("service-ipc.json");
        let (tx2, rx2) = tokio::sync::watch::channel(false);
        let ipc_c2 = svc_ipc.clone();
        let h2 =
            std::thread::spawn(move || windows_helper::run_ipc_server(ipc_c2, true, None, rx2));

        let mut ep2 = None;
        for _ in 0..40 {
            if let Ok(raw) = fs::read_to_string(&svc_ipc)
                && let Ok(v) = serde_json::from_str::<Value>(raw.trim())
            {
                ep2 = Some(v);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let ep2 = ep2.expect("service IPC file should be written");
        let port2 = ep2["port"].as_u64().unwrap() as u16;
        let tok2 = ep2["token"].as_str().unwrap().to_string();

        let ping2 = send_raw(port2, &json!({ "cmd": "ping", "token": tok2 }));
        assert_eq!(ping2["ok"], json!(true));
        assert_eq!(ping2["mode"], json!("service"));

        let sd2 = send_raw(port2, &json!({ "cmd": "shutdown", "token": tok2 }));
        assert_eq!(sd2["ok"], json!(false));

        tx2.send(true).unwrap();
        assert_eq!(h2.join().unwrap(), 0);
        assert!(!svc_ipc.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn core_runtime_owned_filename_covers_cache_lock_and_sidecars() {
        for name in [
            "core.pid",
            "core.err",
            "config.stop",
            "tachyon-core.log",
            "tachyon-core.log.1",
            "cache.db",
            "cache.db.lock",
            "cache.db.ephemeral",
            "cache.db.volatile",
            "cache.db.tmp",
            "cache.db-wal",
            "cache.db-shm",
        ] {
            assert!(
                is_core_runtime_owned_filename(name),
                "expected {name} to be reclaimed/chowned after privileged TUN session"
            );
        }
        for other in ["config.json", "state.json", "rulesets", "cache.db_backup"] {
            assert!(
                !is_core_runtime_owned_filename(other),
                "did not expect {other} to match core runtime ownership filter"
            );
        }
        assert!(is_ephemeral_lock_or_marker_filename("cache.db.lock"));
        assert!(!is_ephemeral_lock_or_marker_filename("cache.db"));
        assert!(!is_ephemeral_lock_or_marker_filename("cache.db.ephemeral"));
        assert!(!is_ephemeral_lock_or_marker_filename("cache.db.volatile"));
    }

    #[test]
    fn windows_self_update_script_copies_and_resets_program_files_acls() {
        assert_eq!(
            compute_sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let test_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let script = build_windows_self_update_script(
            r"C:\Program Files\Tachyon\Tachyon.exe",
            r"C:\Program Files\Tachyon\Tachyon.exe.old",
            r"C:\Users\u\AppData\Roaming\Tachyon\tachyon.update.exe",
            test_sha,
        );
        assert!(script.contains("ReparsePoint"));
        assert!(script.contains("Get-FileHash"));
        assert!(script.contains(test_sha));
        assert!(script.contains("exit 2"));
        assert!(script.contains("Copy-Item -LiteralPath"));
        assert!(script.contains("Unblock-File -LiteralPath"));
        assert!(script.contains("icacls.exe 'C:\\Program Files\\Tachyon\\Tachyon.exe' /reset /Q"));
        assert!(!script.contains(
            "Move-Item -LiteralPath 'C:\\Users\\u\\AppData\\Roaming\\Tachyon\\tachyon.update.exe'"
        ));
    }

    #[test]
    fn should_apply_tls_record_fragment_skips_xhttp_vision_and_reality() {
        let plain_tls_vless = json!({
            "type": "vless",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-1111-1111-1111-111111111111",
            "tls": { "enabled": true, "server_name": "example.com" }
        });
        assert!(VpnManager::should_apply_tls_record_fragment(
            &plain_tls_vless,
            "vless",
            true
        ));
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &plain_tls_vless,
            "vless",
            false
        ));
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &plain_tls_vless,
            "shadowsocks",
            true
        ));

        let no_tls = json!({ "type": "vless", "server": "198.51.100.10", "server_port": 80 });
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &no_tls, "vless", true
        ));

        let disabled_tls = json!({
            "type": "vmess",
            "tls": { "enabled": false }
        });
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &disabled_tls,
            "vmess",
            true
        ));

        let reality = json!({
            "type": "vless",
            "tls": { "enabled": true, "reality": { "enabled": true, "public_key": "abc" } }
        });
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &reality, "vless", true
        ));

        let vision = json!({
            "type": "vless",
            "flow": "xtls-rprx-vision",
            "tls": { "enabled": true }
        });
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &vision, "vless", true
        ));

        let vision_upper = json!({
            "type": "vless",
            "flow": "XTLS-RPRX-VISION",
            "tls": { "enabled": true }
        });
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &vision_upper,
            "vless",
            true
        ));

        let xhttp = json!({
            "type": "vless",
            "transport": { "type": "xhttp", "path": "/api" },
            "tls": { "enabled": true }
        });
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &xhttp, "vless", true
        ));

        let splithttp = json!({
            "type": "trojan",
            "transport": { "type": "splithttp" },
            "tls": { "enabled": true }
        });
        assert!(!VpnManager::should_apply_tls_record_fragment(
            &splithttp, "trojan", true
        ));

        let (_, prepared_plain, _) = VpnManager::prepare_parsed_node(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=tcp&sni=example.com#Plain",
            "P",
            true,
            None,
        )
        .unwrap();
        assert_eq!(prepared_plain["tls"]["record_fragment"], json!(true));

        let (_, prepared_vision, _) = VpnManager::prepare_parsed_node(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&flow=xtls-rprx-vision&type=tcp&sni=example.com#Vis",
            "V",
            true,
            None,
        )
        .unwrap();
        assert!(prepared_vision["tls"].get("record_fragment").is_none());

        let (_, prepared_xhttp, _) = VpnManager::prepare_parsed_node(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=tls&type=xhttp&sni=example.com#XH",
            "X",
            true,
            None,
        )
        .unwrap();
        assert!(prepared_xhttp["tls"].get("record_fragment").is_none());

        let (_, prepared_reality, _) = VpnManager::prepare_parsed_node(
            "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?security=reality&pbk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&sid=01ab&sni=example.com#Real",
            "R",
            true,
            None,
        )
        .unwrap();
        assert!(prepared_reality["tls"].get("record_fragment").is_none());
    }

    #[test]
    fn build_windows_msi_update_script_checks_exit_code_and_single_instance() {
        let test_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let script = build_windows_msi_update_script(
            Path::new(r"C:\Users\O'Neil\AppData\Local\Tachyon\updates\Tachyon.msi"),
            Path::new(r"C:\Program Files\Tachyon\Tachyon.exe"),
            Path::new(r"C:\Users\O'Neil\AppData\Local\Tachyon\updates\msi-update.log"),
            test_sha,
        );
        assert!(script.contains("Start-Sleep -Milliseconds 400"));
        assert!(script.contains("ReparsePoint"));
        assert!(script.contains("Get-FileHash"));
        assert!(script.contains(test_sha));
        assert!(script.contains("exit 2"));
        assert!(script.contains("Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/i',"));
        assert!(script.contains(r"C:\Users\O''Neil\AppData\Local\Tachyon\updates\Tachyon.msi"));
        assert!(script.contains("'/passive', '/norestart') -Wait -PassThru"));
        assert!(script.contains("$code = $p.ExitCode"));
        assert!(script.contains(r"C:\Users\O''Neil\AppData\Local\Tachyon\updates\msi-update.log"));
        assert!(script.contains("$code -eq 0 -or $code -eq 3010"));
        assert!(script.contains("Start-Sleep -Milliseconds 600"));
        assert!(
            script.contains("-not (Get-Process -Name 'Tachyon' -ErrorAction SilentlyContinue)")
        );
        assert!(
            script.contains(r"(Test-Path -LiteralPath 'C:\Program Files\Tachyon\Tachyon.exe')")
        );
        assert!(script.contains(r"Start-Process -FilePath 'C:\Program Files\Tachyon\Tachyon.exe'"));
        assert!(script.contains("exit $code"));
    }

    #[test]
    fn orphaned_tachyon_route_matches_tun_gateways_and_preserves_physical_default() {
        assert!(is_orphaned_tachyon_route(
            1,
            "0.0.0.0".parse().unwrap(),
            "172.19.0.1".parse().unwrap(),
            Some("Ethernet")
        ));
        assert!(is_orphaned_tachyon_route(
            1,
            "::".parse().unwrap(),
            "fdfe:dcba:9876::1".parse().unwrap(),
            None
        ));
        assert!(is_orphaned_tachyon_route(
            24,
            "198.18.0.0".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            Some("Tachyon")
        ));
        assert!(!is_orphaned_tachyon_route(
            0,
            "0.0.0.0".parse().unwrap(),
            "192.168.1.1".parse().unwrap(),
            Some("Ethernet")
        ));
        assert!(!is_orphaned_tachyon_route(
            0,
            "0.0.0.0".parse().unwrap(),
            "10.8.0.1".parse().unwrap(),
            Some("wg0")
        ));
        assert!(!is_orphaned_tachyon_route(
            32,
            "127.0.0.1".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            Some("Tachyon")
        ));
    }

    #[test]
    fn stale_tun_tcp_reset_targets_only_established_tun_and_fakeip_sessions() {
        use std::net::Ipv4Addr;
        assert!(should_reset_tcp_row_on_tun_stop(
            Ipv4Addr::new(172, 19, 0, 2),
            Ipv4Addr::new(93, 184, 216, 34),
            5
        ));
        assert!(should_reset_tcp_row_on_tun_stop(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(198, 18, 0, 12),
            5
        ));
        assert!(!should_reset_tcp_row_on_tun_stop(
            Ipv4Addr::new(172, 19, 0, 2),
            Ipv4Addr::new(93, 184, 216, 34),
            2
        ));
        assert!(!should_reset_tcp_row_on_tun_stop(
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(198, 18, 0, 12),
            5
        ));
        assert!(!should_reset_tcp_row_on_tun_stop(
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(1, 1, 1, 1),
            5
        ));
    }

    #[test]
    fn service_ipc_sddl_restricts_writes_to_system_and_admins() {
        let dir_sddl = service_ipc_dir_sddl();
        let file_sddl = service_ipc_file_sddl();
        assert!(dir_sddl.starts_with("D:P("));
        assert!(dir_sddl.contains("FA;;;SY"));
        assert!(dir_sddl.contains("FA;;;BA"));
        assert!(dir_sddl.contains("FR;;;IU"));
        assert!(!dir_sddl.contains("WD") && !dir_sddl.contains("AU"));
        assert!(file_sddl.starts_with("D:P("));
        assert!(file_sddl.contains("FA;;;SY"));
        assert!(file_sddl.contains("FA;;;BA"));
        assert!(file_sddl.contains("FR;;;IU"));
        assert!(!file_sddl.contains("WD") && !file_sddl.contains("AU"));
    }

    #[test]
    fn failover_diversifies_first_fallback_stream_to_datagram() {
        let mut members = vec![
            ("vless-1".to_string(), "vless".to_string()),
            ("vless-2".to_string(), "vless".to_string()),
            ("hy2-1".to_string(), "hysteria2".to_string()),
            ("trojan-1".to_string(), "trojan".to_string()),
        ];
        diversify_failover_member_order(&mut members);
        let tags: Vec<&str> = members.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(tags, vec!["vless-1", "hy2-1", "vless-2", "trojan-1"]);
    }

    #[test]
    fn failover_diversifies_first_fallback_datagram_to_stream() {
        let mut members = vec![
            ("awg-1".to_string(), "amneziawg".to_string()),
            ("hy2-1".to_string(), "hysteria2".to_string()),
            ("vless-1".to_string(), "vless".to_string()),
        ];
        diversify_failover_member_order(&mut members);
        let tags: Vec<&str> = members.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(tags, vec!["awg-1", "vless-1", "hy2-1"]);
    }

    #[test]
    fn failover_diversify_noop_for_short_or_homogeneous_lists() {
        let mut short = vec![
            ("vless-1".to_string(), "vless".to_string()),
            ("hy2-1".to_string(), "hysteria2".to_string()),
        ];
        diversify_failover_member_order(&mut short);
        assert_eq!(short[0].0, "vless-1");
        assert_eq!(short[1].0, "hy2-1");

        let mut homo = vec![
            ("v1".to_string(), "vless".to_string()),
            ("v2".to_string(), "trojan".to_string()),
            ("v3".to_string(), "vmess".to_string()),
        ];
        diversify_failover_member_order(&mut homo);
        let tags: Vec<&str> = homo.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(tags, vec!["v1", "v2", "v3"]);
    }

    #[test]
    fn core_config_accepts_loopback_ntp_with_custom_port() {
        let cfg = json!({
            "log": { "level": "warn" },
            "ntp": {
                "enabled": true,
                "server": "127.0.0.1",
                "server_port": 12345,
                "interval": "30m",
                "write_to_system": false
            },
            "outbounds": [
                { "type": "direct", "tag": "direct" }
            ]
        });
        let raw = serde_json::to_string(&cfg).unwrap();
        assert!(
            core_config::check_str(&raw).is_ok(),
            "core_config rejected loopback ntp config: {:?}",
            core_config::check_str(&raw)
        );
    }

    #[test]
    fn classify_dns_query_response_distinguishes_ok_no_answer_and_api_error() {
        assert_eq!(
            classify_dns_query_response(Err("connection refused".to_string())),
            crate::recovery::DnsProbeResult::ApiError
        );
        assert_eq!(
            classify_dns_query_response(Ok((
                200,
                r#"{"Status":0,"Answer":[{"name":"cloudflare.com.","type":1,"data":"104.16.132.229"}]}"#.to_string()
            ))),
            crate::recovery::DnsProbeResult::Ok
        );
        assert_eq!(
            classify_dns_query_response(Ok((200, r#"{"Status":0,"Answer":[]}"#.to_string()))),
            crate::recovery::DnsProbeResult::NoAnswer
        );
        assert_eq!(
            classify_dns_query_response(Ok((200, r#"{"Status":2}"#.to_string()))),
            crate::recovery::DnsProbeResult::NoAnswer
        );
        assert_eq!(
            classify_dns_query_response(Ok((500, r#"{"error":"boom"}"#.to_string()))),
            crate::recovery::DnsProbeResult::NoAnswer
        );
        assert_eq!(
            classify_dns_query_response(Ok((200, "not-json".to_string()))),
            crate::recovery::DnsProbeResult::NoAnswer
        );
    }

    #[test]
    fn parse_tun_readiness_response_distinguishes_ready_passive_and_errors() {
        let ready = parse_tun_readiness_response(
            200,
            r#"{"configured":true,"ready":true,"passive_mode":false,"last_error":null}"#,
        )
        .expect("ready status");
        assert!(ready.configured && ready.ready && !ready.passive_mode);
        assert_eq!(ready.last_error, None);

        let passive = parse_tun_readiness_response(
            200,
            r#"{"configured":true,"ready":false,"passive_mode":true,"last_error":"Wintun adapter error"}"#,
        )
        .expect("passive status");
        assert!(passive.configured && !passive.ready && passive.passive_mode);
        assert_eq!(passive.last_error.as_deref(), Some("Wintun adapter error"));

        assert!(parse_tun_readiness_response(404, "{}").is_none());
        assert!(parse_tun_readiness_response(200, "{}").is_none());
    }

    #[test]
    fn connect_options_parses_group_tags_in_extra_nodes_and_rules() {
        let mgr = VpnManager::new(Arc::new(|_| {}));
        let group_bal = BalancerPayload {
            name: "Europe Pool".to_string(),
            mode: "stability".to_string(),
            url: "https://www.gstatic.com/generate_204".to_string(),
            interval: "3m".to_string(),
            tolerance: 50,
            pool: 2,
            pool_tolerance: 80,
            sticky_hash: vec!["domain".to_string()],
            quota_mib: 0,
            members: vec![
                BalancerMember {
                    name: "NL-1".to_string(),
                    vless: "vless://11111111-1111-1111-1111-111111111111@198.51.100.21:443?security=tls&sni=nl1.example.com#NL1".to_string(),
                    country: "nl".to_string(),
                },
                BalancerMember {
                    name: "DE-1".to_string(),
                    vless: "vless://22222222-2222-2222-2222-222222222222@198.51.100.22:443?security=tls&sni=de1.example.com#DE1".to_string(),
                    country: "de".to_string(),
                },
            ],
        };
        let payload = json!({
            "vless": "vless://33333333-3333-3333-3333-333333333333@198.51.100.10:443?security=tls&sni=main.example.com#Main",
            "route": "selective",
            "extraNodes": [
                {
                    "tag": "group_pool-1",
                    "vless": encode_balancer_uri(&group_bal)
                }
            ],
            "communityLists": [
                { "name": "youtube", "action": "group_pool-1" },
                { "name": "discord", "action": "group_missing" }
            ],
            "customRules": [
                { "type": "domain", "value": "pool-site.org", "action": "group_pool-1" }
            ]
        })
        .to_string();

        let opts = ConnectOptions::parse(&payload).expect("ConnectOptions::parse GROUP_");
        assert_eq!(opts.extra_nodes.len(), 1);
        assert_eq!(opts.extra_nodes[0].tag, "GROUP_POOL-1");
        assert_eq!(opts.community_lists[0].action, "GROUP_POOL-1");
        assert_eq!(opts.community_lists[1].action, "GROUP_MISSING");
        assert_eq!(opts.custom_rules[0].action, "GROUP_POOL-1");

        let (cfg, has_node) = mgr.build_config(&opts).expect("build_config GROUP_");
        assert!(has_node);
        core_config::check_str(&cfg.to_string()).expect("check_str GROUP_");

        let outbounds = cfg["outbounds"].as_array().unwrap();
        let group_ob = outbounds
            .iter()
            .find(|o| o["tag"] == "GROUP_POOL-1")
            .expect("GROUP_POOL-1 outbound must exist");
        assert_eq!(group_ob["type"], "urltest");

        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| {
            r["domain_suffix"] == json!(["pool-site.org"]) && r["outbound"] == "GROUP_POOL-1"
        }));
        assert!(rules.iter().any(|r| {
            r["outbound"] == "GROUP_POOL-1"
                && r["rule_set"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "rs-youtube"))
        }));
        assert!(rules.iter().any(|r| {
            r["outbound"] == "GLOBAL"
                && r["rule_set"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v == "rs-discord"))
        }));
    }

    #[test]
    fn kill_switch_dns_a_parser_handles_compressed_names() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes()); // txid
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // response, no error
        resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount = 1
        resp.extend_from_slice(&2u16.to_be_bytes()); // ancount = 2
        resp.extend_from_slice(&0u16.to_be_bytes()); // nscount
        resp.extend_from_slice(&0u16.to_be_bytes()); // arcount
        // question: vless.example.invalid
        for lbl in ["vless", "example", "invalid"] {
            resp.push(lbl.len() as u8);
            resp.extend_from_slice(lbl.as_bytes());
        }
        resp.push(0);
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        // answer 1: pointer to 12, A = 194.55.10.20
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[194, 55, 10, 20]);
        // answer 2: FakeIP 198.18.0.5 must be filtered out
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[198, 18, 0, 5]);

        let parsed = parse_dns_a_response(&resp, 0x1234);
        assert_eq!(
            parsed,
            vec![IpAddr::V4(std::net::Ipv4Addr::new(194, 55, 10, 20))]
        );
        assert!(parse_dns_a_response(&resp, 0x9999).is_empty());
    }

    #[test]
    fn kill_switch_merge_preserves_pre_start_and_cached_node_ip() {
        let host = "ks-cache-test-node.invalid";
        let node_ip = "194.55.10.20".to_string();
        cache_kill_switch_host_ips(host, std::slice::from_ref(&node_ip));
        let cfg = json!({
            "outbounds": [{
                "type": "vless",
                "tag": "node-1",
                "server": host,
                "server_port": 443
            }]
        });
        let pre = KillSwitchAllowlist {
            ips: vec![node_ip.clone()],
            unresolved_server_hosts: Vec::new(),
        };
        let post = KillSwitchAllowlist {
            ips: Vec::new(),
            unresolved_server_hosts: vec![host.to_string()],
        };
        let (merged, unresolved) = merge_kill_switch_allowlists(&cfg, &pre, &post);
        assert!(merged.contains(&node_ip));
        assert!(unresolved.is_empty());
        assert!(cfg_has_any_resolved_server_ip(&cfg, &merged));

        let blocked = compute_kill_switch_windows_remote_cidrs(&merged);
        let target: std::net::Ipv4Addr = node_ip.parse().unwrap();
        let target_u32 = u32::from(target);
        for cidr in blocked {
            let (net_s, pfx_s) = cidr.split_once('/').unwrap();
            let net_u32 = u32::from(net_s.parse::<std::net::Ipv4Addr>().unwrap());
            let pfx: u32 = pfx_s.parse().unwrap();
            let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
            assert_ne!(
                target_u32 & mask,
                net_u32 & mask,
                "node IP {node_ip} must be excluded from blocked CIDR {cidr}"
            );
        }
    }

    #[test]
    fn kill_switch_apply_decision_covers_noop_toggle_in_place_switch_and_unresolved_skip() {
        let host_a = "ks-decision-a.invalid";
        let host_b = "ks-decision-b.invalid";
        let ip_a = "194.55.10.1".to_string();
        let ip_b = "194.55.10.2".to_string();
        let cfg_a = json!({
            "outbounds": [{ "type": "vless", "tag": "a", "server": host_a, "server_port": 443 }]
        });
        let cfg_b = json!({
            "outbounds": [{ "type": "vless", "tag": "b", "server": host_b, "server_port": 443 }]
        });
        let cfg_unresolved = json!({
            "outbounds": [{ "type": "vless", "tag": "u", "server": "ks-never-resolved-xyz.invalid", "server_port": 443 }]
        });

        // Disable always yields Disable.
        assert_eq!(
            decide_kill_switch_apply(&cfg_a, false, true, None, &KillSwitchAllowlist::default()),
            KillSwitchApplyDecision::Disable
        );

        // Noop toggle enable with cached node IP succeeds without pre-start allowlist.
        cache_kill_switch_host_ips(host_a, std::slice::from_ref(&ip_a));
        let post_a = KillSwitchAllowlist {
            ips: vec![ip_a.clone()],
            unresolved_server_hosts: Vec::new(),
        };
        assert_eq!(
            decide_kill_switch_apply(&cfg_a, true, true, None, &post_a),
            KillSwitchApplyDecision::Enable {
                allowed_ips: vec![ip_a.clone()],
                unresolved_hosts: Vec::new(),
            }
        );

        // In-place switch merges pre-reload IP with new node IP.
        cache_kill_switch_host_ips(host_b, std::slice::from_ref(&ip_b));
        let pre_b = KillSwitchAllowlist {
            ips: vec![ip_b.clone()],
            unresolved_server_hosts: Vec::new(),
        };
        let post_empty = KillSwitchAllowlist {
            ips: Vec::new(),
            unresolved_server_hosts: vec![host_b.to_string()],
        };
        assert_eq!(
            decide_kill_switch_apply(&cfg_b, true, true, Some(&pre_b), &post_empty),
            KillSwitchApplyDecision::Enable {
                allowed_ips: vec![ip_b],
                unresolved_hosts: Vec::new(),
            }
        );

        // Completely unresolved node skips firewall block rules.
        let post_unres = KillSwitchAllowlist {
            ips: Vec::new(),
            unresolved_server_hosts: vec!["ks-never-resolved-xyz.invalid".to_string()],
        };
        assert_eq!(
            decide_kill_switch_apply(&cfg_unresolved, true, true, None, &post_unres),
            KillSwitchApplyDecision::SkipUnresolved {
                unresolved_hosts: vec!["ks-never-resolved-xyz.invalid".to_string()],
            }
        );
    }

    #[test]
    fn collect_server_hosts_includes_xhttp_download_settings_and_wg_peers() {
        let cfg = json!({
            "outbounds": [{
                "type": "vless",
                "tag": "xhttp-node",
                "server": "primary.example.com",
                "transport": {
                    "type": "xhttp",
                    "download_settings": {
                        "server": "dl-server.example.com",
                        "address": "dl-addr.example.com:443"
                    },
                    "extra": {
                        "downloadSettings": {
                            "address": "https://extra-dl.example.com:8443/path"
                        }
                    }
                }
            }],
            "endpoints": [{
                "type": "wireguard",
                "peers": [
                    { "address": "wg-peer-addr.example.com:51820" },
                    { "server": "wg-peer-srv.example.com" }
                ]
            }]
        });
        let hosts = collect_server_hosts(&cfg);
        for expected in [
            "primary.example.com",
            "dl-server.example.com",
            "dl-addr.example.com",
            "extra-dl.example.com",
            "wg-peer-addr.example.com",
            "wg-peer-srv.example.com",
        ] {
            assert!(
                hosts.iter().any(|h| h == expected),
                "missing host {expected} in {hosts:?}"
            );
        }
    }

    #[test]
    fn windows_tun_iface_matching_handles_localized_alias_via_description() {
        assert!(is_tachyon_wintun_iface("Tachyon", "Tachyon Tunnel"));
        assert!(is_tachyon_wintun_iface(
            "Подключение по локальной сети",
            "Tachyon Tunnel"
        ));
        assert!(is_tachyon_wintun_iface(
            "Local Area Connection",
            "Wintun Userspace Tunnel"
        ));
        assert!(!is_tachyon_wintun_iface(
            "Ethernet",
            "Intel(R) Ethernet Controller"
        ));
        assert!(!is_tachyon_wintun_iface(
            "Wi-Fi",
            "Qualcomm Atheros Wireless"
        ));
        assert!(!is_tachyon_wintun_iface(
            "Tachyon-Kaspersky Lab NDIS 6 Filter-0000",
            "Tachyon Tunnel-Kaspersky Lab NDIS 6 Filter-0000"
        ));
        assert!(!is_tachyon_wintun_iface(
            "Tachyon-WFP Native MAC Layer LightWeight Filter-0000",
            "Tachyon Tunnel-WFP Native MAC Layer LightWeight Filter-0000"
        ));
        assert!(!is_tachyon_wintun_iface(
            "Tachyon-QoS Packet Scheduler-0000",
            "Tachyon Tunnel-QoS Packet Scheduler-0000"
        ));
        assert!(!is_tachyon_wintun_iface(
            "Tachyon-Custom Filter-0001",
            "Tachyon Tunnel-0001"
        ));
    }

    #[test]
    fn select_best_windows_tun_candidate_ignores_ndis_filters_and_prefers_real_wintun() {
        let real = WindowsTunCandidate {
            if_index: 41,
            luid: 1001,
            alias: "Tachyon".to_string(),
            description: "Tachyon Tunnel".to_string(),
            oper_up: true,
            is_filter: false,
            has_ipv4_if: true,
            has_expected_ip: true,
            has_route_0: true,
            has_route_128: true,
        };
        let kaspersky_flag = WindowsTunCandidate {
            if_index: 42,
            luid: 1002,
            alias: "Tachyon-Kaspersky Lab NDIS 6 Filter-0000".to_string(),
            description: "Tachyon Tunnel-Kaspersky Lab NDIS 6 Filter-0000".to_string(),
            oper_up: true,
            is_filter: true,
            has_ipv4_if: false,
            has_expected_ip: false,
            has_route_0: false,
            has_route_128: false,
        };
        let kaspersky_no_flag = WindowsTunCandidate {
            is_filter: false,
            ..kaspersky_flag.clone()
        };
        let wfp = WindowsTunCandidate {
            if_index: 43,
            luid: 1003,
            alias: "Tachyon-WFP Native MAC Layer LightWeight Filter-0000".to_string(),
            description: "Tachyon Tunnel-WFP Native MAC Layer LightWeight Filter-0000".to_string(),
            oper_up: true,
            is_filter: false,
            has_ipv4_if: false,
            has_expected_ip: false,
            has_route_0: false,
            has_route_128: false,
        };
        let qos = WindowsTunCandidate {
            if_index: 44,
            luid: 1004,
            alias: "Tachyon-QoS Packet Scheduler-0000".to_string(),
            description: "Tachyon Tunnel-QoS Packet Scheduler-0000".to_string(),
            oper_up: true,
            is_filter: false,
            has_ipv4_if: false,
            has_expected_ip: false,
            has_route_0: false,
            has_route_128: false,
        };

        // Filters must never win regardless of ordering or missing FilterInterface bit.
        let picked_first = select_best_windows_tun_candidate(
            &[
                kaspersky_flag.clone(),
                kaspersky_no_flag.clone(),
                wfp.clone(),
                qos.clone(),
                real.clone(),
            ],
            true,
        )
        .expect("must pick real wintun");
        assert_eq!(picked_first.if_index, 41);

        let picked_reversed = select_best_windows_tun_candidate(
            &[real.clone(), qos, wfp, kaspersky_no_flag, kaspersky_flag],
            true,
        )
        .expect("must pick real wintun");
        assert_eq!(picked_reversed.if_index, 41);

        // Localized alias with Tachyon Tunnel description is still accepted.
        let localized = WindowsTunCandidate {
            if_index: 50,
            luid: 2001,
            alias: "Подключение по локальной сети".to_string(),
            description: "Tachyon Tunnel".to_string(),
            oper_up: true,
            is_filter: false,
            has_ipv4_if: true,
            has_expected_ip: true,
            has_route_0: true,
            has_route_128: true,
        };
        assert_eq!(
            select_best_windows_tun_candidate(std::slice::from_ref(&localized), true)
                .map(|c| c.if_index),
            Some(50)
        );

        // Among two non-filter adapters, prefer the one that is actually configured.
        let stale_unconfigured = WindowsTunCandidate {
            if_index: 40,
            luid: 999,
            alias: "Tachyon".to_string(),
            description: "Tachyon Tunnel".to_string(),
            oper_up: true,
            is_filter: false,
            has_ipv4_if: false,
            has_expected_ip: false,
            has_route_0: false,
            has_route_128: false,
        };
        assert_eq!(
            select_best_windows_tun_candidate(&[stale_unconfigured, real], true)
                .map(|c| c.if_index),
            Some(41)
        );
    }

    #[test]
    fn extract_expected_windows_tun_v4_and_repair_commands_use_numeric_if_index() {
        let cfg = json!({
            "inbounds": [
                { "type": "mixed", "listen_port": 7897 },
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                    "mtu": 1400,
                    "auto_route": true
                }
            ]
        });
        let expected = extract_expected_windows_tun_v4(&cfg).expect("expected tun config");
        assert_eq!(expected.ip, std::net::Ipv4Addr::new(172, 19, 0, 1));
        assert_eq!(expected.prefix_len, 30);
        assert_eq!(expected.mtu, 1400);
        assert!(expected.auto_route);
        assert_eq!(
            prefix_to_ipv4_netmask(30),
            std::net::Ipv4Addr::new(255, 255, 255, 252)
        );

        let missing = windows_tun_missing_requirements(false, false, true, true);
        assert_eq!(
            missing,
            WindowsTunMissing {
                ip: true,
                route_0: true,
                route_128: false,
            }
        );
        let cmds = build_windows_tun_repair_netsh_commands(42, &expected, missing);
        assert_eq!(cmds.len(), 3);
        assert_eq!(
            cmds[0],
            vec![
                "interface",
                "ipv4",
                "set",
                "address",
                "name=42",
                "source=static",
                "addr=172.19.0.1",
                "mask=255.255.255.252"
            ]
        );
        assert_eq!(
            cmds[1],
            vec![
                "interface",
                "ipv4",
                "set",
                "subinterface",
                "42",
                "mtu=1400",
                "store=active"
            ]
        );
        assert_eq!(
            cmds[2],
            vec![
                "interface",
                "ipv4",
                "add",
                "route",
                "0.0.0.0/1",
                "42",
                "172.19.0.1",
                "metric=1",
                "store=active"
            ]
        );

        let no_auto = json!({
            "inbounds": [{
                "type": "tun",
                "inet4_address": "172.19.0.1/30",
                "auto_route": false
            }]
        });
        let exp2 = extract_expected_windows_tun_v4(&no_auto).expect("inet4_address fallback");
        assert!(!exp2.auto_route);
        assert!(windows_tun_missing_requirements(true, false, false, false).is_empty());
    }
}
