//! Модуль приватности и маскирования чувствительных данных для UI и экспортных отчётов.

use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

const PROXY_URI_SCHEMES: &[&str] = &[
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hy2://",
    "hysteria://",
    "hysteria2://",
    "tuic://",
    "wg://",
    "wireguard://",
    "awg://",
    "amneziawg://",
    "anytls://",
    "masque://",
    "naive://",
    "naive+https://",
    "naive+quic://",
    "openconnect://",
    "mieru://",
    "trusttunnel://",
    "snell://",
    "sudoku://",
    "socks://",
    "socks5://",
    "socks4://",
    "sub://",
    "ssconf://",
    "happ://",
    "v2raytun://",
    "incy://",
    "hiddify://",
    "clash://",
    "clashmeta://",
    "sing-box://",
    "tewfai://",
    "tachyon://",
    "tdns://",
    "tg://",
    "mtproto://",
    "tailscale://",
    "ssh://",
    "shadowtls://",
    "juicity://",
    "brook://",
];

const PUBLIC_TEST_HOSTS: &[&str] = &[
    "gstatic.com",
    "www.gstatic.com",
    "cp.cloudflare.com",
    "cloudflare.com",
    "www.youtube.com",
    "youtube.com",
    "redirector.googlevideo.com",
    "discord.com",
    "core.telegram.org",
    "chatgpt.com",
    "ya.ru",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "77.88.8.8",
    "77.88.8.1",
    "9.9.9.9",
    "94.140.14.14",
    "speed.cloudflare.com",
    "proof.ovh.net",
    "speedtest.selectel.ru",
    "cachefly.cachefly.net",
];

const PUBLIC_TEST_URLS: &[&str] = &[
    "gstatic.com/generate_204",
    "cp.cloudflare.com/generate_204",
    "youtube.com/generate_204",
    "clients3.google.com/generate_204",
    "connectivitycheck.gstatic.com/generate_204",
];

/// Возвращает `true`, если строка относится к общеизвестным проверочным хостам/URL,
/// которые запрещено маскировать в режиме приватности (`Alt+P`).
pub fn is_public_test_target(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let no_query = without_scheme.split('?').next().unwrap_or(without_scheme);
    for u in PUBLIC_TEST_URLS {
        if no_query == *u || no_query.ends_with(u) {
            return true;
        }
    }
    let host_port = no_query.split('/').next().unwrap_or(no_query);
    let host = strip_port(host_port);
    PUBLIC_TEST_HOSTS.contains(&host)
}

fn strip_port(host_port: &str) -> &str {
    if let Some(rest) = host_port.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return &rest[..end];
    }
    if host_port.matches(':').count() == 1
        && let Some((h, _)) = host_port.rsplit_once(':')
    {
        return h;
    }
    host_port
}

pub fn mask_ip(ip: &str) -> String {
    let trimmed = ip.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if is_public_test_target(trimmed) {
        return trimmed.to_string();
    }
    if let Some((a, b)) = trimmed.split_once('.') {
        let rest_dots = b.matches('.').count();
        if rest_dots == 2 {
            let last = b.rsplit('.').next().unwrap_or("***");
            return format!("{a}.***.***.{last}");
        }
    }
    if trimmed.contains(':') {
        let first = trimmed.split(':').next().unwrap_or("****");
        return format!("{first}:****:****");
    }
    mask_host(trimmed)
}

pub fn mask_host(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if is_public_test_target(trimmed) {
        return trimmed.to_string();
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return mask_ip(trimmed);
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() >= 2 {
        let first = parts[0];
        let tld = parts[parts.len() - 1];
        let prefix: String = first.chars().take(2).collect();
        return format!("{prefix}***.{tld}");
    }
    mask_token(trimmed)
}

pub fn mask_url(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if is_public_test_target(trimmed) {
        return trimmed.to_string();
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let host_part = rest.split(['/', '?', '#']).next().unwrap_or("");
        let masked_host = if let Some((_, after_at)) = host_part.rsplit_once('@') {
            format!("***@{}", mask_host(strip_port(after_at)))
        } else {
            mask_host(strip_port(host_part))
        };
        return format!("{scheme}://{masked_host}/***");
    }
    mask_host(trimmed)
}

#[allow(dead_code)]
pub fn mask_node_name(name: &str, index: usize) -> String {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return format!("Узел #{}", index + 1);
    }
    format!("Узел #{}", index + 1)
}

pub fn mask_geo_label(country: &str, city: &str, isp: &str) -> (String, String, String) {
    let c = if country.trim().is_empty() {
        "—".to_string()
    } else {
        "•••".to_string()
    };
    let ct = if city.trim().is_empty() {
        String::new()
    } else {
        "••••••".to_string()
    };
    let i = if isp.trim().is_empty() {
        String::new()
    } else {
        "Скрыто (Alt+P)".to_string()
    };
    (c, ct, i)
}

pub fn mask_token(raw: &str) -> String {
    let chars: Vec<char> = raw.trim().chars().collect();
    if chars.is_empty() {
        return String::new();
    }
    if chars.len() <= 4 {
        return "****".to_string();
    }
    let head: String = chars[..2].iter().collect();
    let tail: String = chars[chars.len() - 2..].iter().collect();
    format!("{head}***{tail}")
}

pub fn extract_proxy_uri_scheme(raw: &str) -> Option<&'static str> {
    let clean = raw.trim().trim_matches(|c: char| {
        matches!(
            c,
            ',' | ';' | ')' | '(' | '"' | '\'' | ']' | '[' | '<' | '>'
        )
    });
    let lower = clean.to_ascii_lowercase();
    PROXY_URI_SCHEMES
        .iter()
        .find(|&&scheme| lower.starts_with(scheme))
        .map(|&scheme| scheme.trim_end_matches("://"))
}

pub fn redact_proxy_uri(raw: &str) -> String {
    if let Some(scheme) = extract_proxy_uri_scheme(raw) {
        return format!("{scheme}://<redacted>");
    }
    mask_url(raw)
}

fn looks_like_raw_config(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("[interface]")
        || lower.contains("privatekey")
        || lower.contains("-----begin ")
        || lower.contains("presharedkey")
}

fn redact_inline_uuids(text: &str) -> String {
    static UUID_RE: OnceLock<Regex> = OnceLock::new();
    let re = UUID_RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
            .expect("valid uuid regex")
    });
    re.replace_all(text, "<uuid>").into_owned()
}

/// Маскирует IP-адреса, bearer/token параметры, UUID и URI секреты в строке лога.
pub fn redact_log_line(line: &str) -> String {
    if looks_like_raw_config(line) {
        return "[REDACTED_CONFIG]".to_string();
    }
    let mut out = String::with_capacity(line.len());
    let mut prev_was_bearer = false;
    for (idx, word) in line.split(' ').enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let clean = word.trim_matches(|c: char| {
            matches!(
                c,
                ',' | ';' | ')' | '(' | '"' | '\'' | ']' | '[' | '<' | '>'
            )
        });
        if prev_was_bearer && !clean.is_empty() {
            out.push_str(&word.replace(clean, "****"));
            prev_was_bearer = false;
            continue;
        }
        prev_was_bearer = false;

        if is_public_test_target(clean) || is_public_test_target(word) {
            out.push_str(word);
            continue;
        }
        if extract_proxy_uri_scheme(clean).is_some() {
            out.push_str(&word.replace(clean, &redact_proxy_uri(clean)));
            continue;
        }
        let lower_clean = clean.to_ascii_lowercase();
        if lower_clean.starts_with("http://") || lower_clean.starts_with("https://") {
            out.push_str(&word.replace(clean, &mask_url(clean)));
            continue;
        }
        if lower_clean == "bearer" || lower_clean == "bearer:" {
            prev_was_bearer = true;
            out.push_str(word);
            continue;
        }
        if let Some((k, v)) = word.split_once('=')
            && is_sensitive_key(k.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_'))
            && !v.is_empty()
        {
            out.push_str(k);
            out.push('=');
            out.push_str(&mask_token(v));
            continue;
        }
        let clean_no_port = strip_port(clean);
        if let Ok(ip) = clean_no_port.parse::<std::net::IpAddr>()
            && !ip.is_loopback()
            && !ip.is_unspecified()
            && !is_public_test_target(clean_no_port)
        {
            let masked = mask_ip(clean_no_port);
            out.push_str(&word.replace(clean_no_port, &masked));
            continue;
        }
        out.push_str(word);
    }
    redact_inline_uuids(&out)
}

fn is_sensitive_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    matches!(
        k.as_str(),
        "uuid"
            | "password"
            | "secret"
            | "private_key"
            | "public_key"
            | "short_id"
            | "psk"
            | "token"
            | "auth"
            | "bearer"
            | "key"
            | "key_id"
            | "api_key"
            | "hwid"
            | "clash_api_secret"
            | "url"
            | "raw_uri"
            | "server"
            | "custom_dns"
            | "trusted_wifi_ssids"
            | "vless"
            | "uri"
            | "uris"
            | "link"
            | "links"
            | "subscription_url"
            | "resolved_url"
            | "support_url"
            | "web_page_url"
            | "announce"
            | "handle"
            | "ip"
            | "exit_ip"
            | "public_ip"
            | "host"
            | "hostname"
            | "address"
            | "override_address"
            | "dns_overrides"
            | "dns_corp_domains"
            | "dns_response_spoof_ips"
            | "adblock_custom_urls"
            | "user"
            | "username"
            | "login"
            | "pass"
            | "passphrase"
            | "auth_key"
            | "pre_shared_key"
            | "peer_public_key"
            | "client_secret"
            | "access_token"
            | "refresh_token"
            | "cookie"
            | "authorization"
            | "pbk"
            | "sid"
            | "spx"
            | "sni"
            | "peer"
            | "endpoint"
            | "endpoints"
    )
}

fn redact_sensitive_string(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() || is_public_test_target(trimmed) {
        return s.to_string();
    }
    if extract_proxy_uri_scheme(trimmed).is_some() {
        return redact_proxy_uri(trimmed);
    }
    if looks_like_raw_config(s) {
        return "[REDACTED_CONFIG]".to_string();
    }
    if s.contains("://") {
        return mask_url(s);
    }
    mask_token(s)
}

/// Рекурсивно очищает чувствительные поля и значения в JSON для безопасного экспорта в Support Bundle.
pub fn redact_json_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    match v {
                        Value::String(s) if !s.is_empty() => {
                            *s = redact_sensitive_string(s);
                        }
                        Value::Array(arr) => {
                            for item in arr.iter_mut() {
                                if let Value::String(s) = item {
                                    if !s.is_empty() {
                                        *s = redact_sensitive_string(s);
                                    }
                                } else {
                                    redact_json_value(item);
                                }
                            }
                        }
                        Value::Object(_) => redact_json_value(v),
                        _ => {}
                    }
                } else {
                    redact_json_value(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                redact_json_value(item);
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || is_public_test_target(trimmed) {
                return;
            }
            if extract_proxy_uri_scheme(trimmed).is_some() {
                *s = redact_proxy_uri(trimmed);
            } else if looks_like_raw_config(s) {
                *s = "[REDACTED_CONFIG]".to_string();
            } else {
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("http://") || lower.starts_with("https://") {
                    *s = mask_url(trimmed);
                } else if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        *s = mask_ip(trimmed);
                    }
                } else {
                    *s = redact_log_line(s);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_public_test_targets() {
        assert!(is_public_test_target(
            "https://www.gstatic.com/generate_204"
        ));
        assert!(is_public_test_target(
            "https://cp.cloudflare.com/generate_204"
        ));
        assert!(is_public_test_target("ya.ru"));
        assert!(is_public_test_target("1.1.1.1"));
        assert_eq!(
            mask_url("https://www.gstatic.com/generate_204"),
            "https://www.gstatic.com/generate_204"
        );
        assert_eq!(mask_ip("1.1.1.1"), "1.1.1.1");
        assert_eq!(mask_host("ya.ru"), "ya.ru");
    }

    #[test]
    fn masks_private_ips_urls_and_secrets() {
        assert_eq!(mask_ip("203.0.113.45"), "203.***.***.45");
        assert_eq!(mask_host("edge.myvpn-node.example"), "ed***.example");
        assert_eq!(
            mask_url("https://sub.private-domain.net/token123"),
            "https://su***.net/***"
        );
        let log = "connect vless://abc@198.51.100.77:443?uuid=1234567890 to 198.51.100.77 ok";
        let red = redact_log_line(log);
        assert!(!red.contains("198.51.100.77"));
        assert!(!red.contains("1234567890"));
    }

    #[test]
    fn redacts_json_preserving_public_hosts() {
        let mut val = serde_json::json!({
            "server": "198.51.100.22",
            "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            "balancer_url": "https://www.gstatic.com/generate_204",
            "url": "https://panel.secret.example/sub/xyz"
        });
        redact_json_value(&mut val);
        assert_ne!(val["server"], "198.51.100.22");
        assert_ne!(val["uuid"], "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert_eq!(val["balancer_url"], "https://www.gstatic.com/generate_204");
        assert_eq!(val["url"], "https://pa***.example/***");
    }
}
