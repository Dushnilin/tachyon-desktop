//! Сетевые утилиты: определение текущего Wi-Fi SSID, автоподбор MTU (MtuAutoScan)
//! и двухфазный бенчмарк DNS-резолверов с итоговой рекомендацией.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Извлекает текущий активный Wi-Fi SSID (Windows / Linux / macOS).
pub fn detect_current_wifi_ssid() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        let out = Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        parse_netsh_wlan_ssid(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("nmcli")
            .args(["-t", "-f", "active,ssid", "dev", "wifi"])
            .output()
            && out.status.success()
            && let Some(s) = parse_nmcli_ssid(&String::from_utf8_lossy(&out.stdout))
        {
            return Some(s);
        }
        if let Ok(out) = Command::new("iwgetid").arg("-r").output()
            && out.status.success()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("networksetup")
            .args(["-getairportnetwork", "en0"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        return parse_macos_airport_ssid(&String::from_utf8_lossy(&out.stdout));
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

pub fn parse_netsh_wlan_ssid(stdout: &str) -> Option<String> {
    let mut connected = false;
    let mut ssid = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("state") || lower.starts_with("состояние") {
            let val = trimmed
                .split_once(':')
                .map(|x| x.1.trim().to_ascii_lowercase())
                .unwrap_or_default();
            connected = !val.contains("disconnected")
                && !val.contains("отключ")
                && (val.contains("connected") || val.contains("подключ"));
            continue;
        }
        if lower.starts_with("bssid") || lower.starts_with("ap bssid") {
            continue;
        }
        if lower.starts_with("ssid")
            && let Some((_, val)) = trimmed.split_once(':')
        {
            let v = val.trim();
            if !v.is_empty() {
                ssid = Some(v.to_string());
            }
        }
    }
    if connected { ssid } else { None }
}

#[allow(dead_code)]
pub fn parse_nmcli_ssid(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("yes:")
            .or_else(|| trimmed.strip_prefix("да:"))
        {
            let s = rest.trim();
            if !s.is_empty() {
                return Some(s.to_string());
            }
        }
    }
    None
}

#[allow(dead_code)]
pub fn parse_macos_airport_ssid(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some((_, val)) = trimmed.split_once(':') {
            let s = val.trim();
            if !s.is_empty()
                && !s.eq_ignore_ascii_case("You are not associated with an AirPort network.")
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtuProbePoint {
    pub mtu: u32,
    pub payload_size: u32,
    pub ok: bool,
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtuScanResult {
    pub target_host: String,
    pub recommended_mtu: u32,
    pub probes: Vec<MtuProbePoint>,
}

/// Определяет максимальный проходящий MTU без фрагментации (`1460..1280`).
pub async fn scan_optimal_mtu(target_host: &str) -> MtuScanResult {
    let host = if target_host.trim().is_empty() {
        "1.1.1.1".to_string()
    } else {
        target_host.trim().to_string()
    };
    let candidates: [u32; 8] = [1460, 1440, 1420, 1400, 1380, 1360, 1320, 1280];
    let mut probes = Vec::with_capacity(candidates.len());
    let mut recommended = 1280u32;

    for mtu in candidates {
        let payload = mtu.saturating_sub(28);
        let host_cl = host.clone();
        let sw = Instant::now();
        let ok = tokio::task::spawn_blocking(move || ping_df_once(&host_cl, payload))
            .await
            .unwrap_or(false);
        let rtt = ok.then(|| sw.elapsed().as_millis() as u64);
        if ok && recommended == 1280 && mtu > recommended {
            recommended = mtu;
        }
        probes.push(MtuProbePoint {
            mtu,
            payload_size: payload,
            ok,
            rtt_ms: rtt,
        });
    }

    if let Some(best) = probes.iter().filter(|p| p.ok).map(|p| p.mtu).max() {
        recommended = best;
    }

    MtuScanResult {
        target_host: host,
        recommended_mtu: recommended,
        probes,
    }
}

fn ping_df_once(host: &str, payload: u32) -> bool {
    let p_str = payload.to_string();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        Command::new("ping")
            .args(["-n", "1", "-w", "1200", "-f", "-l", &p_str, host])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(target_os = "linux")]
    {
        return Command::new("ping")
            .args(["-c", "1", "-W", "2", "-M", "do", "-s", &p_str, host])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    }
    #[cfg(target_os = "macos")]
    {
        return Command::new("ping")
            .args(["-c", "1", "-W", "1500", "-D", "-s", &p_str, host])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (host, p_str);
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsBenchRow {
    pub id: String,
    pub label: String,
    pub transport: String,
    pub address: String,
    pub phase: u8,
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecommendation {
    pub primary_id: String,
    pub primary_label: String,
    pub primary_transport: String,
    pub primary_address: String,
    pub bootstrap_ip: String,
    pub rtt_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwoPhaseDnsBenchReport {
    pub rows: Vec<DnsBenchRow>,
    pub recommendation: Option<DnsRecommendation>,
}

fn build_dns_query_packet(host: &str, tx_id: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.split('.') {
        let bytes = label.as_bytes();
        pkt.push(bytes.len().min(63) as u8);
        pkt.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

async fn probe_udp_dns(ip: Ipv4Addr, query_domain: &str) -> Result<u64, String> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(|e| e.to_string())?;
    let target = SocketAddr::new(IpAddr::V4(ip), 53);
    let pkt = build_dns_query_packet(query_domain, 0x4A21);
    let sw = Instant::now();
    sock.send_to(&pkt, target)
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 512];
    let recv = tokio::time::timeout(Duration::from_millis(1600), sock.recv_from(&mut buf))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    if recv.0 < 12 || buf[0] != 0x4A || buf[1] != 0x21 {
        return Err("invalid dns reply".to_string());
    }
    Ok(sw.elapsed().as_millis() as u64)
}

async fn probe_tcp_port(host: &str, port: u16) -> Result<u64, String> {
    let addr = format!("{host}:{port}");
    let sw = Instant::now();
    let stream = tokio::time::timeout(Duration::from_millis(2000), TcpStream::connect(&addr))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| e.to_string())?;
    drop(stream);
    Ok(sw.elapsed().as_millis() as u64)
}

/// Двухфазный DNS-бенчмарк:
/// Фаза 1 — быстрые UDP-резолверы (выбор bootstrap).
/// Фаза 2 — шифрованные DoH / DoT-резолверы + итоговая рекомендация.
pub async fn run_two_phase_dns_benchmark() -> TwoPhaseDnsBenchReport {
    let phase1_candidates: &[(&str, &str, Ipv4Addr)] = &[
        (
            "cloudflare_udp",
            "Cloudflare UDP",
            Ipv4Addr::new(1, 1, 1, 1),
        ),
        ("google_udp", "Google UDP", Ipv4Addr::new(8, 8, 8, 8)),
        ("quad9_udp", "Quad9 UDP", Ipv4Addr::new(9, 9, 9, 9)),
        ("adguard_udp", "AdGuard UDP", Ipv4Addr::new(94, 140, 14, 14)),
        ("yandex_udp", "Yandex UDP", Ipv4Addr::new(77, 88, 8, 8)),
        ("comss_udp", "Comss UDP", Ipv4Addr::new(83, 220, 169, 155)),
    ];

    let mut futs1 = Vec::new();
    for &(id, label, ip) in phase1_candidates {
        futs1.push(async move {
            let res = probe_udp_dns(ip, "ya.ru").await;
            DnsBenchRow {
                id: id.to_string(),
                label: label.to_string(),
                transport: "udp".to_string(),
                address: ip.to_string(),
                phase: 1,
                ok: res.is_ok(),
                rtt_ms: res.as_ref().ok().copied(),
                detail: match res {
                    Ok(ms) => format!("{ms} мс"),
                    Err(e) => e,
                },
            }
        });
    }
    let mut rows = futures_join_all(futs1).await;

    let bootstrap_ip = rows
        .iter()
        .filter(|r| r.phase == 1 && r.ok)
        .min_by_key(|r| r.rtt_ms.unwrap_or(u64::MAX))
        .map(|r| r.address.clone())
        .unwrap_or_else(|| "77.88.8.8".to_string());

    // Фаза 2: шифрованные DoH / DoT
    let phase2_candidates: &[(&str, &str, &str, &str, &str, u16)] = &[
        (
            "cloudflare",
            "Cloudflare DoH",
            "https",
            "https://1.1.1.1/dns-query",
            "1.1.1.1",
            443,
        ),
        (
            "google",
            "Google DoH",
            "https",
            "https://8.8.8.8/dns-query",
            "8.8.8.8",
            443,
        ),
        (
            "quad9",
            "Quad9 DoH",
            "https",
            "https://9.9.9.9/dns-query",
            "9.9.9.9",
            443,
        ),
        (
            "adguard",
            "AdGuard DoH",
            "https",
            "https://dns.adguard-dns.com/dns-query",
            "94.140.14.14",
            443,
        ),
        (
            "yandex",
            "Yandex DoH",
            "https",
            "https://common.dot.dns.yandex.net/dns-query",
            "77.88.8.8",
            443,
        ),
        (
            "cloudflare_dot",
            "Cloudflare DoT",
            "tls",
            "tls://1.1.1.1",
            "1.1.1.1",
            853,
        ),
    ];

    let mut futs2 = Vec::new();
    for &(id, label, transport, address, probe_host, port) in phase2_candidates {
        futs2.push(async move {
            let res = probe_tcp_port(probe_host, port).await;
            DnsBenchRow {
                id: id.to_string(),
                label: label.to_string(),
                transport: transport.to_string(),
                address: address.to_string(),
                phase: 2,
                ok: res.is_ok(),
                rtt_ms: res.as_ref().ok().copied(),
                detail: match res {
                    Ok(ms) => format!("{ms} мс"),
                    Err(e) => e,
                },
            }
        });
    }
    let phase2_rows = futures_join_all(futs2).await;
    rows.extend(phase2_rows);

    let best_p2 = rows
        .iter()
        .filter(|r| r.phase == 2 && r.ok)
        .min_by_key(|r| r.rtt_ms.unwrap_or(u64::MAX))
        .cloned();
    let best_any = best_p2.or_else(|| {
        rows.iter()
            .filter(|r| r.ok)
            .min_by_key(|r| r.rtt_ms.unwrap_or(u64::MAX))
            .cloned()
    });

    let recommendation = best_any.map(|best| DnsRecommendation {
        primary_id: best.id,
        primary_label: best.label,
        primary_transport: best.transport,
        primary_address: best.address,
        bootstrap_ip,
        rtt_ms: best.rtt_ms.unwrap_or(0),
    });

    TwoPhaseDnsBenchReport {
        rows,
        recommendation,
    }
}

async fn futures_join_all<F, T>(futs: Vec<F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let handles: Vec<_> = futs.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(v) = h.await {
            out.push(v);
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredTachyonRouter {
    pub service: String,
    pub version: String,
    pub model: String,
    pub lan_ip: String,
    pub panel_port: u16,
    pub ticket_endpoint: String,
}

pub fn parse_discovery_http_response(
    probe_ip: &str,
    raw_http: &str,
) -> Option<DiscoveredTachyonRouter> {
    let body = raw_http
        .split_once("\r\n\r\n")
        .or_else(|| raw_http.split_once("\n\n"))
        .map(|(_, b)| b.trim())
        .unwrap_or(raw_http.trim());
    let val: serde_json::Value = serde_json::from_str(body).ok()?;
    let service = val
        .get("service")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if service != "tachyon-router" {
        return None;
    }
    Some(DiscoveredTachyonRouter {
        service,
        version: val
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        model: val
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or("Tachyon Router")
            .to_string(),
        lan_ip: val
            .get("lan_ip")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(probe_ip)
            .to_string(),
        panel_port: val
            .get("panel_port")
            .and_then(|v| v.as_u64())
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(1680),
        ticket_endpoint: val
            .get("ticket_endpoint")
            .and_then(|v| v.as_str())
            .unwrap_or("/api/ticket/export")
            .to_string(),
    })
}

pub fn detect_default_gateway_ipv4() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = Command::new("route")
            .args(["print", "0.0.0.0"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 3
                && cols[0] == "0.0.0.0"
                && cols[1] == "0.0.0.0"
                && cols[2].parse::<Ipv4Addr>().is_ok()
            {
                return Some(cols[2].to_string());
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if let Some(pos) = cols.iter().position(|&c| c == "via")
                && let Some(gw) = cols.get(pos + 1)
                && gw.parse::<Ipv4Addr>().is_ok()
            {
                return Some((*gw).to_string());
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some((_, gw)) = line.trim().split_once("gateway:") {
                let candidate = gw.trim();
                if candidate.parse::<Ipv4Addr>().is_ok() {
                    return Some(candidate.to_string());
                }
            }
        }
        None
    }
}

async fn probe_router_discovery(ip: String) -> Option<DiscoveredTachyonRouter> {
    let addr: SocketAddr = format!("{ip}:1680").parse().ok()?;
    let fut = async move {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        let req = format!(
            "GET /api/discovery HTTP/1.1\r\nHost: {ip}:1680\r\nConnection: close\r\nUser-Agent: tachyon-desktop\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 1024];
        while buf.len() < 8192 {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let raw = String::from_utf8_lossy(&buf);
        parse_discovery_http_response(&ip, &raw)
    };
    tokio::time::timeout(Duration::from_millis(800), fut)
        .await
        .ok()
        .flatten()
}

/// Ищет роутер Tachyon в локальной сети по порту `:1680/api/discovery` с таймаутом 800 мс.
pub async fn discover_tachyon_router() -> Option<DiscoveredTachyonRouter> {
    let mut candidates: Vec<String> = Vec::new();
    if let Some(gw) = detect_default_gateway_ipv4() {
        candidates.push(gw);
    }
    for ip in ["192.168.1.1", "192.168.0.1", "10.0.0.1"] {
        if !candidates.iter().any(|existing| existing == ip) {
            candidates.push(ip.to_string());
        }
    }
    let futs: Vec<_> = candidates.into_iter().map(probe_router_discovery).collect();
    let results = futures_join_all(futs).await;
    results.into_iter().flatten().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_platform_wifi_outputs() {
        let win_out = "\
Name                   : Wi-Fi
State                  : connected
SSID                   : HomeRouter_5G
BSSID                  : aa:bb:cc:dd:ee:ff
";
        assert_eq!(
            parse_netsh_wlan_ssid(win_out).as_deref(),
            Some("HomeRouter_5G")
        );

        let win_disconn = "\
State                  : disconnected
SSID                   : HomeRouter_5G
";
        assert_eq!(parse_netsh_wlan_ssid(win_disconn), None);

        let nmcli = "no:GuestNet\nyes:Office_WiFi\n";
        assert_eq!(parse_nmcli_ssid(nmcli).as_deref(), Some("Office_WiFi"));

        let mac = "Current Wi-Fi Network: MyHomeSSID\n";
        assert_eq!(parse_macos_airport_ssid(mac).as_deref(), Some("MyHomeSSID"));
    }

    #[test]
    fn builds_valid_dns_query_packet() {
        let pkt = build_dns_query_packet("ya.ru", 0x1234);
        assert!(pkt.len() > 16);
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(pkt[12], 2);
        assert_eq!(&pkt[13..15], b"ya");
    }

    #[test]
    fn parses_router_discovery_http_response() {
        let http = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"service\":\"tachyon-router\",\"version\":\"2.0.0-rc.7\",\"model\":\"GL-MT6000\",\"lan_ip\":\"192.168.1.1\",\"panel_port\":1680,\"ticket_endpoint\":\"/api/ticket/export\"}";
        let d = parse_discovery_http_response("192.168.1.1", http).expect("discovered");
        assert_eq!(d.lan_ip, "192.168.1.1");
        assert_eq!(d.version, "2.0.0-rc.7");
        assert_eq!(d.model, "GL-MT6000");
        assert_eq!(d.panel_port, 1680);
    }
}
