use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::Value;
use tokio::net::UdpSocket;

pub const CLOCK_SKEW_THRESHOLD_SECS: i64 = 30;
const NTP_UNIX_EPOCH_OFFSET: f64 = 2_208_988_800.0;
const NTP_PROBE_TIMEOUT: Duration = Duration::from_millis(2500);

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    Some(days)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Строгий парсер RFC 7231 IMF-fixdate (`Day, DD Mon YYYY HH:MM:SS GMT`) в Unix-секунды.
pub fn parse_http_date_unix_secs(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    let (_, rest) = trimmed.split_once(", ")?;
    let parts: Vec<&str> = rest.split(' ').collect();
    if parts.len() != 5 || parts[4] != "GMT" {
        return None;
    }
    if parts[0].len() != 2 || parts[2].len() != 4 {
        return None;
    }
    let day: u32 = parts[0].parse().ok()?;
    let month: u32 = match parts[1] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[2].parse().ok()?;
    if year < 1970 || day < 1 || day > days_in_month(year, month)? {
        return None;
    }
    let time_parts: Vec<&str> = parts[3].split(':').collect();
    if time_parts.len() != 3 || time_parts.iter().any(|p| p.len() != 2) {
        return None;
    }
    let hour: u32 = time_parts[0].parse().ok()?;
    let minute: u32 = time_parts[1].parse().ok()?;
    let second: u32 = time_parts[2].parse().ok()?;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn write_ntp_timestamp(dst: &mut [u8], ntp_secs: f64) {
    let whole = ntp_secs.max(0.0).floor();
    let frac = ((ntp_secs.max(0.0) - whole) * 4_294_967_296.0).floor();
    dst[0..4].copy_from_slice(&(whole as u32).to_be_bytes());
    dst[4..8].copy_from_slice(&(frac as u32).to_be_bytes());
}

/// Формирует ответ NTPv4 server (mode 4) на клиентский 48-байтный запрос (mode 3).
pub fn build_ntp_reply_packet(query: &[u8], unix_secs: f64) -> Option<[u8; 48]> {
    if query.len() != 48 || (query[0] & 0x07) != 3 || !unix_secs.is_finite() {
        return None;
    }
    let mut reply = [0u8; 48];
    reply[0] = 0x24; // LI=0, VN=4, Mode=4 (server)
    reply[1] = 2; // Stratum 2
    reply[2] = query[2]; // Poll interval
    reply[3] = (-10i8) as u8; // Precision ~1 ms
    reply[24..32].copy_from_slice(&query[40..48]); // Originate timestamp
    let ntp_secs = unix_secs + NTP_UNIX_EPOCH_OFFSET;
    write_ntp_timestamp(&mut reply[16..24], ntp_secs); // Reference timestamp
    write_ntp_timestamp(&mut reply[32..40], ntp_secs); // Receive timestamp
    write_ntp_timestamp(&mut reply[40..48], ntp_secs); // Transmit timestamp
    Some(reply)
}

pub fn config_has_vmess_outbound(root: &Value) -> bool {
    root.get("outbounds")
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|ob| {
                ob.get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("vmess"))
            })
        })
}

pub fn should_enable_loopback_ntp(root: &Value, ntp_already_enabled: bool) -> bool {
    !ntp_already_enabled && config_has_vmess_outbound(root)
}

pub struct LoopbackNtpGuard {
    port: u16,
    stop_tx: tokio::sync::watch::Sender<bool>,
}

impl LoopbackNtpGuard {
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for LoopbackNtpGuard {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

/// Запускает локальный UDP NTP-сервер на `127.0.0.1:0` с базовым временем `base_unix_secs`.
/// Системные часы ОС не изменяются.
pub async fn start_loopback_ntp_with_base(base_unix_secs: f64) -> io::Result<LoopbackNtpGuard> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let port = socket.local_addr()?.port();
    let started = Instant::now();
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
                recv_res = socket.recv_from(&mut buf) => {
                    let Ok((n, peer)): io::Result<(usize, SocketAddr)> = recv_res else {
                        break;
                    };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let now_unix = base_unix_secs + started.elapsed().as_secs_f64();
                    if let Some(reply) = build_ntp_reply_packet(&buf[..n], now_unix) {
                        let _ = socket.send_to(&reply, peer).await;
                    }
                }
            }
        }
    });

    Ok(LoopbackNtpGuard { port, stop_tx })
}

/// Проверяет расхождение локальных часов по HTTPS-заголовку `Date` с `https://1.1.1.1/`.
/// Если расхождение >= 30 с, поднимает временный loopback NTP-сервер для дочернего ядра.
pub async fn maybe_start_loopback_ntp(proxy_port: Option<u16>) -> Option<LoopbackNtpGuard> {
    let resp = crate::http::fetch_url(
        "https://1.1.1.1/",
        "HEAD",
        &[("Cache-Control", "no-cache")],
        None,
        proxy_port,
        NTP_PROBE_TIMEOUT,
    )
    .await
    .ok()?;
    let date_hdr = resp.header("date")?;
    let remote_secs = parse_http_date_unix_secs(date_hdr)?;
    let local_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    if (remote_secs - local_secs).abs() < CLOCK_SKEW_THRESHOLD_SECS {
        return None;
    }
    start_loopback_ntp_with_base(remote_secs as f64).await.ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_http_date_parses_rfc7231_and_rejects_invalid() {
        assert_eq!(
            parse_http_date_unix_secs("Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(0)
        );
        assert_eq!(
            parse_http_date_unix_secs("Sat, 29 Feb 2020 12:34:56 GMT"),
            Some(1_582_979_696)
        );
        assert_eq!(
            parse_http_date_unix_secs("Fri, 25 Dec 2026 06:00:00 GMT"),
            Some(1_798_178_400)
        );
        assert!(parse_http_date_unix_secs("Mon, 29 Feb 2021 00:00:00 GMT").is_none());
        assert!(parse_http_date_unix_secs("Thu, 01 Jan 1970 00:00:00 UTC").is_none());
        assert!(parse_http_date_unix_secs("invalid").is_none());
        assert!(parse_http_date_unix_secs("Thu, 32 Jan 2026 00:00:00 GMT").is_none());
        assert!(parse_http_date_unix_secs("Thu, 01 Jan 2026 24:00:00 GMT").is_none());
    }

    #[test]
    fn build_ntp_reply_packet_sets_mode4_originate_and_timestamps() {
        let mut query = [0u8; 48];
        query[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
        query[2] = 6;
        query[40..48].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);

        let reply = build_ntp_reply_packet(&query, 1_700_000_000.5).expect("valid reply");
        assert_eq!(reply[0], 0x24);
        assert_eq!(reply[1], 2);
        assert_eq!(reply[2], 6);
        assert_eq!(reply[3], (-10i8) as u8);
        assert_eq!(&reply[24..32], &[1, 2, 3, 4, 5, 6, 7, 8]);

        let expected_whole = (1_700_000_000u32).wrapping_add(2_208_988_800u32);
        assert_eq!(
            u32::from_be_bytes(reply[40..44].try_into().unwrap()),
            expected_whole
        );
        assert_eq!(
            u32::from_be_bytes(reply[44..48].try_into().unwrap()),
            0x8000_0000
        );
        assert_eq!(&reply[16..24], &reply[40..48]);
        assert_eq!(&reply[32..40], &reply[40..48]);

        assert!(build_ntp_reply_packet(&[0u8; 47], 1_700_000_000.0).is_none());
        let mut bad_mode = query;
        bad_mode[0] = 0x24;
        assert!(build_ntp_reply_packet(&bad_mode, 1_700_000_000.0).is_none());
    }

    #[test]
    fn should_enable_loopback_ntp_only_for_vmess_when_ntp_disabled() {
        let vmess_cfg = json!({
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "vmess", "tag": "PROXY" }
            ]
        });
        let vless_cfg = json!({
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "vless", "tag": "PROXY" }
            ]
        });
        assert!(should_enable_loopback_ntp(&vmess_cfg, false));
        assert!(!should_enable_loopback_ntp(&vmess_cfg, true));
        assert!(!should_enable_loopback_ntp(&vless_cfg, false));
    }

    #[tokio::test]
    async fn loopback_ntp_guard_serves_valid_udp_reply_and_stops_on_drop() {
        let base_unix = 1_700_000_000.0;
        let guard = start_loopback_ntp_with_base(base_unix)
            .await
            .expect("start loopback ntp");
        let port = guard.port();
        assert!(port > 0);

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
        let mut query = [0u8; 48];
        query[0] = 0x23;
        query[2] = 4;
        query[40..48].copy_from_slice(&[9, 8, 7, 6, 5, 4, 3, 2]);
        client
            .send_to(&query, ("127.0.0.1", port))
            .await
            .expect("send query");

        let mut resp = [0u8; 48];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut resp))
            .await
            .expect("recv timeout")
            .expect("recv ok");
        assert_eq!(n, 48);
        assert_eq!(resp[0], 0x24);
        assert_eq!(&resp[24..32], &[9, 8, 7, 6, 5, 4, 3, 2]);
        let tx_whole = u32::from_be_bytes(resp[40..44].try_into().unwrap());
        let expected_base = (base_unix as u32).wrapping_add(2_208_988_800u32);
        assert!(tx_whole >= expected_base && tx_whole <= expected_base + 5);

        drop(guard);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
