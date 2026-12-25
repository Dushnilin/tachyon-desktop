use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use core_runtime::http_client::Url;
use core_runtime::inbound::AnyStream;
use core_runtime::tls_client::wrap_probe_stream;
use flate2::read::GzDecoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[allow(dead_code)]
impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lower))
            .map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

const MAX_CHUNK_HEADER_LEN: usize = 1024;
const MAX_CONNECT_HEADER_LEN: usize = 8192;
const DNS_RACE_HEAD_START: Duration = Duration::from_millis(250);
const RESOLVED_IP_CACHE_TTL: Duration = Duration::from_secs(3600);
const RESOLVED_IP_CACHE_MAX: usize = 128;

#[derive(Clone, Debug)]
struct CachedIpEntry {
    ip: IpAddr,
    expires_at: Instant,
}

#[derive(Default)]
struct ResolvedIpCache {
    entries: HashMap<String, CachedIpEntry>,
}

impl ResolvedIpCache {
    fn get_at(&self, host: &str, now: Instant) -> Option<IpAddr> {
        let key = host.to_ascii_lowercase();
        let entry = self.entries.get(&key)?;
        if entry.expires_at > now {
            Some(entry.ip)
        } else {
            None
        }
    }

    fn insert_at(&mut self, host: &str, ip: IpAddr, now: Instant) {
        let key = host.to_ascii_lowercase();
        self.entries.retain(|_, v| v.expires_at > now);
        if self.entries.len() >= RESOLVED_IP_CACHE_MAX
            && !self.entries.contains_key(&key)
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(
            key,
            CachedIpEntry {
                ip,
                expires_at: now + RESOLVED_IP_CACHE_TTL,
            },
        );
    }
}

fn resolved_ip_cache() -> &'static Mutex<ResolvedIpCache> {
    static CACHE: OnceLock<Mutex<ResolvedIpCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ResolvedIpCache::default()))
}

fn cached_ip_get(host: &str) -> Option<IpAddr> {
    resolved_ip_cache()
        .lock()
        .ok()
        .and_then(|c| c.get_at(host, Instant::now()))
}

fn cached_ip_set(host: &str, ip: IpAddr) {
    if let Ok(mut c) = resolved_ip_cache().lock() {
        c.insert_at(host, ip, Instant::now());
    }
}

fn build_dial_candidates(fresh: &[IpAddr], cached: Option<IpAddr>, port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(fresh.len() + usize::from(cached.is_some()));
    for &ip in fresh {
        let sa = SocketAddr::new(ip, port);
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    if let Some(ip) = cached {
        let sa = SocketAddr::new(ip, port);
        if !out.contains(&sa) {
            out.push(sa);
        }
    }
    out
}

async fn try_connect_addrs(addrs: &[SocketAddr], deadline: Instant) -> io::Result<TcpStream> {
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no resolved addresses");
    let total = addrs.len();
    for (idx, &addr) in addrs.iter().enumerate() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect timeout",
            ));
        }
        // Не даём первому недоступному адресу (например IPv6 без маршрута) съесть весь таймаут.
        let budget = if idx + 1 < total {
            rem.min(Duration::from_millis(1200))
        } else {
            rem
        };
        match tokio::time::timeout(budget, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(e)) => last_err = e,
            Err(_) => {
                last_err = io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout");
                if idx + 1 == total {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

async fn connect_direct_with_dns_race(
    raw_host: &str,
    port: u16,
    timeout: Duration,
) -> io::Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    if let Ok(ip) = raw_host.parse::<IpAddr>() {
        return tokio::time::timeout(timeout, TcpStream::connect(SocketAddr::new(ip, port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TCP connect timeout"))?;
    }

    let cached_ip = cached_ip_get(raw_host);
    let Some(cached) = cached_ip else {
        let resolved = tokio::time::timeout(timeout, tokio::net::lookup_host((raw_host, port)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timeout"))??;
        let fresh: Vec<IpAddr> = resolved.map(|sa| sa.ip()).collect();
        let candidates = build_dial_candidates(&fresh, None, port);
        let tcp = try_connect_addrs(&candidates, deadline).await?;
        if let Ok(peer) = tcp.peer_addr() {
            cached_ip_set(raw_host, peer.ip());
        }
        return Ok(tcp);
    };

    // Даём системному DNS 250 мс форы; если он задерживается, пробуем последний рабочий IP,
    // сохраняя исходный домен для SNI и заголовка Host.
    let head_start = DNS_RACE_HEAD_START.min(timeout);
    let mut lookup = Box::pin(tokio::net::lookup_host((raw_host, port)));
    match tokio::time::timeout(head_start, &mut lookup).await {
        Ok(Ok(resolved)) => {
            let fresh: Vec<IpAddr> = resolved.map(|sa| sa.ip()).collect();
            let candidates = build_dial_candidates(&fresh, Some(cached), port);
            let tcp = try_connect_addrs(&candidates, deadline).await?;
            if let Ok(peer) = tcp.peer_addr() {
                cached_ip_set(raw_host, peer.ip());
            }
            Ok(tcp)
        }
        Ok(Err(_)) => {
            let tcp = try_connect_addrs(&[SocketAddr::new(cached, port)], deadline).await?;
            if let Ok(peer) = tcp.peer_addr() {
                cached_ip_set(raw_host, peer.ip());
            }
            Ok(tcp)
        }
        Err(_) => {
            let rem = deadline.saturating_duration_since(Instant::now());
            let cached_budget = rem.min(Duration::from_secs(3));
            if let Ok(Ok(tcp)) = tokio::time::timeout(
                cached_budget,
                TcpStream::connect(SocketAddr::new(cached, port)),
            )
            .await
            {
                return Ok(tcp);
            }
            let rem_after = deadline.saturating_duration_since(Instant::now());
            if rem_after.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "TCP connect timeout",
                ));
            }
            let resolved = tokio::time::timeout(rem_after, lookup)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS lookup timeout"))??;
            let fresh: Vec<IpAddr> = resolved.map(|sa| sa.ip()).collect();
            let candidates = build_dial_candidates(&fresh, None, port);
            let tcp = try_connect_addrs(&candidates, deadline).await?;
            if let Ok(peer) = tcp.peer_addr() {
                cached_ip_set(raw_host, peer.ip());
            }
            Ok(tcp)
        }
    }
}
const CLASH_MAX_BYTES: usize = 16 * 1024 * 1024;

fn format_host_port_for_http(host: &str, port: u16) -> String {
    let bare = host.trim_matches(|c| c == '[' || c == ']');
    if bare.contains(':') {
        format!("[{bare}]:{port}")
    } else {
        format!("{bare}:{port}")
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.secure == b.secure && a.port == b.port && a.host.eq_ignore_ascii_case(&b.host)
}

async fn connect_stream(
    url: &Url,
    proxy_port: Option<u16>,
    timeout: Duration,
) -> io::Result<AnyStream> {
    let raw_host = url.host.trim_matches(|c| c == '[' || c == ']');
    if let Some(pport) = proxy_port {
        let mut tcp = tokio::time::timeout(timeout, TcpStream::connect(("127.0.0.1", pport)))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy connect timeout"))??;
        let _ = tcp.set_nodelay(true);

        if url.secure {
            let hp = format_host_port_for_http(raw_host, url.port);
            let connect_req = format!(
                "CONNECT {hp} HTTP/1.1\r\nHost: {hp}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
            );
            tokio::time::timeout(timeout, async {
                tcp.write_all(connect_req.as_bytes()).await?;
                tcp.flush().await
            })
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "proxy CONNECT write timeout")
            })??;

            let mut hdr_buf = Vec::with_capacity(512);
            tokio::time::timeout(timeout, async {
                let mut b = [0u8; 1];
                loop {
                    let n = tcp.read(&mut b).await?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "proxy closed during CONNECT",
                        ));
                    }
                    hdr_buf.push(b[0]);
                    if hdr_buf.ends_with(b"\r\n\r\n") {
                        return Ok(());
                    }
                    if hdr_buf.len() >= MAX_CONNECT_HEADER_LEN {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "proxy CONNECT headers too large",
                        ));
                    }
                }
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy CONNECT read timeout"))??;

            let status_line = String::from_utf8_lossy(&hdr_buf);
            if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200")
            {
                return Err(io::Error::other(format!(
                    "proxy CONNECT failed: {}",
                    status_line.lines().next().unwrap_or("bad status")
                )));
            }
            tokio::time::timeout(timeout, wrap_probe_stream(tcp, raw_host))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))?
        } else {
            Ok(Box::new(tcp))
        }
    } else {
        let tcp = connect_direct_with_dns_race(raw_host, url.port, timeout).await?;
        let _ = tcp.set_nodelay(true);
        if url.secure {
            tokio::time::timeout(timeout, wrap_probe_stream(tcp, raw_host))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))?
        } else {
            Ok(Box::new(tcp))
        }
    }
}

async fn read_http_head(
    stream: &mut AnyStream,
) -> io::Result<(u16, Vec<(String, String)>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(2048);
    let mut temp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut temp).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF before HTTP headers",
            ));
        }
        buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 65536 {
            return Err(io::Error::other("HTTP headers too large"));
        }
    };

    let head_bytes = &buf[..header_end];
    let leftover = buf[header_end + 4..].to_vec();
    let head_str = String::from_utf8_lossy(head_bytes);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other(format!("invalid HTTP status line: {status_line}")))?;

    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }

    Ok((status, headers, leftover))
}

async fn read_chunked_body<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    mut leftover: Vec<u8>,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();

    async fn ensure_bytes<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
        buf: &mut Vec<u8>,
        need: usize,
    ) -> io::Result<()> {
        let mut tmp = [0u8; 8192];
        while buf.len() < need {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF in chunked body",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    loop {
        let line_end = loop {
            if let Some(pos) = leftover.windows(2).position(|w| w == b"\r\n") {
                if pos > MAX_CHUNK_HEADER_LEN {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunk header line too long",
                    ));
                }
                break pos;
            }
            if leftover.len() > MAX_CHUNK_HEADER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk header line too long",
                ));
            }
            let prev = leftover.len();
            ensure_bytes(stream, &mut leftover, prev + 1).await?;
        };
        let size_str = String::from_utf8_lossy(&leftover[..line_end]);
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid chunk size: {size_hex}"),
            )
        })?;
        leftover.drain(..line_end + 2);
        if chunk_size == 0 {
            break;
        }
        if chunk_size > max_bytes.saturating_sub(out.len()) {
            return Err(io::Error::other("HTTP response exceeds max size"));
        }
        let need_with_crlf = chunk_size
            .checked_add(2)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "chunk size overflow"))?;
        ensure_bytes(stream, &mut leftover, need_with_crlf).await?;
        out.extend_from_slice(&leftover[..chunk_size]);
        leftover.drain(..need_with_crlf);
    }

    Ok(out)
}

fn decode_gzip_capped(raw_body: &[u8], max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut dec = GzDecoder::new(raw_body).take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    dec.read_to_end(&mut out)?;
    if out.len() > max_bytes {
        return Err(io::Error::other("decompressed HTTP body exceeds max size"));
    }
    Ok(out)
}

pub async fn fetch_url(
    raw_url: &str,
    method: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy_port: Option<u16>,
    timeout: Duration,
) -> io::Result<HttpResponse> {
    fetch_url_with_progress(
        raw_url,
        method,
        extra_headers,
        body,
        proxy_port,
        timeout,
        |_, _| {},
    )
    .await
}

pub async fn fetch_url_with_progress<F>(
    raw_url: &str,
    method: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
    proxy_port: Option<u16>,
    timeout: Duration,
    mut on_progress: F,
) -> io::Result<HttpResponse>
where
    F: FnMut(usize, Option<usize>),
{
    let initial_url = Url::parse(raw_url)?;
    let mut current = initial_url.clone();
    let mut cur_method = method.to_string();
    let mut cur_body = body.map(|b| b.to_vec());

    for _ in 0..8 {
        let mut stream = connect_stream(&current, proxy_port, timeout).await?;
        let req_path = if proxy_port.is_some() && !current.secure {
            format!("http://{}{}", current.authority(), current.path)
        } else {
            current.path.clone()
        };

        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept-Encoding: gzip, identity\r\n",
            cur_method,
            req_path,
            current.authority()
        );
        let mut has_ua = false;
        let send_auth = same_origin(&current, &initial_url);
        for (k, v) in extra_headers {
            if !send_auth && k.eq_ignore_ascii_case("authorization") {
                continue;
            }
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !has_ua {
            req.push_str("User-Agent: Tachyon-Client/1.0\r\n");
        }
        if let Some(ref b) = cur_body {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");

        tokio::time::timeout(timeout, async {
            stream.write_all(req.as_bytes()).await?;
            if let Some(ref b) = cur_body {
                stream.write_all(b).await?;
            }
            stream.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP request write timeout"))??;

        let (status, headers, mut leftover) =
            tokio::time::timeout(timeout, read_http_head(&mut stream))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "HTTP header read timeout")
                })??;

        if matches!(status, 301 | 302 | 303 | 307 | 308)
            && let Some((_, loc)) = headers.iter().find(|(k, _)| k == "location")
        {
            let loc_trimmed = loc.trim();
            let loc_low = loc_trimmed.to_ascii_lowercase();
            if loc_trimmed.contains("://")
                && !loc_low.starts_with("http://")
                && !loc_low.starts_with("https://")
            {
                return Err(io::Error::other(format!("NON_HTTP_REDIRECT:{loc_trimmed}")));
            }
            current = current.join(loc_trimmed)?;
            if status == 303 || (status == 302 && cur_method.eq_ignore_ascii_case("POST")) {
                cur_method = "GET".to_string();
                cur_body = None;
            }
            continue;
        }

        let no_body = cur_method.eq_ignore_ascii_case("HEAD")
            || (100..200).contains(&status)
            || status == 204
            || status == 304;

        let is_chunked = headers
            .iter()
            .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
        let content_len = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse::<usize>().ok());

        let max_bytes = 96 * 1024 * 1024;
        let raw_body = if no_body {
            Vec::new()
        } else if is_chunked {
            tokio::time::timeout(timeout, read_chunked_body(&mut stream, leftover, max_bytes))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "HTTP chunked read timeout")
                })??
        } else if let Some(len) = content_len {
            if len > max_bytes {
                return Err(io::Error::other("HTTP body too large"));
            }
            on_progress(leftover.len().min(len), Some(len));
            let mut last_tick = Instant::now();
            while leftover.len() < len {
                let mut tmp = [0u8; 16384];
                let to_read = (len - leftover.len()).min(tmp.len());
                let n = tokio::time::timeout(timeout, stream.read(&mut tmp[..to_read]))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "HTTP body read timeout")
                    })??;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF before HTTP Content-Length",
                    ));
                }
                leftover.extend_from_slice(&tmp[..n]);
                if last_tick.elapsed() >= Duration::from_millis(120) {
                    on_progress(leftover.len().min(len), Some(len));
                    last_tick = Instant::now();
                }
            }
            leftover.truncate(len);
            on_progress(leftover.len(), Some(len));
            leftover
        } else {
            let mut tmp = [0u8; 16384];
            let mut last_tick = Instant::now();
            loop {
                match tokio::time::timeout(timeout, stream.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        if n > max_bytes.saturating_sub(leftover.len()) {
                            return Err(io::Error::other("HTTP response exceeds max size"));
                        }
                        leftover.extend_from_slice(&tmp[..n]);
                        if last_tick.elapsed() >= Duration::from_millis(120) {
                            on_progress(leftover.len(), None);
                            last_tick = Instant::now();
                        }
                    }
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP body read timeout",
                        ));
                    }
                }
            }
            leftover
        };

        let is_gzip = headers
            .iter()
            .any(|(k, v)| k == "content-encoding" && v.to_ascii_lowercase().contains("gzip"));
        let final_body = if is_gzip && !raw_body.is_empty() {
            decode_gzip_capped(&raw_body, max_bytes)?
        } else {
            raw_body
        };

        return Ok(HttpResponse {
            status,
            headers,
            body: final_body,
        });
    }

    Err(io::Error::other("too many redirects"))
}

pub async fn clash_api_request(
    port: u16,
    secret: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> io::Result<(u16, String)> {
    let mut tcp = tokio::time::timeout(
        Duration::from_secs(4),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clash api connect timeout"))??;
    let _ = tcp.set_nodelay(true);

    let body_bytes = body.unwrap_or("").as_bytes();
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body_bytes.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
        )
    };

    tokio::time::timeout(Duration::from_secs(4), async {
        tcp.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            tcp.write_all(body_bytes).await?;
        }
        tcp.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clash api write timeout"))??;

    let mut boxed: AnyStream = Box::new(tcp);
    let (status, headers, mut leftover) =
        tokio::time::timeout(Duration::from_secs(6), read_http_head(&mut boxed))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clash api read timeout"))??;

    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304
    {
        return Ok((status, String::new()));
    }

    let is_chunked = headers
        .iter()
        .any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
    let content_len = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok());

    let raw_body = if is_chunked {
        tokio::time::timeout(
            Duration::from_secs(6),
            read_chunked_body(&mut boxed, leftover, CLASH_MAX_BYTES),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "clash api chunked read timeout"))??
    } else if let Some(len) = content_len {
        if len > CLASH_MAX_BYTES {
            return Err(io::Error::other("clash api response exceeds max size"));
        }
        while leftover.len() < len {
            let mut tmp = [0u8; 4096];
            let to_read = (len - leftover.len()).min(tmp.len());
            let n = tokio::time::timeout(Duration::from_secs(6), boxed.read(&mut tmp[..to_read]))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "clash api body read timeout")
                })??;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "clash api EOF before Content-Length",
                ));
            }
            leftover.extend_from_slice(&tmp[..n]);
        }
        leftover.truncate(len);
        leftover
    } else {
        let mut tmp = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_secs(2), boxed.read(&mut tmp)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if n > CLASH_MAX_BYTES.saturating_sub(leftover.len()) {
                        return Err(io::Error::other("clash api response exceeds max size"));
                    }
                    leftover.extend_from_slice(&tmp[..n]);
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        leftover
    };

    Ok((status, String::from_utf8_lossy(&raw_body).into_owned()))
}

pub struct SpeedtestOutcome {
    pub mbps: f64,
    pub mbs: f64,
    pub peak_mbps: f64,
    pub ttfb_ms: u64,
    pub total_bytes: u64,
    pub downloaded_mb: f64,
    pub target_mb: u32,
    pub server: String,
    pub stopped: bool,
}

async fn with_cancel<T, Fut>(
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
    fut: Fut,
) -> Result<T, bool>
where
    Fut: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    loop {
        if *cancel_rx.borrow() {
            return Err(true);
        }
        tokio::select! {
            res = &mut fut => return Ok(res),
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    return Err(true);
                }
            }
        }
    }
}

pub async fn run_speedtest_stream<F>(
    candidates: &[(&str, &str)],
    size_mb: u32,
    proxy_port: Option<u16>,
    mut cancel_rx: tokio::sync::watch::Receiver<bool>,
    mut on_progress: F,
) -> io::Result<SpeedtestOutcome>
where
    F: FnMut(serde_json::Value),
{
    let target_bytes = (size_mb as u64) * 1024 * 1024;
    let mut chosen_url: Option<Url> = None;
    let mut chosen_label = String::new();
    let mut active_stream: Option<(AnyStream, Vec<u8>)> = None;
    let mut ttfb_ms = 1u64;

    for (raw_url, label) in candidates {
        if *cancel_rx.borrow() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Тест остановлен",
            ));
        }
        let Ok(mut cur_url) = Url::parse(raw_url) else {
            continue;
        };
        let sw_ttfb = Instant::now();
        let mut ok_conn = None;

        for _ in 0..4 {
            let mut st = match with_cancel(
                &mut cancel_rx,
                connect_stream(&cur_url, proxy_port, Duration::from_secs(6)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(_)) => break,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Тест остановлен",
                    ));
                }
            };
            let req_path = if proxy_port.is_some() && !cur_url.secure {
                format!("http://{}{}", cur_url.authority(), cur_url.path)
            } else {
                cur_url.path.clone()
            };
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 Chrome/124.0.0.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                req_path,
                cur_url.authority()
            );
            let write_res = with_cancel(&mut cancel_rx, async {
                tokio::time::timeout(Duration::from_secs(4), st.write_all(req.as_bytes())).await
            })
            .await;
            match write_res {
                Ok(Ok(Ok(()))) => {}
                Ok(_) => break,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Тест остановлен",
                    ));
                }
            }

            let head_res = with_cancel(
                &mut cancel_rx,
                tokio::time::timeout(Duration::from_secs(6), read_http_head(&mut st)),
            )
            .await;
            let (status, headers, leftover) = match head_res {
                Ok(Ok(Ok(h))) => h,
                Ok(_) => break,
                Err(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "Тест остановлен",
                    ));
                }
            };
            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some((_, loc)) = headers.iter().find(|(k, _)| k == "location")
                    && let Ok(next_u) = cur_url.join(loc)
                {
                    cur_url = next_u;
                    continue;
                }
                break;
            }
            if (200..300).contains(&status) {
                ok_conn = Some((st, leftover));
            }
            break;
        }

        if let Some(conn) = ok_conn {
            ttfb_ms = sw_ttfb.elapsed().as_millis().max(1) as u64;
            chosen_url = Some(cur_url);
            chosen_label = (*label).to_string();
            active_stream = Some(conn);
            break;
        }
    }

    let Some(url) = chosen_url else {
        return Err(io::Error::other("Ни один тестовый сервер не ответил"));
    };

    let mut total_bytes = 0u64;
    let mut peak_mbps = 0.0f64;
    let dl_sw = Instant::now();
    let mut last_report_ms = 0u64;
    let mut window_bytes = 0u64;
    let mut window_start_ms = 0u64;
    let mut stopped_early = false;
    let mut buf = vec![0u8; 65536];

    while total_bytes < target_bytes {
        if *cancel_rx.borrow() {
            stopped_early = true;
            break;
        }

        if active_stream.is_none() {
            let mut st = match with_cancel(
                &mut cancel_rx,
                connect_stream(&url, proxy_port, Duration::from_secs(6)),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(_)) => break,
                Err(_) => {
                    stopped_early = true;
                    break;
                }
            };
            let req_path = if proxy_port.is_some() && !url.secure {
                format!("http://{}{}", url.authority(), url.path)
            } else {
                url.path.clone()
            };
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 Chrome/124.0.0.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                req_path,
                url.authority()
            );
            match with_cancel(&mut cancel_rx, async {
                tokio::time::timeout(Duration::from_secs(4), st.write_all(req.as_bytes())).await
            })
            .await
            {
                Ok(Ok(Ok(()))) => {}
                Ok(_) => break,
                Err(_) => {
                    stopped_early = true;
                    break;
                }
            }
            let (status, _, leftover) = match with_cancel(
                &mut cancel_rx,
                tokio::time::timeout(Duration::from_secs(6), read_http_head(&mut st)),
            )
            .await
            {
                Ok(Ok(Ok(h))) => h,
                Ok(_) => break,
                Err(_) => {
                    stopped_early = true;
                    break;
                }
            };
            if !(200..300).contains(&status) {
                break;
            }
            active_stream = Some((st, leftover));
        }

        let (mut st, leftover) = active_stream.take().unwrap();
        let mut stream_read = 0u64;
        if !leftover.is_empty() {
            let take = (leftover.len() as u64).min(target_bytes - total_bytes);
            total_bytes += take;
            stream_read += take;
            window_bytes += take;
        }

        while total_bytes < target_bytes {
            let to_read = (buf.len() as u64).min(target_bytes - total_bytes) as usize;
            let read_res = tokio::select! {
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        stopped_early = true;
                        break;
                    }
                    continue;
                }
                r = tokio::time::timeout(Duration::from_secs(10), st.read(&mut buf[..to_read])) => r,
            };

            let n = match read_res {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                _ => break,
            };

            total_bytes += n as u64;
            stream_read += n as u64;
            window_bytes += n as u64;

            let elapsed_ms = dl_sw.elapsed().as_millis() as u64;
            if elapsed_ms.saturating_sub(last_report_ms) >= 200 {
                let sec_total = dl_sw.elapsed().as_secs_f64().max(0.05);
                let cur_mbps = (((total_bytes as f64) * 8.0) / (sec_total * 1_000_000.0) * 10.0)
                    .round()
                    / 10.0;
                let cur_mbs = (((total_bytes as f64) / (1024.0 * 1024.0)) / sec_total * 100.0)
                    .round()
                    / 100.0;

                let win_dt = elapsed_ms.saturating_sub(window_start_ms);
                if win_dt >= 250 {
                    let inst_mbps = (((window_bytes as f64) * 8.0)
                        / ((win_dt as f64 / 1000.0) * 1_000_000.0)
                        * 10.0)
                        .round()
                        / 10.0;
                    if inst_mbps > peak_mbps {
                        peak_mbps = inst_mbps;
                    }
                    window_bytes = 0;
                    window_start_ms = elapsed_ms;
                }
                if cur_mbps > peak_mbps {
                    peak_mbps = cur_mbps;
                }
                last_report_ms = elapsed_ms;
                let pct = ((total_bytes * 100) / target_bytes.max(1)).clamp(1, 99);
                let dl_mb = (((total_bytes as f64) / (1024.0 * 1024.0)) * 10.0).round() / 10.0;
                on_progress(serde_json::json!({
                    "mbps": cur_mbps,
                    "mbs": cur_mbs,
                    "peakMbps": peak_mbps,
                    "ttfbMs": ttfb_ms,
                    "downloadedMb": dl_mb,
                    "targetMb": size_mb,
                    "percent": pct,
                    "server": chosen_label,
                }));
            }
        }

        if stopped_early || stream_read == 0 {
            break;
        }
    }

    if total_bytes == 0 {
        return Err(io::Error::other(if stopped_early {
            "Тест остановлен"
        } else {
            "Не удалось получить поток данных"
        }));
    }

    let sec = dl_sw.elapsed().as_secs_f64().max(0.1);
    let mbps = (((total_bytes as f64) * 8.0) / (sec * 1_000_000.0) * 10.0).round() / 10.0;
    let mbs = (((total_bytes as f64) / (1024.0 * 1024.0)) / sec * 100.0).round() / 100.0;
    if mbps > peak_mbps {
        peak_mbps = mbps;
    }
    let downloaded_mb = (((total_bytes as f64) / (1024.0 * 1024.0)) * 10.0).round() / 10.0;

    Ok(SpeedtestOutcome {
        mbps,
        mbs,
        peak_mbps,
        ttfb_ms,
        total_bytes,
        downloaded_mb,
        target_mb: size_mb,
        server: chosen_label,
        stopped: stopped_early,
    })
}

#[inline]
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9 + 63) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.as_chunks::<64>().0 {
        for (i, word) in w[..16].iter_mut().enumerate() {
            let off = i * 4;
            *word =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn ws_accept_for_key(key_b64: &str) -> String {
    use base64::Engine;
    let combined = format!("{key_b64}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1_digest(combined.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(digest)
}

pub struct ClashWsStream {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl ClashWsStream {
    pub async fn connect(port: u16, secret: &str, path_and_query: &str) -> Result<Self, String> {
        use base64::Engine;
        let addr = format!("127.0.0.1:{port}");
        let mut stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&addr))
            .await
            .map_err(|_| format!("ws connect timeout to {addr}"))?
            .map_err(|e| format!("ws connect {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);

        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|e| format!("ws rng: {e}"))?;
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(nonce);
        let expected_accept = ws_accept_for_key(&key_b64);

        let path = if path_and_query.starts_with('/') {
            path_and_query.to_string()
        } else {
            format!("/{path_and_query}")
        };
        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: 127.0.0.1:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key_b64}\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        if !secret.is_empty() {
            req.push_str(&format!("Authorization: Bearer {secret}\r\n"));
        }
        req.push_str("\r\n");

        tokio::time::timeout(Duration::from_secs(4), stream.write_all(req.as_bytes()))
            .await
            .map_err(|_| "ws handshake write timeout".to_string())?
            .map_err(|e| format!("ws handshake write: {e}"))?;

        let mut raw = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if raw.len() >= 16 * 1024 {
                return Err("ws handshake response headers too large".to_string());
            }
            let n = tokio::time::timeout(Duration::from_secs(4), stream.read(&mut tmp))
                .await
                .map_err(|_| "ws handshake read timeout".to_string())?
                .map_err(|e| format!("ws handshake read: {e}"))?;
            if n == 0 {
                return Err("ws handshake EOF".to_string());
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = header_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        if !status_line.contains(" 101 ") {
            return Err(format!("ws unexpected HTTP status: {status_line}"));
        }
        let mut accept_ok = false;
        for line in lines {
            if let Some((name, val)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("sec-websocket-accept")
                && val.trim() == expected_accept
            {
                accept_ok = true;
            }
        }
        if !accept_ok {
            return Err("ws Sec-WebSocket-Accept mismatch".to_string());
        }

        let leftover = raw[header_end..].to_vec();
        Ok(Self {
            stream,
            buf: leftover,
        })
    }

    async fn read_exact_buffered(
        &mut self,
        len: usize,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        while self.buf.len() < len {
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(timeout, self.stream.read(&mut chunk))
                .await
                .map_err(|_| "ws frame read timeout".to_string())?
                .map_err(|e| format!("ws frame read: {e}"))?;
            if n == 0 {
                return Err("ws stream closed".to_string());
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        let tail = self.buf.split_off(len);
        let head = std::mem::replace(&mut self.buf, tail);
        Ok(head)
    }

    async fn send_masked_control(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        let len = payload.len().min(125);
        let mut mask = [0u8; 4];
        let _ = getrandom::fill(&mut mask);
        let mut frame = Vec::with_capacity(6 + len);
        frame.push(0x80 | (opcode & 0x0F));
        frame.push(0x80 | (len as u8));
        frame.extend_from_slice(&mask);
        for (i, &b) in payload[..len].iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        tokio::time::timeout(Duration::from_secs(3), self.stream.write_all(&frame))
            .await
            .map_err(|_| "ws control write timeout".to_string())?
            .map_err(|e| format!("ws control write: {e}"))
    }

    /// Reads the next complete text message (`Ok(None)` on Close frame or clean EOF).
    pub async fn next_text_frame(&mut self, timeout: Duration) -> Result<Option<String>, String> {
        let mut assembled: Vec<u8> = Vec::new();
        let mut in_fragment = false;
        loop {
            let hdr = match self.read_exact_buffered(2, timeout).await {
                Ok(h) => h,
                Err(e) if e == "ws stream closed" && !in_fragment => return Ok(None),
                Err(e) => return Err(e),
            };
            let fin = (hdr[0] & 0x80) != 0;
            let opcode = hdr[0] & 0x0F;
            let masked = (hdr[1] & 0x80) != 0;
            let len7 = (hdr[1] & 0x7F) as u64;
            let payload_len = match len7 {
                126 => {
                    let ext = self.read_exact_buffered(2, timeout).await?;
                    u16::from_be_bytes([ext[0], ext[1]]) as usize
                }
                127 => {
                    let ext = self.read_exact_buffered(8, timeout).await?;
                    let raw_len = u64::from_be_bytes([
                        ext[0], ext[1], ext[2], ext[3], ext[4], ext[5], ext[6], ext[7],
                    ]);
                    if raw_len > 16 * 1024 * 1024 {
                        return Err("ws payload exceeds 16 MiB limit".to_string());
                    }
                    usize::try_from(raw_len).map_err(|_| "ws frame too large".to_string())?
                }
                n => n as usize,
            };
            if payload_len > 16 * 1024 * 1024 {
                return Err("ws payload exceeds 16 MiB limit".to_string());
            }
            let mask_key = if masked {
                let m = self.read_exact_buffered(4, timeout).await?;
                Some([m[0], m[1], m[2], m[3]])
            } else {
                None
            };
            let mut payload = if payload_len > 0 {
                self.read_exact_buffered(payload_len, timeout).await?
            } else {
                Vec::new()
            };
            if let Some(m) = mask_key {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }

            match opcode {
                0x8 => {
                    let _ = self.send_masked_control(0x8, &[]).await;
                    return Ok(None);
                }
                0x9 => {
                    self.send_masked_control(0xA, &payload).await?;
                }
                0xA => {}
                0x0..=0x2 => {
                    if opcode == 0x0 && !in_fragment {
                        return Err("ws unexpected continuation frame".to_string());
                    }
                    if opcode != 0x0 {
                        assembled.clear();
                    }
                    assembled.extend_from_slice(&payload);
                    if fin {
                        let text = String::from_utf8(assembled)
                            .map_err(|e| format!("ws invalid utf-8 frame: {e}"))?;
                        return Ok(Some(text));
                    }
                    in_fragment = true;
                }
                other => return Err(format!("ws unsupported opcode {other}")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn read_chunked_rejects_usize_overflow_and_huge_header() {
        let mut cursor = io::Cursor::new(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n".to_vec());
        let err = read_chunked_body(&mut cursor, Vec::new(), 1024)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("max size") || err.to_string().contains("overflow"));

        let long_hdr = vec![b'1'; MAX_CHUNK_HEADER_LEN + 10];
        let mut cur2 = io::Cursor::new(long_hdr);
        let err2 = read_chunked_body(&mut cur2, Vec::new(), 1024)
            .await
            .unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn decode_gzip_capped_blocks_bomb() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&vec![b'A'; 4096]).unwrap();
        let compressed = enc.finish().unwrap();

        assert!(decode_gzip_capped(&compressed, 512).is_err());
        let ok = decode_gzip_capped(&compressed, 4096).unwrap();
        assert_eq!(ok.len(), 4096);
    }

    #[tokio::test]
    async fn fetch_url_handles_204_and_eof_and_strips_auth_on_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener.local_addr().unwrap();

        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();

        tokio::spawn(async move {
            // 1) 204 No Content
            {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
            }

            // 2) Truncated Content-Length
            {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhi")
                    .await;
            }

            // 3) Cross-port redirect to listener2
            {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/next\r\n\r\n",
                    addr2.port()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        tokio::spawn(async move {
            let (mut s, _) = listener2.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let has_auth = req_str.to_ascii_lowercase().contains("authorization:");
            let body = if has_auth { "leaked" } else { "clean" };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = s.write_all(resp.as_bytes()).await;
        });

        let r1 = fetch_url(
            &format!("http://127.0.0.1:{}/empty", addr1.port()),
            "GET",
            &[],
            None,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(r1.status, 204);
        assert!(r1.body.is_empty());

        let r2 = fetch_url(
            &format!("http://127.0.0.1:{}/trunc", addr1.port()),
            "GET",
            &[],
            None,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert_eq!(r2.kind(), io::ErrorKind::UnexpectedEof);

        let r3 = fetch_url(
            &format!("http://127.0.0.1:{}/redir", addr1.port()),
            "GET",
            &[("Authorization", "Bearer topsecret")],
            None,
            None,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        assert_eq!(r3.text(), "clean");
    }

    #[test]
    fn rfc6455_accept_key_matches_rfc_vector() {
        assert_eq!(
            ws_accept_for_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn clash_ws_stream_receives_fragmented_frames_and_replies_pong() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("Authorization: Bearer sec123\r\n"));
            let key_line = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("sec-websocket-key:"))
                .unwrap();
            let key = key_line.split_once(':').unwrap().1.trim();
            let accept = ws_accept_for_key(key);
            let hs = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            sock.write_all(hs.as_bytes()).await.unwrap();

            // Ping frame ("hi")
            sock.write_all(&[0x89, 2, b'h', b'i']).await.unwrap();
            // Fragmented text frame: "{\"up\":12," + " \"down\":34}"
            sock.write_all(&[0x01, 9]).await.unwrap();
            sock.write_all(br#"{"up":12,"#).await.unwrap();
            sock.write_all(&[0x80, 11]).await.unwrap();
            sock.write_all(br#" "down":34}"#).await.unwrap();
            // Close frame
            sock.write_all(&[0x88, 0]).await.unwrap();

            // Verify client echoed masked Pong with payload "hi"
            let mut resp = [0u8; 32];
            let m = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert!(m >= 8);
            assert_eq!(resp[0], 0x8A);
            assert_eq!(resp[1], 0x82);
            let mask = [resp[2], resp[3], resp[4], resp[5]];
            assert_eq!(resp[6] ^ mask[0], b'h');
            assert_eq!(resp[7] ^ mask[1], b'i');
        });

        let mut ws = ClashWsStream::connect(port, "sec123", "/traffic")
            .await
            .expect("ws connect");
        let msg = ws
            .next_text_frame(Duration::from_secs(2))
            .await
            .expect("frame")
            .expect("text");
        assert_eq!(msg, r#"{"up":12, "down":34}"#);
        let eof = ws
            .next_text_frame(Duration::from_secs(2))
            .await
            .expect("close");
        assert!(eof.is_none());
        server.await.unwrap();
    }

    #[test]
    fn build_dial_candidates_orders_fresh_then_cached_deduplicated() {
        let ip1: IpAddr = "1.1.1.1".parse().unwrap();
        let ip2: IpAddr = "8.8.8.8".parse().unwrap();
        let ip3: IpAddr = "9.9.9.9".parse().unwrap();
        let out = build_dial_candidates(&[ip1, ip2, ip1], Some(ip3), 443);
        assert_eq!(
            out,
            vec![
                SocketAddr::new(ip1, 443),
                SocketAddr::new(ip2, 443),
                SocketAddr::new(ip3, 443),
            ]
        );
        let dedup = build_dial_candidates(&[ip1, ip2], Some(ip2), 443);
        assert_eq!(
            dedup,
            vec![SocketAddr::new(ip1, 443), SocketAddr::new(ip2, 443)]
        );
    }

    #[test]
    fn resolved_ip_cache_respects_ttl_and_eviction() {
        let mut cache = ResolvedIpCache::default();
        let now = Instant::now();
        let ip0: IpAddr = "10.0.0.1".parse().unwrap();
        cache.insert_at("Example.COM", ip0, now);
        assert_eq!(cache.get_at("example.com", now), Some(ip0));
        assert_eq!(
            cache.get_at("example.com", now + RESOLVED_IP_CACHE_TTL),
            None
        );

        let mut full = ResolvedIpCache::default();
        for i in 0..=RESOLVED_IP_CACHE_MAX {
            let ip: IpAddr = format!("192.0.2.{}", (i % 250) + 1).parse().unwrap();
            full.insert_at(
                &format!("h{i}.example"),
                ip,
                now + Duration::from_secs(i as u64),
            );
        }
        assert_eq!(full.entries.len(), RESOLVED_IP_CACHE_MAX);
        assert_eq!(
            full.get_at("h0.example", now + Duration::from_secs(10)),
            None
        );
        assert!(
            full.get_at(
                &format!("h{RESOLVED_IP_CACHE_MAX}.example"),
                now + Duration::from_secs(RESOLVED_IP_CACHE_MAX as u64)
            )
            .is_some()
        );
    }

    #[tokio::test]
    async fn connect_direct_with_dns_race_connects_loopback_and_caches_ip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let stream = connect_direct_with_dns_race("localhost", port, Duration::from_secs(5))
            .await
            .expect("connect localhost");
        assert!(stream.peer_addr().unwrap().ip().is_loopback());
        let cached = cached_ip_get("localhost");
        assert!(cached.is_some_and(|ip| ip.is_loopback()));
        drop(stream);
        let _ = accept_task.await;
    }
}
