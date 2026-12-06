//! Генератор стратегий сегментации (32/192 КиБ), визуализатор разрезов TLS ClientHello
//! и хранилище именованных профилей с привязкой к процессам.

use core_runtime::outbound::desync::{
    ADAPTIVE_RECIPES, DesyncConfig, DesyncFooling, DesyncMode, EvasionRecipe, SplitPos,
    build_tls13_client_hello_with_alpn, packet, probe_desync_https_32k, probe_desync_https_stream,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NamedDesyncProfile {
    pub id: String,
    pub name: String,
    #[serde(default = "default_profile_mode")]
    pub mode: String,
    #[serde(default = "default_profile_fooling")]
    pub fooling: String,
    #[serde(default = "default_profile_split")]
    pub split_pos: String,
    #[serde(default = "default_profile_ttl")]
    pub fake_ttl: u32,
    #[serde(default)]
    pub fake_sni: String,
    #[serde(default = "default_profile_repeats")]
    pub repeats: u32,
    #[serde(default = "default_true")]
    pub udp_fake: bool,
    #[serde(default)]
    pub tlsrec_first: bool,
}

fn default_profile_mode() -> String {
    "fake_split".to_string()
}
fn default_profile_fooling() -> String {
    "md5".to_string()
}
fn default_profile_split() -> String {
    "midsld".to_string()
}
fn default_profile_ttl() -> u32 {
    6
}
fn default_profile_repeats() -> u32 {
    1
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketSlicePreview {
    pub domain: String,
    pub packet_len: usize,
    pub ext_len_offset: usize,
    pub sni_ext_offset: usize,
    pub host_offset: usize,
    pub host_len: usize,
    pub midsld_offset: usize,
    pub endhost_offset: usize,
    pub split_offsets: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecipeBenchResult {
    pub recipe_id: u8,
    pub title: String,
    pub mode: String,
    pub fooling: String,
    pub split_pos: String,
    pub ok: bool,
    pub verified_stream: bool,
    pub rtt_ms: u64,
    pub rx_bytes: usize,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyGeneratorReport {
    pub domain: String,
    pub resolved_ip: String,
    pub verify_192k: bool,
    pub tested_count: usize,
    pub passed_count: usize,
    pub best_recipe_id: Option<u8>,
    pub best_mode: Option<String>,
    pub best_fooling: Option<String>,
    pub best_split_pos: Option<String>,
    pub best_tlsrec_first: bool,
    pub packet_preview: PacketSlicePreview,
    pub results: Vec<RecipeBenchResult>,
}

pub fn recipe_mode_str(m: DesyncMode) -> &'static str {
    match m {
        DesyncMode::None => "auto",
        DesyncMode::Split => "split",
        DesyncMode::Disorder => "disorder",
        DesyncMode::Fake => "fake",
        DesyncMode::FakeSplit => "fake_split",
        DesyncMode::FakeDisorder => "fake_disorder",
        DesyncMode::FakedSplit => "faked_split",
        DesyncMode::FakedDisorder => "faked_disorder",
        DesyncMode::MultiSplit => "multi_split",
        DesyncMode::MultiDisorder => "multi_disorder",
        DesyncMode::TlsRec => "tlsrec",
        DesyncMode::Oob => "oob",
        DesyncMode::Disoob => "disoob",
        DesyncMode::FirstByte => "first_byte",
    }
}

pub fn recipe_fooling_str(f: DesyncFooling) -> &'static str {
    match f {
        DesyncFooling::Md5 => "md5",
        DesyncFooling::BadSeq => "badseq",
        DesyncFooling::BadAck => "badack",
        DesyncFooling::BadSum => "badsum",
        DesyncFooling::Timestamp => "timestamp",
        DesyncFooling::AutoTtl => "autottl",
        DesyncFooling::HopByHop => "hopbyhop2",
        DesyncFooling::Ip6DestOpt => "destopt2",
        DesyncFooling::Ip6Ah => "ip6_ah",
        DesyncFooling::Ip6Routing => "ip6_routing",
        DesyncFooling::BadSeqBadAckBadSum => "badseq_badack_badsum",
        DesyncFooling::Md5BadAck => "md5_badack",
        DesyncFooling::DataNoAck => "datanoack",
        DesyncFooling::FinRst => "finrst",
        DesyncFooling::PastSeq => "past_seq",
        DesyncFooling::RandSeq => "rand_seq",
        DesyncFooling::TcbTeardown => "tcb_teardown",
    }
}

pub fn recipe_split_str(s: SplitPos) -> &'static str {
    match s {
        SplitPos::Sni => "sni",
        SplitPos::SniExtPlus1 => "sniext+1",
        SplitPos::HostPlus1 => "host+1",
        SplitPos::MidSld => "midsld",
        SplitPos::MidSldMinus2 => "midsld-2",
        SplitPos::MidSldPlus2 => "midsld+2",
        SplitPos::EndHostMinus1 => "endhost-1",
        SplitPos::ExtLen => "extlen",
        SplitPos::Byte(_) => "midsld",
    }
}

/// Строит визуальную карту смещений TLS `ClientHello` для выбранного домена и позиции разреза.
pub fn inspect_client_hello_slices(domain: &str, split_pos: &str) -> PacketSlicePreview {
    let clean = domain
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("www.youtube.com")
        .trim();
    let target = if clean.is_empty() {
        "www.youtube.com"
    } else {
        clean
    };
    let (ch, _, _) = build_tls13_client_hello_with_alpn(target, b"h2,http/1.1");
    let landmarks = packet::parse_tls_client_hello_landmarks(&ch);
    let (pts, cnt) = packet::compute_seven_point_offsets(&ch);
    let mut split_offsets = pts[..cnt].to_vec();

    if let Some(m) = landmarks.and_then(|l| l.sni) {
        let endhost = (m.host_offset + m.host_len).saturating_sub(1);
        let single = match split_pos.trim().to_ascii_lowercase().as_str() {
            "sni" | "sniext" => vec![m.sni_ext_offset],
            "sniext+1" | "sni+1" => vec![m.sni_ext_offset + 1],
            "host+1" => vec![m.host_offset + 1],
            "midsld-2" | "sld-2" => vec![m.midsld_offset.saturating_sub(2)],
            "midsld+2" | "sld+2" => vec![m.midsld_offset + 2],
            "endhost-1" | "endsld-1" => vec![endhost.saturating_sub(1)],
            "extlen" => vec![m.ext_len_offset],
            "7point" | "multi" => split_offsets.clone(),
            _ => vec![m.midsld_offset],
        };
        if !single.is_empty() {
            split_offsets = single;
        }
        PacketSlicePreview {
            domain: target.to_string(),
            packet_len: ch.len(),
            ext_len_offset: m.ext_len_offset,
            sni_ext_offset: m.sni_ext_offset,
            host_offset: m.host_offset,
            host_len: m.host_len,
            midsld_offset: m.midsld_offset,
            endhost_offset: endhost,
            split_offsets,
        }
    } else {
        PacketSlicePreview {
            domain: target.to_string(),
            packet_len: ch.len(),
            ext_len_offset: 80,
            sni_ext_offset: 86,
            host_offset: 95,
            host_len: target.len(),
            midsld_offset: 95 + target.len() / 2,
            endhost_offset: 95 + target.len().saturating_sub(1),
            split_offsets,
        }
    }
}

fn recipe_to_config(base: &DesyncConfig, recipe: &EvasionRecipe) -> DesyncConfig {
    let mut cfg = base.clone();
    cfg.mode = recipe.mode;
    cfg.split_pos = recipe.split_pos;
    cfg.fooling = recipe.fooling;
    cfg.tlsrec_first = recipe.tlsrec_first;
    cfg.seqovl = usize::from(recipe.seqovl);
    cfg.syndata = recipe.syndata;
    cfg.host_fake = recipe.host_fake;
    cfg.wsize = u32::from(recipe.wsize);
    cfg.wscale = recipe.wscale;
    cfg.ipfrag = recipe.ipfrag;
    cfg
}

/// Параллельно проверяет набор рецептов `ADAPTIVE_RECIPES` (волнами по 6) с порогом 32 КиБ или 192 КиБ.
pub async fn run_strategy_generator(
    addr: SocketAddr,
    domain: &str,
    base_cfg: DesyncConfig,
    verify_192k: bool,
    max_recipes: usize,
) -> StrategyGeneratorReport {
    let limit = max_recipes.clamp(1, ADAPTIVE_RECIPES.len());
    let recipes: Vec<EvasionRecipe> = ADAPTIVE_RECIPES.iter().copied().take(limit).collect();
    let mut results = Vec::with_capacity(recipes.len());

    for chunk in recipes.chunks(6) {
        let mut handles = Vec::with_capacity(chunk.len());
        for recipe in chunk.iter().copied() {
            let cfg = recipe_to_config(&base_cfg, &recipe);
            let dom = domain.to_string();
            handles.push(tokio::spawn(async move {
                let timeout = if verify_192k {
                    Duration::from_secs(6)
                } else {
                    Duration::from_secs(4)
                };
                let outcome = if verify_192k {
                    probe_desync_https_stream(addr, &dom, Some(recipe), &cfg, timeout).await
                } else {
                    probe_desync_https_32k(addr, &dom, Some(recipe), &cfg, timeout).await
                };
                let mode_s = recipe_mode_str(recipe.mode).to_string();
                let fool_s = recipe_fooling_str(recipe.fooling).to_string();
                let split_s = recipe_split_str(recipe.split_pos).to_string();
                RecipeBenchResult {
                    recipe_id: recipe.id,
                    title: format!("R#{:02} {mode_s}/{fool_s}/{split_s}", recipe.id),
                    mode: mode_s,
                    fooling: fool_s,
                    split_pos: split_s,
                    ok: outcome.ok,
                    verified_stream: outcome.verified_32k,
                    rtt_ms: u64::from(outcome.rtt_ms),
                    rx_bytes: outcome.rx_app_bytes,
                    status: format!("{:?}", outcome.status),
                    detail: outcome.detail,
                }
            }));
        }
        for h in handles {
            if let Ok(r) = h.await {
                results.push(r);
            }
        }
    }

    results.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| b.verified_stream.cmp(&a.verified_stream))
            .then_with(|| a.rtt_ms.cmp(&b.rtt_ms))
            .then_with(|| b.rx_bytes.cmp(&a.rx_bytes))
    });

    let passed_count = results.iter().filter(|r| r.ok).count();
    let best = results.iter().find(|r| r.ok).cloned();
    let (best_recipe_id, best_mode, best_fooling, best_split_pos, best_tlsrec_first) =
        if let Some(ref b) = best {
            let tlsrec = ADAPTIVE_RECIPES
                .get(b.recipe_id as usize)
                .map(|r| r.tlsrec_first)
                .unwrap_or(false);
            (
                Some(b.recipe_id),
                Some(b.mode.clone()),
                Some(b.fooling.clone()),
                Some(b.split_pos.clone()),
                tlsrec,
            )
        } else {
            (None, None, None, None, false)
        };

    let preview =
        inspect_client_hello_slices(domain, best_split_pos.as_deref().unwrap_or("midsld"));

    StrategyGeneratorReport {
        domain: domain.to_string(),
        resolved_ip: addr.ip().to_string(),
        verify_192k,
        tested_count: results.len(),
        passed_count,
        best_recipe_id,
        best_mode,
        best_fooling,
        best_split_pos,
        best_tlsrec_first,
        packet_preview: preview,
        results,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspects_client_hello_sni_and_midsld() {
        let preview = inspect_client_hello_slices("www.youtube.com", "midsld");
        assert!(preview.packet_len > 100);
        assert!(preview.host_len == "www.youtube.com".len());
        assert!(preview.midsld_offset >= preview.host_offset);
        assert!(preview.endhost_offset >= preview.midsld_offset);
        assert!(!preview.split_offsets.is_empty());
    }
}
