//! История конфигураций, экспорт/импорт бэкапа и сборка безопасного Support Bundle.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::privacy;
use crate::state::{CustomRule, PersistedState, ServerNode, SubscriptionItem};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

const MAX_REVISIONS: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigRevisionMeta {
    pub id: String,
    pub timestamp_unix: u64,
    pub reason: String,
    pub summary: String,
    pub path: String,
}

fn history_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("history")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Вычисляет краткое описание отличий между двумя сериализованными состояниями.
pub fn compute_state_diff(old_val: Option<&Value>, new_val: &Value) -> String {
    let Some(old_obj) = old_val.and_then(Value::as_object) else {
        return "Начальный снимок конфигурации".to_string();
    };
    let Some(new_obj) = new_val.as_object() else {
        return "Обновление конфигурации".to_string();
    };

    let mut changed = Vec::new();
    for (k, nv) in new_obj {
        match old_obj.get(k) {
            Some(ov) if ov == nv => {}
            _ => changed.push(k.as_str()),
        }
    }
    if changed.is_empty() {
        "Без видимых изменений".to_string()
    } else {
        format!("Изменено: {}", changed.join(", "))
    }
}

/// Сохраняет ревизию конфигурации в `<data_dir>/history/`, ограничивая глубину до 20 снимков.
pub fn record_revision(
    data_dir: &Path,
    state: &PersistedState,
    reason: &str,
) -> Result<Option<String>> {
    let dir = history_dir(data_dir);
    fs::create_dir_all(&dir)?;

    let new_json = serde_json::to_value(state)?;
    let existing = list_revisions(data_dir);
    if let Some(latest) = existing.first()
        && let Ok(raw) = fs::read_to_string(&latest.path)
        && let Ok(prev_json) = serde_json::from_str::<Value>(&raw)
        && prev_json == new_json
    {
        return Ok(None);
    }

    let prev_val = existing
        .first()
        .and_then(|r| fs::read_to_string(&r.path).ok())
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let summary = compute_state_diff(prev_val.as_ref(), &new_json);

    let ts = now_unix_millis();
    let safe_reason: String = reason
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(24)
        .collect();
    let id = format!("rev-{ts}-{safe_reason}");
    let path = dir.join(format!("{id}.json"));

    let payload = serde_json::json!({
        "id": id,
        "timestamp_unix": now_unix(),
        "reason": reason,
        "summary": summary,
        "state": new_json,
    });
    fs::write(&path, serde_json::to_string_pretty(&payload)?)?;

    prune_old_revisions(data_dir, MAX_REVISIONS);
    Ok(Some(path.display().to_string()))
}

fn prune_old_revisions(data_dir: &Path, keep: usize) {
    let items = list_revisions(data_dir);
    if items.len() <= keep {
        return;
    }
    for old in items.into_iter().skip(keep) {
        let _ = fs::remove_file(&old.path);
    }
}

pub fn list_revisions(data_dir: &Path) -> Vec<ConfigRevisionMeta> {
    let dir = history_dir(data_dir);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let id = v
            .get("id")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .unwrap_or_else(|| {
                p.file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("rev")
                    .to_string()
            });
        out.push(ConfigRevisionMeta {
            id,
            timestamp_unix: v.get("timestamp_unix").and_then(Value::as_u64).unwrap_or(0),
            reason: v
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("auto")
                .to_string(),
            summary: v
                .get("summary")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            path: p.display().to_string(),
        });
    }
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out
}

pub fn load_revision_state(rev_path: &Path) -> Result<PersistedState> {
    let raw = fs::read_to_string(rev_path).context("Не удалось прочитать файл ревизии")?;
    let v: Value = serde_json::from_str(&raw)?;
    let state_val = v.get("state").cloned().unwrap_or(v);
    let state: PersistedState = serde_json::from_value(state_val)?;
    Ok(PersistedState::finalize_loaded(state))
}

pub fn export_backup_json(state: &PersistedState) -> Result<String> {
    Ok(serde_json::to_string_pretty(state)?)
}

pub fn import_backup_json(raw: &str) -> Result<PersistedState> {
    let state: PersistedState =
        serde_json::from_str(raw.trim()).context("Некорректный JSON резервной копии")?;
    Ok(PersistedState::finalize_loaded(state))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct TransferTicketSubscription {
    pub name: String,
    pub url: String,
    pub interval_min: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct TransferTicketDns {
    pub upstream: String,
    pub fakeip: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct TransferTicketRouterLan {
    pub ip: String,
    pub port: u16,
    pub ssid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ClientTransferTicket {
    pub v: u32,
    pub source: String,
    pub name: String,
    pub subscriptions: Vec<TransferTicketSubscription>,
    pub nodes: Vec<String>,
    pub trs_lists: Vec<String>,
    pub custom_domains: Vec<String>,
    pub bypass_domains: Vec<String>,
    pub dns: TransferTicketDns,
    pub router_lan: TransferTicketRouterLan,
}

impl Default for ClientTransferTicket {
    fn default() -> Self {
        Self {
            v: 1,
            source: "desktop".to_string(),
            name: "Tachyon Desktop".to_string(),
            subscriptions: Vec::new(),
            nodes: Vec::new(),
            trs_lists: Vec::new(),
            custom_domains: Vec::new(),
            bypass_domains: Vec::new(),
            dns: TransferTicketDns::default(),
            router_lan: TransferTicketRouterLan::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferTicketImportStats {
    pub added_subscriptions: usize,
    pub added_nodes: usize,
    pub added_rules: usize,
    pub added_lists: usize,
}

/// Экспортирует состояние в единый URI-билет `tachyon://ticket/<base64url>`.
pub fn export_transfer_ticket(state: &PersistedState) -> Result<String> {
    let subscriptions = state
        .subscriptions
        .iter()
        .filter(|s| !s.url.trim().is_empty())
        .map(|s| TransferTicketSubscription {
            name: if !s.handle.trim().is_empty() {
                s.handle.trim().to_string()
            } else {
                "Подписка".to_string()
            },
            url: s.url.trim().to_string(),
            interval_min: s.auto_update_hours.max(1).saturating_mul(60),
        })
        .collect();

    let nodes = state
        .servers
        .iter()
        .filter(|s| s.sub_id.is_none() && !s.is_balancer && !s.vless.trim().is_empty())
        .map(|s| s.vless.trim().to_string())
        .collect();

    let trs_lists = state
        .list_modes
        .iter()
        .filter(|(_, mode)| mode.as_str() == "vpn" || mode.as_str() == "proxy")
        .map(|(k, _)| k.clone())
        .collect();

    let mut custom_domains = Vec::new();
    let mut bypass_domains = Vec::new();
    for rule in &state.custom_rules {
        let v = rule.value.trim();
        if v.is_empty() {
            continue;
        }
        if rule.action == "direct" {
            bypass_domains.push(v.to_string());
        } else if rule.action != "off" {
            custom_domains.push(v.to_string());
        }
    }

    let ticket = ClientTransferTicket {
        v: 1,
        source: "desktop".to_string(),
        name: "Tachyon Desktop".to_string(),
        subscriptions,
        nodes,
        trs_lists,
        custom_domains,
        bypass_domains,
        dns: TransferTicketDns {
            upstream: state.vpn_prefs.custom_dns.trim().to_string(),
            fakeip: state.vpn_prefs.fake_ip,
        },
        router_lan: TransferTicketRouterLan::default(),
    };
    let raw = serde_json::to_vec(&ticket)?;
    Ok(format!("tachyon://ticket/{}", URL_SAFE_NO_PAD.encode(raw)))
}

/// Декодирует URI-билет переноса `tachyon://ticket/<base64url>` (или сырой JSON).
pub fn decode_transfer_ticket(raw: &str) -> Result<ClientTransferTicket> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        return Ok(serde_json::from_str(trimmed)?);
    }
    let b64 = trimmed
        .strip_prefix("tachyon://ticket/")
        .or_else(|| trimmed.strip_prefix("tachyon://ticket?"))
        .ok_or_else(|| anyhow::anyhow!("Ожидался URI формата tachyon://ticket/..."))?
        .trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64))
        .context("Некорректная Base64-полезная нагрузка билета")?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Импортирует подписки, узлы, списки `.trs` и доменные правила из `tachyon://ticket/...`.
pub fn import_transfer_ticket(
    state: &mut PersistedState,
    raw: &str,
) -> Result<TransferTicketImportStats> {
    let ticket = decode_transfer_ticket(raw)?;
    let mut stats = TransferTicketImportStats::default();
    let base_ts = now_unix();

    for (idx, sub) in ticket.subscriptions.iter().enumerate() {
        let url = sub.url.trim();
        if url.is_empty()
            || state
                .subscriptions
                .iter()
                .any(|existing| existing.url.trim() == url)
        {
            continue;
        }
        state.subscriptions.push(SubscriptionItem {
            id: format!("ticket_sub_{}_{}", base_ts, idx),
            url: url.to_string(),
            handle: sub.name.trim().to_string(),
            auto_update_hours: (sub.interval_min / 60).max(1),
            ..Default::default()
        });
        stats.added_subscriptions += 1;
    }

    for (idx, link) in ticket.nodes.iter().enumerate() {
        let clean = link.trim();
        if clean.is_empty()
            || state
                .servers
                .iter()
                .any(|existing| existing.vless.trim() == clean)
        {
            continue;
        }
        let name = clean
            .split_once('#')
            .map(|(_, frag)| frag.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("Ticket Node")
            .to_string();
        let id = format!("ticket_node_{}_{}", base_ts, idx);
        state.servers.push(ServerNode {
            id: id.clone(),
            name,
            country: "auto".to_string(),
            vless: clean.to_string(),
            ..Default::default()
        });
        if state.active_id.is_empty() {
            state.active_id = id;
        }
        stats.added_nodes += 1;
    }

    for list_id in &ticket.trs_lists {
        let clean = list_id.trim();
        if !clean.is_empty() && !state.list_modes.contains_key(clean) {
            state
                .list_modes
                .insert(clean.to_string(), "vpn".to_string());
            stats.added_lists += 1;
        }
    }

    for (idx, dom) in ticket.custom_domains.iter().enumerate() {
        let clean = dom.trim();
        if !clean.is_empty()
            && !state
                .custom_rules
                .iter()
                .any(|r| r.value.trim() == clean && r.action == "vpn")
        {
            state.custom_rules.push(CustomRule {
                id: format!("ticket_vpn_{}_{}", base_ts, idx),
                rule_type: "domain".to_string(),
                value: clean.to_string(),
                action: "vpn".to_string(),
                ..Default::default()
            });
            stats.added_rules += 1;
        }
    }

    for (idx, dom) in ticket.bypass_domains.iter().enumerate() {
        let clean = dom.trim();
        if !clean.is_empty()
            && !state
                .custom_rules
                .iter()
                .any(|r| r.value.trim() == clean && r.action == "direct")
        {
            state.custom_rules.push(CustomRule {
                id: format!("ticket_dir_{}_{}", base_ts, idx),
                rule_type: "domain".to_string(),
                value: clean.to_string(),
                action: "direct".to_string(),
                ..Default::default()
            });
            stats.added_rules += 1;
        }
    }

    if !ticket.dns.upstream.trim().is_empty() && state.vpn_prefs.custom_dns.trim().is_empty() {
        state.vpn_prefs.custom_dns = ticket.dns.upstream.trim().to_string();
    }

    Ok(stats)
}

/// Собирает единый диагностический отчёт Support Bundle с обязательной маскировкой секретов.
pub fn build_support_bundle(
    data_dir: &Path,
    state: &PersistedState,
    logs: &str,
    flight_json: &str,
    diag_json: &str,
    app_ver: &str,
    core_ver: &str,
) -> Result<(String, PathBuf)> {
    let mut state_val = serde_json::to_value(state)?;
    privacy::redact_json_value(&mut state_val);

    let flight_val = serde_json::from_str::<Value>(flight_json)
        .map(|mut v| {
            privacy::redact_json_value(&mut v);
            v
        })
        .unwrap_or_else(|_| Value::String(privacy::redact_log_line(flight_json)));

    let diag_val = serde_json::from_str::<Value>(diag_json)
        .map(|mut v| {
            privacy::redact_json_value(&mut v);
            v
        })
        .unwrap_or_else(|_| Value::String(privacy::redact_log_line(diag_json)));

    let redacted_logs: Vec<String> = logs
        .lines()
        .rev()
        .take(300)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(privacy::redact_log_line)
        .collect();

    let bundle = serde_json::json!({
        "generated_unix": now_unix(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "app_version": app_ver,
        "core_version": core_ver,
        "redacted": true,
        "state": state_val,
        "diagnostics": diag_val,
        "flight": flight_val,
        "logs_tail": redacted_logs,
    });

    let rendered = serde_json::to_string_pretty(&bundle)?;
    fs::create_dir_all(data_dir)?;
    let out_path = data_dir.join(format!("support-bundle-{}.json", now_unix()));
    fs::write(&out_path, &rendered)?;
    Ok((rendered, out_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "tachyon_win_backup_test_{tag}_{}",
            now_unix_millis()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rotation_and_restore_work() {
        let dir = temp_test_dir("rot");
        let mut st = PersistedState::default();
        for i in 0..25 {
            st.vpn_prefs.tun_mtu = 1280 + i;
            record_revision(&dir, &st, &format!("step_{i}")).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        let revs = list_revisions(&dir);
        assert_eq!(revs.len(), MAX_REVISIONS);
        let loaded = load_revision_state(Path::new(&revs[0].path)).unwrap();
        assert_eq!(loaded.vpn_prefs.tun_mtu, 1280 + 24);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn support_bundle_redacts_secrets_and_urls() {
        let dir = temp_test_dir("bundle");
        let mut st = PersistedState::default();
        st.vpn_prefs.custom_dns = "tdns://secret-token@198.51.100.55/dns".to_string();
        st.vpn_prefs.balancer_url = "https://www.gstatic.com/generate_204".to_string();
        let (text, path) = build_support_bundle(
            &dir,
            &st,
            "dial vless://id@198.51.100.99:443?uuid=topsecret123",
            "{}",
            "{}",
            "0.4.9",
            "0.6.9",
        )
        .unwrap();
        assert!(path.exists());
        assert!(!text.contains("secret-token"));
        assert!(!text.contains("198.51.100.99"));
        assert!(!text.contains("topsecret123"));
        assert!(text.contains("https://www.gstatic.com/generate_204"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn support_bundle_regex_audit_leaks_zero_uris_uuids_or_secrets() {
        let dir = temp_test_dir("bundle_audit");
        let mut st = PersistedState::default();
        st.vpn_prefs.custom_dns = "tdns://secret-dns-token@198.51.100.55/dns".to_string();
        st.vpn_prefs.balancer_url = "https://www.gstatic.com/generate_204".to_string();
        st.vpn_prefs.trusted_wifi_ssids = vec!["OfficeSecretWiFi".to_string()];
        st.vpn_prefs.adblock_custom_urls =
            vec!["https://private-adlist.example/secret-list.txt".to_string()];
        st.vpn_prefs.dns_overrides = vec!["corp.internal=198.51.100.88".to_string()];
        st.subscriptions.push(SubscriptionItem {
            id: "sub_audit_1".to_string(),
            url:
                "https://panel.secret-provider.net/api/v1/sub/deadbeef-1234-5678-9abc-def012345678"
                    .to_string(),
            handle: "PrivateHandleKey".to_string(),
            count: 3,
            updated_at: "12:00".to_string(),
            meta: Some(crate::state::SubscriptionMeta {
                title: "Sub".to_string(),
                used_bytes: 100,
                total_bytes: 200,
                expire_unix: 1900000000,
                support_url: Some("https://t.me/secret_support_chat".to_string()),
                web_page_url: Some("https://cabinet.secret-provider.net/user".to_string()),
                announce: Some("https://announce.secret-provider.net/news".to_string()),
            }),
            auto_update_hours: 12,
            last_updated_unix: 1700000000,
            group_id: None,
        });
        st.servers.extend([
            ServerNode {
                id: "n_vless".to_string(),
                name: "NL Node".to_string(),
                vless: "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?type=xhttp&security=reality&pbk=SecretPublicKey123&sid=aabbccdd#NL".to_string(),
                ..Default::default()
            },
            ServerNode {
                id: "n_vmess".to_string(),
                name: "DE VMess".to_string(),
                vless: "vmess://eyJhZGQiOiIxOTguNTEuMTAwLjExIiwiaWQiOiJhYWFhYWFhYS1iYmJiLWNjY2MtZGRkZC1lZWVlZWVlZWVlZWUifQ==".to_string(),
                ..Default::default()
            },
            ServerNode {
                id: "n_trojan".to_string(),
                name: "FI Trojan".to_string(),
                vless: "trojan://SuperSecretPass@198.51.100.12:443?sni=secret.example#FI".to_string(),
                ..Default::default()
            },
            ServerNode {
                id: "n_ss".to_string(),
                name: "SE SS".to_string(),
                vless: "ss://YWVzLTI1Ni1nY206U2VjcmV0@198.51.100.13:8388#SE".to_string(),
                ..Default::default()
            },
            ServerNode {
                id: "n_hy2".to_string(),
                name: "FR Hy2".to_string(),
                vless: "hy2://Hy2SecretPass@198.51.100.14:443?obfs-password=ObfsSecret#FR".to_string(),
                ..Default::default()
            },
            ServerNode {
                id: "n_wg".to_string(),
                name: "CH WG".to_string(),
                vless: "[Interface]\nPrivateKey = WgSecretPrivKeyBase64=\nAddress = 10.7.0.2/32\n[Peer]\nEndpoint = 198.51.100.15:51820".to_string(),
                ..Default::default()
            },
            ServerNode {
                id: "n_oc".to_string(),
                name: "US OC".to_string(),
                vless: "openconnect://ocuser:OcSecretPass@198.51.100.16:443".to_string(),
                ..Default::default()
            },
        ]);

        let logs = "[INFO] fetch happ://crypt3/SecretHappPayload Authorization: Bearer SuperSecretJwt123\n\
                    [WARN] dial vless://99999999-8888-7777-6666-555555555555@198.51.100.20:443";
        let diag = r#"{"exit_ip":"198.51.100.21","sub":"https://panel.secret-provider.net/token"}"#;
        let (text, _path) = build_support_bundle(
            &dir,
            &st,
            logs,
            r#"{"token":"FlightSecretToken"}"#,
            diag,
            "0.4.22",
            "0.7.4",
        )
        .unwrap();

        let uuid_re = regex::Regex::new(
            r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        )
        .unwrap();
        let uri_re = regex::Regex::new(
            r"(?i)(vless|vmess|trojan|ss|hy2|openconnect|happ|tdns)://[^\s\x22]+",
        )
        .unwrap();
        let leaked_uris: Vec<&str> = uri_re
            .find_iter(&text)
            .map(|m| m.as_str())
            .filter(|m| !m.ends_with("://<redacted>"))
            .collect();
        let leaked_ip_re = regex::Regex::new(r"198\.51\.100\.\d+").unwrap();

        assert!(!uuid_re.is_match(&text), "UUID leaked in bundle:\n{text}");
        assert!(
            leaked_uris.is_empty(),
            "URI leaked in bundle ({leaked_uris:?}):\n{text}"
        );
        assert!(
            !leaked_ip_re.is_match(&text),
            "Server IP leaked in bundle:\n{text}"
        );
        for secret in [
            "SecretPublicKey123",
            "SuperSecretPass",
            "Hy2SecretPass",
            "WgSecretPrivKeyBase64",
            "OcSecretPass",
            "SuperSecretJwt123",
            "SecretHappPayload",
            "FlightSecretToken",
            "OfficeSecretWiFi",
            "PrivateHandleKey",
            "secret-dns-token",
            "secret-provider.net",
            "secret_support_chat",
        ] {
            assert!(
                !text.contains(secret),
                "Secret '{secret}' leaked in bundle:\n{text}"
            );
        }
        assert!(text.contains("https://www.gstatic.com/generate_204"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn transfer_ticket_roundtrip_and_import_merge() {
        let mut src = PersistedState::default();
        src.subscriptions.push(SubscriptionItem {
            id: "s1".to_string(),
            url: "https://example.org/sub".to_string(),
            handle: "MainSub".to_string(),
            auto_update_hours: 6,
            ..Default::default()
        });
        src.servers.push(ServerNode {
            id: "n1".to_string(),
            name: "Edge".to_string(),
            vless: "vless://11111111-1111-1111-1111-111111111111@1.2.3.4:443#Edge".to_string(),
            ..Default::default()
        });
        src.custom_rules.push(CustomRule {
            id: "r1".to_string(),
            rule_type: "domain".to_string(),
            value: "example.com".to_string(),
            action: "direct".to_string(),
            ..Default::default()
        });

        let uri = export_transfer_ticket(&src).expect("export ticket");
        assert!(uri.starts_with("tachyon://ticket/"));

        let mut dst = PersistedState::default();
        let stats = import_transfer_ticket(&mut dst, &uri).expect("import ticket");
        assert_eq!(stats.added_subscriptions, 1);
        assert_eq!(stats.added_nodes, 1);
        assert_eq!(stats.added_rules, 1);
        assert!(
            dst.subscriptions
                .iter()
                .any(|s| s.url == "https://example.org/sub")
        );
    }
}
