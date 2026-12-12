use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(not(target_os = "windows"))]
use gpui::MouseDownEvent;
use gpui::component::Sizable as _;
use gpui::component::input::{Input, InputEvent, InputState};
use gpui::component::scroll::ScrollableElement as _;
use gpui::prelude::*;
use gpui::{
    AnyElement, App, ClipboardItem, Context, Entity, FontWeight, KeyDownEvent, MouseButton, Render,
    SharedString, Subscription, Window, WindowControlArea, div, img, px, svg,
};
use serde_json::{Value, json};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use crate::icons::flag_image;
use crate::state::{
    AutoPingPrefs, CustomRule, DesyncPrefs, PersistedState, ROUTE_CATALOG, ServerNode,
    SubscriptionItem, SubscriptionMeta, VpnPrefs, active_covering_bundle, country_title_for_lang,
    detect_country_code, detect_protocol_badge, extract_host_port_from_uri,
};
use crate::theme::Theme;
use crate::vpn::{
    BalancerMember, BalancerPayload, RunningApp, VpnManager, balancer_country_presets,
    decode_balancer_uri, encode_balancer_uri, enumerate_apps, is_mtproto_uri, parse_node_uri,
    probe_endpoint_median_ms, probe_node_urltest_ms, probe_nodes_urltest_batch,
};
#[cfg(target_os = "macos")]
use crate::vpn::{install_macos_helper, macos_helper_status, uninstall_macos_helper};
#[cfg(target_os = "windows")]
use crate::vpn::{install_windows_service, uninstall_windows_service, windows_service_status};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Tunnel,
    Desync,
    Routes,
    Nodes,
    Traffic,
    Options,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteSubTab {
    Catalog,
    Custom,
    Apps,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModalKind {
    None,
    Subscriptions,
    KernelLog,
    Balancer,
    NodeInspector,
    EditBalancer,
    NodePicker,
    RenameNode,
    CommandPalette,
    QrExport,
    AddOpenConnect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodePickerTarget {
    CatalogList(String),
    CustomRuleEdit(String),
    CustomRuleDraft,
}

#[derive(Clone, Debug, Default)]
pub struct ExitNodeInfo {
    pub loading: bool,
    pub ok: bool,
    pub ip: String,
    pub country: String,
    pub country_code: String,
    pub city: String,
    pub isp: String,
    pub latency_ms: u64,
    pub error: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct DiagProbeItem {
    #[allow(dead_code)]
    pub id: String,
    pub title: String,
    #[allow(dead_code)]
    pub subtitle: String,
    pub ok: bool,
    pub status: String,
    pub ms: i64,
}

#[derive(Clone, Debug)]
pub struct DnsBenchItem {
    #[allow(dead_code)]
    pub id: String,
    pub name: String,
    #[allow(dead_code)]
    pub host: String,
    #[allow(dead_code)]
    pub proto: String,
    pub ms: i64,
}

#[derive(Clone, Debug, Default)]
pub struct SpeedtestStatus {
    pub running: bool,
    pub mbps: f64,
    pub mbs: f64,
    pub peak_mbps: f64,
    pub ttfb_ms: u64,
    pub progress: u32,
    pub server: String,
    pub error: String,
}

#[derive(Clone, Debug)]
pub struct ActiveConnectionRow {
    #[allow(dead_code)]
    pub id: String,
    pub net: String,
    pub host: String,
    pub ip_port: String,
    pub process: String,
    pub chain: String,
    #[allow(dead_code)]
    pub rule: String,
    pub dl: u64,
    pub ul: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ToastKind {
    Info,
    Error,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateBanner {
    pub available: bool,
    pub tag: String,
    pub notes: String,
    pub downloading: bool,
    pub progress_pct: u32,
}

#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct LayoutMetrics {
    pub(crate) width: f32,
    pub(crate) height: f32,
    pub(crate) avail_w: f32,
    pub(crate) narrow: bool,
    pub(crate) compact: bool,
    pub(crate) short: bool,
    pub(crate) wide: bool,
    pub(crate) is_maximized: bool,
}

fn adaptive_card_width(avail: f32, min_card: f32, max_cols: usize, gap: f32) -> f32 {
    if avail <= min_card + 20.0 {
        return avail.max(200.0);
    }
    let cols = (((avail + gap) / (min_card + gap)).floor() as usize).clamp(1, max_cols);
    ((avail - gap * (cols.saturating_sub(1) as f32)) / (cols as f32)).floor()
}

pub struct TachyonApp {
    pub state: PersistedState,
    pub tab: Tab,
    pub route_subtab: RouteSubTab,
    pub modal: ModalKind,
    pub vpn: Arc<VpnManager>,
    pub rt: Arc<tokio::runtime::Runtime>,
    pub event_queue: Arc<Mutex<Vec<String>>>,

    // Native input states
    pub server_search_input: Entity<InputState>,
    pub route_search_input: Entity<InputState>,
    pub custom_rule_input: Entity<InputState>,
    pub custom_rule_tw_input: Entity<InputState>,
    pub node_uri_input_state: Entity<InputState>,
    pub node_name_input_state: Entity<InputState>,
    pub sub_url_input_state: Entity<InputState>,
    pub custom_dns_input_state: Entity<InputState>,
    pub direct_dns_input_state: Entity<InputState>,
    pub ntp_server_input_state: Entity<InputState>,
    pub fake_sni_input_state: Entity<InputState>,
    pub udp_out_range_input_state: Entity<InputState>,
    pub udp_fake_payload_input_state: Entity<InputState>,
    pub desync_probe_input_state: Entity<InputState>,
    pub diag_target_input_state: Entity<InputState>,
    pub bal_url_input_state: Entity<InputState>,
    pub bal_include_input_state: Entity<InputState>,
    pub bal_exclude_input_state: Entity<InputState>,
    pub bal_words_input_state: Entity<InputState>,
    pub auto_ping_interval_input: Entity<InputState>,
    pub edit_bal_name_input: Entity<InputState>,
    pub rename_node_input: Entity<InputState>,
    pub command_palette_input_state: Entity<InputState>,
    pub dns_override_input_state: Entity<InputState>,
    pub desync_prof_name_input_state: Entity<InputState>,
    pub app_strat_proc_input_state: Entity<InputState>,
    pub custom_rule_override_addr_input: Entity<InputState>,
    pub custom_rule_override_port_input: Entity<InputState>,
    pub custom_rule_udp_timeout_input: Entity<InputState>,
    pub custom_clash_mode_input: Entity<InputState>,
    pub dns_spoof_ips_input_state: Entity<InputState>,
    pub dns_corp_domains_input_state: Entity<InputState>,
    pub oc_server_input: Entity<InputState>,
    pub oc_user_input: Entity<InputState>,
    pub oc_pass_input: Entity<InputState>,
    pub oc_cookie_input: Entity<InputState>,
    pub oc_name_input: Entity<InputState>,
    pub log_search_input_state: Entity<InputState>,
    pub command_palette_query: String,
    pub qr_modal_title: String,
    pub qr_modal_payload: String,
    pub qr_modal_image: Option<Arc<gpui::Image>>,
    pub two_phase_dns_busy: bool,
    pub two_phase_dns_report: Option<crate::network_utils::TwoPhaseDnsBenchReport>,
    pub mtu_scan_busy: bool,
    pub mtu_scan_report: Option<crate::network_utils::MtuScanResult>,
    pub desync_gen_busy: bool,
    pub desync_gen_report: Option<crate::desync_gen::StrategyGeneratorReport>,
    pub smart_detect_busy: bool,
    pub smart_detect_anomalies: Vec<Value>,
    pub config_revisions: Vec<crate::backup::ConfigRevisionMeta>,
    pub discovered_router: Option<crate::network_utils::DiscoveredTachyonRouter>,
    pub router_discovery_busy: bool,
    pub adblock_rules_input_state: Entity<InputState>,
    pub current_wifi_ssid: Option<String>,
    pub paused_by_home_wifi: bool,
    pub last_wifi_check: Instant,
    pub last_sub_auto_check: Instant,
    pub pasted_multiline_uri: Option<String>,
    pub pasted_sub_multiline: Option<String>,
    pub sub_auto_attempt_at: std::collections::HashMap<String, u64>,
    _input_subscriptions: Vec<Subscription>,

    // Live runtime telemetry
    pub vpn_status: String, // "disconnected" | "connecting" | "connected" | "error"
    pub connect_stage: String,
    pub last_error: String,
    pub connected_since: Option<Instant>,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_total: u64,
    pub tx_total: u64,
    pub rx_history: Vec<u64>,
    pub tx_history: Vec<u64>,
    pub exit_info: ExitNodeInfo,
    pub live_balancer: Option<Value>,
    pub self_check_items: Vec<Value>,

    // Inputs & filters
    pub server_search: String,
    pub node_filter: String,
    pub node_sort: String,
    pub hide_ru_by: bool,
    pub tunnel_filter_kind: String,
    pub tunnel_filter_country: String,
    pub tunnel_filter_proto: String,
    pub tunnel_sort: String,
    pub tunnel_balancers_collapsed: bool,
    pub tunnel_servers_collapsed: bool,
    pub nodes_balancers_collapsed: bool,
    pub nodes_servers_collapsed: bool,
    pub conn_filter: String,
    pub speedtest_size_mb: u32,
    pub speedtest_provider: String,
    pub node_uri_input: String,
    pub node_name_input: String,
    pub sub_url_input: String,
    pub route_search: String,
    pub custom_rule_type: String,
    pub custom_rule_value: String,
    pub custom_rule_action: String,
    pub custom_rule_time_window: String,
    pub custom_rule_clash_mode: String,
    pub clash_mode_list: Vec<String>,
    pub reload_plan_preview: Option<crate::vpn::ReloadPlanPreview>,
    pub reload_plan_busy: bool,
    pub tailscale_status: Option<Value>,
    pub tailscale_status_busy: bool,
    pub tailscale_ping_results: std::collections::HashMap<String, Result<f64, String>>,
    pub tailscale_ping_busy: HashSet<String>,
    pub oc_flavor: String,
    pub collapsed_countries: HashSet<String>,

    // Diagnostics & Tools
    pub connections: Vec<ActiveConnectionRow>,
    pub running_apps: Vec<RunningApp>,
    pub diag_items: Vec<DiagProbeItem>,
    pub diag_running: bool,
    pub dns_bench: Vec<DnsBenchItem>,
    pub dns_running: bool,
    pub speedtest: SpeedtestStatus,
    pub log_tail: String,
    pub log_filter_level: String,
    pub log_search_query: String,
    pub log_hide_noise: bool,
    pub toast: Option<(String, ToastKind, Instant)>,
    pub update_banner: UpdateBanner,
    // Живой RTT через туннель (не затирает прямой пинг узла)
    pub live_rtt_ms: Option<i64>,
    // Автопинг
    pub last_auto_ping: Instant,
    pub auto_ping_busy: Option<Instant>,
    pub exit_info_gen: u64,
    pub apps_scanning: bool,
    pub auto_desync_fallback: bool,
    pub last_uptime_tick: Instant,
    // Трей и новые функции ядра
    pub close_to_tray_flag: Arc<AtomicBool>,
    pub desync_probe_domain: String,
    pub desync_probe_busy: bool,
    pub desync_probe_report: Option<String>,
    pub adaptive_snapshot: Vec<core_runtime::outbound::desync::GuiLearnedDomain>,
    pub adaptive_l3_scores: Vec<u32>,
    pub traffic_flight_mode: bool,
    pub flight_entries: Vec<Value>,
    pub diag_target: String,
    pub diag_busy: bool,
    pub inspector_report: Option<String>,
    pub memory_report: Option<Value>,
    pub https_probe_running: bool,
    pub https_probe_result: Option<(bool, String)>,
    pub self_repair_running: bool,
    pub inspected_node_id: Option<String>,
    pub editing_balancer_id: Option<String>,
    pub edit_bal_mode: String,
    pub edit_bal_interval: String,
    pub edit_bal_tolerance: u32,
    pub edit_bal_pool: u32,
    pub edit_bal_members: Vec<BalancerMember>,
    pub edit_bal_selected_remove: HashSet<usize>,
    pub balancer_select_mode: bool,
    pub balancer_draft_ids: HashSet<String>,
    pub balancer_group_select_mode: bool,
    pub selected_balancer_ids: HashSet<String>,
    pub renaming_node_id: Option<String>,
    pub node_picker_target: Option<NodePickerTarget>,
    #[cfg(target_os = "macos")]
    pub macos_helper_installed: bool,
    #[cfg(target_os = "macos")]
    pub macos_helper_busy: bool,
    #[cfg(target_os = "windows")]
    pub win_service_installed: bool,
    #[cfg(target_os = "windows")]
    pub win_service_busy: bool,
}

impl TachyonApp {
    pub fn is_en(&self) -> bool {
        self.state.language.eq_ignore_ascii_case("en")
    }

    pub fn tr(&self, ru: &'static str, en: &'static str) -> &'static str {
        if self.is_en() { en } else { ru }
    }

    pub fn country_title(&self, cc: &str) -> &'static str {
        country_title_for_lang(cc, &self.state.language)
    }

    pub fn new(
        vpn: Arc<VpnManager>,
        rt: Arc<tokio::runtime::Runtime>,
        event_queue: Arc<Mutex<Vec<String>>>,
        is_initial_launch: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut state = PersistedState::load();
        state.vpn_prefs.autostart = crate::is_autostart_enabled();
        crate::tray::set_autostart_state(state.vpn_prefs.autostart);
        crate::theme::sync_kit_theme(state.light_theme, cx);
        let is_en = state.language.eq_ignore_ascii_case("en");
        let custom_dns_init = state.vpn_prefs.custom_dns.clone();
        let direct_dns_init = state.vpn_prefs.dns_bootstrap.clone();
        let ntp_server_init = state.vpn_prefs.ntp_server.clone();
        let fake_sni_init = state.desync_prefs.fake_sni.clone();
        let udp_out_range_init = state.desync_prefs.udp_out_range.clone();
        let udp_fake_payload_init = state.desync_prefs.udp_fake_payload.clone();
        let bal_url_init = state.vpn_prefs.balancer_url.clone();
        let bal_include_init = state.vpn_prefs.balancer_include_regex.clone();
        let bal_exclude_init = state.vpn_prefs.balancer_exclude_regex.clone();
        let bal_words_init = state.vpn_prefs.balancer_excluded_countries.join(", ");
        let auto_ping_iv_init = format_interval_short(state.auto_ping.interval_s, is_en);
        let log_filter_init = state.vpn_prefs.log_level.clone();
        #[cfg(target_os = "macos")]
        let macos_helper_init = macos_helper_status().0;
        #[cfg(target_os = "windows")]
        let win_service_init = windows_service_status().0;
        let close_to_tray_flag = Arc::new(AtomicBool::new(state.vpn_prefs.close_to_tray));

        let server_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Search country or node..."
            } else {
                "Поиск страны или узла..."
            })
        });
        let route_search_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Search 55 services..."
            } else {
                "Поиск из 55 сервисов..."
            })
        });
        let custom_rule_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "example.com, 1.2.3.0/24 or game.exe..."
            } else {
                "example.com, 1.2.3.0/24 или game.exe..."
            })
        });
        let node_uri_input_state = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Paste vless://, awg://, vpn://, hy2://, wdtt://, tewfai://, subscription or [Interface] .conf..."
            } else {
                "Вставьте vless://, awg://, vpn://, hy2://, wdtt://, tewfai://, подписку или [Interface] .conf..."
            })
        });
        let node_name_input_state = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Name (optional)"
            } else {
                "Название (необяз.)"
            })
        });
        let sub_url_input_state = cx.new(|cx| {
            InputState::new(window, cx).placeholder("https://... / happ://... / vpn://...")
        });
        let custom_dns_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(custom_dns_init.clone())
                .placeholder(if is_en {
                    "https://dns.example.com/dns-query or 1.1.1.1"
                } else {
                    "https://dns.example.com/dns-query или 1.1.1.1"
                })
        });
        let direct_dns_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(direct_dns_init)
                .placeholder("77.88.8.8, 192.168.1.1:5353, https://..., tls://...")
        });
        let custom_rule_tw_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Schedule (opt): mon-fri 09:00-18:00"
            } else {
                "Расписание (необяз.): mon-fri 09:00-18:00"
            })
        });
        let ntp_server_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(ntp_server_init)
                .placeholder("time.cloudflare.com")
        });
        let fake_sni_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(fake_sni_init)
                .placeholder("www.google.com, ya.ru, vk.com")
        });
        let udp_out_range_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(udp_out_range_init)
                .placeholder("1-2")
        });
        let udp_fake_payload_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(udp_fake_payload_init)
                .placeholder("0x000100002112a442...")
        });
        let desync_probe_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("www.youtube.com")
                .placeholder("www.youtube.com")
        });
        let diag_target_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value("youtube.com")
                .placeholder("youtube.com")
        });
        let bal_url_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(bal_url_init)
                .placeholder("https://www.gstatic.com/generate_204")
        });
        let bal_include_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(bal_include_init)
                .placeholder(if is_en {
                    "e.g. LTE|Whitelist"
                } else {
                    "Например: LTE|Whitelist|МТС"
                })
        });
        let bal_exclude_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(bal_exclude_init)
                .placeholder(if is_en {
                    "e.g. backup|test|expired"
                } else {
                    "Например: резерв|тест|expired"
                })
        });
        let bal_words_input_state = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(bal_words_init)
                .placeholder(if is_en {
                    "RU, KZ, BY, ads, vip"
                } else {
                    "RU, KZ, BY, реклама, vip"
                })
        });
        let auto_ping_interval_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(auto_ping_iv_init)
                .placeholder("60s / 10m / 1h")
        });
        let edit_bal_name_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Balancer name"
            } else {
                "Название балансировщика"
            })
        });
        let rename_node_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Node name"
            } else {
                "Название узла"
            })
        });
        let command_palette_input_state = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Type a command..."
            } else {
                "Введите команду..."
            })
        });
        let dns_override_input_state =
            cx.new(|cx| InputState::new(window, cx).placeholder("my.local=192.168.1.50"));
        let desync_prof_name_input_state = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Profile name"
            } else {
                "Название профиля"
            })
        });
        let app_strat_proc_input_state =
            cx.new(|cx| InputState::new(window, cx).placeholder("discord.exe / chrome.exe"));
        let dns_spoof_init = state.vpn_prefs.dns_response_spoof_ips.join(", ");
        let dns_corp_init = state.vpn_prefs.dns_corp_domains.join(", ");
        let mut initial_clash_modes = vec![
            "rule".to_string(),
            "direct".to_string(),
            "global".to_string(),
            "gaming".to_string(),
        ];
        for m in &state.vpn_prefs.custom_clash_modes {
            let clean = m.trim().to_ascii_lowercase();
            if !clean.is_empty() && !initial_clash_modes.contains(&clean) {
                initial_clash_modes.push(clean);
            }
        }
        let custom_rule_override_addr_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Override IP/Host"));
        let custom_rule_override_port_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Port"));
        let custom_rule_udp_timeout_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("UDP 5m"));
        let custom_clash_mode_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "New clash_mode (e.g. work)"
            } else {
                "Новый clash_mode (напр. work)"
            })
        });
        let dns_spoof_ips_input_state = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("10.10.34.34, 198.18.0.0/15");
            if !dns_spoof_init.is_empty() {
                st.set_value(dns_spoof_init, window, cx);
            }
            st
        });
        let dns_corp_domains_input_state = cx.new(|cx| {
            let mut st = InputState::new(window, cx).placeholder("corp.local, intra.company.com");
            if !dns_corp_init.is_empty() {
                st.set_value(dns_corp_init, window, cx);
            }
            st
        });
        let oc_server_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("vpn.corp.com:443"));
        let oc_user_input = cx.new(|cx| InputState::new(window, cx).placeholder("username"));
        let oc_pass_input = cx.new(|cx| InputState::new(window, cx).placeholder("password"));
        let oc_cookie_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("cookie / token (optional)"));
        let oc_name_input = cx.new(|cx| InputState::new(window, cx).placeholder("Corporate VPN"));
        let log_search_input_state = cx.new(|cx| {
            InputState::new(window, cx).placeholder(if is_en {
                "Filter: text, IP, port (-137 exclude)..."
            } else {
                "Фильтр: текст, IP, порт (-137 скрыть)..."
            })
        });
        let adblock_rules_initial = state.vpn_prefs.adblock_custom_rules.join("\n");
        let adblock_rules_input_state = cx.new(|cx| {
            let mut st = InputState::new(window, cx)
                .placeholder("||ads.example.com^, 0.0.0.0 tracker.test, @@||safe.example.com^");
            if !adblock_rules_initial.is_empty() {
                st.set_value(adblock_rules_initial, window, cx);
            }
            st
        });

        let mut subs = vec![
            cx.subscribe_in(&server_search_input, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.server_search = state.read(cx).value().to_string();
                    cx.notify();
                }
            }),
            cx.subscribe_in(&route_search_input, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.route_search = state.read(cx).value().to_string();
                    cx.notify();
                }
            }),
            cx.subscribe_in(
                &log_search_input_state,
                window,
                |this, state, event, _, cx| {
                    if matches!(event, InputEvent::Change) {
                        this.log_search_query = state.read(cx).value().to_string();
                        cx.notify();
                    }
                },
            ),
            cx.subscribe_in(
                &custom_rule_input,
                window,
                |this, state, event, window, cx| match event {
                    InputEvent::Change => {
                        this.custom_rule_value = state.read(cx).value().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        this.submit_custom_rule_ui(window, cx);
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &node_uri_input_state,
                window,
                |this, state, event, window, cx| match event {
                    InputEvent::Change => {
                        let val = state.read(cx).value().to_string();
                        if let Some(raw) = &this.pasted_multiline_uri
                            && val != raw.trim().replace('\n', " ↵ ")
                        {
                            this.pasted_multiline_uri = None;
                        }
                        this.node_uri_input = val;
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        this.submit_node_uri_ui(window, cx);
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &node_name_input_state,
                window,
                |this, state, event, window, cx| match event {
                    InputEvent::Change => {
                        this.node_name_input = state.read(cx).value().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        this.submit_node_uri_ui(window, cx);
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &sub_url_input_state,
                window,
                |this, state, event, window, cx| match event {
                    InputEvent::Change => {
                        let val = state.read(cx).value().to_string();
                        if let Some(raw) = &this.pasted_sub_multiline
                            && val != raw.trim().replace('\n', " ↵ ")
                        {
                            this.pasted_sub_multiline = None;
                        }
                        this.sub_url_input = val;
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        this.submit_sub_url_ui(window, cx);
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &custom_dns_input_state,
                window,
                |this, state, event, _, cx| match event {
                    InputEvent::Change => {
                        this.state.vpn_prefs.custom_dns = state.read(cx).value().trim().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        this.state.vpn_prefs.custom_dns = state.read(cx).value().trim().to_string();
                        this.state.save();
                        if this.state.vpn_prefs.dns == "custom" {
                            this.reconnect_if_active();
                        }
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &direct_dns_input_state,
                window,
                |this, state, event, _, cx| match event {
                    InputEvent::Change => {
                        let val = state.read(cx).value().trim().to_string();
                        this.state.vpn_prefs.dns_bootstrap = if val.is_empty() {
                            VpnPrefs::default().dns_bootstrap
                        } else {
                            val
                        };
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        let val = state.read(cx).value().trim().to_string();
                        this.state.vpn_prefs.dns_bootstrap = if val.is_empty() {
                            VpnPrefs::default().dns_bootstrap
                        } else {
                            val
                        };
                        this.state.save();
                        this.reconnect_if_active();
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &custom_rule_tw_input,
                window,
                |this, state, event, window, cx| match event {
                    InputEvent::Change => {
                        this.custom_rule_time_window = state.read(cx).value().trim().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } => {
                        this.submit_custom_rule_ui(window, cx);
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &ntp_server_input_state,
                window,
                |this, state, event, _, cx| match event {
                    InputEvent::Change => {
                        this.state.vpn_prefs.ntp_server = state.read(cx).value().trim().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        this.state.vpn_prefs.ntp_server = state.read(cx).value().trim().to_string();
                        this.state.save();
                        if this.state.vpn_prefs.ntp_enabled {
                            this.reconnect_if_active();
                        }
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &fake_sni_input_state,
                window,
                |this, state, event, _, cx| match event {
                    InputEvent::Change => {
                        this.state.desync_prefs.fake_sni = state.read(cx).value().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        this.state.desync_prefs.fake_sni =
                            state.read(cx).value().trim().to_string();
                        this.state.save();
                        this.reconnect_if_active();
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &udp_out_range_input_state,
                window,
                |this, state, event, _, cx| match event {
                    InputEvent::Change => {
                        this.state.desync_prefs.udp_out_range =
                            state.read(cx).value().trim().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        this.state.desync_prefs.udp_out_range =
                            state.read(cx).value().trim().to_string();
                        this.state.save();
                        this.reconnect_if_active();
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &udp_fake_payload_input_state,
                window,
                |this, state, event, _, cx| match event {
                    InputEvent::Change => {
                        this.state.desync_prefs.udp_fake_payload =
                            state.read(cx).value().trim().to_string();
                        cx.notify();
                    }
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        this.state.desync_prefs.udp_fake_payload =
                            state.read(cx).value().trim().to_string();
                        this.state.save();
                        this.reconnect_if_active();
                        cx.notify();
                    }
                    _ => {}
                },
            ),
            cx.subscribe_in(
                &desync_probe_input_state,
                window,
                |this, state, event, _, cx| {
                    if matches!(event, InputEvent::Change) {
                        this.desync_probe_domain = state.read(cx).value().trim().to_string();
                        cx.notify();
                    }
                },
            ),
            cx.subscribe_in(
                &diag_target_input_state,
                window,
                |this, state, event, _, cx| {
                    if matches!(event, InputEvent::Change) {
                        this.diag_target = state.read(cx).value().trim().to_string();
                        cx.notify();
                    }
                },
            ),
            cx.subscribe_in(&bal_url_input_state, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                    let v = state.read(cx).value().trim().to_string();
                    if (v.starts_with("http://") || v.starts_with("https://"))
                        && v != this.state.vpn_prefs.balancer_url
                    {
                        this.state.vpn_prefs.balancer_url = v;
                        this.reconnect_if_active();
                        cx.notify();
                    }
                }
            }),
            cx.subscribe_in(
                &bal_include_input_state,
                window,
                |this, state, event, _, cx| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        let v = state.read(cx).value().trim().to_string();
                        if v != this.state.vpn_prefs.balancer_include_regex {
                            this.state.vpn_prefs.balancer_include_regex = v;
                            this.reconnect_if_active();
                            cx.notify();
                        }
                    }
                },
            ),
            cx.subscribe_in(
                &bal_exclude_input_state,
                window,
                |this, state, event, _, cx| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        let v = state.read(cx).value().trim().to_string();
                        if v != this.state.vpn_prefs.balancer_exclude_regex {
                            this.state.vpn_prefs.balancer_exclude_regex = v;
                            this.reconnect_if_active();
                            cx.notify();
                        }
                    }
                },
            ),
            cx.subscribe_in(
                &bal_words_input_state,
                window,
                |this, state, event, _, cx| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        let parsed: Vec<String> = state
                            .read(cx)
                            .value()
                            .split(',')
                            .map(|x| x.trim().to_string())
                            .filter(|x| !x.is_empty())
                            .collect();
                        if parsed != this.state.vpn_prefs.balancer_excluded_countries {
                            this.state.vpn_prefs.balancer_excluded_countries = parsed;
                            this.reconnect_if_active();
                            cx.notify();
                        }
                    }
                },
            ),
            cx.subscribe_in(
                &auto_ping_interval_input,
                window,
                |this, state, event, window, cx| {
                    if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                        let raw = state.read(cx).value().to_string();
                        if let Some(secs) = parse_duration_secs(&raw) {
                            this.state.auto_ping.interval_s = secs;
                            this.state.save();
                        }
                        let norm =
                            format_interval_short(this.state.auto_ping.interval_s, this.is_en());
                        state.update(cx, |s, cx| s.set_value(norm, window, cx));
                        cx.notify();
                    }
                },
            ),
        ];

        let snap = vpn.runtime_snapshot();
        crate::tray::register_main_window();
        crate::tray::update_status(snap.status == "connected", is_en);
        let ctt_flag = close_to_tray_flag.clone();
        let eq_close = event_queue.clone();
        window.on_window_should_close(cx, move |_window, _cx| {
            if ctt_flag.load(Ordering::Acquire) && crate::tray::hide_to_tray() {
                return cfg!(target_os = "linux");
            }
            if let Ok(mut g) = eq_close.lock() {
                g.push("tray:exit".to_string());
            }
            false
        });

        subs.push(cx.subscribe_in(
            &command_palette_input_state,
            window,
            |this, st, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    this.command_palette_query = st.read(cx).value().to_string();
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &dns_spoof_ips_input_state,
            window,
            |this, st, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                    let parsed: Vec<String> = st
                        .read(cx)
                        .value()
                        .split([',', ';', '\n'])
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if parsed != this.state.vpn_prefs.dns_response_spoof_ips {
                        this.state.vpn_prefs.dns_response_spoof_ips = parsed;
                        this.reconnect_if_active();
                        cx.notify();
                    }
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &dns_corp_domains_input_state,
            window,
            |this, st, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. } | InputEvent::Blur) {
                    let parsed: Vec<String> = st
                        .read(cx)
                        .value()
                        .split([',', ';', '\n'])
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if parsed != this.state.vpn_prefs.dns_corp_domains {
                        this.state.vpn_prefs.dns_corp_domains = parsed;
                        this.reconnect_if_active();
                        cx.notify();
                    }
                }
            },
        ));

        let mut app = Self {
            state,
            tab: Tab::Tunnel,
            route_subtab: RouteSubTab::Catalog,
            modal: ModalKind::None,
            vpn,
            rt,
            event_queue,
            server_search_input,
            route_search_input,
            custom_rule_input,
            custom_rule_tw_input,
            node_uri_input_state,
            node_name_input_state,
            sub_url_input_state,
            custom_dns_input_state,
            direct_dns_input_state,
            ntp_server_input_state,
            fake_sni_input_state,
            udp_out_range_input_state,
            udp_fake_payload_input_state,
            desync_probe_input_state,
            diag_target_input_state,
            bal_url_input_state,
            bal_include_input_state,
            bal_exclude_input_state,
            bal_words_input_state,
            auto_ping_interval_input,
            edit_bal_name_input,
            rename_node_input,
            command_palette_input_state: command_palette_input_state.clone(),
            dns_override_input_state,
            desync_prof_name_input_state,
            app_strat_proc_input_state,
            custom_rule_override_addr_input,
            custom_rule_override_port_input,
            custom_rule_udp_timeout_input,
            custom_clash_mode_input,
            dns_spoof_ips_input_state,
            dns_corp_domains_input_state,
            oc_server_input,
            oc_user_input,
            oc_pass_input,
            oc_cookie_input,
            oc_name_input,
            log_search_input_state,
            command_palette_query: String::new(),
            qr_modal_title: String::new(),
            qr_modal_payload: String::new(),
            qr_modal_image: None,
            two_phase_dns_busy: false,
            two_phase_dns_report: None,
            mtu_scan_busy: false,
            mtu_scan_report: None,
            desync_gen_busy: false,
            desync_gen_report: None,
            smart_detect_busy: false,
            smart_detect_anomalies: Vec::new(),
            config_revisions: crate::backup::list_revisions(&crate::vpn::app_data_dir()),
            discovered_router: None,
            router_discovery_busy: false,
            adblock_rules_input_state,
            current_wifi_ssid: None,
            paused_by_home_wifi: false,
            last_wifi_check: Instant::now() - Duration::from_secs(10),
            last_sub_auto_check: Instant::now(),
            pasted_multiline_uri: None,
            pasted_sub_multiline: None,
            sub_auto_attempt_at: std::collections::HashMap::new(),
            _input_subscriptions: subs,
            vpn_status: snap.status,
            connect_stage: String::new(),
            last_error: snap.last_error,
            connected_since: snap.connected_since,
            rx_bps: 0,
            tx_bps: 0,
            rx_total: 0,
            tx_total: 0,
            rx_history: vec![0; 48],
            tx_history: vec![0; 48],
            exit_info: ExitNodeInfo::default(),
            live_balancer: None,
            self_check_items: Vec::new(),
            server_search: String::new(),
            node_filter: "all".to_string(),
            node_sort: "default".to_string(),
            hide_ru_by: false,
            tunnel_filter_kind: "all".to_string(),
            tunnel_filter_country: "all".to_string(),
            tunnel_filter_proto: "all".to_string(),
            tunnel_sort: "default".to_string(),
            tunnel_balancers_collapsed: false,
            tunnel_servers_collapsed: false,
            nodes_balancers_collapsed: false,
            nodes_servers_collapsed: false,
            conn_filter: "all".to_string(),
            speedtest_size_mb: 100,
            speedtest_provider: "auto".to_string(),
            node_uri_input: String::new(),
            node_name_input: String::new(),
            sub_url_input: String::new(),
            route_search: String::new(),
            custom_rule_type: "domain".to_string(),
            custom_rule_value: String::new(),
            custom_rule_action: "vpn".to_string(),
            custom_rule_time_window: String::new(),
            custom_rule_clash_mode: String::new(),
            clash_mode_list: initial_clash_modes,
            reload_plan_preview: None,
            reload_plan_busy: false,
            tailscale_status: None,
            tailscale_status_busy: false,
            tailscale_ping_results: std::collections::HashMap::new(),
            tailscale_ping_busy: HashSet::new(),
            oc_flavor: "globalprotect".to_string(),
            collapsed_countries: HashSet::new(),
            connections: Vec::new(),
            running_apps: Vec::new(),
            diag_items: Vec::new(),
            diag_running: false,
            dns_bench: Vec::new(),
            dns_running: false,
            speedtest: SpeedtestStatus::default(),
            log_tail: String::new(),
            log_filter_level: log_filter_init,
            log_search_query: String::new(),
            log_hide_noise: false,
            toast: None,
            update_banner: UpdateBanner::default(),
            live_rtt_ms: None,
            last_auto_ping: Instant::now(),
            auto_ping_busy: None,
            exit_info_gen: 0,
            apps_scanning: false,
            auto_desync_fallback: false,
            last_uptime_tick: Instant::now(),
            close_to_tray_flag,
            desync_probe_domain: "www.youtube.com".to_string(),
            desync_probe_busy: false,
            desync_probe_report: None,
            adaptive_snapshot: core_runtime::outbound::desync::gui_snapshot_learned_domains(),
            adaptive_l3_scores: core_runtime::outbound::desync::gui_snapshot_l3_scores().to_vec(),
            traffic_flight_mode: false,
            flight_entries: Vec::new(),
            diag_target: "youtube.com".to_string(),
            diag_busy: false,
            inspector_report: None,
            memory_report: None,
            https_probe_running: false,
            https_probe_result: None,
            self_repair_running: false,
            inspected_node_id: None,
            editing_balancer_id: None,
            edit_bal_mode: "stability".to_string(),
            edit_bal_interval: "3m".to_string(),
            edit_bal_tolerance: 50,
            edit_bal_pool: 4,
            edit_bal_members: Vec::new(),
            edit_bal_selected_remove: HashSet::new(),
            balancer_select_mode: false,
            balancer_draft_ids: HashSet::new(),
            balancer_group_select_mode: false,
            selected_balancer_ids: HashSet::new(),
            renaming_node_id: None,
            node_picker_target: None,
            #[cfg(target_os = "macos")]
            macos_helper_installed: macos_helper_init,
            #[cfg(target_os = "macos")]
            macos_helper_busy: false,
            #[cfg(target_os = "windows")]
            win_service_installed: win_service_init,
            #[cfg(target_os = "windows")]
            win_service_busy: false,
        };

        // Initial background tasks
        if let Some(pending) = crate::take_pending_uri() {
            app.add_single_server_uri(&pending, None);
        }
        if is_initial_launch {
            app.ping_all_nodes();
            if app.state.vpn_prefs.auto_connect && app.state.active_server().is_some() {
                app.toggle_connection();
            }
            let v_upd = app.vpn.clone();
            let upd_ch = app.state.vpn_prefs.update_channel.clone();
            app.rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                v_upd.check_github_update_channel(true, &upd_ch).await;
            });
        } else if app.vpn_status == "connected" {
            app.refresh_exit_info();
        }

        // 150ms UI tick for event queue draining, speed history & timers
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(150))
                    .await;
                let keep_going = this
                    .update(cx, |app, cx| {
                        app.drain_backend_events(cx);
                    })
                    .is_ok();
                if !keep_going {
                    break;
                }
            }
        })
        .detach();

        app
    }

    pub fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), ToastKind::Info, Instant::now()));
    }

    pub fn show_error_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), ToastKind::Error, Instant::now()));
    }

    pub fn quit_app(&mut self) {
        let v = self.vpn.clone();
        let timed_out = self.rt.block_on(async move {
            tokio::time::timeout(Duration::from_secs(3), v.disconnect())
                .await
                .is_err()
        });
        if timed_out {
            crate::vpn::emergency_cleanup_on_panic();
        }
        crate::vpn::shutdown_linux_helper();
        crate::vpn::shutdown_windows_session_helper();
        crate::tray::shutdown();
        std::process::exit(0);
    }

    pub fn refresh_adaptive_brain(&mut self) {
        self.adaptive_snapshot = core_runtime::outbound::desync::gui_snapshot_learned_domains();
        self.adaptive_l3_scores = core_runtime::outbound::desync::gui_snapshot_l3_scores().to_vec();
    }

    fn current_desync_options(&self) -> crate::vpn::DesyncOptions {
        crate::vpn::ConnectOptions::parse(&self.state.build_connect_payload(None))
            .map(|c| c.desync)
            .unwrap_or_default()
    }

    pub fn drain_backend_events(&mut self, cx: &mut Context<Self>) {
        let mut drained = Vec::new();
        if let Ok(mut guard) = self.event_queue.lock()
            && !guard.is_empty()
        {
            std::mem::swap(&mut drained, &mut *guard);
        }

        let mut needs_notify = false;
        if let Some((_, _, ts)) = &self.toast
            && ts.elapsed() > Duration::from_secs(4)
        {
            self.toast = None;
            needs_notify = true;
        }
        if self.vpn_status == "connected"
            && self.tab == Tab::Tunnel
            && self.last_uptime_tick.elapsed() >= Duration::from_secs(1)
        {
            self.last_uptime_tick = Instant::now();
            needs_notify = true;
        }

        // Автопинг по таймеру
        if self.state.auto_ping.enabled {
            let interval = Duration::from_secs(self.state.auto_ping.interval_s.max(3));
            // Сбрасываем зависший busy через 90с
            if matches!(self.auto_ping_busy, Some(ts) if ts.elapsed() > Duration::from_secs(90)) {
                self.auto_ping_busy = None;
            }
            if self.auto_ping_busy.is_none() && self.last_auto_ping.elapsed() >= interval {
                self.last_auto_ping = Instant::now();
                self.run_auto_ping();
            }
        }

        self.poll_background_timers();

        for msg in drained {
            needs_notify = true;
            if self.handle_extra_backend_event(&msg) {
                continue;
            }
            if let Some(vpn_str) = msg.strip_prefix("vpn:") {
                if let Ok(doc) = serde_json::from_str::<Value>(vpn_str) {
                    if doc
                        .get("watchdogStalled")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                        && self.state.vpn_prefs.smart_failover_enabled
                        && self.vpn_status == "connected"
                    {
                        self.show_toast(self.tr(
                            "Watchdog: переподключение при застое канала...",
                            "Watchdog: reconnecting stalled tunnel...",
                        ));
                        let payload = self.state.build_connect_payload(None);
                        let v_w = self.vpn.clone();
                        self.rt.spawn(async move {
                            v_w.reconnect_stalled(payload).await;
                        });
                    }
                    if let Some(st) = doc.get("state").and_then(Value::as_str) {
                        let prev = self.vpn_status.clone();
                        match st {
                            "connected" | "switched" | "blocking" => {
                                self.vpn_status = "connected".to_string();
                                self.connect_stage.clear();
                                if st == "switched" {
                                    self.https_probe_result = None;
                                    self.live_rtt_ms = None;
                                    if doc.get("inPlace").and_then(Value::as_bool) == Some(true) {
                                        let rmode = doc
                                            .get("reloadMode")
                                            .and_then(Value::as_str)
                                            .unwrap_or("in_place");
                                        if rmode != "noop" {
                                            self.show_toast(self.tr(
                                                "Применено без разрыва (in-place)",
                                                "Applied in-place without disconnect",
                                            ));
                                        }
                                        self.reload_plan_preview =
                                            Some(crate::vpn::ReloadPlanPreview {
                                                changed: false,
                                                mode: "noop".to_string(),
                                                in_place: true,
                                                ..Default::default()
                                            });
                                    }
                                }
                                if prev != "connected" {
                                    self.connected_since = Some(Instant::now());
                                    self.last_error.clear();
                                    self.https_probe_result = None;
                                    self.refresh_exit_info();
                                    self.refresh_clash_configs_async();
                                    self.trigger_reload_plan_preview();
                                    self.trigger_auto_ping_debounced();
                                } else if st == "switched" {
                                    self.refresh_exit_info();
                                    self.refresh_clash_configs_async();
                                }
                            }
                            "connecting" => {
                                self.vpn_status = "connecting".to_string();
                                self.connect_stage = doc
                                    .get("stage")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                            }
                            "off" | "disconnected" | "dropped" => {
                                self.vpn_status = "disconnected".to_string();
                                self.connect_stage.clear();
                                self.connected_since = None;
                                self.rx_bps = 0;
                                self.tx_bps = 0;
                                self.live_balancer = None;
                                self.live_rtt_ms = None;
                                self.https_probe_running = false;
                                self.https_probe_result = None;
                                self.exit_info = ExitNodeInfo::default();
                                self.exit_info_gen = self.exit_info_gen.wrapping_add(1);
                                if prev != "disconnected" {
                                    self.trigger_auto_ping_debounced();
                                }
                            }
                            "error" => {
                                self.vpn_status = "disconnected".to_string();
                                self.connect_stage.clear();
                                self.connected_since = None;
                                self.rx_bps = 0;
                                self.tx_bps = 0;
                                self.live_balancer = None;
                                self.live_rtt_ms = None;
                                self.https_probe_running = false;
                                self.https_probe_result = None;
                                self.exit_info = ExitNodeInfo::default();
                                self.exit_info_gen = self.exit_info_gen.wrapping_add(1);
                                let err = doc
                                    .get("error")
                                    .and_then(Value::as_str)
                                    .unwrap_or("Ошибка запуска туннеля");
                                self.last_error = err.to_string();
                                self.show_error_toast(err.to_string());
                                if matches!(self.modal, ModalKind::KernelLog) {
                                    self.refresh_log_async(false);
                                }
                            }
                            _ => {}
                        }
                    }
                    if let Some(rx) = doc.get("down").and_then(Value::as_u64) {
                        let tx = doc.get("up").and_then(Value::as_u64).unwrap_or(0);
                        let rxt = doc
                            .get("totalDown")
                            .and_then(Value::as_u64)
                            .unwrap_or(self.rx_total);
                        let txt = doc
                            .get("totalUp")
                            .and_then(Value::as_u64)
                            .unwrap_or(self.tx_total);
                        self.rx_bps = rx;
                        self.tx_bps = tx;
                        self.rx_total = rxt;
                        self.tx_total = txt;
                        self.rx_history.push(rx);
                        if self.rx_history.len() > 48 {
                            self.rx_history.remove(0);
                        }
                        self.tx_history.push(tx);
                        if self.tx_history.len() > 48 {
                            self.tx_history.remove(0);
                        }
                    }
                    if let Some(ping) = doc.get("ping").and_then(Value::as_i64)
                        && ping > 0
                    {
                        // RTT «через туннель» — хранится отдельно, не затирает прямой пинг узла
                        self.live_rtt_ms = Some(ping);
                    }
                    if let Some(bal) = doc.get("balancer") {
                        self.live_balancer = Some(bal.clone());
                    }
                }
            } else if let Some(status) = msg.strip_prefix("status:") {
                let prev = self.vpn_status.clone();
                self.vpn_status = status.to_string();
                if status == "connected" && prev != "connected" {
                    self.connected_since = Some(Instant::now());
                    self.last_error.clear();
                    self.refresh_exit_info();
                    self.trigger_auto_ping_debounced();
                } else if status == "disconnected" {
                    self.connect_stage.clear();
                    self.connected_since = None;
                    self.rx_bps = 0;
                    self.tx_bps = 0;
                    self.live_balancer = None;
                    self.live_rtt_ms = None;
                    self.https_probe_running = false;
                    self.https_probe_result = None;
                    self.exit_info = ExitNodeInfo::default();
                    self.exit_info_gen = self.exit_info_gen.wrapping_add(1);
                    if prev != "disconnected" {
                        self.trigger_auto_ping_debounced();
                    }
                }
            } else if let Some(err) = msg.strip_prefix("error:") {
                self.last_error = err.to_string();
                self.show_error_toast(if self.is_en() {
                    format!("Error: {err}")
                } else {
                    format!("Ошибка: {err}")
                });
            } else if let Some(sp) = msg.strip_prefix("speed:") {
                let parts: Vec<&str> = sp.split('|').collect();
                if parts.len() >= 4 {
                    let rx = parts[0].parse::<u64>().unwrap_or(0);
                    let tx = parts[1].parse::<u64>().unwrap_or(0);
                    let rxt = parts[2].parse::<u64>().unwrap_or(0);
                    let txt = parts[3].parse::<u64>().unwrap_or(0);
                    self.rx_bps = rx;
                    self.tx_bps = tx;
                    self.rx_total = rxt;
                    self.tx_total = txt;
                    self.rx_history.push(rx);
                    if self.rx_history.len() > 48 {
                        self.rx_history.remove(0);
                    }
                    self.tx_history.push(tx);
                    if self.tx_history.len() > 48 {
                        self.tx_history.remove(0);
                    }
                }
            } else if let Some(pong) = msg.strip_prefix("pong:") {
                let mut it = pong.splitn(2, ':');
                if let (Some(id), Some(ms_str)) = (it.next(), it.next()) {
                    let ms = ms_str.parse::<i64>().unwrap_or(-1);
                    let now = now_unix_secs();
                    if let Some(srv) = self.state.servers.iter_mut().find(|s| s.id == id) {
                        srv.ping_ms = Some(ms);
                        srv.ping_at = Some(now);
                        srv.alive = Some(ms > 0);
                    }
                }
            } else if msg == "ping:auto:done" {
                self.auto_ping_busy = None;
                self.state.save();
            } else if let Some(done_str) = msg.strip_prefix("ping:batch:done:") {
                self.state.save();
                if let Ok(doc) = serde_json::from_str::<Value>(done_str) {
                    let reach = doc.get("reachable").and_then(Value::as_u64).unwrap_or(0);
                    let total = doc.get("total").and_then(Value::as_u64).unwrap_or(0);
                    self.show_toast(format!(
                        "Замер задержки завершён: {reach} из {total} доступно"
                    ));
                }
            } else if let Some(sub_str) = msg
                .strip_prefix("sub:result:")
                .or_else(|| msg.strip_prefix("sub:"))
            {
                self.handle_subscription_result(sub_str);
            } else if msg == "tray:toggle-vpn" {
                self.toggle_connection();
            } else if msg == "tray:toggle-autostart" {
                let next = !self.state.vpn_prefs.autostart;
                self.state.vpn_prefs.autostart = next;
                self.state.save();
                crate::tray::set_autostart_state(next);
                std::thread::spawn(move || {
                    crate::set_autostart(next);
                });
                cx.notify();
            } else if msg == "tray:show" {
                if let Some(pending) = crate::take_pending_uri() {
                    self.add_single_server_uri(&pending, None);
                }
                for handle in cx.windows() {
                    let _ = handle.update(cx, |_, window, _| {
                        window.activate_window();
                    });
                }
                crate::tray::mark_main_window_shown();
                cx.activate(true);
            } else if msg == "tray:exit" {
                self.quit_app();
            } else if let Some(warp_str) = msg.strip_prefix("warp:result:") {
                if let Ok(doc) = serde_json::from_str::<Value>(warp_str) {
                    if doc.get("ok").and_then(Value::as_bool) == Some(true) {
                        if let Some(uri) = doc.get("uri").and_then(Value::as_str) {
                            let name = doc
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("Cloudflare WARP (AmneziaWG)");
                            self.add_single_server_uri(uri, Some(name));
                            if let Some(m_uri) = doc
                                .get("masque_uri")
                                .and_then(Value::as_str)
                                .filter(|s| !s.trim().is_empty())
                            {
                                self.add_single_server_uri(m_uri, Some("Cloudflare WARP (MASQUE)"));
                            }
                            self.show_toast(self.tr(
                                "Профиль Cloudflare WARP создан и добавлен",
                                "Cloudflare WARP profile created and added",
                            ));
                        }
                    } else {
                        let e = doc
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("Не удалось зарегистрировать WARP");
                        self.show_error_toast(format!("WARP: {e}"));
                    }
                }
            } else if let Some(geo_str) = msg.strip_prefix("exit:geo:") {
                let (gen_match, json_str) = if let Some((g_str, rest)) = geo_str.split_once(':')
                    && let Ok(g_num) = g_str.parse::<u64>()
                {
                    (g_num == self.exit_info_gen, rest)
                } else {
                    (true, geo_str)
                };
                if !gen_match {
                    continue;
                }
                self.exit_info.loading = false;
                if let Ok(doc) = serde_json::from_str::<Value>(json_str) {
                    if doc.get("ok").and_then(Value::as_bool) == Some(true) {
                        self.exit_info.ok = true;
                        self.exit_info.ip = doc
                            .get("ip")
                            .and_then(Value::as_str)
                            .unwrap_or("—")
                            .to_string();
                        self.exit_info.country = doc
                            .get("country")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        self.exit_info.country_code = doc
                            .get("countryCode")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        self.exit_info.city = doc
                            .get("city")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        self.exit_info.isp = doc
                            .get("isp")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        self.exit_info.latency_ms =
                            doc.get("latencyMs").and_then(Value::as_u64).unwrap_or(0);
                        self.exit_info.error.clear();
                    } else {
                        self.exit_info.ok = false;
                        self.exit_info.error = doc
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("Нет ответа")
                            .to_string();
                    }
                }
            } else if let Some(conn_str) = msg.strip_prefix("conn:data:") {
                if let Ok(doc) = serde_json::from_str::<Value>(conn_str)
                    && let Some(arr) = doc
                        .get("conns")
                        .or_else(|| doc.get("connections"))
                        .and_then(Value::as_array)
                {
                    let mut rows = Vec::with_capacity(arr.len());
                    for item in arr {
                        let id = item
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let dl = item
                            .get("down")
                            .or_else(|| item.get("download"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let ul = item
                            .get("up")
                            .or_else(|| item.get("upload"))
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let direct = item.get("direct").and_then(Value::as_bool).unwrap_or(false);
                        let desync = item.get("desync").and_then(Value::as_bool).unwrap_or(false);
                        let chain = if direct {
                            "DIRECT".to_string()
                        } else if desync {
                            "DESYNC".to_string()
                        } else {
                            item.get("chains")
                                .and_then(Value::as_array)
                                .and_then(|a| a.first())
                                .and_then(Value::as_str)
                                .unwrap_or("PROXY")
                                .to_string()
                        };
                        let rule = item
                            .get("type")
                            .or_else(|| item.get("rule"))
                            .and_then(Value::as_str)
                            .unwrap_or("match")
                            .to_string();
                        let net = item
                            .get("net")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                item.get("metadata")
                                    .and_then(|m| m.get("network"))
                                    .and_then(Value::as_str)
                            })
                            .unwrap_or("tcp")
                            .to_ascii_uppercase();
                        let ip_raw = item
                            .get("ip")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                item.get("metadata")
                                    .and_then(|m| m.get("destinationIP"))
                                    .and_then(Value::as_str)
                            })
                            .unwrap_or("");
                        let port_str = item.get("port").and_then(Value::as_str).unwrap_or("");
                        let ip_port = if !ip_raw.is_empty() && !port_str.is_empty() {
                            format!("{ip_raw}:{port_str}")
                        } else if !ip_raw.is_empty() {
                            ip_raw.to_string()
                        } else {
                            String::new()
                        };
                        let host_raw = item
                            .get("host")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                item.get("metadata").and_then(|m| {
                                    m.get("host")
                                        .and_then(Value::as_str)
                                        .filter(|s| !s.is_empty())
                                })
                            })
                            .unwrap_or(if ip_raw.is_empty() { "—" } else { ip_raw });
                        let host = if !port_str.is_empty() && !host_raw.contains(':') {
                            format!("{host_raw}:{port_str}")
                        } else {
                            host_raw.to_string()
                        };
                        let process = item
                            .get("proc")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                item.get("metadata").and_then(|m| {
                                    m.get("processPath")
                                        .or_else(|| m.get("process"))
                                        .and_then(Value::as_str)
                                })
                            })
                            .unwrap_or("system")
                            .rsplit(['/', '\\'])
                            .next()
                            .unwrap_or("system")
                            .to_string();
                        rows.push(ActiveConnectionRow {
                            id,
                            net,
                            host,
                            ip_port,
                            process,
                            chain,
                            rule,
                            dl,
                            ul,
                        });
                    }
                    self.connections = rows;
                }
            } else if let Some(diag_str) = msg.strip_prefix("diag:matrix:") {
                self.diag_running = false;
                if let Ok(doc) = serde_json::from_str::<Value>(diag_str)
                    && let Some(arr) = doc.get("items").and_then(Value::as_array)
                {
                    self.diag_items = arr
                        .iter()
                        .map(|v| DiagProbeItem {
                            id: v
                                .get("id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            title: v
                                .get("title")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            subtitle: v
                                .get("subtitle")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            ok: v.get("ok").and_then(Value::as_bool).unwrap_or(false),
                            status: v
                                .get("status")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            ms: v.get("ms").and_then(Value::as_i64).unwrap_or(-1),
                        })
                        .collect();
                }
            } else if let Some(step_str) = msg.strip_prefix("diag:step:") {
                if let Ok(doc) = serde_json::from_str::<Value>(step_str) {
                    let id = doc.get("id").and_then(Value::as_str).unwrap_or("");
                    self.self_check_items
                        .retain(|x| x.get("id").and_then(Value::as_str) != Some(id));
                    self.self_check_items.push(doc);
                }
            } else if msg == "diag:done" {
                self.show_toast(self.tr(
                    "Самодиагностика стека завершена",
                    "Stack self-check completed",
                ));
            } else if let Some(rep_str) = msg.strip_prefix("diag:repair:") {
                self.self_repair_running = false;
                if let Ok(doc) = serde_json::from_str::<Value>(rep_str) {
                    if let Some(arr) = doc.get("steps").and_then(Value::as_array) {
                        self.self_check_items = arr.clone();
                    }
                    let ok = doc.get("ok").and_then(Value::as_bool) == Some(true);
                    if ok {
                        self.show_toast(self.tr(
                            "Сетевой стек восстановлен: маршруты и DNS очищены",
                            "Network repaired: routes and DNS flushed",
                        ));
                    } else {
                        self.show_error_toast(self.tr(
                            "Восстановление завершено с предупреждениями (см. результаты)",
                            "Repair finished with warnings (see results)",
                        ));
                    }
                }
            } else if let Some(hp_str) = msg.strip_prefix("https:probe:") {
                self.https_probe_running = false;
                if let Ok(doc) = serde_json::from_str::<Value>(hp_str) {
                    let ok = doc.get("ok").and_then(Value::as_bool) == Some(true);
                    if ok {
                        let d = doc.get("delay_ms").and_then(Value::as_u64).unwrap_or(0);
                        let lbl = if self.is_en() {
                            format!("HTTPS: {d} ms")
                        } else {
                            format!("HTTPS: {d} мс")
                        };
                        self.https_probe_result = Some((true, lbl.clone()));
                        self.show_toast(lbl);
                    } else {
                        let err = doc.get("error").and_then(Value::as_str).unwrap_or("Failed");
                        let lbl = format!("HTTPS: {err}");
                        self.https_probe_result = Some((false, truncate_str(&lbl, 38)));
                        self.show_error_toast(lbl);
                    }
                }
            } else if let Some(dns_str) = msg.strip_prefix("dns:bench:") {
                self.dns_running = false;
                if let Ok(doc) = serde_json::from_str::<Value>(dns_str)
                    && let Some(arr) = doc.get("results").and_then(Value::as_array)
                {
                    self.dns_bench = arr
                        .iter()
                        .map(|v| DnsBenchItem {
                            id: v
                                .get("id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            name: v
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            host: v
                                .get("host")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            proto: v
                                .get("proto")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            ms: v.get("ms").and_then(Value::as_i64).unwrap_or(-1),
                        })
                        .collect();
                }
            } else if let Some(prog_str) = msg.strip_prefix("speedtest:progress:") {
                if let Ok(doc) = serde_json::from_str::<Value>(prog_str) {
                    self.speedtest.running = true;
                    self.speedtest.mbps = doc.get("mbps").and_then(Value::as_f64).unwrap_or(0.0);
                    self.speedtest.mbs = doc.get("mbs").and_then(Value::as_f64).unwrap_or(0.0);
                    self.speedtest.peak_mbps =
                        doc.get("peakMbps").and_then(Value::as_f64).unwrap_or(0.0);
                    self.speedtest.ttfb_ms = doc.get("ttfbMs").and_then(Value::as_u64).unwrap_or(0);
                    self.speedtest.progress =
                        doc.get("progress").and_then(Value::as_u64).unwrap_or(0) as u32;
                    self.speedtest.server = doc
                        .get("server")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                }
            } else if let Some(res_str) = msg.strip_prefix("speedtest:result:") {
                self.speedtest.running = false;
                if let Ok(doc) = serde_json::from_str::<Value>(res_str) {
                    if doc.get("ok").and_then(Value::as_bool) == Some(true) {
                        self.speedtest.mbps =
                            doc.get("mbps").and_then(Value::as_f64).unwrap_or(0.0);
                        self.speedtest.mbs = doc.get("mbs").and_then(Value::as_f64).unwrap_or(0.0);
                        self.speedtest.peak_mbps =
                            doc.get("peakMbps").and_then(Value::as_f64).unwrap_or(0.0);
                        self.speedtest.ttfb_ms =
                            doc.get("ttfbMs").and_then(Value::as_u64).unwrap_or(0);
                        self.speedtest.progress = 100;
                        self.speedtest.error.clear();
                    } else {
                        self.speedtest.error = doc
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or("Ошибка замера")
                            .to_string();
                    }
                }
            } else if let Some(avail_str) = msg.strip_prefix("core-update:available:") {
                if let Ok(doc) = serde_json::from_str::<Value>(avail_str) {
                    self.update_banner.available = true;
                    self.update_banner.tag = doc
                        .get("latest")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    self.show_toast(format!(
                        "Доступно обновление Tachyon v{}",
                        self.update_banner.tag
                    ));
                }
            } else if msg.starts_with("core-update:up-to-date:") {
                self.show_toast("Установлена актуальная версия Tachyon");
            } else if let Some(pct_str) = msg.strip_prefix("core-update:progress:") {
                self.update_banner.downloading = true;
                self.update_banner.progress_pct = pct_str.trim().parse::<u32>().unwrap_or(0);
            } else if msg.starts_with("core-update:done:") {
                self.update_banner.downloading = false;
                self.show_toast("Обновление установлено, перезапуск...");
            } else if let Some(err_str) = msg.strip_prefix("core-update:error:") {
                self.update_banner.downloading = false;
                self.show_error_toast(if self.is_en() {
                    format!("Update: {err_str}")
                } else {
                    format!("Обновление: {err_str}")
                });
            } else if let Some(upd_str) = msg.strip_prefix("update:status:") {
                if let Ok(doc) = serde_json::from_str::<Value>(upd_str) {
                    let st = doc.get("status").and_then(Value::as_str).unwrap_or("");
                    match st {
                        "available" => {
                            self.update_banner.available = true;
                            self.update_banner.tag = doc
                                .get("tag")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            self.update_banner.notes = doc
                                .get("notes")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                        }
                        "up-to-date" => {
                            self.show_toast(self.tr(
                                "Установлена актуальная версия Tachyon",
                                "Tachyon is up to date",
                            ));
                        }
                        "downloading" => {
                            self.update_banner.downloading = true;
                            self.update_banner.progress_pct =
                                doc.get("progress").and_then(Value::as_u64).unwrap_or(0) as u32;
                        }
                        "error" => {
                            self.update_banner.downloading = false;
                            let err = doc
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("Ошибка обновления");
                            self.show_error_toast(err.to_string());
                        }
                        _ => {}
                    }
                }
            } else if let Some(prog) = msg.strip_prefix("lists-update:progress:") {
                self.show_toast(if self.is_en() {
                    format!("Updating route lists: {prog}")
                } else {
                    format!("Обновление списков маршрутизации: {prog}")
                });
            } else if let Some(done) = msg.strip_prefix("lists-update:done:") {
                self.show_toast(if self.is_en() {
                    format!("Route lists (.trs) updated ({done})")
                } else {
                    format!("Списки маршрутов .trs обновлены ({done})")
                });
            } else if let Some(done_str) = msg.strip_prefix("lists:refreshed:") {
                if let Ok(doc) = serde_json::from_str::<Value>(done_str) {
                    let ok = doc.get("ok").and_then(Value::as_u64).unwrap_or(0);
                    let total = doc.get("total").and_then(Value::as_u64).unwrap_or(0);
                    self.show_toast(format!("Списки маршрутов обновлены ({ok}/{total})"));
                }
            } else if let Some(ps) = msg.strip_prefix("probe:stream:") {
                self.desync_probe_busy = false;
                self.refresh_adaptive_brain();
                if let Ok(doc) = serde_json::from_str::<Value>(ps) {
                    if let Some(err) = doc.get("error").and_then(Value::as_str) {
                        self.desync_probe_report = Some(format!("HTTPS-поток: {err}"));
                    } else {
                        let ok = doc.get("ok").and_then(Value::as_bool).unwrap_or(false);
                        let v32 = doc
                            .get("verified_32k")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let st = doc.get("status").and_then(Value::as_str).unwrap_or("—");
                        let rtt = doc.get("rtt_ms").and_then(Value::as_u64).unwrap_or(0);
                        let rx = doc.get("rx_app_bytes").and_then(Value::as_u64).unwrap_or(0);
                        let reason = doc
                            .get("block_reason")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let detail = doc.get("detail").and_then(Value::as_str).unwrap_or("");
                        self.desync_probe_report = Some(format!(
                            "HTTPS: {} · 32K={} · {st} · {rtt} ms · rx={rx} B{}{}",
                            if ok { "OK" } else { "FAIL" },
                            if v32 { "да" } else { "нет" },
                            if reason.is_empty() {
                                String::new()
                            } else {
                                format!(" · {reason}")
                            },
                            if detail.is_empty() {
                                String::new()
                            } else {
                                format!(" ({detail})")
                            },
                        ));
                    }
                }
            } else if let Some(pt) = msg.strip_prefix("probe:ttl:") {
                self.desync_probe_busy = false;
                if let Ok(doc) = serde_json::from_str::<Value>(pt) {
                    if let Some(err) = doc.get("error").and_then(Value::as_str) {
                        self.desync_probe_report = Some(format!("TTL: {err}"));
                    } else {
                        let ttl = doc.get("optimal_ttl").and_then(Value::as_u64).unwrap_or(0);
                        let summary = doc.get("summary").and_then(Value::as_str).unwrap_or("");
                        self.desync_probe_report = Some(format!("Optimal TTL={ttl} · {summary}"));
                    }
                }
            } else if let Some(dr) = msg.strip_prefix("diag:route:") {
                self.diag_busy = false;
                if let Ok(doc) = serde_json::from_str::<Value>(dr) {
                    if let Some(err) = doc.get("error").and_then(Value::as_str) {
                        self.inspector_report = Some(format!("Route Check: {err}"));
                    } else {
                        let tgt = doc.get("target").and_then(Value::as_str).unwrap_or("—");
                        let out = doc
                            .get("effective_outbound")
                            .or_else(|| doc.get("outbound"))
                            .and_then(Value::as_str)
                            .unwrap_or("—");
                        let rule = doc
                            .get("matched_rule")
                            .and_then(Value::as_str)
                            .unwrap_or("final");
                        let advice = doc
                            .pointer("/probe/advice")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        self.inspector_report = Some(format!(
                            "{tgt} -> {out} ({rule}){}",
                            if advice.is_empty() {
                                String::new()
                            } else {
                                format!(" · {advice}")
                            }
                        ));
                    }
                }
            } else if let Some(dd) = msg.strip_prefix("diag:dns:") {
                self.diag_busy = false;
                if let Ok(doc) = serde_json::from_str::<Value>(dd) {
                    if let Some(err) = doc.get("error").and_then(Value::as_str) {
                        self.inspector_report = Some(format!("DNS Check: {err}"));
                    } else {
                        let dom = doc.get("domain").and_then(Value::as_str).unwrap_or("—");
                        let st = doc.get("status").and_then(Value::as_str).unwrap_or("—");
                        let adv = doc.get("advice").and_then(Value::as_str).unwrap_or("");
                        self.inspector_report = Some(format!("DNS {dom}: {st} ({adv})"));
                    }
                }
            } else if let Some(dl) = msg.strip_prefix("diag:leak:") {
                self.diag_busy = false;
                if let Ok(doc) = serde_json::from_str::<Value>(dl) {
                    if let Some(err) = doc.get("error").and_then(Value::as_str) {
                        self.inspector_report = Some(format!("Leak Audit: {err}"));
                    } else {
                        let st = doc.get("status").and_then(Value::as_str).unwrap_or("—");
                        let v4 = doc
                            .pointer("/ipv4/outbound")
                            .and_then(Value::as_str)
                            .unwrap_or("—");
                        let v6 = doc
                            .pointer("/ipv6/outbound")
                            .and_then(Value::as_str)
                            .unwrap_or("—");
                        let stun = doc
                            .pointer("/webrtc_stun/outbound")
                            .and_then(Value::as_str)
                            .unwrap_or("—");
                        let dns_ok = doc
                            .pointer("/dns/engine_enabled")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        self.inspector_report = Some(format!(
                            "Audit={st} · IPv4:{v4} · IPv6:{v6} · STUN:{stun} · DNS:{}",
                            if dns_ok { "on" } else { "off" }
                        ));
                    }
                }
            } else if let Some(dm) = msg.strip_prefix("diag:mem:") {
                self.diag_busy = false;
                if let Ok(doc) = serde_json::from_str::<Value>(dm) {
                    if let Some(err) = doc.get("error").and_then(Value::as_str) {
                        self.show_error_toast(format!("Memory: {err}"));
                    } else {
                        let rss = doc.get("rss_bytes").and_then(Value::as_u64).unwrap_or(0);
                        let lvl = doc
                            .get("pressure_level")
                            .and_then(Value::as_str)
                            .unwrap_or("normal");
                        let conns = doc
                            .pointer("/connections/active_connections")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        let fk = doc
                            .pointer("/dns/fakeip_entries")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        self.memory_report = Some(doc.clone());
                        self.inspector_report = Some(format!(
                            "RSS: {} · Pressure: {lvl} · Conns: {conns} · FakeIP: {fk}",
                            format_bytes_human(rss, self.is_en())
                        ));
                    }
                }
            } else if let Some(fl) = msg.strip_prefix("diag:flight:") {
                if let Ok(doc) = serde_json::from_str::<Value>(fl)
                    && let Some(arr) = doc.get("entries").and_then(Value::as_array)
                {
                    self.flight_entries = arr.clone();
                }
            } else if msg == "diag:flight:cleared" {
                self.flight_entries.clear();
                self.show_toast(self.tr("Журнал соединений очищен", "Flight log cleared"));
            } else if let Some(tmsg) = msg.strip_prefix("toast:") {
                self.show_toast(tmsg.to_string());
            } else if let Some(mh) = msg.strip_prefix("macos_helper:done:") {
                self.handle_macos_helper_event(mh);
            } else if let Some(ws) = msg.strip_prefix("win_service:done:") {
                self.handle_windows_service_event(ws);
            } else if let Some(raw_items) = msg.strip_prefix("conf:import-items:") {
                if let Ok(items) = serde_json::from_str::<Vec<(String, String)>>(raw_items) {
                    let count = items.len();
                    let v = self.vpn.clone();
                    self.rt.spawn(async move {
                        for (stem, content) in items {
                            let trimmed = content.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let payload = if !stem.trim().is_empty() {
                                json!({ "url": trimmed, "handle": stem.trim() }).to_string()
                            } else {
                                trimmed.to_string()
                            };
                            v.import_subscription(payload).await;
                        }
                    });
                    if count > 0 {
                        self.show_toast(if self.is_en() {
                            format!("Importing configuration files: {count}...")
                        } else {
                            format!("Импорт файлов конфигурации: {count}...")
                        });
                    }
                }
            } else if let Some(err_msg) = msg.strip_prefix("conf:import-err:") {
                self.show_error_toast(err_msg.to_string());
            } else if let Some(qr_payload) = msg.strip_prefix("qr:decoded:") {
                let is_ticket = qr_payload.trim().starts_with("tachyon://ticket");
                self.add_single_server_uri(qr_payload, None);
                if !is_ticket {
                    self.show_toast(self.tr(
                        "QR-код распознан, импорт параметров...",
                        "QR code decoded, importing...",
                    ));
                }
            } else if let Some(router_raw) = msg.strip_prefix("router:discovered:") {
                self.router_discovery_busy = false;
                if let Ok(found) = serde_json::from_str::<
                    Option<crate::network_utils::DiscoveredTachyonRouter>,
                >(router_raw)
                {
                    self.discovered_router = found.clone();
                    if let Some(r) = found {
                        let msg = if self.is_en() {
                            format!(
                                "Found Tachyon router {} at http://{}:{}",
                                r.model, r.lan_ip, r.panel_port
                            )
                        } else {
                            format!(
                                "Найден роутер Tachyon {}: http://{}:{}",
                                r.model, r.lan_ip, r.panel_port
                            )
                        };
                        self.show_toast(msg);
                    } else {
                        self.show_toast(self.tr(
                            "Роутер Tachyon в локальной сети (порт 1680) не обнаружен",
                            "No Tachyon router found on LAN (port 1680)",
                        ));
                    }
                }
            } else if let Some(apps_raw) = msg.strip_prefix("apps:scanned:") {
                self.apps_scanning = false;
                let (with_toast, json_part) = if let Some(rest) = apps_raw.strip_prefix("toast:") {
                    (true, rest)
                } else {
                    (false, apps_raw)
                };
                if let Ok(apps) = serde_json::from_str::<Vec<RunningApp>>(json_part) {
                    self.running_apps = apps;
                    if with_toast {
                        self.show_toast(if self.is_en() {
                            format!("Found active processes: {}", self.running_apps.len())
                        } else {
                            format!("Найдено активных процессов: {}", self.running_apps.len())
                        });
                    }
                }
            } else if let Some(tail_raw) = msg.strip_prefix("log:tail:") {
                let (with_toast, body) = if let Some(rest) = tail_raw.strip_prefix("toast:") {
                    (true, rest)
                } else {
                    (false, tail_raw)
                };
                self.log_tail = body.to_string();
                if with_toast {
                    let cnt = self
                        .log_tail
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count();
                    self.show_toast(if self.is_en() {
                        format!("Log refreshed: {cnt} lines")
                    } else {
                        format!("Лог обновлён: {cnt} строк")
                    });
                }
            }
        }

        crate::tray::update_status(self.vpn_status == "connected", self.is_en());

        if needs_notify {
            cx.notify();
        }
    }

    pub fn toggle_connection(&mut self) {
        if self.vpn_status == "connected" || self.vpn_status == "connecting" {
            let v = self.vpn.clone();
            self.rt.spawn(async move {
                v.disconnect().await;
            });
        } else {
            if self.state.active_server().is_none() && self.state.vpn_prefs.route != "desync" {
                // Автоматический запуск в режиме пакетной десинхронизации (Desync) без подписок и серверов
                self.state.desync_prefs.enabled = true;
                self.state.vpn_prefs.route = "desync".to_string();
                self.auto_desync_fallback = true;
                self.state.save();
                self.show_toast(self.tr(
                    "Запуск в режиме прямой пакетной десинхронизации (Desync) без прокси-сервера",
                    "Starting in direct packet desync mode (no proxy server)",
                ));
            }
            let payload = self.state.build_connect_payload(None);
            let v = self.vpn.clone();
            self.rt.spawn(async move {
                v.connect(payload).await;
            });
        }
    }

    pub fn reconnect_if_active(&mut self) {
        self.state.save();
        self.live_rtt_ms = None;
        self.https_probe_result = None;
        if self.vpn_status == "connected" {
            let payload = self.state.build_connect_payload(None);
            let v = self.vpn.clone();
            self.rt.spawn(async move {
                v.connect(payload).await;
            });
        }
    }

    pub fn trigger_https_probe(&mut self) {
        if self.vpn_status != "connected" {
            self.show_error_toast(
                self.tr("Сначала подключите туннель", "Connect the tunnel first"),
            );
            return;
        }
        if self.https_probe_running {
            return;
        }
        self.https_probe_running = true;
        let v = self.vpn.clone();
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let res = v.test_https_via_tunnel().await;
            if let Ok(mut g) = eq.lock() {
                g.push(format!("https:probe:{res}"));
            }
        });
    }

    pub fn resolve_node_action_label(&self, action: &str) -> Option<String> {
        let nid = action.strip_prefix("NODE_")?;
        let name = self
            .state
            .servers
            .iter()
            .find(|s| s.id == nid)
            .map(|s| truncate_str(&s.name, 16))
            .unwrap_or_else(|| self.tr("Удалён", "Missing").to_string());
        Some(name)
    }

    pub fn resolve_existing_node_label(&self, action: &str) -> Option<String> {
        let nid = action.strip_prefix("NODE_")?;
        self.state
            .servers
            .iter()
            .find(|s| s.id == nid)
            .map(|s| truncate_str(&s.name, 16))
    }

    pub fn sanitize_draft_custom_rule_action(&mut self) {
        if self.custom_rule_action.starts_with("NODE_")
            && self
                .resolve_existing_node_label(&self.custom_rule_action)
                .is_none()
        {
            self.custom_rule_action = "vpn".to_string();
        }
    }

    pub fn action_display_label(&self, action: &str) -> String {
        if let Some(name) = self.resolve_node_action_label(action) {
            return name;
        }
        match action {
            "vpn" => self.tr("Туннель", "Tunnel").to_string(),
            "desync" => "Desync".to_string(),
            "direct" => self.tr("Прямой", "Direct").to_string(),
            "block" => self.tr("Блок", "Block").to_string(),
            "off" => self.tr("Выкл", "Off").to_string(),
            other => other.to_uppercase(),
        }
    }

    pub fn open_balancer_editor(
        &mut self,
        srv_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(srv) = self.state.servers.iter().find(|s| s.id == srv_id).cloned() else {
            return;
        };
        let Some(bal) = decode_balancer_uri(&srv.vless) else {
            self.show_error_toast(self.tr(
                "Не удалось прочитать конфигурацию балансировщика",
                "Failed to parse balancer payload",
            ));
            return;
        };
        self.editing_balancer_id = Some(srv.id.clone());
        self.edit_bal_selected_remove.clear();
        let name_val = if srv.name.trim().is_empty() {
            bal.name.clone()
        } else {
            srv.name.clone()
        };
        self.edit_bal_name_input
            .update(cx, |s, cx| s.set_value(name_val, window, cx));
        self.edit_bal_mode = bal.mode;
        self.edit_bal_interval = if bal.interval.trim().is_empty() {
            "3m".to_string()
        } else {
            bal.interval
        };
        self.edit_bal_tolerance = if bal.tolerance == 0 {
            50
        } else {
            bal.tolerance
        };
        self.edit_bal_pool = if bal.pool == 0 { 4 } else { bal.pool };
        self.edit_bal_members = bal.members;
        self.modal = ModalKind::EditBalancer;
    }

    pub fn open_new_balancer_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.editing_balancer_id = None;
        self.edit_bal_selected_remove.clear();
        let def_name = if self.is_en() {
            "Smart Balancer".to_string()
        } else {
            "Новый балансировщик".to_string()
        };
        self.edit_bal_name_input
            .update(cx, |s, cx| s.set_value(def_name, window, cx));
        self.edit_bal_mode = self.state.vpn_prefs.balancer_mode.clone();
        self.edit_bal_interval = self.state.vpn_prefs.balancer_interval.clone();
        self.edit_bal_tolerance = self.state.vpn_prefs.balancer_tolerance;
        self.edit_bal_pool = self.state.vpn_prefs.balancer_pool as u32;
        self.edit_bal_members = Vec::new();
        self.modal = ModalKind::EditBalancer;
    }

    pub fn open_rename_node_modal(
        &mut self,
        srv_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(srv) = self.state.servers.iter().find(|s| s.id == srv_id).cloned() else {
            return;
        };
        self.renaming_node_id = Some(srv.id);
        self.rename_node_input
            .update(cx, |s, cx| s.set_value(srv.name, window, cx));
        self.modal = ModalKind::RenameNode;
    }

    pub fn refresh_exit_info(&mut self) {
        self.exit_info.loading = true;
        self.exit_info_gen = self.exit_info_gen.wrapping_add(1);
        let exit_gen = self.exit_info_gen;
        let v = self.vpn.clone();
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let res = v.check_exit_node_info().await;
            if let Ok(mut g) = eq.lock() {
                g.push(format!("exit:geo:{exit_gen}:{res}"));
            }
        });
    }

    async fn probe_single_uri_ms(uri: &str) -> i64 {
        let badge = detect_protocol_badge(uri);
        if let Some((host, port)) = extract_host_port_from_uri(uri) {
            let is_udp = matches!(
                badge,
                "AWG" | "WG" | "HY2" | "TUIC" | "WDTT" | "QWDTT" | "CSQTT" | "MASQUE"
            );
            probe_endpoint_median_ms(&host, port, is_udp).await
        } else {
            -1
        }
    }

    pub fn ping_single_node(&mut self, id: String) {
        let Some(srv) = self.state.servers.iter_mut().find(|s| s.id == id) else {
            return;
        };
        if srv.is_balancer {
            self.ping_all_nodes();
            return;
        }
        srv.ping_ms = None;
        let uri = srv.vless.clone();
        let name = srv.name.clone();
        let eq = self.event_queue.clone();
        let is_en = self.is_en();
        let use_urltest = self.state.auto_ping.urltest_ping;
        let probe_url = self.state.vpn_prefs.balancer_url.clone();
        self.show_toast(if is_en {
            format!("Pinging {name}...")
        } else {
            format!("Пинг узла: {name}...")
        });
        self.rt.spawn(async move {
            let ms = if use_urltest && !is_mtproto_uri(&uri) {
                probe_node_urltest_ms(&uri, &probe_url, 6500).await
            } else {
                Self::probe_single_uri_ms(&uri).await
            };
            if let Ok(mut g) = eq.lock() {
                g.push(format!("pong:{id}:{ms}"));
            }
        });
    }

    pub fn ping_country_nodes(&mut self, cc: String) {
        let norm_target = normalize_country_group(&cc);
        let mut targets = Vec::new();
        for srv in &mut self.state.servers {
            if !srv.is_balancer && normalize_country_group(&srv.country) == norm_target {
                srv.ping_ms = None;
                targets.push((srv.id.clone(), srv.vless.clone()));
            }
        }
        if targets.is_empty() {
            return;
        }
        self.spawn_ping_batch(targets, false);
    }

    pub fn ping_nodes_by_ids(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        let id_set: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut targets = Vec::new();
        for srv in &mut self.state.servers {
            if !srv.is_balancer && id_set.contains(srv.id.as_str()) {
                srv.ping_ms = None;
                targets.push((srv.id.clone(), srv.vless.clone()));
            }
        }
        if targets.is_empty() {
            return;
        }
        self.spawn_ping_batch(targets, false);
    }

    pub fn ping_all_nodes(&mut self) {
        let targets: Vec<(String, String)> = self
            .state
            .servers
            .iter()
            .filter(|s| !s.is_balancer)
            .map(|s| (s.id.clone(), s.vless.clone()))
            .collect();
        if targets.is_empty() {
            return;
        }
        self.spawn_ping_batch(targets, false);
    }

    fn spawn_ping_batch(&self, targets: Vec<(String, String)>, is_auto: bool) {
        let eq = self.event_queue.clone();
        let use_urltest = self.state.auto_ping.urltest_ping;
        let probe_url = self.state.vpn_prefs.balancer_url.clone();
        self.rt.spawn(async move {
            let total = targets.len();
            let reachable = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            if use_urltest {
                for chunk in targets.chunks(12) {
                    let res = probe_nodes_urltest_batch(chunk.to_vec(), &probe_url, 7000).await;
                    if let Ok(mut g) = eq.lock() {
                        for (id, _) in chunk {
                            let ms = res.get(id).copied().unwrap_or(-1);
                            if ms > 0 {
                                reachable.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            }
                            g.push(format!("pong:{id}:{ms}"));
                        }
                    }
                }
            } else {
                let sem = Arc::new(tokio::sync::Semaphore::new(16));
                let mut handles = Vec::with_capacity(total);
                for (id, uri) in targets {
                    let sem_cl = sem.clone();
                    let eq_cl = eq.clone();
                    let reach_cl = reachable.clone();
                    handles.push(tokio::spawn(async move {
                        let _permit = sem_cl.acquire().await;
                        let ms = Self::probe_single_uri_ms(&uri).await;
                        if ms > 0 {
                            reach_cl.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        if let Ok(mut g) = eq_cl.lock() {
                            g.push(format!("pong:{id}:{ms}"));
                        }
                    }));
                }
                for h in handles {
                    let _ = h.await;
                }
            }
            let r = reachable.load(std::sync::atomic::Ordering::Relaxed);
            if let Ok(mut g) = eq.lock() {
                if is_auto {
                    g.push("ping:auto:done".to_string());
                } else {
                    let done = json!({ "reachable": r, "total": total }).to_string();
                    g.push(format!("ping:batch:done:{done}"));
                }
            }
        });
    }

    pub fn run_auto_ping(&mut self) {
        let ap = &self.state.auto_ping;
        let targets: Vec<(String, String)> = self
            .state
            .servers
            .iter()
            .filter(|s| !s.is_balancer && (ap.all || ap.ids.contains(&s.id)))
            .map(|s| (s.id.clone(), s.vless.clone()))
            .collect();
        if targets.is_empty() {
            return;
        }
        self.auto_ping_busy = Some(Instant::now());
        self.spawn_ping_batch(targets, true);
    }

    pub fn trigger_auto_ping_debounced(&mut self) {
        if self.state.auto_ping.enabled
            && self.auto_ping_busy.is_none()
            && self.last_auto_ping.elapsed() >= Duration::from_secs(15)
        {
            self.last_auto_ping = Instant::now();
            self.run_auto_ping();
        }
    }

    pub fn toggle_auto_ping(&mut self) {
        self.state.auto_ping.enabled = !self.state.auto_ping.enabled;
        self.last_auto_ping = Instant::now()
            .checked_sub(Duration::from_secs(3600))
            .unwrap_or_else(Instant::now);
        self.state.save();
    }

    pub fn cycle_auto_ping_interval(&mut self) {
        const STEPS: [u64; 8] = [15, 30, 60, 120, 300, 600, 1800, 3600];
        let cur = self.state.auto_ping.interval_s;
        self.state.auto_ping.interval_s =
            STEPS.iter().copied().find(|&x| x > cur).unwrap_or(STEPS[0]);
        self.state.save();
    }

    #[cfg(target_os = "macos")]
    fn handle_macos_helper_event(&mut self, payload: &str) {
        self.macos_helper_busy = false;
        self.macos_helper_installed = macos_helper_status().0;
        let msg = payload
            .strip_prefix("1:")
            .or_else(|| payload.strip_prefix("0:"))
            .unwrap_or(payload);
        self.show_toast(msg.to_string());
    }

    #[cfg(not(target_os = "macos"))]
    fn handle_macos_helper_event(&mut self, _payload: &str) {}

    #[cfg(target_os = "windows")]
    fn handle_windows_service_event(&mut self, payload: &str) {
        self.win_service_busy = false;
        self.win_service_installed = windows_service_status().0;
        let msg = payload
            .strip_prefix("1:")
            .or_else(|| payload.strip_prefix("0:"))
            .unwrap_or(payload);
        self.show_toast(msg.to_string());
    }

    #[cfg(not(target_os = "windows"))]
    fn handle_windows_service_event(&mut self, _payload: &str) {}

    #[cfg(target_os = "windows")]
    fn trigger_windows_service_action(&mut self, install: bool) {
        if self.win_service_busy {
            return;
        }
        self.win_service_busy = true;
        let eq = self.event_queue.clone();
        let is_en = self.is_en();
        let ok_msg = if install {
            if is_en {
                "Windows service installed"
            } else {
                "Служба Windows установлена"
            }
        } else if is_en {
            "Windows service removed"
        } else {
            "Служба Windows удалена"
        };
        self.rt.spawn_blocking(move || {
            let res = if install {
                install_windows_service()
            } else {
                uninstall_windows_service()
            };
            let msg = match res {
                Ok(()) => format!("win_service:done:1:{ok_msg}"),
                Err(e) => format!("win_service:done:0:{e}"),
            };
            if let Ok(mut g) = eq.lock() {
                g.push(msg);
            }
        });
    }

    #[cfg(target_os = "macos")]
    fn trigger_macos_helper_action(&mut self, install: bool) {
        if self.macos_helper_busy {
            return;
        }
        self.macos_helper_busy = true;
        let eq = self.event_queue.clone();
        let is_en = self.is_en();
        let ok_msg = if install {
            if is_en {
                "macOS helper installed"
            } else {
                "Помощник macOS установлен"
            }
        } else if is_en {
            "macOS helper removed"
        } else {
            "Помощник macOS удалён"
        };
        self.rt.spawn_blocking(move || {
            let res = if install {
                install_macos_helper()
            } else {
                uninstall_macos_helper()
            };
            let msg = match res {
                Ok(()) => format!("macos_helper:done:1:{ok_msg}"),
                Err(e) => format!("macos_helper:done:0:{e}"),
            };
            if let Ok(mut g) = eq.lock() {
                g.push(msg);
            }
        });
    }

    pub fn toggle_auto_ping_all(&mut self) {
        self.state.auto_ping.all = !self.state.auto_ping.all;
        self.state.save();
    }

    pub fn toggle_ping_selected(&mut self, id: &str) {
        let ap = &mut self.state.auto_ping;
        if let Some(pos) = ap.ids.iter().position(|x| x == id) {
            ap.ids.remove(pos);
        } else {
            ap.ids.push(id.to_string());
        }
        ap.all = false;
        self.state.save();
    }

    pub fn create_custom_balancer_from_nodes(&mut self) {
        let has_selected = !self.balancer_draft_ids.is_empty();
        let members: Vec<BalancerMember> = self
            .state
            .servers
            .iter()
            .filter(|s| {
                if s.is_balancer || is_mtproto_uri(&s.vless) {
                    return false;
                }
                if has_selected {
                    return self.balancer_draft_ids.contains(&s.id);
                }
                if self.hide_ru_by && matches!(s.country.as_str(), "ru" | "by") {
                    return false;
                }
                true
            })
            .map(|s| BalancerMember {
                name: s.name.clone(),
                vless: s.vless.clone(),
                country: s.country.clone(),
            })
            .collect();

        if members.len() < 2 {
            let msg = if has_selected {
                self.tr(
                    "Отметьте минимум 2 узла для сборки балансировщика",
                    "Select at least 2 nodes to build a balancer",
                )
            } else {
                self.tr(
                    "Нужно минимум 2 узла для создания балансировщика",
                    "At least 2 nodes are required to create a balancer",
                )
            };
            self.show_toast(msg.to_string());
            return;
        }
        self.balancer_draft_ids.clear();
        self.balancer_select_mode = false;

        let mode = self.state.vpn_prefs.balancer_mode.clone();
        let name = if self.is_en() {
            format!("Smart Balancer ({mode}, {} nodes)", members.len())
        } else {
            format!("Балансировщик ({mode}, {} узлов)", members.len())
        };
        let payload = BalancerPayload {
            name: name.clone(),
            mode: mode.clone(),
            url: self.state.vpn_prefs.balancer_url.clone(),
            interval: self.state.vpn_prefs.balancer_interval.clone(),
            tolerance: self.state.vpn_prefs.balancer_tolerance,
            pool: self.state.vpn_prefs.balancer_pool as u32,
            pool_tolerance: self.state.vpn_prefs.balancer_tolerance,
            sticky_hash: self.state.vpn_prefs.balancer_sticky_hash.clone(),
            quota_mib: self.state.vpn_prefs.balancer_quota_mib,
            members: members.clone(),
        };
        let uri = encode_balancer_uri(&payload);
        let id = format!("bal-custom-{}", self.state.servers.len() + 1);
        self.state.servers.insert(
            0,
            ServerNode {
                id: id.clone(),
                name: name.clone(),
                vless: uri,
                country: "xx".to_string(),
                sub_id: None,
                is_balancer: true,
                balancer_mode: Some(mode),
                member_count: Some(members.len()),
                ping_ms: None,
                ping_at: None,
                alive: Some(true),
            },
        );
        self.state.active_id = id;
        self.reconnect_if_active();
        let msg = if self.is_en() {
            format!("Created & selected: {name}")
        } else {
            format!("Создан и выбран: {name}")
        };
        self.show_toast(msg);
    }

    pub fn delete_nodes_by_ids(&mut self, ids: &HashSet<String>) -> usize {
        if ids.is_empty() {
            return 0;
        }
        let before = self.state.servers.len();
        let was_used = ids.contains(&self.state.active_id)
            || (!self.state.vpn_prefs.relay_id.is_empty()
                && ids.contains(&self.state.vpn_prefs.relay_id));
        self.state.servers.retain(|s| !ids.contains(&s.id));
        self.state.auto_ping.ids.retain(|x| !ids.contains(x));
        self.balancer_draft_ids.retain(|x| !ids.contains(x));
        self.selected_balancer_ids.retain(|x| !ids.contains(x));
        if ids.contains(&self.state.vpn_prefs.relay_id) {
            self.state.vpn_prefs.relay_id.clear();
        }
        if ids.contains(&self.state.active_id) {
            self.state.active_id = self
                .state
                .servers
                .first()
                .map(|s| s.id.clone())
                .unwrap_or_default();
        }
        self.sanitize_draft_custom_rule_action();
        let removed = before.saturating_sub(self.state.servers.len());
        if was_used {
            self.reconnect_if_active();
        } else if removed > 0 {
            self.state.save();
        }
        removed
    }

    pub fn select_fastest_node(&mut self) {
        let (best_id_opt, from_balancer, member_ids) = select_fastest_node_id(
            &self.state.servers,
            &self.state.active_id,
            self.state.vpn_prefs.lightning_in_balancer,
        );
        if let Some(best_id) = best_id_opt
            && let Some(best) = self.state.servers.iter().find(|s| s.id == best_id)
        {
            let best_name = best.name.clone();
            let best_ms = best.ping_ms.unwrap_or(0);
            self.state.active_id = best_id;
            self.show_toast(if from_balancer {
                if self.is_en() {
                    format!("Fastest in balancer: {best_name} ({best_ms} ms)")
                } else {
                    format!("Быстрый узел из балансировщика: {best_name} ({best_ms} мс)")
                }
            } else if self.is_en() {
                format!("Fastest node selected: {best_name} ({best_ms} ms)")
            } else {
                format!("Выбран быстрый узел: {best_name} ({best_ms} мс)")
            });
            self.reconnect_if_active();
        } else if from_balancer && !member_ids.is_empty() {
            self.ping_nodes_by_ids(&member_ids);
            self.show_toast(self.tr(
                "Запущен замер узлов активного балансировщика...",
                "Pinging active balancer members...",
            ));
        } else if from_balancer {
            self.show_toast(self.tr(
                "У активного балансировщика нет доступных узлов",
                "Active balancer has no available members",
            ));
        } else {
            self.ping_all_nodes();
            self.show_toast(self.tr("Запущен замер задержки узлов...", "Pinging nodes..."));
        }
    }

    pub fn add_single_server_uri(&mut self, raw_input: &str, custom_name: Option<&str>) {
        let trimmed = raw_input.trim();
        if trimmed.is_empty() {
            return;
        }
        if trimmed.starts_with("tachyon://ticket/") || trimmed.starts_with("tachyon://ticket?") {
            match crate::backup::decode_transfer_ticket(trimmed) {
                Ok(ticket) => {
                    let v = self.vpn.clone();
                    let new_subs: Vec<(String, String)> = ticket
                        .subscriptions
                        .iter()
                        .filter(|s| {
                            let u = s.url.trim();
                            !u.is_empty()
                                && !self.state.subscriptions.iter().any(|ex| ex.url.trim() == u)
                        })
                        .map(|s| (s.url.trim().to_string(), s.name.trim().to_string()))
                        .collect();
                    match crate::backup::import_transfer_ticket(&mut self.state, trimmed) {
                        Ok(stats) => {
                            self.state.save();
                            if !new_subs.is_empty() {
                                self.rt.spawn(async move {
                                    for (url, handle) in new_subs {
                                        let payload = if !handle.is_empty() {
                                            json!({ "url": url, "handle": handle }).to_string()
                                        } else {
                                            url
                                        };
                                        v.import_subscription(payload).await;
                                    }
                                });
                            }
                            let msg = if self.is_en() {
                                format!(
                                    "Ticket imported: +{} subs, +{} nodes, +{} rules",
                                    stats.added_subscriptions, stats.added_nodes, stats.added_rules
                                )
                            } else {
                                format!(
                                    "Билет импортирован: +{} подписок, +{} узлов, +{} правил",
                                    stats.added_subscriptions, stats.added_nodes, stats.added_rules
                                )
                            };
                            self.show_toast(msg);
                        }
                        Err(e) => self.show_error_toast(format!("{e}")),
                    }
                }
                Err(e) => self.show_error_toast(format!("{e}")),
            }
            return;
        }
        let v = self.vpn.clone();
        let sub_payload = if let Some(h) = custom_name.filter(|s| !s.trim().is_empty()) {
            json!({ "url": trimmed, "handle": h }).to_string()
        } else {
            trimmed.to_string()
        };
        self.rt.spawn(async move {
            v.import_subscription(sub_payload).await;
        });
    }

    pub fn import_conf_file_dialog(&mut self) {
        let eq = self.event_queue.clone();
        let is_en = self.is_en();
        std::thread::spawn(move || {
            let paths = pick_conf_files_native();
            if paths.is_empty() {
                return;
            }
            let mut items: Vec<(String, String)> = Vec::new();
            let mut errs: Vec<String> = Vec::new();
            for path in paths {
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("AWG Config")
                    .to_string();
                match read_text_file_smart(&path) {
                    Ok(content) if !content.trim().is_empty() => {
                        items.push((stem, content));
                    }
                    Ok(_) => errs.push(format!("{stem}: empty file")),
                    Err(e) => errs.push(format!("{stem}: {e}")),
                }
            }
            if !items.is_empty()
                && let Ok(payload) = serde_json::to_string(&items)
                && let Ok(mut g) = eq.lock()
            {
                g.push(format!("conf:import-items:{payload}"));
            } else if !errs.is_empty()
                && let Ok(mut g) = eq.lock()
            {
                let msg = if is_en {
                    format!("Failed to read .conf: {}", errs.join("; "))
                } else {
                    format!("Ошибка чтения .conf: {}", errs.join("; "))
                };
                g.push(format!("conf:import-err:{msg}"));
            }
        });
    }

    pub fn import_qr_png_dialog(&mut self) {
        let eq = self.event_queue.clone();
        let is_en = self.is_en();
        std::thread::spawn(move || {
            let Some(path) = pick_qr_png_native() else {
                return;
            };
            let result = fs::read(&path)
                .map_err(|e| anyhow::anyhow!("{e}"))
                .and_then(|bytes| crate::qr::decode_qr_png(&bytes));
            if let Ok(mut g) = eq.lock() {
                match result {
                    Ok(payload) if !payload.trim().is_empty() => {
                        g.push(format!("qr:decoded:{}", payload.trim()));
                    }
                    Ok(_) => g.push(format!(
                        "conf:import-err:{}",
                        if is_en {
                            "Empty QR payload"
                        } else {
                            "Пустой QR-код"
                        }
                    )),
                    Err(e) => g.push(format!(
                        "conf:import-err:{}",
                        if is_en {
                            format!("QR decode failed: {e}")
                        } else {
                            format!("Ошибка распознавания QR: {e}")
                        }
                    )),
                }
            }
        });
    }

    pub fn trigger_router_discovery(&mut self) {
        if self.router_discovery_busy {
            return;
        }
        self.router_discovery_busy = true;
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let found = crate::network_utils::discover_tachyon_router().await;
            if let Ok(json_str) = serde_json::to_string(&found)
                && let Ok(mut g) = eq.lock()
            {
                g.push(format!("router:discovered:{json_str}"));
            }
        });
    }

    pub fn refresh_apps_async(&mut self, with_toast: bool) {
        if self.apps_scanning {
            return;
        }
        self.apps_scanning = true;
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let apps = tokio::task::spawn_blocking(enumerate_apps)
                .await
                .unwrap_or_default();
            if let Ok(json) = serde_json::to_string(&apps)
                && let Ok(mut g) = eq.lock()
            {
                let prefix = if with_toast {
                    "apps:scanned:toast:"
                } else {
                    "apps:scanned:"
                };
                g.push(format!("{prefix}{json}"));
            }
        });
    }

    pub fn refresh_log_async(&mut self, with_toast: bool) {
        let v = self.vpn.clone();
        let lvl = self.log_filter_level.clone();
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let tail = tokio::task::spawn_blocking(move || v.get_log_tail_filtered(200, &lvl))
                .await
                .unwrap_or_default();
            if let Ok(mut g) = eq.lock() {
                let prefix = if with_toast {
                    "log:tail:toast:"
                } else {
                    "log:tail:"
                };
                g.push(format!("{prefix}{tail}"));
            }
        });
    }

    fn handle_subscription_result(&mut self, sub_str: &str) {
        let Ok(doc) = serde_json::from_str::<Value>(sub_str) else {
            return;
        };
        if doc.get("error").is_some() {
            let err = doc
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("Не удалось разобрать ссылку или конфиг");
            self.show_error_toast(if self.is_en() {
                format!("Import error: {err}")
            } else {
                format!("Ошибка импорта: {err}")
            });
            return;
        }

        let handle = doc
            .get("handle")
            .and_then(Value::as_str)
            .unwrap_or("Импорт")
            .to_string();
        let url = doc
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let resolved_url = doc
            .get("resolvedUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        let is_remote_sub = doc
            .get("isRemoteSub")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| crate::vpn::is_remote_subscription_url(&url));

        let existing_sub_id = if is_remote_sub {
            self.state
                .subscriptions
                .iter()
                .find(|s| {
                    let su = s.url.trim();
                    su == url || (!resolved_url.is_empty() && su == resolved_url)
                })
                .map(|s| s.id.clone())
        } else {
            None
        };
        let was_updating_existing_sub = existing_sub_id.is_some();
        let sub_id = if is_remote_sub {
            Some(existing_sub_id.unwrap_or_else(|| gen_unique_id("sub")))
        } else {
            None
        };

        let mut old_sub_nodes: Vec<(String, String, String)> = Vec::new();
        if let Some(sid) = &sub_id {
            for s in &self.state.servers {
                if s.sub_id.as_deref() == Some(sid.as_str()) {
                    old_sub_nodes.push((s.vless.clone(), s.name.clone(), s.id.clone()));
                }
            }
            self.state
                .servers
                .retain(|s| s.sub_id.as_deref() != Some(sid.as_str()));
        }

        let mut imported_count = 0usize;
        let mut first_added_id = None;
        if let Some(arr) = doc.get("servers").and_then(Value::as_array) {
            for item in arr {
                let Some(vless) = item.get("vless").and_then(Value::as_str) else {
                    continue;
                };
                let mut name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Узел")
                    .to_string();
                if !is_remote_sub
                    && arr.len() == 1
                    && !handle.is_empty()
                    && handle != "Подписка"
                    && (name.starts_with("Узел #") || name == "WireGuard" || name == "AmneziaWG")
                {
                    name = handle.clone();
                }
                let country = item
                    .get("country")
                    .and_then(Value::as_str)
                    .unwrap_or("auto")
                    .to_string();
                let is_balancer = item
                    .get("isBalancer")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let balancer_mode = item
                    .get("balancerMode")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let member_count = item
                    .get("memberCount")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize);
                let reused_id = old_sub_nodes
                    .iter()
                    .position(|(old_v, _, _)| old_v == vless)
                    .or_else(|| {
                        old_sub_nodes
                            .iter()
                            .position(|(_, old_n, _)| old_n == &name)
                    })
                    .map(|idx| old_sub_nodes.swap_remove(idx).2);
                let id = reused_id.unwrap_or_else(|| gen_unique_id("node"));
                if first_added_id.is_none() {
                    first_added_id = Some(id.clone());
                }
                self.state.servers.push(ServerNode {
                    id,
                    name,
                    vless: vless.to_string(),
                    country,
                    sub_id: sub_id.clone(),
                    is_balancer,
                    balancer_mode,
                    member_count,
                    ping_ms: None,
                    ping_at: None,
                    alive: None,
                });
                imported_count += 1;
            }
        }

        if let Some(sid) = sub_id {
            self.sub_auto_attempt_at.remove(&sid);
            let meta = doc
                .get("meta")
                .and_then(|m| serde_json::from_value::<SubscriptionMeta>(m.clone()).ok());
            let just_now_lbl = self.tr("только что", "just now").to_string();
            if let Some(existing) = self.state.subscriptions.iter_mut().find(|s| s.id == sid) {
                existing.handle = handle.clone();
                existing.count = imported_count;
                existing.meta = meta;
                existing.updated_at = just_now_lbl;
                existing.last_updated_unix = now_unix_secs();
            } else {
                self.state.subscriptions.push(SubscriptionItem {
                    id: sid,
                    handle: handle.clone(),
                    url,
                    updated_at: just_now_lbl,
                    count: imported_count,
                    meta,
                    auto_update_hours: 0,
                    last_updated_unix: now_unix_secs(),
                });
            }
        }

        let active_still_exists = !self.state.active_id.is_empty()
            && self
                .state
                .servers
                .iter()
                .any(|s| s.id == self.state.active_id);
        if let Some(fid) = first_added_id
            && (!was_updating_existing_sub || !active_still_exists)
        {
            self.state.active_id = fid;
            if self.auto_desync_fallback && self.state.vpn_prefs.route == "desync" {
                self.state.vpn_prefs.route = "all".to_string();
                self.auto_desync_fallback = false;
            }
        }
        self.sanitize_draft_custom_rule_action();
        self.state.save();
        if imported_count > 0 && self.last_auto_ping.elapsed() >= Duration::from_secs(3) {
            self.last_auto_ping = Instant::now();
            if self.state.auto_ping.enabled && self.auto_ping_busy.is_none() {
                self.run_auto_ping();
            } else if !self.state.auto_ping.enabled {
                self.ping_all_nodes();
            }
        }
        self.show_toast(if self.is_en() {
            format!("Nodes added: {imported_count}")
        } else {
            format!("Добавлено узлов: {imported_count}")
        });
    }

    pub fn sync_input_placeholders(&self, window: &mut Window, cx: &mut Context<Self>) {
        let srv_ph = self.tr("Поиск страны или узла...", "Search country or node...");
        let cat_count = ROUTE_CATALOG.len();
        let route_ph = if self.is_en() {
            format!("Search {cat_count} services...")
        } else {
            format!("Поиск из {cat_count} сервисов...")
        };
        let rule_ph = self.tr(
            "example.com, 1.2.3.0/24 или game.exe...",
            "example.com, 1.2.3.0/24 or game.exe...",
        );
        let uri_ph = self.tr(
            "Вставьте vless://, awg://, vpn://, hy2://, wdtt://, tewfai://, подписку или [Interface] .conf...",
            "Paste vless://, awg://, vpn://, hy2://, wdtt://, tewfai://, subscription or [Interface] .conf...",
        );
        let name_ph = self.tr("Название (необяз.)", "Name (optional)");
        let dns_ph = self.tr(
            "https://dns.example.com/dns-query или 1.1.1.1",
            "https://dns.example.com/dns-query or 1.1.1.1",
        );

        self.server_search_input
            .update(cx, |s, cx| s.set_placeholder(srv_ph, window, cx));
        self.route_search_input
            .update(cx, |s, cx| s.set_placeholder(route_ph, window, cx));
        self.custom_rule_input
            .update(cx, |s, cx| s.set_placeholder(rule_ph, window, cx));
        self.node_uri_input_state
            .update(cx, |s, cx| s.set_placeholder(uri_ph, window, cx));
        self.node_name_input_state
            .update(cx, |s, cx| s.set_placeholder(name_ph, window, cx));
        self.custom_dns_input_state
            .update(cx, |s, cx| s.set_placeholder(dns_ph, window, cx));
        let bal_inc_ph = self.tr("Например: LTE|Whitelist|МТС", "e.g. LTE|Whitelist");
        let bal_exc_ph = self.tr("Например: резерв|тест|expired", "e.g. backup|test|expired");
        let bal_words_ph = self.tr("RU, KZ, BY, реклама, vip", "RU, KZ, BY, ads, vip");
        self.bal_include_input_state
            .update(cx, |s, cx| s.set_placeholder(bal_inc_ph, window, cx));
        self.bal_exclude_input_state
            .update(cx, |s, cx| s.set_placeholder(bal_exc_ph, window, cx));
        self.bal_words_input_state
            .update(cx, |s, cx| s.set_placeholder(bal_words_ph, window, cx));
    }

    pub fn submit_custom_rule_ui(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw = self.custom_rule_input.read(cx).value().to_string();
        self.custom_rule_time_window = self
            .custom_rule_tw_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let oaddr = self
            .custom_rule_override_addr_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let oport_raw = self
            .custom_rule_override_port_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        let ut_raw = self
            .custom_rule_udp_timeout_input
            .read(cx)
            .value()
            .trim()
            .to_string();
        if self.apply_custom_rules_with_opts(&raw, &oaddr, &oport_raw, &ut_raw) {
            self.custom_rule_value.clear();
            self.custom_rule_time_window.clear();
            self.custom_rule_clash_mode.clear();
            self.custom_rule_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.custom_rule_tw_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.custom_rule_override_addr_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.custom_rule_override_port_input
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.custom_rule_udp_timeout_input
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
    }

    #[allow(dead_code)]
    fn apply_custom_rules_raw(&mut self, raw: &str) -> bool {
        self.apply_custom_rules_with_opts(raw, "", "", "")
    }

    fn apply_custom_rules_with_opts(
        &mut self,
        raw: &str,
        override_addr: &str,
        override_port_raw: &str,
        udp_timeout_raw: &str,
    ) -> bool {
        if !self.custom_rule_time_window.is_empty()
            && !is_valid_time_window(&self.custom_rule_time_window)
        {
            self.show_error_toast(self.tr(
                "Некорректное окно времени (ожидается ЧЧ:ММ-ЧЧ:ММ, например 09:00-18:00)",
                "Invalid time window (expected HH:MM-HH:MM, e.g. 09:00-18:00)",
            ));
            return false;
        }
        let override_port = if override_port_raw.trim().is_empty() {
            None
        } else {
            match override_port_raw.trim().parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => {
                    self.show_error_toast(self.tr(
                        "Некорректный порт переадресации (1..=65535)",
                        "Invalid override port (1..=65535)",
                    ));
                    return false;
                }
            }
        };
        let udp_timeout = if udp_timeout_raw.trim().is_empty() {
            String::new()
        } else {
            let trimmed = udp_timeout_raw.trim().to_ascii_lowercase();
            let norm = if trimmed.chars().all(|c| c.is_ascii_digit()) {
                format!("{trimmed}s")
            } else {
                trimmed
            };
            if !norm.chars().any(|c| matches!(c, 's' | 'm' | 'h')) {
                self.show_error_toast(self.tr(
                    "Некорректный udp_timeout (напр. 30s, 5m)",
                    "Invalid udp_timeout (e.g. 30s, 5m)",
                ));
                return false;
            }
            norm
        };
        let entries = parse_custom_rule_entries(&self.custom_rule_type, raw);
        if entries.is_empty() {
            self.show_error_toast(self.tr(
                "Некорректное правило: проверьте формат домена, CIDR, regex или порта",
                "Invalid rule: check domain, CIDR, regex, or port format",
            ));
            return false;
        }

        let oaddr_clean = override_addr.trim().to_string();
        let cm_clean = self.custom_rule_clash_mode.trim().to_ascii_lowercase();
        for (rtype, val) in entries {
            if let Some(existing) = self.state.custom_rules.iter_mut().find(|r| {
                r.rule_type == rtype
                    && r.value.eq_ignore_ascii_case(&val)
                    && r.clash_mode.eq_ignore_ascii_case(&cm_clean)
            }) {
                existing.action = self.custom_rule_action.clone();
                existing.time_window = self.custom_rule_time_window.clone();
                existing.clash_mode = cm_clean.clone();
                existing.override_address = oaddr_clean.clone();
                existing.override_port = override_port;
                existing.udp_timeout = udp_timeout.clone();
            } else {
                let id = gen_unique_id("rule");
                self.state.custom_rules.push(CustomRule {
                    id,
                    rule_type: rtype,
                    value: val,
                    action: self.custom_rule_action.clone(),
                    time_window: self.custom_rule_time_window.clone(),
                    clash_mode: cm_clean.clone(),
                    override_address: oaddr_clean.clone(),
                    override_port,
                    udp_timeout: udp_timeout.clone(),
                });
            }
        }
        self.state.save();
        self.reconnect_if_active();
        true
    }

    pub fn submit_node_uri_ui(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw_uri = self.pasted_multiline_uri.take().unwrap_or_else(|| {
            self.node_uri_input_state
                .read(cx)
                .value()
                .replace(" ↵ ", "\n")
        });
        let uri = raw_uri.trim().to_string();
        let name = self
            .node_name_input_state
            .read(cx)
            .value()
            .trim()
            .to_string();
        if !uri.is_empty() {
            self.add_single_server_uri(&uri, if name.is_empty() { None } else { Some(&name) });
            self.node_uri_input.clear();
            self.node_name_input.clear();
            self.node_uri_input_state
                .update(cx, |s, cx| s.set_value("", window, cx));
            self.node_name_input_state
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
    }

    pub fn submit_sub_url_ui(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let raw_url = self.pasted_sub_multiline.take().unwrap_or_else(|| {
            self.sub_url_input_state
                .read(cx)
                .value()
                .replace(" ↵ ", "\n")
        });
        let url = raw_url.trim().to_string();
        if !url.is_empty() {
            self.add_single_server_uri(&url, None);
            self.sub_url_input.clear();
            self.sub_url_input_state
                .update(cx, |s, cx| s.set_value("", window, cx));
        }
    }
}

fn is_ip_or_cidr(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/')
        && let Ok(ip) = ip_part.parse::<std::net::IpAddr>()
        && let Ok(prefix) = prefix_part.parse::<u8>()
    {
        return match ip {
            std::net::IpAddr::V4(_) => prefix <= 32,
            std::net::IpAddr::V6(_) => prefix <= 128,
        };
    }
    false
}

fn strip_url_to_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let without_scheme = if lower.starts_with("https://") {
        &trimmed[8..]
    } else if lower.starts_with("http://") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    let host_only = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let no_port = if let Some((h, p)) = host_only.rsplit_once(':') {
        if !h.is_empty() && !h.contains(':') && p.chars().all(|c| c.is_ascii_digit()) {
            h
        } else {
            host_only
        }
    } else {
        host_only
    };
    no_port
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .trim()
        .to_lowercase()
}

pub(crate) fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Парсит интервал (`60`, `60s`, `10m`, `1h`, русские `с`/`м`/`ч`) с зажатием в `5..=86400`.
pub fn parse_duration_secs(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult) = if let Some(n) = s
        .strip_suffix("сек")
        .or_else(|| s.strip_suffix('s'))
        .or_else(|| s.strip_suffix('с'))
    {
        (n, 1u64)
    } else if let Some(n) = s
        .strip_suffix("мин")
        .or_else(|| s.strip_suffix('m'))
        .or_else(|| s.strip_suffix('м'))
    {
        (n, 60u64)
    } else if let Some(n) = s
        .strip_suffix("час")
        .or_else(|| s.strip_suffix('h'))
        .or_else(|| s.strip_suffix('ч'))
    {
        (n, 3600u64)
    } else {
        (s.as_str(), 1u64)
    };
    let val = num_str.trim().parse::<u64>().ok()?;
    if val == 0 {
        return None;
    }
    Some(val.saturating_mul(mult).clamp(5, 86_400))
}

fn format_interval_short(secs: u64, is_en: bool) -> String {
    if secs >= 3600 && secs.is_multiple_of(3600) {
        format!("{}{}", secs / 3600, if is_en { "h" } else { "ч" })
    } else if (secs >= 60 && secs.is_multiple_of(60)) || secs >= 3600 {
        format!("{}{}", secs / 60, if is_en { "m" } else { "м" })
    } else {
        format!("{secs}{}", if is_en { "s" } else { "с" })
    }
}

fn format_ping_age(ping_at: Option<u64>, now: u64, is_en: bool) -> Option<(String, u64)> {
    let ts = ping_at?;
    let age = now.saturating_sub(ts);
    let label = if age < 60 {
        if is_en { "now" } else { "только что" }.to_string()
    } else if age < 3600 {
        format!("{}{}", age / 60, if is_en { "m" } else { "м" })
    } else {
        format!("{}{}", age / 3600, if is_en { "h" } else { "ч" })
    };
    Some((label, age))
}

fn ping_badge_style(
    ping_ms: Option<i64>,
    ping_at: Option<u64>,
    now: u64,
    stale_thresh: u64,
    is_en: bool,
    compact: bool,
    t: Theme,
) -> (gpui::Rgba, gpui::Rgba, String) {
    let age_info = format_ping_age(ping_at, now, is_en);
    let stale = age_info
        .as_ref()
        .is_some_and(|(_, age)| *age > stale_thresh);
    match ping_ms {
        Some(ms) if ms > 0 => {
            let col = if stale { t.text_mute } else { t.green };
            let base = if compact {
                format!("{ms}{}", if is_en { "ms" } else { "мс" })
            } else {
                format!("{ms} {}", if is_en { "ms" } else { "мс" })
            };
            let txt = if let Some((age_s, _)) = age_info {
                format!("{base} · {age_s}")
            } else {
                base
            };
            (col, col, txt)
        }
        Some(_) => {
            let col = if stale { t.text_mute } else { t.red };
            let base = if compact {
                "×".to_string()
            } else if is_en {
                "Dead".to_string()
            } else {
                "Недоступен".to_string()
            };
            let txt = if let Some((age_s, _)) = age_info {
                format!("{base} · {age_s}")
            } else {
                base
            };
            (col, col, txt)
        }
        None => {
            let text_col = if compact { t.text_mute } else { t.text_soft };
            let txt = if compact {
                "—".to_string()
            } else if is_en {
                "Ping".to_string()
            } else {
                "Пинг".to_string()
            };
            (t.text_dim, text_col, txt)
        }
    }
}

pub fn parse_custom_rule_entries(selected_type: &str, raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let sel = selected_type.trim().to_ascii_lowercase();
    if sel == "domain_regex" || sel == "regex" {
        for line in raw.lines() {
            let pat = line.trim();
            if !pat.is_empty() && regex::Regex::new(pat).is_ok() {
                out.push(("domain_regex".to_string(), pat.to_string()));
            }
        }
        return out;
    }
    if sel == "process_path_regex" {
        for line in raw.lines() {
            let pat = line.trim();
            if !pat.is_empty() && regex::Regex::new(pat).is_ok() {
                out.push(("process_path_regex".to_string(), pat.to_string()));
            }
        }
        return out;
    }
    for part in raw.split([',', ';', '\n']) {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if sel == "port" || sel == "port_range" {
            let norm = token.replace('-', ":");
            if let Some((a, b)) = norm.split_once(':') {
                if let (Ok(pa), Ok(pb)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                    && pa > 0
                    && pb > 0
                    && pa <= pb
                {
                    out.push(("port".to_string(), format!("{pa}:{pb}")));
                }
            } else if let Ok(p) = token.parse::<u16>()
                && p > 0
            {
                out.push(("port".to_string(), p.to_string()));
            }
            continue;
        }
        if sel == "cidr" || sel == "ip" {
            if is_ip_or_cidr(token) {
                out.push(("cidr".to_string(), token.to_string()));
            }
            continue;
        }
        if sel == "process" {
            let proc_name = token
                .rsplit(['\\', '/'])
                .find(|n| !n.is_empty())
                .unwrap_or(token)
                .to_string();
            out.push(("process".to_string(), proc_name));
            continue;
        }

        if is_ip_or_cidr(token) {
            out.push(("cidr".to_string(), token.to_string()));
            continue;
        }
        if token.to_ascii_lowercase().starts_with("keyword:") {
            out.push(("domain".to_string(), token.to_string()));
            continue;
        }
        if token.to_ascii_lowercase().ends_with(".exe") {
            let proc_name = token
                .rsplit(['\\', '/'])
                .find(|n| !n.is_empty())
                .unwrap_or(token)
                .to_string();
            out.push(("process".to_string(), proc_name));
            continue;
        }

        let cleaned = strip_url_to_host(token);
        if cleaned.is_empty() {
            continue;
        }
        if is_ip_or_cidr(&cleaned) {
            out.push(("cidr".to_string(), cleaned));
        } else if cleaned.ends_with(".exe") {
            out.push(("process".to_string(), cleaned));
        } else {
            out.push(("domain".to_string(), cleaned));
        }
    }
    out
}

pub(crate) fn styled_input(
    state: &Entity<InputState>,
    height: gpui::Pixels,
    font_px: f32,
    t: Theme,
) -> Input {
    let input = Input::new(state)
        .small()
        .cleanable(true)
        .text_size(px(font_px))
        .py(px(2.0))
        .bg(t.bg_elev)
        .border_color(t.border)
        .rounded(px(6.0));
    Styled::h(input, height)
}

fn format_mb_per_sec(bps: u64) -> String {
    let mbs = (bps as f64) / (1024.0 * 1024.0);
    format!("{mbs:.1}")
}

fn route_catalog_text(
    entry: &crate::state::RouteCatalogItem,
    is_en: bool,
) -> (&'static str, &'static str, &'static str) {
    if !is_en {
        return (entry.name, entry.group, entry.desc);
    }
    let group = match entry.group {
        "Базовые списки РФ" => "RU Core Lists",
        "Видео и стриминг" => "Video & Streaming",
        "Мессенджеры и соцсети" => "Messengers & Social",
        "AI и нейросети" => "AI Services",
        "Игры и лаунчеры" => "Games & Launchers",
        "Разработка и облака" => "Dev & Cloud",
        "Блокировка и приватность" => "Blocking & Privacy",
        other => other,
    };
    let (name, desc) = match entry.id {
        "ru_domains" => (
            "RU Domains (.ru / .рф / .su)",
            "Government portals, banks, marketplaces and domestic sites — always direct",
        ),
        "geoip_ru" => (
            "RU IP Ranges (GeoIP RU)",
            "Major domestic ISP and data center subnets — direct route",
        ),
        "ru_only_inside" => (
            "RU Services (Strict Local IP)",
            "Banks, Gosuslugi, Tax, Mos.ru, RZD, Kinopoisk, VK, Ozon, WB",
        ),
        "ru_whitelist" => (
            "Critical Domestic Allowlist",
            "Critical infrastructure, marketplaces, banking and public portals",
        ),
        "ru_blocked" => (
            "Combined Filtered Resources Registry",
            "Merged domain & CIDR database (Antifilter + Reestr + Community)",
        ),
        "russia_inside" => (
            "ITDog Russia-Inside (Extended)",
            "Services and CDNs with regional traffic filtering",
        ),
        "antifilter" => (
            "Antifilter Community Domains",
            "Curated community list of domains with restricted direct reachability",
        ),
        "reestr" => (
            "Full Exported Domain Registry",
            "Large domain dataset from official export (higher RAM usage)",
        ),
        "ru_banks_gov" => (
            "RU Banks, Gosuslugi & Marketplaces (Compact)",
            "Compact list of key domestic banks, SBP, government portals and marketplaces",
        ),
        "os_updates_cdn" => (
            "OS Updates & OTA (Direct)",
            "Windows Update, Apple Software Update, Android OTA — direct download",
        ),
        "kz_inside" => (
            "Kazakhstan Services (Inside KZ)",
            "Kaspi, Halyk, Freedom, eGov, local carriers and Kazakhstan online services",
        ),
        "ai_all" => (
            "All AI Services (Bundle)",
            "ChatGPT, Claude, Gemini, Grok, Perplexity, Copilot, Cursor, Midjourney, HuggingFace",
        ),
        "steam" => (
            "Steam (Store & CDN)",
            "steampowered.com, steamcommunity.com, steamcontent.com",
        ),
        "roblox" => ("Roblox", "roblox.com, rbxcdn.com, Roblox game servers"),
        "consoles_all" => (
            "Gaming Consoles (All)",
            "Xbox, PlayStation, Nintendo Switch / Switch 2 and VR headsets",
        ),
        "consoles_cdn" => (
            "Console Downloads CDN (Direct)",
            "Direct game & firmware downloads for Xbox, PSN, Nintendo, Quest, SteamOS",
        ),
        "handheld_consoles" => (
            "Handhelds & Emulators",
            "Steam Deck (steamos.cloud), ROG Ally, Legion Go, Anbernic, RetroArch, EmuDeck",
        ),
        "console_homebrew" => (
            "Retro Networks & Console Homebrew",
            "Pretendo, Wiimmfi, Insignia, Switch CFW, PS HEN, HShop",
        ),
        "meta_quest" => (
            "VR Headsets (Quest / Pico / Vive / Pimax)",
            "oculus.com, oculuscdn.com, meta.com, picoxr.com, vive.com, pimax.com",
        ),
        "tv_boxes" => (
            "TV Boxes & Media Players",
            "Apple TV, Android TV / Google TV, NVIDIA Shield, Fire TV, Roku, Plex, Kodi",
        ),
        "docker" => (
            "Docker Hub & Container Registries",
            "docker.io, docker.com, registry-1.docker.io, quay.io, k8s.io",
        ),
        "jetbrains" => (
            "JetBrains & IDE Downloads",
            "jetbrains.com, jetbrains.ai, plugins.jetbrains.com",
        ),
        "hetzner" => (
            "Hetzner Cloud (DC Subnets)",
            "hetzner.com, hetzner.de, your-server.de and IP ranges",
        ),
        "aws" => (
            "Amazon Web Services (AWS)",
            "Official AWS cloud IP subnets (EC2, S3, excluding CloudFront)",
        ),
        "gcp" => (
            "Google Cloud Platform (GCP)",
            "Official Google Cloud IP subnets (cloud.json + AS396982)",
        ),
        "akamai" => (
            "Akamai CDN (BGP Subnets)",
            "Public IPv4/IPv6 subnets of Akamai CDN (AS20940, AS16625)",
        ),
        "cdn_web_assets" => (
            "Web CDNs, Fonts & Static Assets",
            "jsDelivr, cdnjs, unpkg, Google Fonts, esm.sh",
        ),
        "torrents" => (
            "Torrent Trackers (RuTracker, Rutor, NNM)",
            "Access to tracker web mirrors",
        ),
        "ads_all" => (
            "Ads, Trackers & Analytics (Bundle)",
            "Large ad network, banner and telemetry blocklist (OISD + AdAway)",
        ),
        "adguard" => (
            "Base Ad Domains (AdGuard Base)",
            "DoubleClick, Google Ads, Yandex.Direct, mobile ad SDKs",
        ),
        "win_telemetry" => (
            "Windows Telemetry & Collectors",
            "vortex.data.microsoft.com, settings-win.data.microsoft.com, watson",
        ),
        "ads_hagezi_light" => (
            "Ads & Trackers (Hagezi Light)",
            "Lightweight ad network and analytics filter list",
        ),
        "oisd_big" => (
            "Ads & Trackers (OISD Big)",
            "Balanced ad and tracker filter list with minimal false positives",
        ),
        _ => (entry.name, entry.desc),
    };
    (name, group, desc)
}

pub(crate) fn gen_unique_id(prefix: &str) -> String {
    static NEXT_UI_ID: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_UI_ID.fetch_add(1, Ordering::Relaxed);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{prefix}-{ts:x}-{seq}")
}

fn is_valid_time_window(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some((start, end)) = trimmed.split_once('-') else {
        return false;
    };
    let parse_hhmm = |s: &str| -> bool {
        let Some((h, m)) = s.trim().split_once(':') else {
            return false;
        };
        let Ok(hv) = h.parse::<u8>() else {
            return false;
        };
        let Ok(mv) = m.parse::<u8>() else {
            return false;
        };
        hv < 24 && mv < 60
    };
    parse_hhmm(start) && parse_hhmm(end)
}

fn format_bytes_human(bytes: u64, is_en: bool) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} {}", b / GB, if is_en { "GB" } else { "ГБ" })
    } else if b >= MB {
        format!("{:.1} {}", b / MB, if is_en { "MB" } else { "МБ" })
    } else if b >= KB {
        format!("{:.0} {}", b / KB, if is_en { "KB" } else { "КБ" })
    } else {
        format!("{bytes} {}", if is_en { "B" } else { "Б" })
    }
}

fn format_uptime(since: Option<Instant>) -> String {
    let Some(t) = since else {
        return "00:00".to_string();
    };
    let secs = t.elapsed().as_secs();
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

fn render_flag_badge(cc: &str, size_px: f32, t: Theme) -> AnyElement {
    if let Some(image) = flag_image(cc) {
        img(image)
            .w(px(size_px))
            .h(px(size_px * 0.75))
            .rounded(px(3.0))
            .into_any_element()
    } else {
        div()
            .w(px(size_px))
            .h(px(size_px * 0.75))
            .rounded(px(3.0))
            .bg(t.bg_hover)
            .border_1()
            .border_color(t.border)
            .flex()
            .items_center()
            .justify_center()
            .text_size(px(9.0))
            .text_color(t.text_dim)
            .child(cc.to_ascii_uppercase())
            .into_any_element()
    }
}

impl TachyonApp {
    fn render_titlebar(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let app_ver = env!("CARGO_PKG_VERSION");
        let titlebar_drag =
            div()
                .id("titlebar-drag")
                .flex_1()
                .min_w(px(0.0))
                .overflow_hidden()
                .h_full()
                .pl(px(if cfg!(target_os = "macos") {
                    76.0
                } else if m.narrow {
                    10.0
                } else {
                    14.0
                }))
                .pr(px(8.0))
                .flex()
                .items_center()
                .gap(px(if m.narrow { 8.0 } else { 10.0 }))
                .window_control_area(WindowControlArea::Drag)
                .child(
                    div()
                        .w(px(26.0))
                        .h(px(26.0))
                        .rounded(px(7.0))
                        .bg(t.accent_bg)
                        .border_1()
                        .border_color(t.accent_border)
                        .flex()
                        .items_center()
                        .justify_center()
                        .child(
                            svg()
                                .path("icons/bolt.svg")
                                .size(px(14.0))
                                .text_color(t.accent),
                        ),
                )
                .child(
                    div()
                        .min_w(px(0.0))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(13.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text)
                                        .child("Tachyon"),
                                )
                                .child(
                                    div()
                                        .px(px(5.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(t.bg_elev)
                                        .border_1()
                                        .border_color(t.border)
                                        .text_size(px(10.0))
                                        .text_color(t.text_dim)
                                        .child(app_ver),
                                ),
                        )
                        .when(!m.narrow, |el| {
                            el.child(div().text_size(px(10.0)).text_color(t.text_mute).child(
                                self.tr(
                                    "Маршрутизация и туннелирование",
                                    "Routing & Tunneling Engine",
                                ),
                            ))
                        }),
                );

        #[cfg(not(target_os = "windows"))]
        let titlebar_drag =
            titlebar_drag.on_mouse_down(MouseButton::Left, |ev: &MouseDownEvent, window, _| {
                if ev.click_count == 2 {
                    window.zoom_window();
                } else {
                    window.start_window_move();
                }
            });

        div()
            .h(px(40.0))
            .w_full()
            .bg(t.bg)
            .border_b_1()
            .border_color(t.border)
            .flex()
            .items_center()
            .justify_between()
            .child(titlebar_drag)
            .child(
                div()
                    .pr(px(if m.narrow { 8.0 } else { 14.0 }))
                    .h_full()
                    .flex_shrink_0()
                    .occlude()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .child(
                        div()
                            .id("btn-lang-toggle")
                            .h(px(26.0))
                            .px(px(7.0))
                            .rounded(px(6.0))
                            .bg(t.bg_elev)
                            .border_1()
                            .border_color(t.border)
                            .hover(|s| s.bg(t.bg_hover))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(10.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.accent)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.state.language = if this.is_en() {
                                    "ru".to_string()
                                } else {
                                    "en".to_string()
                                };
                                this.state.save();
                                this.sync_input_placeholders(window, cx);
                                crate::tray::update_status(
                                    this.vpn_status == "connected",
                                    this.is_en(),
                                );
                                cx.notify();
                            }))
                            .child(if self.is_en() { "EN" } else { "RU" }),
                    )
                    .child(
                        div()
                            .id("btn-privacy-toggle")
                            .px(px(6.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .bg(if self.state.vpn_prefs.privacy_mode {
                                t.accent_bg
                            } else {
                                gpui::rgba(0x00000000)
                            })
                            .hover(|s| s.bg(t.bg_hover))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(if self.state.vpn_prefs.privacy_mode {
                                t.accent
                            } else {
                                t.text_dim
                            })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.vpn_prefs.privacy_mode =
                                    !this.state.vpn_prefs.privacy_mode;
                                this.state.save();
                                cx.notify();
                            }))
                            .child(if self.state.vpn_prefs.privacy_mode {
                                "PV*"
                            } else {
                                "PV"
                            }),
                    )
                    .child(
                        div()
                            .id("btn-cmd-palette")
                            .px(px(6.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .hover(|s| s.bg(t.bg_hover))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(10.0))
                            .text_color(t.text_dim)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.modal = ModalKind::CommandPalette;
                                cx.notify();
                            }))
                            .child("⌘K"),
                    )
                    .child(
                        div()
                            .id("btn-theme-toggle")
                            .w(px(28.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .hover(|s| s.bg(t.bg_hover))
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_center()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.state.light_theme = !this.state.light_theme;
                                this.state.save();
                                crate::theme::sync_kit_theme(this.state.light_theme, cx);
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path(if t.is_light {
                                        "icons/moon.svg"
                                    } else {
                                        "icons/sun.svg"
                                    })
                                    .size(px(13.0))
                                    .text_color(t.text_dim),
                            ),
                    )
                    .when(
                        cfg!(target_os = "windows")
                            || (cfg!(target_os = "linux") && crate::tray::is_supported()),
                        |el| {
                            el.child(
                                div()
                                    .id("btn-win-tray")
                                    .w(px(28.0))
                                    .h(px(26.0))
                                    .rounded(px(6.0))
                                    .hover(|s| s.bg(t.bg_hover))
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_click(|_, window, _| {
                                        if crate::tray::hide_to_tray() {
                                            #[cfg(target_os = "linux")]
                                            window.remove_window();
                                            #[cfg(not(target_os = "linux"))]
                                            let _ = window;
                                        }
                                    })
                                    .child(
                                        svg()
                                            .path("icons/tray.svg")
                                            .size(px(12.0))
                                            .text_color(t.text_dim),
                                    ),
                            )
                        },
                    )
                    .when(cfg!(not(target_os = "macos")), |el| {
                        el.child(
                            div()
                                .id("btn-win-min")
                                .w(px(28.0))
                                .h(px(26.0))
                                .rounded(px(6.0))
                                .hover(|s| s.bg(t.bg_hover))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_click(cx.listener(|this, _, window, _| {
                                    if this.state.vpn_prefs.minimize_to_tray
                                        && crate::tray::hide_to_tray()
                                    {
                                        #[cfg(target_os = "linux")]
                                        window.remove_window();
                                        return;
                                    }
                                    window.minimize_window();
                                }))
                                .child(
                                    svg()
                                        .path("icons/min.svg")
                                        .size(px(12.0))
                                        .text_color(t.text_dim),
                                ),
                        )
                        .child(
                            div()
                                .id("btn-win-max")
                                .w(px(28.0))
                                .h(px(26.0))
                                .rounded(px(6.0))
                                .hover(|s| s.bg(t.bg_hover))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_click(|_, window, _| {
                                    if !crate::tray::toggle_maximize_window() {
                                        window.zoom_window();
                                    }
                                })
                                .child(
                                    svg()
                                        .path(if m.is_maximized {
                                            "icons/restore.svg"
                                        } else {
                                            "icons/max.svg"
                                        })
                                        .size(px(11.0))
                                        .text_color(t.text_dim),
                                ),
                        )
                        .child(
                            div()
                                .id("btn-win-close")
                                .w(px(28.0))
                                .h(px(26.0))
                                .rounded(px(6.0))
                                .hover(|s| s.bg(t.red_bg))
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_click(cx.listener(|this, _, window, _| {
                                    if this.state.vpn_prefs.close_to_tray
                                        && crate::tray::hide_to_tray()
                                    {
                                        #[cfg(target_os = "linux")]
                                        window.remove_window();
                                        #[cfg(not(target_os = "linux"))]
                                        let _ = window;
                                        return;
                                    }
                                    this.quit_app();
                                }))
                                .child(
                                    svg()
                                        .path("icons/close.svg")
                                        .size(px(12.0))
                                        .text_color(t.text_dim),
                                ),
                        )
                    }),
            )
    }

    fn render_navbar(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let rules_cnt = self.state.active_rules_count();
        let nodes_cnt = self.state.servers.len();

        let tabs: [(Tab, &'static str, &'static str, Option<usize>); 6] = [
            (
                Tab::Tunnel,
                "icons/power.svg",
                self.tr("Туннель", "Tunnel"),
                None,
            ),
            (Tab::Desync, "icons/bolt.svg", "Desync", None),
            (
                Tab::Routes,
                "icons/route.svg",
                self.tr("Маршруты", "Routes"),
                Some(rules_cnt),
            ),
            (
                Tab::Nodes,
                "icons/server.svg",
                self.tr("Узлы", "Nodes"),
                Some(nodes_cnt),
            ),
            (
                Tab::Traffic,
                "icons/activity.svg",
                self.tr("Трафик", "Traffic"),
                None,
            ),
            (
                Tab::Options,
                "icons/sliders.svg",
                self.tr("Опции", "Settings"),
                None,
            ),
        ];

        div()
            .w_full()
            .px(px(if m.narrow { 10.0 } else { 16.0 }))
            .pt(px(8.0))
            .pb(px(6.0))
            .flex()
            .items_center()
            .when(m.width >= 920.0, |el| {
                el.child(
                    div()
                        .flex_1()
                        .h(px(36.0))
                        .window_control_area(WindowControlArea::Drag),
                )
            })
            .child(
                div()
                    .w_full()
                    .max_w(px(880.0))
                    .p(px(4.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(4.0))
                    .children(tabs.into_iter().map(|(tab_id, icon, label, badge)| {
                        let active = self.tab == tab_id;
                        div()
                            .id(SharedString::from(format!("nav-{label}")))
                            .flex_1()
                            .min_w(px(if m.narrow { 92.0 } else { 108.0 }))
                            .h(px(if m.narrow { 30.0 } else { 32.0 }))
                            .px(px(if m.narrow { 6.0 } else { 8.0 }))
                            .rounded(px(8.0))
                            .cursor_pointer()
                            .bg(if active {
                                t.bg_elev
                            } else {
                                gpui::rgba(0x00000000)
                            })
                            .border_1()
                            .border_color(if active {
                                t.border_hi
                            } else {
                                gpui::rgba(0x00000000)
                            })
                            .hover(|s| s.bg(if active { t.bg_elev } else { t.bg_hover }))
                            .flex()
                            .items_center()
                            .justify_center()
                            .gap(px(if m.narrow { 4.0 } else { 6.0 }))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.tab = tab_id;
                                if tab_id == Tab::Routes {
                                    this.sanitize_draft_custom_rule_action();
                                }
                                if tab_id == Tab::Traffic {
                                    let v = this.vpn.clone();
                                    let eq = this.event_queue.clone();
                                    this.rt.spawn(async move {
                                        let data = v.get_connections_json().await;
                                        if let Ok(mut g) = eq.lock() {
                                            g.push(format!("conn:data:{data}"));
                                        }
                                    });
                                } else if tab_id == Tab::Routes && this.running_apps.is_empty() {
                                    let apps = enumerate_apps();
                                    this.running_apps = apps;
                                }
                                cx.notify();
                            }))
                            .child(svg().path(icon).size(px(13.0)).text_color(if active {
                                t.accent
                            } else {
                                t.text_dim
                            }))
                            .child(
                                div()
                                    .whitespace_nowrap()
                                    .text_size(px(if m.narrow { 11.5 } else { 12.0 }))
                                    .font_weight(if active {
                                        FontWeight::SEMIBOLD
                                    } else {
                                        FontWeight::MEDIUM
                                    })
                                    .text_color(if active { t.text } else { t.text_dim })
                                    .child(label),
                            )
                            .when_some(badge, |el, cnt| {
                                el.child(
                                    div()
                                        .px(px(5.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(if active { t.accent_bg } else { t.bg_hover })
                                        .text_size(px(10.0))
                                        .text_color(if active { t.accent } else { t.text_dim })
                                        .child(cnt.to_string()),
                                )
                            })
                    })),
            )
            .when(m.width >= 920.0, |el| {
                el.child(
                    div()
                        .flex_1()
                        .h(px(36.0))
                        .window_control_area(WindowControlArea::Drag),
                )
            })
    }

    fn render_footer(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let core_ver = option_env!("TACHYON_CORE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
        let dns_raw = if self.state.vpn_prefs.dns == "custom"
            && !self.state.vpn_prefs.custom_dns.is_empty()
        {
            self.state.vpn_prefs.custom_dns.as_str()
        } else {
            self.state.vpn_prefs.dns.as_str()
        };
        let dns_label_owned;
        let dns_label = if dns_raw.trim().to_ascii_lowercase().starts_with("tdns://") {
            let clean = dns_raw.trim().split('#').next().unwrap_or("");
            let after_at = clean.split_once('@').map(|(_, r)| r).unwrap_or("");
            let host_part = after_at.split(['/', '?']).next().unwrap_or("");
            dns_label_owned = if host_part.is_empty() {
                "tdns://***".to_string()
            } else {
                format!("tdns://{host_part}")
            };
            dns_label_owned.as_str()
        } else {
            dns_raw
        };

        div()
            .min_h(px(30.0))
            .w_full()
            .px(px(if m.narrow { 10.0 } else { 16.0 }))
            .py(px(4.0))
            .bg(t.bg)
            .border_t_1()
            .border_color(t.border)
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(6.0))
            .text_size(px(11.0))
            .text_color(t.text_dim)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.0))
                    .min_w(px(0.0))
                    .child(div().w(px(6.0)).h(px(6.0)).rounded(px(3.0)).bg(
                        if self.vpn_status == "connected" {
                            t.green
                        } else {
                            t.text_mute
                        },
                    ))
                    .child(if m.narrow {
                        format!("core {core_ver}")
                    } else if self.is_en() {
                        format!("Core tachyon-core {core_ver}  ·  DNS: {dns_label}")
                    } else {
                        format!("Ядро tachyon-core {core_ver}  ·  DNS: {dns_label}")
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(10.0))
                    .min_w(px(0.0))
                    .when(!m.narrow, |el| {
                        el.child(if self.is_en() {
                            format!(
                                "Nodes: {}  ·  Rules: {}",
                                self.state.servers.len(),
                                self.state.active_rules_count()
                            )
                        } else {
                            format!(
                                "Узлов: {}  ·  Правил: {}",
                                self.state.servers.len(),
                                self.state.active_rules_count()
                            )
                        })
                    })
                    .child(
                        div()
                            .id("btn-open-log-modal")
                            .cursor_pointer()
                            .text_color(t.accent)
                            .hover(|s| s.underline())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.modal = ModalKind::KernelLog;
                                this.open_kernel_log_modal();
                                cx.notify();
                            }))
                            .child(self.tr("Лог ядра", "Core Log")),
                    ),
            )
    }

    fn render_tunnel_server_card(
        &self,
        srv: &ServerNode,
        srv_card_w: f32,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_sel = srv.id == self.state.active_id;
        let sid = srv.id.clone();
        let sid_ping = srv.id.clone();
        let proto = detect_protocol_badge(&srv.vless);
        let stale_thresh = (self.state.auto_ping.interval_s * 2).max(300);
        let (ping_icon_col, ping_text_col, ping_label) = ping_badge_style(
            srv.ping_ms,
            srv.ping_at,
            now_unix_secs(),
            stale_thresh,
            self.is_en(),
            true,
            t,
        );
        div()
            .id(SharedString::from(format!("srv-chip-{}", srv.id)))
            .w(px(srv_card_w))
            .p(px(8.0))
            .rounded(px(8.0))
            .bg(if is_sel { t.accent_bg } else { t.bg_elev })
            .border_1()
            .border_color(if is_sel { t.accent_border } else { t.border })
            .flex()
            .items_center()
            .justify_between()
            .gap(px(4.0))
            .child(
                div()
                    .id(SharedString::from(format!("srv-sel-{}", srv.id)))
                    .flex_1()
                    .min_w(px(0.0))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .gap(px(7.0))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.active_id = sid.clone();
                        this.reconnect_if_active();
                        cx.notify();
                    }))
                    .child(render_flag_badge(&srv.country, 18.0, t))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .truncate()
                            .text_size(px(11.0))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(t.text)
                            .child(if self.state.vpn_prefs.privacy_mode {
                                crate::privacy::mask_token(&srv.name)
                            } else {
                                srv.name.clone()
                            }),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .child(
                        div()
                            .px(px(4.0))
                            .py(px(1.0))
                            .rounded(px(4.0))
                            .bg(t.green_bg)
                            .text_size(px(9.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.green)
                            .child(if srv.is_balancer {
                                let bm = srv
                                    .balancer_mode
                                    .as_deref()
                                    .unwrap_or(&self.state.vpn_prefs.balancer_mode);
                                format!(
                                    "{} · {}",
                                    proto,
                                    balancer_mode_short_label(bm, self.is_en())
                                )
                            } else {
                                proto.to_string()
                            }),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("srv-ping-{}", srv.id)))
                            .px(px(4.0))
                            .py(px(1.0))
                            .rounded(px(4.0))
                            .bg(t.bg_card)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .gap(px(3.0))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ping_single_node(sid_ping.clone());
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/bolt.svg")
                                    .size(px(9.0))
                                    .text_color(ping_icon_col),
                            )
                            .child(
                                div()
                                    .text_size(px(9.5))
                                    .text_color(ping_text_col)
                                    .child(ping_label),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_tunnel_tab(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_connected = self.vpn_status == "connected";
        let is_connecting = self.vpn_status == "connecting";
        let active_srv = self.state.active_server().cloned();
        let stack_tunnel = m.compact || m.short;
        let left_w = if m.width < 1100.0 { 300.0 } else { 360.0 };
        let right_w = if stack_tunnel {
            m.avail_w
        } else {
            (m.avail_w - left_w - 14.0).max(320.0)
        };
        let grid_w = (right_w - 36.0).max(200.0);
        let srv_card_w = adaptive_card_width(grid_w, 200.0, 5, 6.0);
        let stack_telemetry = right_w < 540.0;

        let status_label = if is_connected {
            self.tr("Защищено", "Protected")
        } else if is_connecting {
            self.tr("Подключение...", "Connecting...")
        } else {
            self.tr("Отключено", "Disconnected")
        };

        let stack_badge = if self.state.vpn_prefs.mode == "tun" {
            if cfg!(target_os = "windows") {
                "TUN · WINTUN"
            } else if cfg!(target_os = "macos") {
                "TUN · UTUN"
            } else {
                "TUN"
            }
        } else {
            "SYSTEM PROXY"
        };

        // Filter & group balancers and servers for the Tunnel list
        let query = self.server_search.trim().to_lowercase();
        let tunnel_country_codes = collect_tunnel_country_codes(&self.state.servers);
        let mut tunnel_balancers: Vec<ServerNode> = Vec::new();
        let mut by_country: BTreeMap<String, Vec<ServerNode>> = BTreeMap::new();
        let mut filtered_total = 0usize;

        for srv in &self.state.servers {
            if !query.is_empty() {
                let ctitle = self.country_title(&srv.country).to_lowercase();
                if !srv.name.to_lowercase().contains(&query) && !ctitle.contains(&query) {
                    continue;
                }
            }
            if srv.is_balancer {
                if self.tunnel_filter_kind == "servers" {
                    continue;
                }
                if self.tunnel_filter_country != "all"
                    && normalize_country_group(&srv.country) != self.tunnel_filter_country
                {
                    continue;
                }
                if self.tunnel_filter_proto != "all"
                    && !matches_proto_filter(&srv.vless, true, &self.tunnel_filter_proto)
                {
                    continue;
                }
                filtered_total += 1;
                tunnel_balancers.push(srv.clone());
            } else {
                if self.tunnel_filter_kind == "balancers" {
                    continue;
                }
                let norm_cc = normalize_country_group(&srv.country);
                if self.tunnel_filter_country != "all" && norm_cc != self.tunnel_filter_country {
                    continue;
                }
                if self.tunnel_filter_proto != "all"
                    && !matches_proto_filter(&srv.vless, false, &self.tunnel_filter_proto)
                {
                    continue;
                }
                filtered_total += 1;
                by_country.entry(norm_cc).or_default().push(srv.clone());
            }
        }

        if matches!(self.tunnel_sort.as_str(), "ping" | "auto_first") {
            let item_sort = if self.tunnel_sort == "ping" {
                "ping"
            } else {
                "auto_first"
            };
            tunnel_balancers.sort_by(|a, b| compare_servers_by_sort(a, b, item_sort));
            for list in by_country.values_mut() {
                list.sort_by(|a, b| compare_servers_by_sort(a, b, item_sort));
            }
        }

        let mut by_country_vec: Vec<(String, Vec<ServerNode>)> = by_country.into_iter().collect();
        match self.tunnel_sort.as_str() {
            "ping" => {
                by_country_vec.sort_by(|(ca, la), (cb, lb)| {
                    let min_a = la
                        .iter()
                        .filter_map(|s| s.ping_ms.filter(|&m| m > 0))
                        .min()
                        .unwrap_or(i64::MAX);
                    let min_b = lb
                        .iter()
                        .filter_map(|s| s.ping_ms.filter(|&m| m > 0))
                        .min()
                        .unwrap_or(i64::MAX);
                    min_a.cmp(&min_b).then_with(|| ca.cmp(cb))
                });
            }
            "auto_first" => {
                by_country_vec.sort_by(|(ca, _), (cb, _)| {
                    let aa = ca == "auto";
                    let ab = cb == "auto";
                    ab.cmp(&aa).then_with(|| ca.cmp(cb))
                });
            }
            _ => {}
        }
        let has_balancers = !tunnel_balancers.is_empty();
        let has_countries = !by_country_vec.is_empty();
        let balancers_collapsed = self.tunnel_balancers_collapsed;
        let servers_collapsed = self.tunnel_servers_collapsed;

        let balancers_section = has_balancers.then(|| {
            div()
                .w_full()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(
                    div()
                        .id("tunnel-hdr-balancers")
                        .w_full()
                        .h(px(28.0))
                        .px(px(10.0))
                        .rounded(px(7.0))
                        .bg(t.bg_elev)
                        .border_1()
                        .border_color(t.border)
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_between()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.tunnel_balancers_collapsed = !this.tunnel_balancers_collapsed;
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.accent)
                                        .child(self.tr("Балансировщики", "Balancers")),
                                )
                                .child(
                                    div()
                                        .px(px(5.0))
                                        .rounded(px(4.0))
                                        .bg(t.accent_bg)
                                        .text_size(px(10.0))
                                        .text_color(t.accent)
                                        .child(tunnel_balancers.len().to_string()),
                                ),
                        )
                        .child(
                            svg()
                                .path(if balancers_collapsed {
                                    "icons/chevron_right.svg"
                                } else {
                                    "icons/chevron_down.svg"
                                })
                                .size(px(12.0))
                                .text_color(t.text_dim),
                        ),
                )
                .when(!balancers_collapsed, |el| {
                    el.child(
                        div().w_full().flex().flex_wrap().gap(px(6.0)).children(
                            tunnel_balancers
                                .iter()
                                .map(|srv| self.render_tunnel_server_card(srv, srv_card_w, t, cx)),
                        ),
                    )
                })
                .into_any_element()
        });

        let servers_count: usize = by_country_vec.iter().map(|(_, list)| list.len()).sum();
        let servers_section = has_countries.then(|| {
            div()
                .w_full()
                .flex()
                .flex_col()
                .gap(px(5.0))
                .child(
                    div()
                        .id("tunnel-hdr-servers")
                        .w_full()
                        .h(px(28.0))
                        .px(px(10.0))
                        .rounded(px(7.0))
                        .bg(t.bg_elev)
                        .border_1()
                        .border_color(t.border)
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_between()
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.tunnel_servers_collapsed = !this.tunnel_servers_collapsed;
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(11.0))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text_soft)
                                        .child(self.tr("Серверы и локации", "Servers & Locations")),
                                )
                                .child(
                                    div()
                                        .px(px(5.0))
                                        .rounded(px(4.0))
                                        .bg(t.bg_card)
                                        .text_size(px(10.0))
                                        .text_color(t.text_dim)
                                        .child(servers_count.to_string()),
                                ),
                        )
                        .child(
                            svg()
                                .path(if servers_collapsed {
                                    "icons/chevron_right.svg"
                                } else {
                                    "icons/chevron_down.svg"
                                })
                                .size(px(12.0))
                                .text_color(t.text_dim),
                        ),
                )
                .when(!servers_collapsed, |el| {
                    el.children(by_country_vec.into_iter().map(|(cc, list)| {
                        let collapsed = self.collapsed_countries.contains(&cc);
                        let cc_toggle = cc.clone();
                        let cc_ping = cc.clone();
                        let best_ms = list
                            .iter()
                            .filter_map(|s| s.ping_ms)
                            .filter(|&m| m > 0)
                            .min();

                        div()
                            .w_full()
                            .flex()
                            .flex_col()
                            .gap(px(4.0))
                            .child(
                                div()
                                    .id(SharedString::from(format!("country-hdr-{cc}")))
                                    .w_full()
                                    .min_w(px(0.0))
                                    .h(px(30.0))
                                    .px(px(10.0))
                                    .rounded(px(8.0))
                                    .bg(t.bg_elev)
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if !this.collapsed_countries.remove(&cc_toggle) {
                                            this.collapsed_countries.insert(cc_toggle.clone());
                                        }
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex()
                                            .items_center()
                                            .gap(px(8.0))
                                            .child(render_flag_badge(&cc, 18.0, t))
                                            .child(
                                                div()
                                                    .truncate()
                                                    .text_size(px(11.5))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.text)
                                                    .child(self.country_title(&cc)),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(5.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.bg_card)
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_dim)
                                                    .child(list.len().to_string()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "country-ping-btn-{cc}"
                                                    )))
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.bg_card)
                                                    .hover(|s| s.bg(t.bg_hover))
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(4.0))
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        cx.stop_propagation();
                                                        this.ping_country_nodes(cc_ping.clone());
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/bolt.svg")
                                                            .size(px(9.5))
                                                            .text_color(if best_ms.is_some() {
                                                                t.green
                                                            } else {
                                                                t.text_dim
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(10.0))
                                                            .text_color(if best_ms.is_some() {
                                                                t.green
                                                            } else {
                                                                t.text_dim
                                                            })
                                                            .child(if let Some(ms) = best_ms {
                                                                if self.is_en() {
                                                                    format!("{ms} ms")
                                                                } else {
                                                                    format!("{ms} мс")
                                                                }
                                                            } else {
                                                                self.tr("Пинг", "Ping").to_string()
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                svg()
                                                    .path(if collapsed {
                                                        "icons/chevron_right.svg"
                                                    } else {
                                                        "icons/chevron_down.svg"
                                                    })
                                                    .size(px(12.0))
                                                    .text_color(t.text_dim),
                                            ),
                                    ),
                            )
                            .when(!collapsed, |cel| {
                                cel.child(div().w_full().flex().flex_wrap().gap(px(6.0)).children(
                                    list.into_iter().map(|srv| {
                                        self.render_tunnel_server_card(&srv, srv_card_w, t, cx)
                                    }),
                                ))
                            })
                    }))
                })
                .into_any_element()
        });

        let tunnel_proto_label = match self.tunnel_filter_proto.as_str() {
            "all" => self.tr("Протокол: Все", "Proto: All"),
            "AWG" => "AWG / WG",
            "REALITY" => "Reality / VLESS",
            "XHTTP" => "XHTTP / WS",
            "HY2" => "HY2 / TUIC",
            "TEWFAI" => "Tewfai",
            "VMESS" => "VMess / SS",
            _ => "Proto",
        };
        let tunnel_sort_label = match self.tunnel_sort.as_str() {
            "ping" => self.tr("Сорт: Пинг", "Sort: Ping"),
            "balancers_first" => self.tr("Сорт: Балансир.", "Sort: Balancers"),
            "servers_first" => self.tr("Сорт: Серверы", "Sort: Servers"),
            "auto_first" => self.tr("Сорт: AUTO", "Sort: AUTO"),
            _ => self.tr("Сорт: Обычная", "Sort: Default"),
        };

        let hero_card =
                // Left Hero Orb Card
                div()
                    .when(stack_tunnel, |el| el.w_full().flex_none())
                    .when(!stack_tunnel, |el| el.w(px(left_w)).h_full())
                    .p(px(if m.narrow { 14.0 } else { 18.0 }))
                    .rounded(px(16.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(if is_connected {
                        t.green_border
                    } else {
                        t.border
                    })
                    .flex()
                    .flex_col()
                    .justify_between()
                    .child(
                        // Top status badges
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .px(px(10.0))
                                    .py(px(4.0))
                                    .rounded(px(99.0))
                                    .bg(if is_connected {
                                        t.green_bg
                                    } else if is_connecting {
                                        t.amber_bg
                                    } else {
                                        t.bg_elev
                                    })
                                    .border_1()
                                    .border_color(if is_connected {
                                        t.green_border
                                    } else if is_connecting {
                                        t.amber_border
                                    } else {
                                        t.border
                                    })
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .w(px(7.0))
                                            .h(px(7.0))
                                            .rounded(px(4.0))
                                            .bg(if is_connected {
                                                t.green
                                            } else if is_connecting {
                                                t.amber
                                            } else {
                                                t.text_mute
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(if is_connected {
                                                t.green
                                            } else if is_connecting {
                                                t.amber
                                            } else {
                                                t.text_soft
                                            })
                                            .child(status_label),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .text_size(px(10.0))
                                            .text_color(t.text_dim)
                                            .child(stack_badge),
                                    )
                                    .child(
                                        div()
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .text_size(px(10.0))
                                            .text_color(t.text_soft)
                                            .child(format_uptime(self.connected_since)),
                                    ),
                            ),
                    )
                    .child(
                        // Center Power Orb
                        div()
                            .w_full()
                            .flex()
                            .flex_col()
                            .items_center()
                            .gap(px(12.0))
                            .child(
                                div()
                                    .w(px(164.0))
                                    .h(px(164.0))
                                    .rounded(px(82.0))
                                    .border_1()
                                    .border_color(if is_connected {
                                        t.green_border
                                    } else {
                                        t.border_hi
                                    })
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .child(
                                        div()
                                            .id("btn-power-orb")
                                            .w(px(124.0))
                                            .h(px(124.0))
                                            .rounded(px(62.0))
                                            .cursor_pointer()
                                            .bg(if is_connected {
                                                t.green_bg
                                            } else {
                                                t.bg_elev
                                            })
                                            .border_2()
                                            .border_color(if is_connected {
                                                t.green
                                            } else if is_connecting {
                                                t.amber
                                            } else {
                                                t.accent_border
                                            })
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .flex_col()
                                            .items_center()
                                            .justify_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.toggle_connection();
                                                cx.notify();
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/bolt.svg")
                                                    .size(px(24.0))
                                                    .text_color(if is_connected {
                                                        t.green
                                                    } else {
                                                        t.accent
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(if is_connected {
                                                        t.green
                                                    } else {
                                                        t.text_soft
                                                    })
                                                    .child(if is_connected {
                                                        format!(
                                                            "↓ {} {}",
                                                            format_mb_per_sec(self.rx_bps),
                                                            self.tr("МБ/с", "MB/s")
                                                        )
                                                    } else {
                                                        self.tr("ВКЛЮЧИТЬ", "CONNECT").to_string()
                                                    }),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(if !self.last_error.is_empty() && !is_connected && !is_connecting {
                                        t.red
                                    } else if is_connecting {
                                        t.amber
                                    } else {
                                        t.text_dim
                                    })
                                    .child(if is_connected {
                                        self.tr(
                                            "Активно · Нажмите для отключения",
                                            "Active · Click to disconnect",
                                        )
                                        .to_string()
                                    } else if is_connecting {
                                        connect_stage_label(&self.connect_stage, self.is_en())
                                            .to_string()
                                    } else if !self.last_error.is_empty() {
                                        truncate_str(&self.last_error, 46)
                                    } else {
                                        self.tr("Готов к запуску туннеля", "Ready to connect")
                                            .to_string()
                                    }),
                            )
                            .when_some(self.live_balancer.as_ref().filter(|_| is_connected), |el, lb| {
                                let mode = lb
                                    .get("mode")
                                    .and_then(Value::as_str)
                                    .unwrap_or("stability");
                                let cur_owned = lb
                                    .get("now")
                                    .or_else(|| lb.get("selected"))
                                    .and_then(Value::as_str)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(self.tr("автовыбор", "auto"))
                                    .to_string();
                                let members_all: Vec<String> = lb
                                    .get("all")
                                    .and_then(Value::as_array)
                                    .map(|arr| {
                                        arr.iter()
                                            .filter_map(Value::as_str)
                                            .map(str::to_string)
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                el.child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .flex_col()
                                        .items_center()
                                        .gap(px(5.0))
                                        .child(
                                            div()
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .rounded(px(6.0))
                                                .bg(t.accent_bg)
                                                .border_1()
                                                .border_color(t.accent_border)
                                                .text_size(px(10.0))
                                                .text_color(t.accent)
                                                .child(if self.is_en() {
                                                    format!("Balancer ({mode}) · Node: {cur_owned}")
                                                } else {
                                                    format!(
                                                        "Балансировщик ({mode}) · Узел: {cur_owned}"
                                                    )
                                                }),
                                        )
                                        .when(members_all.len() >= 2, |mel| {
                                            mel.child(
                                                div()
                                                    .w_full()
                                                    .flex()
                                                    .flex_wrap()
                                                    .justify_center()
                                                    .gap(px(4.0))
                                                    .children(members_all.into_iter().take(8).map(
                                                        |mem| {
                                                            let is_now = mem == cur_owned;
                                                            let mem_click = mem.clone();
                                                            div()
                                                                .id(SharedString::from(format!(
                                                                    "bal-mem-{mem}"
                                                                )))
                                                                .px(px(6.0))
                                                                .py(px(2.0))
                                                                .rounded(px(5.0))
                                                                .cursor_pointer()
                                                                .bg(if is_now {
                                                                    t.accent_bg
                                                                } else {
                                                                    t.bg_elev
                                                                })
                                                                .border_1()
                                                                .border_color(if is_now {
                                                                    t.accent_border
                                                                } else {
                                                                    t.border
                                                                })
                                                                .text_size(px(9.5))
                                                                .text_color(if is_now {
                                                                    t.accent
                                                                } else {
                                                                    t.text_dim
                                                                })
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        let v = this.vpn.clone();
                                                                        let eq =
                                                                            this.event_queue.clone();
                                                                        let tgt = mem_click.clone();
                                                                        let en = this.is_en();
                                                                        this.rt.spawn(async move {
                                                                            let ok = v
                                                                                .select_balancer_member(
                                                                                    &tgt,
                                                                                )
                                                                                .await;
                                                                            if ok {
                                                                                let payload = v
                                                                                    .check_exit_node_info(
                                                                                    )
                                                                                    .await;
                                                                                if let Ok(mut g) =
                                                                                    eq.lock()
                                                                                {
                                                                                    g.push(format!(
                                                                                        "exit:geo:{payload}"
                                                                                    ));
                                                                                }
                                                                            } else if let Ok(mut g) =
                                                                                eq.lock()
                                                                            {
                                                                                g.push(format!(
                                                                                    "error:{}",
                                                                                    if en {
                                                                                        "Failed to switch balancer node"
                                                                                    } else {
                                                                                        "Не удалось переключить узел балансировщика"
                                                                                    }
                                                                                ));
                                                                            }
                                                                        });
                                                                        this.show_toast(if this.is_en() {
                                                                            format!("Switching to {mem_click}")
                                                                        } else {
                                                                            format!("Переключение на {mem_click}")
                                                                        });
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child(truncate_str(&mem, 14))
                                                        },
                                                    )),
                                            )
                                        }),
                                )
                            }),
                    )
                    .child(
                        // Bottom Active Node bar
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-active-node-card")
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .p(px(10.0))
                                    .rounded(px(10.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.tab = Tab::Nodes;
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex()
                                            .items_center()
                                            .gap(px(10.0))
                                            .child(render_flag_badge(
                                                active_srv
                                                    .as_ref()
                                                    .map(|s| s.country.as_str())
                                                    .unwrap_or("xx"),
                                                26.0,
                                                t,
                                            ))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .flex()
                                                    .flex_col()
                                                    .child(
                                                        div()
                                                            .w_full()
                                                            .truncate()
                                                            .text_size(px(12.0))
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(t.text)
                                                            .child(
                                                                active_srv
                                                                    .as_ref()
                                                                    .map(|s| s.name.clone())
                                                                    .unwrap_or_else(|| {
                                                                        self.tr(
                                                                            "Прямой Desync (без узла)",
                                                                            "Direct Desync (no proxy)",
                                                                        )
                                                                        .to_string()
                                                                    }),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .w_full()
                                                            .truncate()
                                                            .text_size(px(10.0))
                                                            .text_color(t.text_dim)
                                                            .child(
                                                                active_srv
                                                                    .as_ref()
                                                                    .map(|s| {
                                                                        if s.is_balancer {
                                                                            let m = s
                                                                                .balancer_mode
                                                                                .as_deref()
                                                                                .unwrap_or(&self.state.vpn_prefs.balancer_mode);
                                                                            let st = balancer_mode_short_label(m, self.is_en());
                                                                            let cnt = s.member_count.unwrap_or(0);
                                                                            format!(
                                                                                "{} · {} · {} ({cnt})",
                                                                                self.country_title(&s.country),
                                                                                detect_protocol_badge(&s.vless),
                                                                                st
                                                                            )
                                                                        } else {
                                                                            format!(
                                                                                "{} · {}",
                                                                                self.country_title(
                                                                                    &s.country
                                                                                ),
                                                                                detect_protocol_badge(
                                                                                    &s.vless
                                                                                )
                                                                            )
                                                                        }
                                                                    })
                                                                    .unwrap_or_else(|| {
                                                                        if self.is_en() {
                                                                            format!(
                                                                                "Preset: {} · Click to add nodes",
                                                                                self.state.desync_prefs.preset
                                                                            )
                                                                        } else {
                                                                            format!(
                                                                                "Пресет: {} · Нажмите для добавления узлов",
                                                                                self.state.desync_prefs.preset
                                                                            )
                                                                        }
                                                                    }),
                                                            ),
                                                    ),
                                            ),
                                    )
                                    .when_some(
                                        // Когда подключены — показываем RTT через туннель,
                                        // когда нет — прямой пинг узла
                                        self.live_rtt_ms
                                            .map(|ms| (true, ms))
                                            .or_else(|| {
                                                active_srv
                                                    .as_ref()
                                                    .and_then(|s| s.ping_ms)
                                                    .map(|ms| (false, ms))
                                            }),
                                        |el, (via_tunnel, ms)| {
                                            el.child(
                                                div()
                                                    .flex_shrink_0()
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .bg(t.bg_card)
                                                    .text_size(px(10.0))
                                                    .text_color(if ms > 0 {
                                                        t.green
                                                    } else {
                                                        t.text_dim
                                                    })
                                                    .child(if ms > 0 {
                                                        let prefix = if via_tunnel {
                                                            self.tr("Туннель", "Tunnel")
                                                        } else {
                                                            self.tr("До сервера", "Direct")
                                                        };
                                                        format!(
                                                            "{prefix}: {ms} {}",
                                                            self.tr("мс", "ms")
                                                        )
                                                    } else {
                                                        "—".to_string()
                                                    }),
                                            )
                                        },
                                    ),
                            )
                            .child(
                                div()
                                    .id("btn-fastest-node")
                                    .w(px(38.0))
                                    .h(px(44.0))
                                    .flex_shrink_0()
                                    .rounded(px(10.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.select_fastest_node();
                                        cx.notify();
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/bolt.svg")
                                            .size(px(14.0))
                                            .text_color(t.accent),
                                    ),
                            ),
                    );

        let right_col =
                // Right column: Telemetry + Mode + Quick toggles + Server list
                div()
                    .min_w(px(0.0))
                    .when(!stack_tunnel, |el| el.flex_1().h_full())
                    .when(stack_tunnel, |el| el.w_full().flex_none())
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        // Top 2 telemetry cards
                        div()
                            .w_full()
                            .flex()
                            .flex_shrink_0()
                            .when(stack_telemetry, |el| el.flex_col())
                            .gap(px(10.0))
                            .child(
                                // Exit Node Card
                                div()
                                    .when(!stack_telemetry, |el| el.flex_1())
                                    .when(stack_telemetry, |el| el.w_full().flex_none())
                                    .min_w(px(0.0))
                                    .p(px(12.0))
                                    .rounded(px(12.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .w_full()
                                            .flex()
                                            .flex_wrap()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(4.0))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_dim)
                                                    .child(self.tr("• Выходной узел", "• Exit Node")),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .flex_wrap()
                                                    .items_center()
                                                    .gap(px(5.0))
                                                    .when_some(self.https_probe_result.as_ref(), |el, (ok, lbl)| {
                                                        el.child(
                                                            div()
                                                                .px(px(6.0))
                                                                .py(px(2.0))
                                                                .rounded(px(5.0))
                                                                .bg(if *ok { t.green_bg } else { t.red_bg })
                                                                .text_size(px(9.5))
                                                                .text_color(if *ok { t.green } else { t.red })
                                                                .child(lbl.clone()),
                                                        )
                                                    })
                                                    .child(
                                                        div()
                                                            .id("btn-test-https")
                                                            .px(px(8.0))
                                                            .py(px(3.0))
                                                            .rounded(px(6.0))
                                                            .bg(t.bg_elev)
                                                            .border_1()
                                                            .border_color(t.border)
                                                            .cursor_pointer()
                                                            .hover(|s| s.bg(t.bg_hover))
                                                            .text_size(px(10.0))
                                                            .text_color(if is_connected {
                                                                t.accent
                                                            } else {
                                                                t.text_dim
                                                            })
                                                            .on_click(cx.listener(|this, _, _, cx| {
                                                                this.trigger_https_probe();
                                                                cx.notify();
                                                            }))
                                                            .child(if self.https_probe_running {
                                                                self.tr("HTTPS...", "HTTPS...")
                                                            } else {
                                                                self.tr("Тест HTTPS", "Test HTTPS")
                                                            }),
                                                    )
                                                    .child(
                                                        div()
                                                            .id("btn-check-exit-geo")
                                                            .px(px(8.0))
                                                            .py(px(3.0))
                                                            .rounded(px(6.0))
                                                            .bg(t.bg_elev)
                                                            .border_1()
                                                            .border_color(t.border)
                                                            .cursor_pointer()
                                                            .hover(|s| s.bg(t.bg_hover))
                                                            .flex()
                                                            .items_center()
                                                            .gap(px(4.0))
                                                            .on_click(cx.listener(|this, _, _, cx| {
                                                                this.refresh_exit_info();
                                                                cx.notify();
                                                            }))
                                                            .child(
                                                                svg()
                                                                    .path("icons/refresh.svg")
                                                                    .size(px(11.0))
                                                                    .text_color(t.text_soft),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_size(px(10.0))
                                                                    .text_color(t.text_soft)
                                                                    .child(self.tr("Проверить", "Check")),
                                                            ),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(16.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(if self.exit_info.loading {
                                                self.tr("Проверка...", "Checking...").to_string()
                                            } else if self.exit_info.ok {
                                                if self.state.vpn_prefs.privacy_mode {
                                                    crate::privacy::mask_ip(&self.exit_info.ip)
                                                } else {
                                                    self.exit_info.ip.clone()
                                                }
                                            } else {
                                                self.tr("Нет ответа", "No response").to_string()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(t.text_dim)
                                            .child(if self.exit_info.ok {
                                                let (c, ct, isp) =
                                                    if self.state.vpn_prefs.privacy_mode {
                                                        crate::privacy::mask_geo_label(
                                                            &self.exit_info.country,
                                                            &self.exit_info.city,
                                                            &self.exit_info.isp,
                                                        )
                                                    } else {
                                                        (
                                                            self.exit_info.country.clone(),
                                                            self.exit_info.city.clone(),
                                                            self.exit_info.isp.clone(),
                                                        )
                                                    };
                                                format!(
                                                    "{c} {ct} · {isp} ({} {})",
                                                    self.exit_info.latency_ms,
                                                    self.tr("мс", "ms")
                                                )
                                            } else if !self.exit_info.error.is_empty() {
                                                self.exit_info.error.clone()
                                            } else {
                                                self.tr(
                                                    "Проверьте подключение",
                                                    "Verify connection",
                                                )
                                                .to_string()
                                            }),
                                    ),
                            )
                            .child(
                                // Speed Card
                                div()
                                    .when(!stack_telemetry, |el| el.flex_1())
                                    .when(stack_telemetry, |el| el.w_full().flex_none())
                                    .min_w(px(0.0))
                                    .p(px(12.0))
                                    .rounded(px(12.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .flex()
                                    .flex_wrap()
                                    .justify_between()
                                    .gap(px(10.0))
                                    .child(
                                        div()
                                            .min_w(px(95.0))
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.0))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.accent)
                                                    .child(self.tr("• Приём", "• Download")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(17.0))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.text)
                                                    .child(format!(
                                                        "{} {}",
                                                        format_mb_per_sec(self.rx_bps),
                                                        self.tr("МБ/с", "MB/s")
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_dim)
                                                    .child(format!(
                                                        "{}: {}",
                                                        self.tr("Всего", "Total"),
                                                        format_bytes_human(self.rx_total, self.is_en())
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .min_w(px(95.0))
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.0))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.green)
                                                    .child(self.tr("• Отдача", "• Upload")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(17.0))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.text)
                                                    .child(format!(
                                                        "{} {}",
                                                        format_mb_per_sec(self.tx_bps),
                                                        self.tr("МБ/с", "MB/s")
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_dim)
                                                    .child(format!(
                                                        "{}: {}",
                                                        self.tr("Всего", "Total"),
                                                        format_bytes_human(self.tx_total, self.is_en())
                                                    )),
                                            ),
                                    ),
                            ),
                    )
                    .child(self.render_clash_mode_strip(t, cx))
                    .child(
                        // Routing Mode Segmented Bar
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .p(px(10.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child(self.tr("Режим маршрутизации", "Routing Mode")),
                                    )
                                    .child(
                                        div()
                                            .id("link-lists-desync")
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .text_color(t.accent)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.tab = Tab::Routes;
                                                cx.notify();
                                            }))
                                            .child(self.tr("Списки и Desync ↗", "Lists & Desync ↗")),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .p(px(3.0))
                                    .rounded(px(8.0))
                                    .bg(t.bg_elev)
                                    .flex()
                                    .flex_wrap()
                                    .gap(px(3.0))
                                    .children(
                                        [
                                            ("all", self.tr("Весь ПК", "Full PC")),
                                            ("selective", self.tr("Точечно", "Selective")),
                                            ("desync", self.tr("Только Desync", "Desync Only")),
                                            ("apps", self.tr("Приложения", "Apps")),
                                        ]
                                        .into_iter()
                                        .map(|(code, title)| {
                                            let active = self.state.vpn_prefs.route == code;
                                            div()
                                                .id(SharedString::from(format!("route-seg-{code}")))
                                                .flex_1()
                                                .min_w(px(88.0))
                                                .h(px(26.0))
                                                .px(px(6.0))
                                                .whitespace_nowrap()
                                                .rounded(px(6.0))
                                                .cursor_pointer()
                                                .bg(if active {
                                                    t.bg_card
                                                } else {
                                                    gpui::rgba(0x00000000)
                                                })
                                                .border_1()
                                                .border_color(if active {
                                                    t.border_hi
                                                } else {
                                                    gpui::rgba(0x00000000)
                                                })
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .text_size(px(11.0))
                                                .font_weight(if active {
                                                    FontWeight::SEMIBOLD
                                                } else {
                                                    FontWeight::NORMAL
                                                })
                                                .text_color(if active {
                                                    t.text
                                                } else {
                                                    t.text_dim
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.route = code.to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(title)
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .px(px(2.0))
                                    .text_size(px(10.5))
                                    .text_color(t.text_dim)
                                    .child(match self.state.vpn_prefs.route.as_str() {
                                        "all" => self.tr(
                                            "Весь трафик ПК идёт через узел, кроме локальной сети и явных правил «Напрямую».",
                                            "All PC traffic goes through the node except LAN and explicit Direct rules.",
                                        ),
                                        "selective" => self.tr(
                                            "Через узел идут только включённые списки и свои правила «Через узел», остальное — напрямую.",
                                            "Only enabled lists and custom Node rules use the tunnel; everything else goes Direct.",
                                        ),
                                        "desync" => self.tr(
                                            "Прямое подключение с пакетной десинхронизацией по выбранным спискам и правилам.",
                                            "Direct connection with packet desync applied to selected route lists and rules.",
                                        ),
                                        "apps" => self.tr(
                                            "Маршрутизация только для выбранных приложений ПК.",
                                            "Routes traffic strictly for selected desktop applications.",
                                        ),
                                        _ => self.tr(
                                            "Выберите режим маршрутизации трафика.",
                                            "Select a traffic routing mode.",
                                        ),
                                    }),
                            ),
                    )
                    .child(
                        // 3 Quick Toggle Cards: Desync / Stack / Kill Switch
                        div()
                            .w_full()
                            .flex()
                            .flex_shrink_0()
                            .flex_wrap()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .id("card-quick-desync")
                                    .flex_1()
                                    .min_w(px(150.0))
                                    .p(px(10.0))
                                    .rounded(px(10.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(if self.state.desync_prefs.enabled {
                                        t.amber_border
                                    } else {
                                        t.border
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.desync_prefs.enabled =
                                            !this.state.desync_prefs.enabled;
                                        this.reconnect_if_active();
                                        cx.notify();
                                    }))
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        svg()
                                            .path("icons/bolt.svg")
                                            .size(px(14.0))
                                            .flex_shrink_0()
                                            .text_color(if self.state.desync_prefs.enabled {
                                                t.amber
                                            } else {
                                                t.text_dim
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex()
                                            .flex_col()
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.text)
                                                    .child(self.tr("Пакетный Desync", "Packet Desync")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(if self.state.desync_prefs.enabled {
                                                        t.amber
                                                    } else {
                                                        t.text_dim
                                                    })
                                                    .child(if self.state.desync_prefs.enabled {
                                                        self.tr("Активен · Adaptive", "Active · Adaptive")
                                                    } else {
                                                        self.tr("Выключен", "Disabled")
                                                    }),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .id("card-quick-stack")
                                    .flex_1()
                                    .min_w(px(150.0))
                                    .p(px(10.0))
                                    .rounded(px(10.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(if self.state.vpn_prefs.mode == "tun" {
                                        t.accent_border
                                    } else {
                                        t.border
                                    })
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.vpn_prefs.mode =
                                            if this.state.vpn_prefs.mode == "tun" {
                                                "proxy".to_string()
                                            } else {
                                                "tun".to_string()
                                            };
                                        this.reconnect_if_active();
                                        cx.notify();
                                    }))
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        svg()
                                            .path("icons/globe.svg")
                                            .size(px(14.0))
                                            .flex_shrink_0()
                                            .text_color(t.accent),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex()
                                            .flex_col()
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.text)
                                                    .child(self.tr("Сетевой стек", "Network Stack")),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(t.accent)
                                                    .child(if self.state.vpn_prefs.mode == "tun" {
                                                        #[cfg(target_os = "windows")]
                                                        {
                                                            if crate::vpn::is_elevated() {
                                                                "TUN · Wintun"
                                                            } else if self.win_service_installed {
                                                                self.tr(
                                                                    "TUN · Wintun (Служба)",
                                                                    "TUN · Wintun (Service)",
                                                                )
                                                            } else {
                                                                "TUN · Wintun (UAC)"
                                                            }
                                                        }
                                                        #[cfg(target_os = "macos")]
                                                        {
                                                            "TUN · utun"
                                                        }
                                                        #[cfg(not(any(
                                                            target_os = "windows",
                                                            target_os = "macos"
                                                        )))]
                                                        {
                                                            "TUN"
                                                        }
                                                    } else {
                                                        self.tr("Системный прокси", "System Proxy")
                                                    }),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        // Servers & Locations Card
                        div()
                            .when(!stack_tunnel, |el| el.flex_1().min_h(px(200.0)))
                            .when(stack_tunnel, |el| el.h(px(380.0)).flex_none())
                            .w_full()
                            .p(px(12.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .overflow_hidden()
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.text_soft)
                                                    .child(self.tr(
                                                        "• Серверы и локации",
                                                        "• Servers & Locations",
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(1.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.accent_bg)
                                                    .text_size(px(10.0))
                                                    .text_color(t.accent)
                                                    .child(filtered_total.to_string()),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id("input-srv-search")
                                                    .flex_1()
                                                    .min_w(px(120.0))
                                                    .max_w(px(200.0))
                                                    .h(px(26.0))
                                                    .child(
                                                        styled_input(
                                                            &self.server_search_input,
                                                            px(26.0),
                                                            11.0,
                                                            t,
                                                        )
                                                        .prefix(
                                                            svg()
                                                                .path("icons/search.svg")
                                                                .size(px(11.0))
                                                                .text_color(t.text_dim),
                                                        ),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-tunnel-import-conf")
                                                    .h(px(26.0))
                                                    .px(px(8.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(t.bg_hover))
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(4.0))
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.import_conf_file_dialog();
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/folder.svg")
                                                            .size(px(11.0))
                                                            .text_color(t.accent),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(t.text_soft)
                                                            .child("+ .conf"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-ping-all")
                                                    .h(px(26.0))
                                                    .px(px(8.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(t.bg_hover))
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(4.0))
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.ping_all_nodes();
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/bolt.svg")
                                                            .size(px(11.0))
                                                            .text_color(t.text_soft),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(t.text_soft)
                                                            .child(self.tr("Пинг", "Ping")),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-subs-modal")
                                                    .h(px(26.0))
                                                    .px(px(8.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(t.bg_hover))
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(4.0))
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.modal = ModalKind::Subscriptions;
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/server.svg")
                                                            .size(px(11.0))
                                                            .text_color(t.text_soft),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_size(px(11.0))
                                                            .text_color(t.text_soft)
                                                            .child(self.tr(
                                                                "Подписки",
                                                                "Subscriptions",
                                                            )),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(
                                // Quick filter & sort strip
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(4.0))
                                    .children(
                                        [
                                            ("all", self.tr("Все", "All")),
                                            ("balancers", self.tr("Балансировщики", "Balancers")),
                                            ("servers", self.tr("Серверы", "Servers")),
                                        ]
                                        .into_iter()
                                        .map(|(kid, klabel)| {
                                            let act = self.tunnel_filter_kind == kid
                                                && (kid != "all"
                                                    || self.tunnel_filter_country == "all");
                                            div()
                                                .id(SharedString::from(format!("tf-kind-{kid}")))
                                                .px(px(7.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .border_1()
                                                .border_color(if act {
                                                    t.accent_border
                                                } else {
                                                    t.border
                                                })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.tunnel_filter_kind = kid.to_string();
                                                    if kid == "all" || kid == "balancers" {
                                                        this.tunnel_filter_country =
                                                            "all".to_string();
                                                    }
                                                    cx.notify();
                                                }))
                                                .child(klabel)
                                        }),
                                    )
                                    .children(tunnel_country_codes.into_iter().map(|cc| {
                                        let act = self.tunnel_filter_country == cc;
                                        let cc_click = cc.clone();
                                        let cc_code = cc.to_ascii_uppercase();
                                        div()
                                            .id(SharedString::from(format!("tf-cc-{cc}")))
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(if act { t.accent_bg } else { t.bg_elev })
                                            .border_1()
                                            .border_color(if act {
                                                t.accent_border
                                            } else {
                                                t.border
                                            })
                                            .flex()
                                            .items_center()
                                            .gap(px(4.0))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if this.tunnel_filter_country == cc_click {
                                                    this.tunnel_filter_country = "all".to_string();
                                                } else {
                                                    this.tunnel_filter_country = cc_click.clone();
                                                    if this.tunnel_filter_kind == "balancers" {
                                                        this.tunnel_filter_kind = "all".to_string();
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child(render_flag_badge(&cc, 14.0, t))
                                            .child(
                                                div()
                                                    .text_size(px(9.5))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(if act {
                                                        t.accent
                                                    } else {
                                                        t.text_soft
                                                    })
                                                    .child(cc_code),
                                            )
                                    }))
                                    .child(
                                        div()
                                            .id("tf-cycle-proto")
                                            .px(px(7.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(if self.tunnel_filter_proto != "all" {
                                                t.accent_bg
                                            } else {
                                                t.bg_elev
                                            })
                                            .border_1()
                                            .border_color(if self.tunnel_filter_proto != "all" {
                                                t.accent_border
                                            } else {
                                                t.border
                                            })
                                            .text_size(px(10.0))
                                            .text_color(if self.tunnel_filter_proto != "all" {
                                                t.accent
                                            } else {
                                                t.text_dim
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                const STEPS: [&str; 7] = [
                                                    "all", "AWG", "REALITY", "XHTTP", "HY2",
                                                    "TEWFAI", "VMESS",
                                                ];
                                                let pos = STEPS
                                                    .iter()
                                                    .position(|&s| s == this.tunnel_filter_proto)
                                                    .unwrap_or(0);
                                                this.tunnel_filter_proto =
                                                    STEPS[(pos + 1) % STEPS.len()].to_string();
                                                cx.notify();
                                            }))
                                            .child(tunnel_proto_label),
                                    )
                                    .child(
                                        div()
                                            .id("tf-cycle-sort")
                                            .px(px(7.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(if self.tunnel_sort != "default" {
                                                t.green_bg
                                            } else {
                                                t.bg_elev
                                            })
                                            .border_1()
                                            .border_color(if self.tunnel_sort != "default" {
                                                t.green_border
                                            } else {
                                                t.border
                                            })
                                            .text_size(px(10.0))
                                            .text_color(if self.tunnel_sort != "default" {
                                                t.green
                                            } else {
                                                t.text_dim
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                const STEPS: [&str; 5] = [
                                                    "default",
                                                    "ping",
                                                    "balancers_first",
                                                    "servers_first",
                                                    "auto_first",
                                                ];
                                                let pos = STEPS
                                                    .iter()
                                                    .position(|&s| s == this.tunnel_sort)
                                                    .unwrap_or(0);
                                                this.tunnel_sort =
                                                    STEPS[(pos + 1) % STEPS.len()].to_string();
                                                cx.notify();
                                            }))
                                            .child(tunnel_sort_label),
                                    ),
                            )
                            .child(
                                div()
                                    .id("tunnel-servers-scroll")
                                    .flex_1()
                                    .min_h(px(0.0))
                                    .w_full()
                                    .overflow_y_scrollbar()
                                    .id("tunnel-servers-scrollbar")
                                    .child({
                                        let servers_first_order =
                                            self.tunnel_sort == "servers_first";
                                        let ordered_sections: Vec<_> = if servers_first_order {
                                            [servers_section, balancers_section]
                                                .into_iter()
                                                .flatten()
                                                .collect()
                                        } else {
                                            [balancers_section, servers_section]
                                                .into_iter()
                                                .flatten()
                                                .collect()
                                        };
                                        div()
                                            .w_full()
                                            .flex()
                                            .flex_col()
                                            .gap(px(8.0))
                                            .children(ordered_sections)
                                    }),
                            ),
                    );

        if stack_tunnel {
            div()
                .id("tunnel-scroll")
                .size_full()
                .overflow_y_scrollbar()
                .id("tunnel-scrollbar")
                .child(
                    div()
                        .w_full()
                        .px(px(if m.narrow { 10.0 } else { 16.0 }))
                        .py(px(8.0))
                        .flex()
                        .flex_col()
                        .gap(px(10.0))
                        .child(hero_card)
                        .child(right_col),
                )
                .into_any_element()
        } else {
            div()
                .id("tunnel-scroll")
                .size_full()
                .px(px(if m.narrow { 10.0 } else { 16.0 }))
                .py(px(8.0))
                .flex()
                .flex_row()
                .gap(px(14.0))
                .child(hero_card)
                .child(right_col)
                .into_any_element()
        }
    }
}

pub(crate) fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

pub fn balancer_mode_short_label(mode: &str, en: bool) -> &'static str {
    match crate::vpn::normalize_balancer_mode(mode) {
        "stability" => "EWMA",
        "least_test" => "MIN RTT",
        "sticky" => "STICKY",
        "least_load" => "LEAST LOAD",
        "weighted" => "WEIGHTED",
        "hedged" => "HEDGED",
        "throughput" => "SPEED",
        "passive" => "PASSIVE",
        "priority" => "PRIORITY",
        "quota" => "QUOTA",
        "round_robin" => "RR",
        "failover" => {
            if en {
                "FAILOVER"
            } else {
                "РЕЗЕРВ"
            }
        }
        _ => "EWMA",
    }
}

pub fn mask_secret(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "—".to_string();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}••••{tail}")
}

pub fn connect_stage_label(stage: &str, en: bool) -> &'static str {
    match stage {
        "rulesets" => {
            if en {
                "Loading rule sets..."
            } else {
                "Загрузка баз маршрутов..."
            }
        }
        "config" => {
            if en {
                "Building configuration..."
            } else {
                "Подготовка конфигурации..."
            }
        }
        "core" => {
            if en {
                "Starting network core..."
            } else {
                "Запуск сетевого ядра..."
            }
        }
        "tun" => {
            if en {
                "Configuring TUN interface..."
            } else {
                "Настройка интерфейса TUN..."
            }
        }
        _ => {
            if en {
                "Connecting..."
            } else {
                "Подключение..."
            }
        }
    }
}

impl TachyonApp {
    fn render_desync_tab(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let d = &self.state.desync_prefs;
        let preset_w = adaptive_card_width(m.avail_w - 8.0, 175.0, 5, 8.0);

        div()
            .id("desync-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .id("desync-scrollbar")
            .child(
                div()
                    .w_full()
                    .px(px(if m.narrow { 10.0 } else { 16.0 }))
                    .py(px(8.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        // Header card
                        div()
                            .w_full()
                            .p(px(12.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(if d.enabled { t.amber_border } else { t.border })
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(200.0))
                                    .flex()
                                    .items_center()
                                    .gap(px(12.0))
                                    .child(
                                        div()
                                            .w(px(36.0))
                                            .h(px(36.0))
                                            .flex_shrink_0()
                                            .rounded(px(9.0))
                                            .bg(if d.enabled { t.amber_bg } else { t.bg_elev })
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .child(svg().path("icons/bolt.svg").size(px(18.0)).text_color(
                                                if d.enabled { t.amber } else { t.text_dim },
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(0.0))
                                            .flex()
                                            .flex_col()
                                    .child(
                                        div()
                                            .w_full()
                                            .text_size(px(14.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Пакетная десинхронизация (Desync)",
                                                "Packet Desynchronization (Desync)",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .text_size(px(11.0))
                                            .text_color(t.text_dim)
                                            .child(self.tr(
                                                "Фрагментация TLS ClientHello, OOB-маркеры и инъекция QUIC Initial для прямого соединения (работает без VPN-подписок)",
                                                "TLS ClientHello fragmentation, OOB markers and QUIC Initial injection for direct connectivity (works without VPN subscriptions)",
                                            )),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-desync-reset-cache")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .cursor_pointer()
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        core_runtime::outbound::desync::reset_adaptive_state();
                                        this.show_toast(this.tr(
                                            "Кэш адаптивного подбора очищен",
                                            "Adaptive optimization cache cleared",
                                        ));
                                        this.reconnect_if_active();
                                        cx.notify();
                                    }))
                                    .child(self.tr("Сбросить кэш", "Reset Cache")),
                            )
                            .child(
                                div()
                                    .id("btn-desync-reset-all")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .cursor_pointer()
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.state.desync_prefs = DesyncPrefs::default();
                                        this.state.vpn_prefs.tls_fragment =
                                            VpnPrefs::default().tls_fragment;
                                        let fake_sni = this.state.desync_prefs.fake_sni.clone();
                                        let udp_range =
                                            this.state.desync_prefs.udp_out_range.clone();
                                        let udp_payload =
                                            this.state.desync_prefs.udp_fake_payload.clone();
                                        this.fake_sni_input_state.update(cx, |st, cx| {
                                            st.set_value(fake_sni, window, cx)
                                        });
                                        this.udp_out_range_input_state.update(cx, |st, cx| {
                                            st.set_value(udp_range, window, cx)
                                        });
                                        this.udp_fake_payload_input_state.update(cx, |st, cx| {
                                            st.set_value(udp_payload, window, cx)
                                        });
                                        this.state.save();
                                        this.reconnect_if_active();
                                        this.show_toast(this.tr(
                                            "Параметры Desync сброшены по умолчанию",
                                            "Desync settings reset to defaults",
                                        ));
                                        cx.notify();
                                    }))
                                    .child(self.tr("Сбросить всё", "Reset All")),
                            )
                            .child(
                                div()
                                    .id("btn-desync-master")
                                    .px(px(14.0))
                                    .py(px(6.0))
                                    .rounded(px(8.0))
                                    .cursor_pointer()
                                    .bg(if d.enabled { t.amber_bg } else { t.bg_elev })
                                    .border_1()
                                    .border_color(if d.enabled { t.amber_border } else { t.border })
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if d.enabled { t.amber } else { t.text_soft })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.desync_prefs.enabled = !this.state.desync_prefs.enabled;
                                        this.reconnect_if_active();
                                        cx.notify();
                                    }))
                                    .child(if d.enabled {
                                        self.tr("Активен", "Active")
                                    } else {
                                        self.tr("Включить", "Enable")
                                    }),
                            ),
                    ),
            )
            .child(
                // Presets row (synced with vpn.rs::DesyncOptions::parse)
                div()
                    .w_full()
                    .flex()
                    .flex_wrap()
                    .gap(px(8.0))
                    .children(
                        [
                            (
                                "auto",
                                self.tr("Авто (Adaptive)", "Auto (Adaptive)"),
                                self.tr(
                                    "Multi-Disorder + QUIC Fake 6x + Автоподбор",
                                    "Multi-Disorder + QUIC Fake 6x + Auto-tune",
                                ),
                            ),
                            (
                                "youtube_discord",
                                "YouTube + Discord",
                                self.tr(
                                    "Multi-Disorder + TLSRec + QUIC 8x",
                                    "Multi-Disorder + TLSRec + QUIC 8x",
                                ),
                            ),
                            (
                                "multi_disorder",
                                "Multi-Disorder",
                                self.tr(
                                    "Каскадная нарезка SNI с обратным порядком",
                                    "Cascading SNI slicing with reverse order",
                                ),
                            ),
                            (
                                "fake_split",
                                "Fake + Split",
                                self.tr(
                                    "Мягкое разбиение TLS без инверсии сегментов",
                                    "Soft TLS splitting without segment inversion",
                                ),
                            ),
                            (
                                "tlsrec",
                                self.tr("Чистый TLS Record", "Pure TLS Record"),
                                self.tr(
                                    "Нарезка записи TLS без фейковых пакетов",
                                    "TLS record slicing without fake packets",
                                ),
                            ),
                        ]
                        .into_iter()
                        .map(|(pid, title, desc)| {
                            let active = d.preset == pid || (pid == "auto" && d.preset == "adaptive");
                            div()
                                .id(SharedString::from(format!("desync-preset-{pid}")))
                                .w(px(preset_w))
                                .p(px(10.0))
                                .rounded(px(10.0))
                                .bg(if active { t.accent_bg } else { t.bg_card })
                                .border_1()
                                .border_color(if active { t.accent_border } else { t.border })
                                .cursor_pointer()
                                .hover(|s| s.bg(t.bg_hover))
                                .flex()
                                .flex_col()
                                .gap(px(3.0))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.state.desync_prefs.preset = pid.to_string();
                                    match pid {
                                        "youtube_discord" => {
                                            this.state.desync_prefs.mode = "multidisorder".to_string();
                                            this.state.desync_prefs.fooling = "md5sig+badsum".to_string();
                                            this.state.desync_prefs.split_pos = "1,sniext+1,host+1,midsld".to_string();
                                            this.state.desync_prefs.tlsrec_first = true;
                                            this.state.desync_prefs.fake_ttl = 5;
                                            this.state.desync_prefs.repeats = 6;
                                            this.state.desync_prefs.quic_fake = true;
                                            this.state.desync_prefs.udp_fake = true;
                                            this.state.desync_prefs.quic_repeats = 8;
                                        }
                                        "multi_disorder" => {
                                            this.state.desync_prefs.mode = "multidisorder".to_string();
                                            this.state.desync_prefs.fooling = "md5sig+badsum".to_string();
                                            this.state.desync_prefs.split_pos = "1,sniext+1,midsld".to_string();
                                            this.state.desync_prefs.tlsrec_first = true;
                                            this.state.desync_prefs.fake_ttl = 5;
                                            this.state.desync_prefs.repeats = 6;
                                            this.state.desync_prefs.quic_fake = true;
                                            this.state.desync_prefs.udp_fake = true;
                                        }
                                        "fake_split" => {
                                            this.state.desync_prefs.mode = "fake_split".to_string();
                                            this.state.desync_prefs.fooling = "md5sig".to_string();
                                            this.state.desync_prefs.split_pos = "sniext+1".to_string();
                                            this.state.desync_prefs.tlsrec_first = true;
                                            this.state.desync_prefs.fake_ttl = 5;
                                            this.state.desync_prefs.repeats = 4;
                                            this.state.desync_prefs.quic_fake = true;
                                            this.state.desync_prefs.udp_fake = true;
                                        }
                                        "tlsrec" => {
                                            this.state.desync_prefs.mode = "tlsrec".to_string();
                                            this.state.desync_prefs.split_pos = "sniext+1".to_string();
                                            this.state.desync_prefs.tlsrec_first = true;
                                            this.state.desync_prefs.quic_fake = false;
                                            this.state.desync_prefs.udp_fake = false;
                                        }
                                        _ => {
                                            this.state.desync_prefs.mode = "multidisorder".to_string();
                                            this.state.desync_prefs.fooling = "md5sig+badsum".to_string();
                                            this.state.desync_prefs.split_pos = "1,sniext+1,host+1,midsld".to_string();
                                            this.state.desync_prefs.tlsrec_first = true;
                                            this.state.desync_prefs.fake_ttl = 5;
                                            this.state.desync_prefs.repeats = 6;
                                            this.state.desync_prefs.quic_fake = true;
                                            this.state.desync_prefs.udp_fake = true;
                                            this.state.desync_prefs.auto_tune = true;
                                        }
                                    }
                                    this.reconnect_if_active();
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .w_full()
                                        .text_size(px(11.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(if active { t.accent } else { t.text })
                                        .child(title),
                                )
                                .child(
                                    div()
                                        .w_full()
                                        .text_size(px(10.0))
                                        .text_color(t.text_dim)
                                        .child(desc),
                                )
                        }),
                    ),
            )
            .child(
                // Strategy selectors row (Mode, Fooling, SplitPos, FakeSNI)
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        // Mode + Repeats + Delay row
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .min_w(px(0.0))
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child(self.tr("Режим:", "Mode:")),
                                    )
                                    .children(
                                        [
                                            ("multidisorder", "MultiDisorder"),
                                            ("multisplit", "MultiSplit"),
                                            ("fake_disorder", "Fake+Disorder"),
                                            ("fake_split", "Fake+Split"),
                                            ("disorder", "Disorder"),
                                            ("split", "Split"),
                                            ("tlsrec", "TLSRec"),
                                            ("oob", "OOB"),
                                            ("disoob", "DisOOB"),
                                        ]
                                        .into_iter()
                                        .map(|(mc, ml)| {
                                            let act = d.mode == mc;
                                            div()
                                                .id(SharedString::from(format!("ds-mode-{mc}")))
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.desync_prefs.mode = mc.to_string();
                                                    this.state.desync_prefs.preset = "custom".to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(ml)
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .min_w(px(0.0))
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child(self.tr("Повторы:", "Repeats:")),
                                    )
                                    .children([2u32, 4, 6, 8, 12].into_iter().map(|rep| {
                                        let act = d.repeats == rep;
                                        div()
                                            .id(SharedString::from(format!("ds-rep-{rep}")))
                                            .px(px(6.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(if act { t.amber_bg } else { t.bg_elev })
                                            .text_size(px(10.0))
                                            .text_color(if act { t.amber } else { t.text_dim })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.desync_prefs.repeats = rep;
                                                this.state.desync_prefs.preset = "custom".to_string();
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(format!("{rep}x"))
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child("Fooling:"),
                                    )
                                    .children(
                                        [
                                            ("md5sig+badsum", "MD5Sig+BadSum"),
                                            ("md5sig", "MD5Sig"),
                                            ("badsum", "BadSum"),
                                            ("badseq", "BadSeq"),
                                            ("ts", "TCP TS"),
                                            ("ttl", "AutoTTL"),
                                            ("datanoack", "DataNoAck"),
                                            ("hopbyhop", "HopByHop"),
                                            ("fad", "FAD"),
                                        ]
                                        .into_iter()
                                        .map(|(fc, fl)| {
                                            let act = d.fooling == fc;
                                            div()
                                                .id(SharedString::from(format!("ds-fool-{fc}")))
                                                .px(px(7.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.desync_prefs.fooling = fc.to_string();
                                                    this.state.desync_prefs.preset = "custom".to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(fl)
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .min_w(px(0.0))
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child("Fake TTL:"),
                                    )
                                    .children([3u32, 4, 5, 6, 8].into_iter().map(|ttl_val| {
                                        let act = d.fake_ttl == ttl_val;
                                        div()
                                            .id(SharedString::from(format!("ds-ttl-{ttl_val}")))
                                            .px(px(7.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(if act { t.amber_bg } else { t.bg_elev })
                                            .text_size(px(10.5))
                                            .text_color(if act { t.amber } else { t.text_dim })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.desync_prefs.fake_ttl = ttl_val;
                                                this.state.desync_prefs.preset = "custom".to_string();
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(ttl_val.to_string())
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child(self.tr("Точки разреза SNI:", "SNI Split Pos:")),
                                    )
                                    .children(
                                        [
                                            (
                                                "1,sniext+1,host+1,midsld",
                                                self.tr("Каскад (4 точки)", "Cascade (4 pts)"),
                                            ),
                                            ("1,sniext+1,midsld", "SNI + MidSLD"),
                                            ("sniext+1", self.tr("Начало SNI", "SNI Start")),
                                            ("midsld", self.tr("Середина домена", "Mid Domain")),
                                        ]
                                        .into_iter()
                                        .map(|(sp, sl)| {
                                            let act = d.split_pos == sp;
                                            div()
                                                .id(SharedString::from(format!("ds-sp-{sp}")))
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.5))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.desync_prefs.split_pos = sp.to_string();
                                                    this.state.desync_prefs.preset = "custom".to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(sl)
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child("Fake SNI:"),
                                    )
                                    .children(
                                        [
                                            "www.google.com",
                                            "rzd.ru",
                                            "vk.com",
                                            "ya.ru",
                                        ]
                                        .into_iter()
                                        .map(|sni| {
                                            let act = d.fake_sni == sni;
                                            div()
                                                .id(SharedString::from(format!("ds-sni-{sni}")))
                                                .px(px(7.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, window, cx| {
                                                    this.state.desync_prefs.fake_sni = sni.to_string();
                                                    this.fake_sni_input_state.update(cx, |st, cx| {
                                                        st.set_value(sni, window, cx);
                                                    });
                                                    this.state.save();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(sni)
                                        }),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(t.text_dim)
                                    .child(self.tr("Пул SNI (через запятую):", "SNI Pool (comma-sep):")),
                            )
                            .child(
                                div()
                                    .id("input-fake-sni-pool")
                                    .flex_1()
                                    .min_w(px(180.0))
                                    .h(px(28.0))
                                    .child(styled_input(&self.fake_sni_input_state, px(28.0), 11.0, t)),
                            ),
                    ),
            )
            .child(
                // Fine parameters grid
                div()
                    .w_full()
                    .flex()
                    .when(m.compact, |el| el.flex_col())
                    .gap(px(12.0))
                    .child(
                        // TCP / TLS column
                        div()
                            .when(!m.compact, |el| el.flex_1())
                            .when(m.compact, |el| el.w_full().flex_none())
                            .min_w(px(0.0))
                            .p(px(14.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Параметры TCP и TLS",
                                                "TCP & TLS Parameters",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id("btn-desync-reset-tcp")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .hover(|s| s.bg(t.bg_hover))
                                            .text_size(px(10.0))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                reset_desync_tcp_tls(
                                                    &mut this.state.desync_prefs,
                                                    &mut this.state.vpn_prefs,
                                                );
                                                let fake_sni =
                                                    this.state.desync_prefs.fake_sni.clone();
                                                this.fake_sni_input_state.update(cx, |st, cx| {
                                                    st.set_value(fake_sni, window, cx)
                                                });
                                                this.state.save();
                                                this.reconnect_if_active();
                                                this.show_toast(this.tr(
                                                    "Параметры TCP и TLS сброшены",
                                                    "TCP & TLS settings reset",
                                                ));
                                                cx.notify();
                                            }))
                                            .child(self.tr("Сбросить", "Reset")),
                                    ),
                            )
                            .child(self.render_toggle_row(
                                "toggle-tlsrec-first",
                                self.tr(
                                    "Дробление записи TLS (TLSRec First)",
                                    "TLS Record Slicing (TLSRec First)",
                                ),
                                self.tr(
                                    "Разбиение TLS Record до отправки TCP-сегментов",
                                    "Split TLS Record before sending TCP segments",
                                ),
                                d.tlsrec_first,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.tlsrec_first =
                                        !this.state.desync_prefs.tlsrec_first;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-tls-frag",
                                self.tr(
                                    "Фрагментация записей TLS на прокси",
                                    "Proxy TLS Record Fragmentation",
                                ),
                                self.tr(
                                    "Разбиение TLS ClientHello для прокси-узлов",
                                    "Fragment TLS ClientHello on proxy outbounds",
                                ),
                                self.state.vpn_prefs.tls_fragment,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.vpn_prefs.tls_fragment =
                                        !this.state.vpn_prefs.tls_fragment;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-auto-direct",
                                self.tr(
                                    "Прямой Desync для YouTube и Discord",
                                    "Direct Desync for YouTube & Discord",
                                ),
                                self.tr(
                                    "Отправлять YouTube и Discord напрямую через Desync мимо VPN",
                                    "Route YouTube and Discord directly via Desync bypassing VPN",
                                ),
                                d.auto_direct,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.auto_direct =
                                        !this.state.desync_prefs.auto_direct;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-auto-tune",
                                self.tr(
                                    "Адаптивный автоподбор при RST/Timeout",
                                    "Adaptive Auto-Tune on RST/Timeout",
                                ),
                                self.tr(
                                    "Автоматическая ротация стратегии для проблемных доменов",
                                    "Automatic strategy rotation for degraded domains",
                                ),
                                d.auto_tune,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.auto_tune =
                                        !this.state.desync_prefs.auto_tune;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-seqovl-syndata",
                                self.tr(
                                    "Перекрытие TCP Seq (SeqOvl) и SynData",
                                    "TCP Seq Overlap (SeqOvl) & SynData",
                                ),
                                self.tr(
                                    "Смещение последовательности TCP-сегментов на уровне ядра",
                                    "Kernel-level TCP sequence overlap and SYN payload",
                                ),
                                d.seqovl > 0 || d.syndata,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    let next = !(this.state.desync_prefs.seqovl > 0
                                        || this.state.desync_prefs.syndata);
                                    this.state.desync_prefs.seqovl = if next { 1 } else { 0 };
                                    this.state.desync_prefs.syndata = next;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-wsize-wscale",
                                self.tr(
                                    "Сжатие TCP-окна (wsize=1, scale=1)",
                                    "TCP Window Clamping (wsize=1, scale=1)",
                                ),
                                self.tr(
                                    "Предконнектное уменьшение окна приёма на этапе SYN для принудительной фрагментации ServerHello",
                                    "Pre-connect SYN receive window clamping to force ServerHello fragmentation",
                                ),
                                d.wsize > 0 || d.wscale.is_some(),
                                t,
                                cx.listener(|this, _, _, cx| {
                                    let next = !(this.state.desync_prefs.wsize > 0
                                        || this.state.desync_prefs.wscale.is_some());
                                    if next {
                                        this.state.desync_prefs.wsize = 1;
                                        this.state.desync_prefs.wscale = Some(1);
                                    } else {
                                        this.state.desync_prefs.wsize = 0;
                                        this.state.desync_prefs.wscale = None;
                                    }
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-host-fake",
                                self.tr(
                                    "Перезапись HTTP Host (Host Fake)",
                                    "HTTP Host Rewrite (Host Fake)",
                                ),
                                self.tr(
                                    "Подмена заголовка Host в фейковом HTTP/TLS-пакете на домен-ловушку",
                                    "Replace Host header in fake HTTP/TLS packet with decoy domain",
                                ),
                                d.host_fake,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.host_fake =
                                        !this.state.desync_prefs.host_fake;
                                    this.state.save();
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(
                        // UDP / QUIC / Anti-cheat column
                        div()
                            .when(!m.compact, |el| el.flex_1())
                            .when(m.compact, |el| el.w_full().flex_none())
                            .min_w(px(0.0))
                            .p(px(14.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "UDP, QUIC, Голос и защита Античитов",
                                                "UDP, QUIC, Voice & Anti-Cheat Protection",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id("btn-desync-reset-udp")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .hover(|s| s.bg(t.bg_hover))
                                            .text_size(px(10.0))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                reset_desync_udp_quic(&mut this.state.desync_prefs);
                                                let udp_range =
                                                    this.state.desync_prefs.udp_out_range.clone();
                                                let udp_payload = this
                                                    .state
                                                    .desync_prefs
                                                    .udp_fake_payload
                                                    .clone();
                                                this.udp_out_range_input_state.update(
                                                    cx,
                                                    |st, cx| st.set_value(udp_range, window, cx),
                                                );
                                                this.udp_fake_payload_input_state.update(
                                                    cx,
                                                    |st, cx| st.set_value(udp_payload, window, cx),
                                                );
                                                this.state.save();
                                                this.reconnect_if_active();
                                                this.show_toast(this.tr(
                                                    "Параметры UDP, QUIC и античитов сброшены",
                                                    "UDP, QUIC & anti-cheat settings reset",
                                                ));
                                                cx.notify();
                                            }))
                                            .child(self.tr("Сбросить", "Reset")),
                                    ),
                            )
                            .child(self.render_toggle_row(
                                "toggle-anticheat-bypass",
                                self.tr(
                                    "Совместимость с античитами и играми (RICOCHET / EAC / Vanguard)",
                                    "Anti-Cheat & Game Bypass (RICOCHET / EAC / BattlEye / Vanguard)",
                                ),
                                self.tr(
                                    "Прямая маршрутизация игровых процессов и UDP-портов без инъекций и без OpenProcess",
                                    "Direct routing for game processes & UDP ports without packet injection or OpenProcess",
                                ),
                                d.anticheat_bypass,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.anticheat_bypass =
                                        !this.state.desync_prefs.anticheat_bypass;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-lists-override-game",
                                self.tr(
                                    "Приоритет доменных списков над байпасом игр",
                                    "Domain Lists Override Game Bypass",
                                ),
                                self.tr(
                                    "Применять списки маршрутизации (CDN обновлений) к лаунчерам и играм, сохраняя прямой UDP",
                                    "Apply domain lists (patch CDNs) to game launchers while keeping game UDP direct",
                                ),
                                d.lists_override_game_bypass,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.lists_override_game_bypass =
                                        !this.state.desync_prefs.lists_override_game_bypass;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-quic-fake",
                                self.tr(
                                    "Десинхронизация QUIC Initial / UDP",
                                    "QUIC Initial / UDP Desynchronization",
                                ),
                                self.tr(
                                    "Предварительная отправка фейковых UDP-датаграмм (443, 50000–50100)",
                                    "Send preliminary fake UDP datagrams (443, 50000–50100)",
                                ),
                                d.quic_fake && d.udp_fake,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    let next = !(this.state.desync_prefs.quic_fake
                                        && this.state.desync_prefs.udp_fake);
                                    this.state.desync_prefs.quic_fake = next;
                                    this.state.desync_prefs.udp_fake = next;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-block-quic",
                                self.tr(
                                    "Принудительный перевод браузера с QUIC на TCP",
                                    "Force Browser Fallback from QUIC to TCP",
                                ),
                                self.tr(
                                    "Блокировать исходящий UDP:443 для гарантированного TLS Desync",
                                    "Block outbound UDP:443 to enforce TLS Desync over TCP",
                                ),
                                d.block_quic,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.block_quic =
                                        !this.state.desync_prefs.block_quic;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-discord-udp",
                                self.tr(
                                    "Голосовые шлюзы Discord UDP / STUN",
                                    "Discord Voice Gateways UDP / STUN",
                                ),
                                self.tr(
                                    "Инициализация IP Discovery и WebRTC на голосовых портах",
                                    "Initialize IP Discovery and WebRTC on voice ports",
                                ),
                                d.discord_udp_fake,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    let next = !this.state.desync_prefs.discord_udp_fake;
                                    this.state.desync_prefs.discord_udp_fake = next;
                                    this.state.desync_prefs.stun_fake = next;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-ipfrag",
                                self.tr(
                                    "IPv4/IPv6 фрагментация (IPFrag2)",
                                    "IPv4/IPv6 Fragmentation (IPFrag2)",
                                ),
                                self.tr(
                                    "Разбиение пакетов на сетевом уровне L3",
                                    "Fragment packets at L3 network layer",
                                ),
                                d.ipfrag,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.ipfrag =
                                        !this.state.desync_prefs.ipfrag;
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(self.render_toggle_row(
                                "toggle-udp-keep-socket",
                                self.tr(
                                    "Общий сокет UDP (UDP Keep Socket)",
                                    "Reuse Bound UDP Socket",
                                ),
                                self.tr(
                                    "Отправка фейковых UDP-пакетов с того же локального порта, что и рабочий поток",
                                    "Emit fake UDP datagrams from the same bound socket as payload traffic",
                                ),
                                d.udp_keep_socket,
                                t,
                                cx.listener(|this, _, _, cx| {
                                    this.state.desync_prefs.udp_keep_socket =
                                        !this.state.desync_prefs.udp_keep_socket;
                                    this.state.save();
                                    this.reconnect_if_active();
                                    cx.notify();
                                }),
                            ))
                            .child(
                                div()
                                    .w_full()
                                    .pt(px(4.0))
                                    .flex()
                                    .flex_wrap()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(120.0))
                                            .flex()
                                            .flex_col()
                                            .gap(px(3.0))
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_dim)
                                                    .child("UDP Out Range (1-2)"),
                                            )
                                            .child(
                                                div()
                                                    .id("input-udp-out-range")
                                                    .w_full()
                                                    .h(px(28.0))
                                                    .child(styled_input(
                                                        &self.udp_out_range_input_state,
                                                        px(28.0),
                                                        11.0,
                                                        t,
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w(px(160.0))
                                            .flex()
                                            .flex_col()
                                            .gap(px(3.0))
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_dim)
                                                    .child("UDP Fake Payload (0x...)"),
                                            )
                                            .child(
                                                div()
                                                    .id("input-udp-fake-payload")
                                                    .w_full()
                                                    .h(px(28.0))
                                                    .child(styled_input(
                                                        &self.udp_fake_payload_input_state,
                                                        px(28.0),
                                                        11.0,
                                                        t,
                                                    )),
                                            ),
                                    ),
                            ),
                    ),
            )
            .child(
                // AdaptiveBrain + Live Probes row
                div()
                    .w_full()
                    .flex()
                    .when(m.compact, |el| el.flex_col())
                    .gap(px(12.0))
                    .child(
                        // AdaptiveBrain card
                        div()
                            .when(!m.compact, |el| el.flex_1())
                            .when(m.compact, |el| el.w_full().flex_none())
                            .min_w(px(0.0))
                            .p(px(14.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Адаптивная таблица (AdaptiveBrain)",
                                                "Adaptive Table (AdaptiveBrain)",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap(px(5.0))
                                            .child(
                                                div()
                                                    .id("btn-ab-refresh")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(5.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(t.bg_hover))
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_soft)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.refresh_adaptive_brain();
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Обновить", "Refresh")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-ab-sanitize")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(5.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(t.bg_hover))
                                                    .text_size(px(10.0))
                                                    .text_color(t.amber)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        core_runtime::outbound::desync::gui_sanitize_poisoned_cap_entries();
                                                        this.refresh_adaptive_brain();
                                                        this.show_toast(this.tr(
                                                            "Повреждённые записи очищены",
                                                            "Corrupted entries sanitized",
                                                        ));
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr(
                                                        "Очистить битые",
                                                        "Sanitize",
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-ab-reset")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(5.0))
                                                    .bg(t.red_bg)
                                                    .cursor_pointer()
                                                    .text_size(px(10.0))
                                                    .text_color(t.red)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        core_runtime::outbound::desync::reset_adaptive_state();
                                                        this.refresh_adaptive_brain();
                                                        this.show_toast(this.tr(
                                                            "Адаптивная таблица сброшена",
                                                            "Adaptive state reset",
                                                        ));
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Сбросить", "Reset")),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(10.0))
                                    .text_color(t.text_dim)
                                    .child(format!(
                                        "{}: {} · L3: [{}]",
                                        self.tr("Доменов в памяти", "Learned hosts"),
                                        self.adaptive_snapshot.len(),
                                        self.adaptive_l3_scores
                                            .iter()
                                            .take(8)
                                            .map(|n| n.to_string())
                                            .collect::<Vec<_>>()
                                            .join(", ")
                                    )),
                            )
                            .when(self.adaptive_snapshot.is_empty(), |el| {
                                el.child(
                                    div()
                                        .py(px(6.0))
                                        .text_size(px(10.5))
                                        .text_color(t.text_mute)
                                        .child(self.tr(
                                            "Домены появятся здесь после активного трафика или пробы.",
                                            "Domains will appear here after active traffic or probing.",
                                        )),
                                )
                            })
                            .when(!self.adaptive_snapshot.is_empty(), |el| {
                                let recipe_len =
                                    core_runtime::outbound::desync::ADAPTIVE_RECIPES.len().max(1);
                                el.child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .children(self.adaptive_snapshot.iter().take(24).enumerate().map(
                                            |(idx, dom)| {
                                                let h_pin = dom.host.clone();
                                                let h_del = dom.host.clone();
                                                let next_rid =
                                                    ((dom.recipe_id as usize + 1) % recipe_len) as u8;
                                                div()
                                                    .w_full()
                                                    .px(px(8.0))
                                                    .py(px(5.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .flex()
                                                    .flex_wrap()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .min_w(px(0.0))
                                                            .flex()
                                                            .flex_wrap()
                                                            .items_center()
                                                            .gap(px(6.0))
                                                            .child(
                                                                div()
                                                                    .px(px(4.0))
                                                                    .py(px(1.0))
                                                                    .rounded(px(4.0))
                                                                    .bg(t.bg_card)
                                                                    .text_size(px(9.5))
                                                                    .text_color(t.accent)
                                                                    .child(dom.tier.clone()),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_size(px(10.5))
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .text_color(t.text)
                                                                    .child(truncate_str(&dom.host, 28)),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_size(px(9.5))
                                                                    .text_color(t.text_dim)
                                                                    .child(format!(
                                                                        "#{} {} {}{}",
                                                                        dom.recipe_id,
                                                                        dom.mode,
                                                                        if dom.verified_32k { "· 32K" } else { "" },
                                                                        if dom.consecutive_fails > 0 {
                                                                            format!(" · err:{}", dom.consecutive_fails)
                                                                        } else {
                                                                            String::new()
                                                                        }
                                                                    )),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_shrink_0()
                                                            .flex()
                                                            .items_center()
                                                            .gap(px(4.0))
                                                            .child(
                                                                div()
                                                                    .id(SharedString::from(format!(
                                                                        "ab-pin-{idx}"
                                                                    )))
                                                                    .px(px(6.0))
                                                                    .py(px(2.0))
                                                                    .rounded(px(4.0))
                                                                    .bg(t.bg_card)
                                                                    .border_1()
                                                                    .border_color(t.border)
                                                                    .cursor_pointer()
                                                                    .text_size(px(9.5))
                                                                    .text_color(t.text_soft)
                                                                    .on_click(cx.listener(
                                                                        move |this, _, _, cx| {
                                                                            core_runtime::outbound::desync::gui_pin_domain_recipe(
                                                                                &h_pin, next_rid,
                                                                            );
                                                                            this.refresh_adaptive_brain();
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child(format!("R#{next_rid}")),
                                                            )
                                                            .child(
                                                                div()
                                                                    .id(SharedString::from(format!(
                                                                        "ab-del-{idx}"
                                                                    )))
                                                                    .px(px(6.0))
                                                                    .py(px(2.0))
                                                                    .rounded(px(4.0))
                                                                    .bg(t.red_bg)
                                                                    .cursor_pointer()
                                                                    .text_size(px(9.5))
                                                                    .text_color(t.red)
                                                                    .on_click(cx.listener(
                                                                        move |this, _, _, cx| {
                                                                            core_runtime::outbound::desync::gui_remove_learned_domain(
                                                                                &h_del,
                                                                            );
                                                                            this.refresh_adaptive_brain();
                                                                            cx.notify();
                                                                        },
                                                                    ))
                                                                    .child("×"),
                                                            ),
                                                    )
                                            },
                                        )),
                                )
                            }),
                    )
                    .child(
                        // Live Probes card
                        div()
                            .when(!m.compact, |el| el.flex_1())
                            .when(m.compact, |el| el.w_full().flex_none())
                            .min_w(px(0.0))
                            .p(px(14.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr("Живая проверка", "Live Probes")),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("input-desync-probe-host")
                                            .flex_1()
                                            .min_w(px(150.0))
                                            .h(px(28.0))
                                            .child(styled_input(
                                                &self.desync_probe_input_state,
                                                px(28.0),
                                                11.0,
                                                t,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id("btn-probe-stream")
                                            .px(px(10.0))
                                            .h(px(28.0))
                                            .rounded(px(6.0))
                                            .bg(t.accent_bg)
                                            .border_1()
                                            .border_color(t.accent_border)
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .text_size(px(10.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.accent)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let dom = this
                                                    .desync_probe_input_state
                                                    .read(cx)
                                                    .value()
                                                    .trim()
                                                    .to_string();
                                                let host = if dom.is_empty() {
                                                    "www.youtube.com".to_string()
                                                } else {
                                                    dom
                                                };
                                                let d_opts = this.current_desync_options();
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.desync_probe_busy = true;
                                                this.rt.spawn(async move {
                                                    let msg = match v
                                                        .run_desync_probe(&host, &d_opts)
                                                        .await
                                                    {
                                                        Ok(s) => format!("probe:stream:{s}"),
                                                        Err(e) => format!(
                                                            "probe:stream:{}",
                                                            json!({ "error": e })
                                                        ),
                                                    };
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(msg);
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(self.tr("HTTPS-поток", "HTTPS Stream")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-probe-ttl")
                                            .px(px(10.0))
                                            .h(px(28.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .items_center()
                                            .text_size(px(10.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let dom = this
                                                    .desync_probe_input_state
                                                    .read(cx)
                                                    .value()
                                                    .trim()
                                                    .to_string();
                                                let host = if dom.is_empty() {
                                                    "www.youtube.com".to_string()
                                                } else {
                                                    dom
                                                };
                                                let d_opts = this.current_desync_options();
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.desync_probe_busy = true;
                                                this.rt.spawn(async move {
                                                    let msg = match v
                                                        .run_desync_ttl_calibration(&host, &d_opts)
                                                        .await
                                                    {
                                                        Ok(s) => format!("probe:ttl:{s}"),
                                                        Err(e) => format!(
                                                            "probe:ttl:{}",
                                                            json!({ "error": e })
                                                        ),
                                                    };
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(msg);
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(self.tr("Калибровка TTL", "Calibrate TTL")),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .min_w(px(0.0))
                                    .p(px(10.0))
                                    .rounded(px(8.0))
                                    .bg(t.bg_elev)
                                    .text_size(px(10.5))
                                    .text_color(if self.desync_probe_busy {
                                        t.amber
                                    } else {
                                        t.text_soft
                                    })
                                    .child(if self.desync_probe_busy {
                                        self.tr(
                                            "Выполняется сетевая проба...",
                                            "Running network probe...",
                                        )
                                        .to_string()
                                    } else {
                                        self.desync_probe_report.clone().unwrap_or_else(|| {
                                            self.tr(
                                                "Введите домен и запустите проверку текущего профиля десинхронизации.",
                                                "Enter a domain and test the active desync configuration.",
                                            )
                                            .to_string()
                                        })
                                    }),
                            ),
                    ),
            )
            .child(self.render_desync_generator_and_profiles(t, cx)),
        )
    }

    fn render_routes_tab(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .size_full()
            .px(px(if m.narrow { 10.0 } else { 16.0 }))
            .py(px(8.0))
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                // Sub-navigation bar
                div()
                    .w_full()
                    .flex_shrink_0()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .p(px(3.0))
                            .rounded(px(8.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_wrap()
                            .gap(px(4.0))
                            .children(
                                [
                                    (
                                        RouteSubTab::Catalog,
                                        self.tr("Каталог сервисов", "Service Catalog"),
                                    ),
                                    (RouteSubTab::Custom, self.tr("Свои правила", "Custom Rules")),
                                    (RouteSubTab::Apps, self.tr("Приложения ПК", "PC Apps")),
                                ]
                                .into_iter()
                                .map(|(st, label)| {
                                    let active = self.route_subtab == st;
                                    div()
                                        .id(SharedString::from(format!("route-subtab-{label}")))
                                        .px(px(12.0))
                                        .py(px(5.0))
                                        .rounded(px(6.0))
                                        .cursor_pointer()
                                        .bg(if active {
                                            t.bg_elev
                                        } else {
                                            gpui::rgba(0x00000000)
                                        })
                                        .text_size(px(11.5))
                                        .font_weight(if active {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        })
                                        .text_color(if active { t.text } else { t.text_dim })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.route_subtab = st;
                                            if st == RouteSubTab::Apps
                                                && this.running_apps.is_empty()
                                            {
                                                this.refresh_apps_async(false);
                                            }
                                            cx.notify();
                                        }))
                                        .child(label)
                                }),
                            ),
                    )
                    .child(
                        div()
                            .id("btn-refresh-rulesets")
                            .px(px(10.0))
                            .py(px(5.0))
                            .rounded(px(8.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .on_click(cx.listener(|this, _, _, cx| {
                                let v = this.vpn.clone();
                                this.rt.spawn(async move {
                                    v.refresh_rulesets(None).await;
                                });
                                this.show_toast(this.tr(
                                    "Обновление баз маршрутов...",
                                    "Updating route databases...",
                                ));
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/refresh.svg")
                                    .size(px(12.0))
                                    .text_color(t.accent),
                            )
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(t.text_soft)
                                    .child(self.tr("Обновить базы .trs", "Update .trs DBs")),
                            ),
                    ),
            )
            .child(match self.route_subtab {
                RouteSubTab::Catalog => self.render_routes_catalog(m, t, cx).into_any_element(),
                RouteSubTab::Custom => self.render_routes_custom(m, t, cx).into_any_element(),
                RouteSubTab::Apps => self.render_routes_apps(m, t, cx).into_any_element(),
            })
    }

    fn render_routes_catalog(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let cat_w = adaptive_card_width(m.avail_w - 12.0, 255.0, 4, 8.0);
        let q = self.route_search.trim().to_lowercase();
        let is_en = self.is_en();
        let filtered: Vec<_> = ROUTE_CATALOG
            .iter()
            .filter(|e| {
                if q.is_empty() {
                    return true;
                }
                let (name_l, group_l, desc_l) = route_catalog_text(e, is_en);
                name_l.to_lowercase().contains(&q)
                    || desc_l.to_lowercase().contains(&q)
                    || group_l.to_lowercase().contains(&q)
                    || e.id.to_lowercase().contains(&q)
            })
            .collect();

        div()
            .flex_1()
            .min_h(px(0.0))
            .w_full()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .overflow_hidden()
            .child(
                // Quick scenarios + Search bar
                div()
                    .w_full()
                    .flex_shrink_0()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .children(
                                [
                                    (
                                        "ru_desync",
                                        self.tr(
                                            "РФ напрямую + YT/Discord Desync",
                                            "RU Direct + YT/Discord Desync",
                                        ),
                                    ),
                                    (
                                        "desync_only",
                                        self.tr("Только Desync (без VPN)", "Desync Only (No VPN)"),
                                    ),
                                    (
                                        "selective_vpn",
                                        self.tr("Точечный туннель", "Selective Tunnel"),
                                    ),
                                    ("adblock_on", self.tr("+ Блок рекламы", "+ AdBlock")),
                                    ("reset_all", self.tr("Сбросить", "Reset")),
                                ]
                                .into_iter()
                                .map(|(sc_id, sc_label)| {
                                    div()
                                        .id(SharedString::from(format!("route-scen-{sc_id}")))
                                        .px(px(8.0))
                                        .py(px(4.0))
                                        .rounded(px(6.0))
                                        .bg(t.bg_card)
                                        .border_1()
                                        .border_color(t.border)
                                        .cursor_pointer()
                                        .hover(|s| s.bg(t.bg_hover))
                                        .text_size(px(10.5))
                                        .text_color(if sc_id == "reset_all" {
                                            t.red
                                        } else {
                                            t.text_soft
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            match sc_id {
                                                "ru_desync" => {
                                                    this.state.vpn_prefs.route = "all".to_string();
                                                    this.state.desync_prefs.enabled = true;
                                                    this.state.list_modes.insert("ru_domains".to_string(), "direct".to_string());
                                                    this.state.list_modes.insert("geoip_ru".to_string(), "direct".to_string());
                                                    this.state.list_modes.insert("ru_only_inside".to_string(), "direct".to_string());
                                                    this.state.list_modes.insert("youtube".to_string(), "desync".to_string());
                                                    this.state.list_modes.insert("discord".to_string(), "desync".to_string());
                                                    this.show_toast(this.tr(
                                                        "Применён сценарий: РФ напрямую + YT/Discord Desync",
                                                        "Scenario applied: RU Direct + YT/Discord Desync",
                                                    ));
                                                }
                                                "desync_only" => {
                                                    this.state.vpn_prefs.route = "desync".to_string();
                                                    this.state.desync_prefs.enabled = true;
                                                    this.state.list_modes.insert("youtube".to_string(), "desync".to_string());
                                                    this.state.list_modes.insert("discord".to_string(), "desync".to_string());
                                                    this.show_toast(this.tr(
                                                        "Применён сценарий: Только Desync (без VPN)",
                                                        "Scenario applied: Desync Only (No VPN)",
                                                    ));
                                                }
                                                "selective_vpn" => {
                                                    this.state.vpn_prefs.route = "selective".to_string();
                                                    for k in ["ru_blocked", "youtube", "discord", "meta", "twitter", "ai_all", "openai", "claude", "gemini"] {
                                                        this.state.list_modes.insert(k.to_string(), "vpn".to_string());
                                                    }
                                                    this.show_toast(this.tr(
                                                        "Применён сценарий: Точечный туннель",
                                                        "Scenario applied: Selective Tunnel",
                                                    ));
                                                }
                                                "adblock_on" => {
                                                    for k in ["ads_all", "adguard", "win_telemetry"] {
                                                        this.state.list_modes.insert(k.to_string(), "block".to_string());
                                                    }
                                                    this.show_toast(this.tr(
                                                        "Включена блокировка рекламы и телеметрии",
                                                        "Ad & telemetry blocking enabled",
                                                    ));
                                                }
                                                "reset_all" => {
                                                    for v in this.state.list_modes.values_mut() {
                                                        *v = "off".to_string();
                                                    }
                                                    this.show_toast(this.tr(
                                                        "Все списки каталога сброшены в Выкл",
                                                        "All catalog lists reset to Off",
                                                    ));
                                                }
                                                _ => {}
                                            }
                                            this.reconnect_if_active();
                                            cx.notify();
                                        }))
                                        .child(sc_label)
                                }),
                            ),
                    )
                    .child(
                        div()
                            .id("input-route-search")
                            .when(m.narrow, |el| el.w_full())
                            .when(!m.narrow, |el| el.w(px(230.0)))
                            .h(px(28.0))
                            .child(
                                styled_input(&self.route_search_input, px(28.0), 11.0, t)
                                    .bg(t.bg_card)
                                    .prefix(
                                        svg()
                                            .path("icons/search.svg")
                                            .size(px(11.0))
                                            .text_color(t.text_dim),
                                    ),
                            ),
                    ),
            )
            .child(
                div()
                    .id("routes-catalog-scroll")
                    .flex_1()
                    .min_h(px(0.0))
                    .w_full()
                    .overflow_y_scrollbar()
                    .id("routes-catalog-scrollbar")
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .children(filtered.into_iter().map(|entry| {
                                let current_mode = self
                                    .state
                                    .list_modes
                                    .get(entry.id)
                                    .map(String::as_str)
                                    .unwrap_or("off");
                                let covering_bundle =
                                    active_covering_bundle(&self.state.list_modes, entry.id);
                                let managed_by_bundle = covering_bundle.is_some();
                                let managed_notice = covering_bundle.map(|(bundle_id, _)| {
                                    let bundle_name = ROUTE_CATALOG
                                        .iter()
                                        .find(|item| item.id == bundle_id)
                                        .map(|item| route_catalog_text(item, is_en).0)
                                        .unwrap_or(bundle_id);
                                    if is_en {
                                        format!("Managed by {bundle_name}")
                                    } else {
                                        format!("Управляется через {bundle_name}")
                                    }
                                });
                                let eid = entry.id;
                                let (ename, egroup, edesc) = route_catalog_text(entry, is_en);

                                div()
                                    .w(px(cat_w))
                                    .p(px(10.0))
                                    .rounded(px(10.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(if current_mode.starts_with("NODE_") {
                                        t.accent_border
                                    } else {
                                        match current_mode {
                                            "vpn" => t.accent_border,
                                            "desync" => t.amber_border,
                                            "direct" => t.green_border,
                                            "block" => t.red_border,
                                            _ => t.border,
                                        }
                                    })
                                    .when(managed_by_bundle, |el| el.opacity(0.5))
                                    .flex()
                                    .flex_col()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .w_full()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .truncate()
                                                    .text_size(px(12.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.text)
                                                    .child(ename),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_mute)
                                                    .child(egroup),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(edesc),
                                    )
                                    .when_some(managed_notice, |el, notice| {
                                        el.child(
                                            div()
                                                .w_full()
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .bg(t.bg_elev)
                                                .border_1()
                                                .border_color(t.border)
                                                .text_size(px(10.0))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(t.text_dim)
                                                .child(notice),
                                        )
                                    })
                                    .child(
                                        div()
                                            .w_full()
                                            .p(px(2.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .flex()
                                            .flex_wrap()
                                            .gap(px(2.0))
                                            .children(
                                                [
                                                    ("off", self.tr("Выкл", "Off")),
                                                    ("vpn", self.tr("Туннель", "Tunnel")),
                                                    ("desync", "Desync"),
                                                    ("direct", self.tr("Прямой", "Direct")),
                                                    ("block", self.tr("Блок", "Block")),
                                                ]
                                                .into_iter()
                                                .map(|(mcode, mlabel)| {
                                                    let active = current_mode == mcode;
                                                    div()
                                                        .id(SharedString::from(format!(
                                                            "cat-{eid}-{mcode}"
                                                        )))
                                                        .flex_1()
                                                        .min_w(px(44.0))
                                                        .px(px(4.0))
                                                        .h(px(22.0))
                                                        .rounded(px(4.0))
                                                        .bg(if active {
                                                            match mcode {
                                                                "vpn" => t.accent_bg,
                                                                "desync" => t.amber_bg,
                                                                "direct" => t.green_bg,
                                                                "block" => t.red_bg,
                                                                _ => t.bg_card,
                                                            }
                                                        } else {
                                                            gpui::rgba(0x00000000)
                                                        })
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .text_size(px(10.0))
                                                        .font_weight(if active {
                                                            FontWeight::SEMIBOLD
                                                        } else {
                                                            FontWeight::NORMAL
                                                        })
                                                        .text_color(if active {
                                                            match mcode {
                                                                "vpn" => t.accent,
                                                                "desync" => t.amber,
                                                                "direct" => t.green,
                                                                "block" => t.red,
                                                                _ => t.text,
                                                            }
                                                        } else {
                                                            t.text_dim
                                                        })
                                                        .when(!managed_by_bundle, |el| {
                                                            el.cursor_pointer().on_click(
                                                                cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.state
                                                                            .list_modes
                                                                            .insert(
                                                                                eid.to_string(),
                                                                                mcode.to_string(),
                                                                            );
                                                                        this.reconnect_if_active();
                                                                        cx.notify();
                                                                    },
                                                                ),
                                                            )
                                                        })
                                                        .child(mlabel)
                                                }),
                                            )
                                            .child({
                                                let node_lbl = self.resolve_node_action_label(current_mode);
                                                let node_active = node_lbl.is_some();
                                                let btn_txt = node_lbl
                                                    .map(|n| truncate_str(&n, 11))
                                                    .unwrap_or_else(|| {
                                                        self.tr("Узел", "Node").to_string()
                                                    });
                                                div()
                                                    .id(SharedString::from(format!("cat-{eid}-node")))
                                                    .flex_1()
                                                    .min_w(px(48.0))
                                                    .px(px(4.0))
                                                    .h(px(22.0))
                                                    .rounded(px(4.0))
                                                    .bg(if node_active {
                                                        t.accent_bg
                                                    } else {
                                                        gpui::rgba(0x00000000)
                                                    })
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .text_size(px(10.0))
                                                    .font_weight(if node_active {
                                                        FontWeight::SEMIBOLD
                                                    } else {
                                                        FontWeight::NORMAL
                                                    })
                                                    .text_color(if node_active {
                                                        t.accent
                                                    } else {
                                                        t.text_dim
                                                    })
                                                    .when(!managed_by_bundle, |el| {
                                                        el.cursor_pointer().on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                this.node_picker_target = Some(
                                                                    NodePickerTarget::CatalogList(
                                                                        eid.to_string(),
                                                                    ),
                                                                );
                                                                this.modal = ModalKind::NodePicker;
                                                                cx.notify();
                                                            },
                                                        ))
                                                    })
                                                    .child(btn_txt)
                                            }),
                                    )
                            })),
                    ),
            )
    }

    fn render_routes_custom(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let _ = m.narrow;
        let lan_bypass = self.state.vpn_prefs.bypass_lan;
        div()
            .flex_1()
            .min_h(px(0.0))
            .w_full()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .children(self.render_reload_plan_banner(t, cx))
            .child(
                div()
                    .w_full()
                    .px(px(2.0))
                    .text_size(px(10.5))
                    .text_color(t.text_dim)
                    .child(self.tr(
                        "Приоритет: свои правила применяются раньше готовых списков маршрутов.",
                        "Priority: custom rules are evaluated before built-in route lists.",
                    )),
            )
            .child(
                // Local Network (LAN / Router / NAS) built-in rule card
                div()
                    .id("card-custom-bypass-lan")
                    .w_full()
                    .flex_shrink_0()
                    .p(px(10.0))
                    .rounded(px(10.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(if lan_bypass { t.green_border } else { t.border })
                    .cursor_pointer()
                    .hover(|s| s.bg(t.bg_hover))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.vpn_prefs.bypass_lan = !this.state.vpn_prefs.bypass_lan;
                        this.reconnect_if_active();
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .flex()
                            .items_center()
                            .gap(px(10.0))
                            .child(
                                div()
                                    .w(px(28.0))
                                    .h(px(28.0))
                                    .rounded(px(7.0))
                                    .bg(t.bg_elev)
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .flex_shrink_0()
                                    .child(
                                        svg()
                                            .path("icons/globe.svg")
                                            .size(px(14.0))
                                            .text_color(if lan_bypass { t.green } else { t.text_dim }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(0.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .w_full()
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Локальная сеть (LAN / Роутер / NAS)",
                                                "Local Network (LAN / Router / NAS)",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child("192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, .local, .lan"),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(5.0))
                                    .bg(if lan_bypass { t.green_bg } else { t.bg_elev })
                                    .text_size(px(10.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if lan_bypass { t.green } else { t.text_dim })
                                    .child(if lan_bypass {
                                        self.tr("Напрямую", "Direct")
                                    } else {
                                        self.tr("Через туннель", "Via tunnel")
                                    }),
                            )
                            .child(
                                div()
                                    .w(px(34.0))
                                    .h(px(18.0))
                                    .p(px(2.0))
                                    .rounded(px(9.0))
                                    .bg(if lan_bypass { t.accent } else { t.bg_elev })
                                    .flex()
                                    .items_center()
                                    .justify_end()
                                    .when(!lan_bypass, |el| el.justify_start())
                                    .child(
                                        div()
                                            .w(px(14.0))
                                            .h(px(14.0))
                                            .rounded(px(7.0))
                                            .bg(if lan_bypass { t.on_accent } else { t.text_dim }),
                                    ),
                            ),
                    ),
            )
            .child(
                // Add custom rule bar
                div()
                    .w_full()
                    .flex_shrink_0()
                    .p(px(10.0))
                    .rounded(px(10.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(8.0))
                    .children(
                        [
                            ("domain", self.tr("Домен", "Domain")),
                            ("domain_regex", "Regex"),
                            ("cidr", "IP / CIDR"),
                            ("port", self.tr("Порт", "Port")),
                            ("process", self.tr("Процесс", "Process")),
                            ("process_path_regex", self.tr("Путь (RE)", "Path RE")),
                        ]
                        .into_iter()
                        .map(|(rt, rlabel)| {
                            let active = self.custom_rule_type == rt;
                            div()
                                .id(SharedString::from(format!("cr-type-{rt}")))
                                .px(px(8.0))
                                .py(px(5.0))
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .bg(if active { t.accent_bg } else { t.bg_elev })
                                .text_size(px(11.0))
                                .text_color(if active { t.accent } else { t.text_dim })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.custom_rule_type = rt.to_string();
                                    cx.notify();
                                }))
                                .child(rlabel)
                        }),
                    )
                    .child(
                        div()
                            .id("input-custom-rule")
                            .flex_1()
                            .min_w(px(180.0))
                            .h(px(30.0))
                            .child(styled_input(&self.custom_rule_input, px(30.0), 11.5, t)),
                    )
                    .child(
                        div()
                            .id("input-custom-rule-tw")
                            .when(m.narrow, |el| el.w_full())
                            .when(!m.narrow, |el| el.w(px(176.0)))
                            .h(px(30.0))
                            .child(styled_input(&self.custom_rule_tw_input, px(30.0), 10.5, t)),
                    )
                    .children(
                        [
                            ("vpn", self.tr("В туннель", "Tunnel")),
                            ("desync", "Desync"),
                            ("direct", self.tr("Напрямую", "Direct")),
                            ("block", self.tr("Блок", "Block")),
                        ]
                        .into_iter()
                        .map(|(act, alabel)| {
                            let active = self.custom_rule_action == act;
                            div()
                                .id(SharedString::from(format!("cr-act-{act}")))
                                .px(px(8.0))
                                .py(px(5.0))
                                .rounded(px(6.0))
                                .cursor_pointer()
                                .bg(if active { t.bg_hover } else { t.bg_elev })
                                .border_1()
                                .border_color(if active { t.border_hi } else { t.border })
                                .text_size(px(11.0))
                                .text_color(if active { t.text } else { t.text_dim })
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.custom_rule_action = act.to_string();
                                    cx.notify();
                                }))
                                .child(alabel)
                        }),
                    )
                    .child({
                        let node_lbl = self.resolve_existing_node_label(&self.custom_rule_action);
                        let active = node_lbl.is_some();
                        div()
                            .id("cr-act-node")
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .cursor_pointer()
                            .bg(if active { t.accent_bg } else { t.bg_elev })
                            .border_1()
                            .border_color(if active { t.accent_border } else { t.border })
                            .text_size(px(11.0))
                            .text_color(if active { t.accent } else { t.text_dim })
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.node_picker_target = Some(NodePickerTarget::CustomRuleDraft);
                                this.modal = ModalKind::NodePicker;
                                cx.notify();
                            }))
                            .child(
                                node_lbl
                                    .map(|n| truncate_str(&n, 14))
                                    .unwrap_or_else(|| self.tr("Узел...", "Node...").to_string()),
                            )
                    })
                    .child(
                        div()
                            .id("btn-add-custom-rule")
                            .px(px(12.0))
                            .h(px(30.0))
                            .rounded(px(6.0))
                            .bg(t.accent)
                            .cursor_pointer()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_size(px(11.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.on_accent)
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.submit_custom_rule_ui(window, cx);
                                cx.notify();
                            }))
                            .child(self.tr("Добавить", "Add")),
                    ),
            )
            .child(self.render_custom_rule_advanced_row(m, t, cx))
            .child(
                div()
                    .id("custom-rules-scroll")
                    .flex_1()
                    .min_h(px(0.0))
                    .w_full()
                    .overflow_y_scrollbar()
                    .id("custom-rules-scrollbar")
                    .child(div().w_full().flex().flex_col().gap(px(6.0)).children(
                        self.state.custom_rules.iter().map(|rule| {
                            let rid = rule.id.clone();
                            let tw = rule.time_window.trim().to_string();
                            let cm = rule.clash_mode.trim().to_string();
                            let oaddr = rule.override_address.trim().to_string();
                            let oport = rule.override_port;
                            let ut = rule.udp_timeout.trim().to_string();
                            let type_badge = match rule.rule_type.as_str() {
                                "process_path_regex" => "PATH RE".to_string(),
                                _ => rule.rule_type.to_uppercase(),
                            };
                            div()
                                .w_full()
                                .p(px(10.0))
                                .rounded(px(8.0))
                                .bg(t.bg_card)
                                .border_1()
                                .border_color(t.border)
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(160.0))
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap(px(8.0))
                                        .child(
                                            div()
                                                .px(px(6.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(t.bg_elev)
                                                .text_size(px(10.0))
                                                .text_color(t.text_dim)
                                                .child(type_badge),
                                        )
                                        .child(
                                            div()
                                                .min_w(px(0.0))
                                                .text_size(px(12.0))
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(t.text)
                                                .child(rule.value.clone()),
                                        )
                                        .when(!tw.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .text_size(px(9.5))
                                                    .text_color(t.text_dim)
                                                    .child(tw),
                                            )
                                        })
                                        .when(!cm.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.accent_bg)
                                                    .border_1()
                                                    .border_color(t.accent_border)
                                                    .text_size(px(9.5))
                                                    .text_color(t.accent)
                                                    .child(format!("mode:{cm}")),
                                            )
                                        })
                                        .when(!oaddr.is_empty() || oport.is_some(), |el| {
                                            let tgt = match (oaddr.is_empty(), oport) {
                                                (false, Some(p)) => format!("-> {oaddr}:{p}"),
                                                (false, None) => format!("-> {oaddr}"),
                                                (true, Some(p)) => format!("-> :{p}"),
                                                _ => String::new(),
                                            };
                                            el.child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .text_size(px(9.5))
                                                    .text_color(t.text_soft)
                                                    .child(tgt),
                                            )
                                        })
                                        .when(!ut.is_empty(), |el| {
                                            el.child(
                                                div()
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(4.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .text_size(px(9.5))
                                                    .text_color(t.text_dim)
                                                    .child(format!("UDP {ut}")),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .child({
                                            let rid_edit = rid.clone();
                                            let act_label = self.action_display_label(&rule.action);
                                            let (act_bg, act_fg) = match rule.action.as_str() {
                                                "desync" => (t.amber_bg, t.amber),
                                                "direct" => (t.green_bg, t.green),
                                                "block" => (t.red_bg, t.red),
                                                _ => (t.accent_bg, t.accent),
                                            };
                                            div()
                                                .id(SharedString::from(format!("cr-edit-act-{rid}")))
                                                .px(px(8.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .bg(act_bg)
                                                .cursor_pointer()
                                                .text_size(px(10.5))
                                                .text_color(act_fg)
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.node_picker_target = Some(
                                                        NodePickerTarget::CustomRuleEdit(rid_edit.clone()),
                                                    );
                                                    this.modal = ModalKind::NodePicker;
                                                    cx.notify();
                                                }))
                                                .child(act_label)
                                        })
                                        .child(
                                            div()
                                                .id(SharedString::from(format!("del-rule-{rid}")))
                                                .w(px(24.0))
                                                .h(px(24.0))
                                                .rounded(px(6.0))
                                                .cursor_pointer()
                                                .hover(|s| s.bg(t.red_bg))
                                                .flex()
                                                .items_center()
                                                .justify_center()
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.custom_rules.retain(|r| r.id != rid);
                                                    this.state.save();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(
                                                    svg()
                                                        .path("icons/trash.svg")
                                                        .size(px(12.0))
                                                        .text_color(t.red),
                                                ),
                                        ),
                                )
                        }),
                    )),
            )
    }

    fn render_routes_apps(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let app_w = adaptive_card_width(m.avail_w - 12.0, 220.0, 5, 8.0);
        div()
            .flex_1()
            .min_h(px(0.0))
            .w_full()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .overflow_hidden()
            .child(
                div()
                    .w_full()
                    .flex_shrink_0()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.0))
                            .child(div().text_size(px(11.5)).text_color(t.text_soft).child(
                                if self.state.vpn_prefs.split_mode == "exclude" {
                                    if self.is_en() {
                                        format!(
                                            "Excluded from tunnel: {}",
                                            self.state.routed_apps.len()
                                        )
                                    } else {
                                        format!(
                                            "Исключено из туннеля: {}",
                                            self.state.routed_apps.len()
                                        )
                                    }
                                } else if self.is_en() {
                                    format!(
                                        "Selected apps for tunneling: {}",
                                        self.state.routed_apps.len()
                                    )
                                } else {
                                    format!(
                                        "Выбрано приложений для туннелирования: {}",
                                        self.state.routed_apps.len()
                                    )
                                },
                            ))
                            .child(
                                div()
                                    .p(px(2.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .flex()
                                    .gap(px(2.0))
                                    .children(
                                        [
                                            (
                                                "include",
                                                self.tr("Только выбранные", "Include Only"),
                                            ),
                                            (
                                                "exclude",
                                                self.tr("Кроме выбранных", "Exclude Selected"),
                                            ),
                                        ]
                                        .into_iter()
                                        .map(|(sm, sl)| {
                                            let act = self.state.vpn_prefs.split_mode == sm;
                                            div()
                                                .id(SharedString::from(format!("apps-split-{sm}")))
                                                .px(px(7.0))
                                                .py(px(2.0))
                                                .rounded(px(4.0))
                                                .cursor_pointer()
                                                .bg(if act {
                                                    t.accent_bg
                                                } else {
                                                    gpui::rgba(0x00000000)
                                                })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if this.state.vpn_prefs.split_mode != sm {
                                                        this.state.vpn_prefs.split_mode =
                                                            sm.to_string();
                                                        this.reconnect_if_active();
                                                        cx.notify();
                                                    }
                                                }))
                                                .child(sl)
                                        }),
                                    ),
                            )
                            .when(!self.state.routed_apps.is_empty(), |el| {
                                el.child(
                                    div()
                                        .id("btn-clear-routed-apps")
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(5.0))
                                        .bg(t.bg_card)
                                        .border_1()
                                        .border_color(t.border)
                                        .cursor_pointer()
                                        .text_size(px(10.5))
                                        .text_color(t.red)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.routed_apps.clear();
                                            this.reconnect_if_active();
                                            cx.notify();
                                        }))
                                        .child(self.tr("Очистить выбор", "Clear Selection")),
                                )
                            }),
                    )
                    .child(
                        div()
                            .id("btn-rescan-apps")
                            .px(px(10.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.refresh_apps_async(true);
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/refresh.svg")
                                    .size(px(11.0))
                                    .text_color(t.accent),
                            )
                            .child(div().text_size(px(11.0)).text_color(t.text_soft).child(
                                if self.apps_scanning {
                                    self.tr("Поиск процессов...", "Scanning...")
                                } else {
                                    self.tr("Обновить список процессов", "Refresh Process List")
                                },
                            )),
                    ),
            )
            .child(
                div()
                    .id("routes-apps-scroll")
                    .flex_1()
                    .min_h(px(0.0))
                    .w_full()
                    .overflow_y_scrollbar()
                    .id("routes-apps-scrollbar")
                    .child(div().w_full().flex().flex_wrap().gap(px(8.0)).children(
                        self.running_apps.iter().map(|app| {
                            let proc_name = app.proc.clone();
                            let selected = self
                                .state
                                .routed_apps
                                .iter()
                                .any(|p| p.eq_ignore_ascii_case(&proc_name));

                            div()
                                .id(SharedString::from(format!("app-chip-{}", app.proc)))
                                .w(px(app_w))
                                .p(px(10.0))
                                .rounded(px(8.0))
                                .bg(if selected { t.accent_bg } else { t.bg_card })
                                .border_1()
                                .border_color(if selected { t.accent_border } else { t.border })
                                .cursor_pointer()
                                .hover(|s| s.bg(t.bg_hover))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap(px(6.0))
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Some(pos) = this
                                        .state
                                        .routed_apps
                                        .iter()
                                        .position(|p| p.eq_ignore_ascii_case(&proc_name))
                                    {
                                        this.state.routed_apps.remove(pos);
                                    } else {
                                        this.state.routed_apps.push(proc_name.clone());
                                    }
                                    this.reconnect_if_active();
                                    cx.notify();
                                }))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w(px(0.0))
                                        .flex()
                                        .flex_col()
                                        .child(
                                            div()
                                                .w_full()
                                                .truncate()
                                                .text_size(px(11.5))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(t.text)
                                                .child(app.name.clone()),
                                        )
                                        .child(
                                            div()
                                                .w_full()
                                                .truncate()
                                                .text_size(px(10.0))
                                                .text_color(t.text_dim)
                                                .child(app.proc.clone()),
                                        ),
                                )
                                .child({
                                    let is_exclude = self.state.vpn_prefs.split_mode == "exclude";
                                    let (bg, fg, txt) = if is_exclude {
                                        if selected {
                                            (t.green_bg, t.green, self.tr("Прямой", "Direct"))
                                        } else {
                                            (t.bg_elev, t.text_dim, self.tr("Туннель", "Tunnel"))
                                        }
                                    } else if selected {
                                        (t.accent, t.on_accent, self.tr("Туннель", "Tunnel"))
                                    } else {
                                        (t.bg_elev, t.text_dim, self.tr("Прямой", "Direct"))
                                    };
                                    div()
                                        .flex_shrink_0()
                                        .px(px(6.0))
                                        .py(px(2.0))
                                        .rounded(px(4.0))
                                        .bg(bg)
                                        .text_size(px(10.0))
                                        .text_color(fg)
                                        .child(txt)
                                })
                        }),
                    )),
            )
    }
}

impl TachyonApp {
    fn render_nodes_tab(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let scroll_outer = m.compact || m.short;

        let import_card =
                // Import & Actions Card
                div()
                    .w_full()
                    .flex_shrink_0()
                    .p(px(12.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(200.0))
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr(
                                        "Импорт узлов (VLESS, AWG 2/3/3.1, HY2, TUIC, WDTT, Tewfai, Mieru, VMess, Trojan, SS) и .conf",
                                        "Import Nodes (VLESS, AWG 2/3/3.1, HY2, TUIC, WDTT, Tewfai, Mieru, VMess, Trojan, SS) & .conf",
                                    )),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("btn-import-conf-file")
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.import_conf_file_dialog();
                                                cx.notify();
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/folder.svg")
                                                    .size(px(12.0))
                                                    .text_color(t.accent),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_soft)
                                                    .child(self.tr(
                                                        "Файл .conf / AWG 2-3.1",
                                                        ".conf / AWG 2-3.1 File",
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("btn-paste-clipboard-uri")
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                if let Some(clip) = cx.read_from_clipboard()
                                                    && let Some(txt) = clip.text() {
                                                        this.add_single_server_uri(&txt, None);
                                                    }
                                                cx.notify();
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/copy.svg")
                                                    .size(px(12.0))
                                                    .text_color(t.text_soft),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_soft)
                                                    .child(self.tr(
                                                        "Вставить из буфера",
                                                        "Paste Clipboard",
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("btn-import-qr-png")
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.import_qr_png_dialog();
                                                cx.notify();
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/qr.svg")
                                                    .size(px(12.0))
                                                    .text_color(t.accent),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_soft)
                                                    .child(self.tr("QR PNG", "QR PNG")),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("btn-export-ticket-qr")
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                match crate::backup::export_transfer_ticket(&this.state) {
                                                    Ok(uri) => {
                                                        let title = this
                                                            .tr(
                                                                "Билет переноса (QR / tachyon://ticket)",
                                                                "Transfer Ticket (QR / tachyon://ticket)",
                                                            )
                                                            .to_string();
                                                        this.open_qr_modal(title, uri, cx);
                                                    }
                                                    Err(e) => {
                                                        this.show_error_toast(format!("{e}"));
                                                    }
                                                }
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/qr.svg")
                                                    .size(px(12.0))
                                                    .text_color(t.text_soft),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_soft)
                                                    .child(self.tr(
                                                        "Экспорт билета",
                                                        "Export Ticket",
                                                    )),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("btn-discover-router")
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.trigger_router_discovery();
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_soft)
                                                    .child(if self.router_discovery_busy {
                                                        self.tr("Поиск...", "Scanning...").to_string()
                                                    } else if let Some(ref r) = self.discovered_router {
                                                        format!("{}: {}", r.model, r.lan_ip)
                                                    } else {
                                                        self.tr(
                                                            "Найти роутер",
                                                            "Find Router",
                                                        )
                                                        .to_string()
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("btn-provision-warp-awg")
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(t.green_bg)
                                            .border_1()
                                            .border_color(t.green_border)
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.show_toast(this.tr(
                                                    "Генерация профиля Cloudflare WARP (AWG)...",
                                                    "Generating Cloudflare WARP (AWG) profile...",
                                                ));
                                                this.rt.spawn(async move {
                                                    let res = v.provision_warp_awg().await;
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(format!("warp:result:{res}"));
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/shield.svg")
                                                    .size(px(12.0))
                                                    .text_color(t.green),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.green)
                                                    .child("+ Cloudflare WARP (AWG)"),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .id("btn-open-add-openconnect")
                                            .h(px(28.0))
                                            .px(px(10.0))
                                            .rounded(px(6.0))
                                            .bg(t.accent_bg)
                                            .border_1()
                                            .border_color(t.accent_border)
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.modal = ModalKind::AddOpenConnect;
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.accent)
                                                    .child("+ OpenConnect / GlobalProtect"),
                                            ),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(8.0))
                            .child({
                                let view_entity = cx.entity().clone();
                                let node_uri_entity = self.node_uri_input_state.clone();
                                div()
                                    .id("input-node-uri")
                                    .flex_1()
                                    .min_w(px(180.0))
                                    .h(px(32.0))
                                    .child(
                                        styled_input(&self.node_uri_input_state, px(32.0), 11.5, t)
                                            .on_paste(move |clip, window, cx| {
                                                if let Some(raw_text) = clip.text() {
                                                    let normalized = raw_text.replace('\r', "");
                                                    if normalized.contains('\n') {
                                                        let preview =
                                                            normalized.trim().replace('\n', " ↵ ");
                                                        node_uri_entity.update(cx, |s, cx| {
                                                            s.set_value(
                                                                preview.clone(),
                                                                window,
                                                                cx,
                                                            );
                                                        });
                                                        view_entity.update(cx, |this, cx| {
                                                            this.pasted_multiline_uri =
                                                                Some(normalized);
                                                            this.node_uri_input = preview;
                                                            cx.notify();
                                                        });
                                                        return true;
                                                    }
                                                }
                                                false
                                            }),
                                    )
                            })
                            .child(
                                div()
                                    .id("input-node-name")
                                    .when(m.narrow, |el| el.w_full())
                                    .when(!m.narrow, |el| el.w(px(170.0)))
                                    .h(px(32.0))
                                    .child(styled_input(
                                        &self.node_name_input_state,
                                        px(32.0),
                                        11.5,
                                        t,
                                    )),
                            )
                            .child(
                                div()
                                    .id("btn-submit-node-uri")
                                    .h(px(32.0))
                                    .px(px(14.0))
                                    .rounded(px(6.0))
                                    .bg(t.accent)
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.on_accent)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.submit_node_uri_ui(window, cx);
                                        cx.notify();
                                    }))
                                    .child(self.tr("Добавить", "Add")),
                            ),
                    );

        let balancer_card =
                // Balancer & Cascade Settings Card (all 12 engine strategies + parameters)
                div()
                    .w_full()
                    .flex_shrink_0()
                    .p(px(10.0))
                    .rounded(px(10.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(200.0))
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.text_soft)
                                            .child(self.tr("Балансировщик:", "Balancer:")),
                                    )
                                    .children(
                                        [
                                            ("stability", "Stability (EMA)"),
                                            ("least_test", "Min RTT"),
                                            ("least_load", "Least Load"),
                                            ("hedged", "Hedged"),
                                            ("failover", "Failover"),
                                            ("sticky", "Sticky"),
                                            ("weighted", "Weighted"),
                                            ("passive", "Passive"),
                                            ("priority", "Priority"),
                                            ("throughput", "Throughput"),
                                            ("quota", "Quota"),
                                            ("round_robin", "Round Robin"),
                                        ]
                                        .into_iter()
                                        .map(|(bm, blabel)| {
                                            let active = self.state.vpn_prefs.balancer_mode == bm;
                                            div()
                                                .id(SharedString::from(format!("bm-mode-{bm}")))
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if active { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if active {
                                                    t.accent
                                                } else {
                                                    t.text_dim
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.balancer_mode =
                                                        bm.to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(blabel)
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("btn-toggle-bal-select")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(if self.balancer_select_mode {
                                                t.accent_bg
                                            } else {
                                                t.bg_elev
                                            })
                                            .border_1()
                                            .border_color(if self.balancer_select_mode {
                                                t.accent_border
                                            } else {
                                                t.border
                                            })
                                            .cursor_pointer()
                                            .text_size(px(10.5))
                                            .text_color(if self.balancer_select_mode {
                                                t.accent
                                            } else {
                                                t.text_soft
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.balancer_select_mode =
                                                    !this.balancer_select_mode;
                                                if !this.balancer_select_mode {
                                                    this.balancer_draft_ids.clear();
                                                }
                                                cx.notify();
                                            }))
                                            .child(if self.balancer_select_mode {
                                                if self.is_en() {
                                                    format!(
                                                        "Selection ({})",
                                                        self.balancer_draft_ids.len()
                                                    )
                                                } else {
                                                    format!(
                                                        "Выбор узлов ({})",
                                                        self.balancer_draft_ids.len()
                                                    )
                                                }
                                            } else {
                                                self.tr("Выбрать узлы", "Select Nodes").to_string()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .id("btn-create-custom-balancer")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(t.accent_bg)
                                            .border_1()
                                            .border_color(t.accent_border)
                                            .cursor_pointer()
                                            .text_size(px(10.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.accent)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                if !this.balancer_draft_ids.is_empty() {
                                                    this.create_custom_balancer_from_nodes();
                                                } else {
                                                    this.open_new_balancer_editor(window, cx);
                                                }
                                                cx.notify();
                                            }))
                                            .child(if !self.balancer_draft_ids.is_empty() {
                                                let cnt = self.balancer_draft_ids.len();
                                                if self.is_en() {
                                                    format!("+ Create Balancer ({cnt})")
                                                } else {
                                                    format!("+ Собрать ({cnt})")
                                                }
                                            } else {
                                                self.tr(
                                                    "+ Собрать балансировщик",
                                                    "+ Create Balancer",
                                                )
                                                .to_string()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .id("btn-open-balancer-settings")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .gap(px(4.0))
                                            .text_size(px(10.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                let url = this.state.vpn_prefs.balancer_url.clone();
                                                let inc = this
                                                    .state
                                                    .vpn_prefs
                                                    .balancer_include_regex
                                                    .clone();
                                                let exc = this
                                                    .state
                                                    .vpn_prefs
                                                    .balancer_exclude_regex
                                                    .clone();
                                                let words = this
                                                    .state
                                                    .vpn_prefs
                                                    .balancer_excluded_countries
                                                    .join(", ");
                                                this.bal_url_input_state
                                                    .update(cx, |st, cx| st.set_value(url, window, cx));
                                                this.bal_include_input_state
                                                    .update(cx, |st, cx| st.set_value(inc, window, cx));
                                                this.bal_exclude_input_state
                                                    .update(cx, |st, cx| st.set_value(exc, window, cx));
                                                this.bal_words_input_state.update(cx, |st, cx| {
                                                    st.set_value(words, window, cx)
                                                });
                                                this.modal = ModalKind::Balancer;
                                                cx.notify();
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/sliders.svg")
                                                    .size(px(11.0))
                                                    .text_color(t.text_dim),
                                            )
                                            .child(self.tr("Настройки", "Settings")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-open-subs-from-nodes")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .text_size(px(10.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.modal = ModalKind::Subscriptions;
                                                cx.notify();
                                            }))
                                            .child(if self.is_en() {
                                                format!(
                                                    "Subscriptions ({})",
                                                    self.state.subscriptions.len()
                                                )
                                            } else {
                                                format!(
                                                    "Подписки ({})",
                                                    self.state.subscriptions.len()
                                                )
                                            }),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Пул узлов:", "Pool Size:")),
                                    )
                                    .children([4usize, 8, 12, 16, 24].into_iter().map(|pl| {
                                        let act = self.state.vpn_prefs.balancer_pool == pl;
                                        div()
                                            .id(SharedString::from(format!("bm-pool-{pl}")))
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .bg(if act { t.accent_bg } else { t.bg_elev })
                                            .text_size(px(10.0))
                                            .text_color(if act { t.accent } else { t.text_dim })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.vpn_prefs.balancer_pool = pl;
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(pl.to_string())
                                    }))
                                    .child(
                                        div()
                                            .pl(px(8.0))
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Допуск RTT:", "Tolerance:")),
                                    )
                                    .children([30u32, 50, 80, 120, 200].into_iter().map(|tol| {
                                        let act = self.state.vpn_prefs.balancer_tolerance == tol;
                                        div()
                                            .id(SharedString::from(format!("bm-tol-{tol}")))
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .bg(if act { t.amber_bg } else { t.bg_elev })
                                            .text_size(px(10.0))
                                            .text_color(if act { t.amber } else { t.text_dim })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.vpn_prefs.balancer_tolerance = tol;
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(format!("{tol}ms"))
                                    })),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Интервал проверки:", "Probe Interval:")),
                                    )
                                    .children(["30s", "1m", "3m", "5m"].into_iter().map(|iv| {
                                        let act = self.state.vpn_prefs.balancer_interval == iv;
                                        div()
                                            .id(SharedString::from(format!("bm-iv-{iv}")))
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .bg(if act { t.accent_bg } else { t.bg_elev })
                                            .text_size(px(10.0))
                                            .text_color(if act { t.accent } else { t.text_dim })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.vpn_prefs.balancer_interval =
                                                    iv.to_string();
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(iv)
                                    }))
                                    .child(
                                        div()
                                            .pl(px(8.0))
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Квота ротации:", "Quota:")),
                                    )
                                    .children([0u32, 512, 2048, 10240].into_iter().map(|q_mib| {
                                        let act = self.state.vpn_prefs.balancer_quota_mib == q_mib;
                                        let qlabel = match q_mib {
                                            0 => self.tr("Выкл", "Off").to_string(),
                                            512 => "512 MB".to_string(),
                                            2048 => "2 GB".to_string(),
                                            _ => "10 GB".to_string(),
                                        };
                                        div()
                                            .id(SharedString::from(format!("bm-q-{q_mib}")))
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .cursor_pointer()
                                            .bg(if act { t.green_bg } else { t.bg_elev })
                                            .text_size(px(10.0))
                                            .text_color(if act { t.green } else { t.text_dim })
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.vpn_prefs.balancer_quota_mib = q_mib;
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(qlabel)
                                    })),
                            ),
                    );

        let filter_bar =
                // Protocol filter & cleanup bar
                div()
                    .w_full()
                    .flex_shrink_0()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(px(6.0))
                    .child(
                        div()
                            .min_w(px(0.0))
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(5.0))
                            .children(
                                [
                                    ("all", self.tr("Все", "All")),
                                    ("alive", self.tr("Доступные", "Alive")),
                                    ("AUTO", "AUTO"),
                                    ("AWG", "AWG / WG"),
                                    ("REALITY", "Reality / VLESS"),
                                    ("XHTTP", "XHTTP / WS / gRPC"),
                                    ("HY2", "HY2 / TUIC / WDTT / MASQUE"),
                                    ("TEWFAI", "Tewfai / Mieru"),
                                    ("VMESS", "VMess / Trojan / SS"),
                                    ("BALANCER", "Balancer"),
                                ]
                                .into_iter()
                                .map(|(fid, flabel)| {
                                    let active = self.node_filter == fid;
                                    div()
                                        .id(SharedString::from(format!("nf-chip-{fid}")))
                                        .px(px(7.0))
                                        .py(px(4.0))
                                        .rounded(px(6.0))
                                        .cursor_pointer()
                                        .bg(if active { t.accent_bg } else { t.bg_card })
                                        .border_1()
                                        .border_color(if active { t.accent_border } else { t.border })
                                        .text_size(px(10.0))
                                        .text_color(if active { t.accent } else { t.text_dim })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.node_filter = fid.to_string();
                                            cx.notify();
                                        }))
                                        .child(flabel)
                                }),
                            )
                            .child(
                                div()
                                    .id("btn-filter-hide-ru-by")
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .cursor_pointer()
                                    .bg(if self.hide_ru_by { t.amber_bg } else { t.bg_card })
                                    .border_1()
                                    .border_color(if self.hide_ru_by {
                                        t.amber_border
                                    } else {
                                        t.border
                                    })
                                    .text_size(px(10.0))
                                    .text_color(if self.hide_ru_by { t.amber } else { t.text_dim })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.hide_ru_by = !this.hide_ru_by;
                                        cx.notify();
                                    }))
                                    .child(self.tr("Без РФ/РБ", "Hide RU/BY")),
                            ),
                    )
                    .child(
                        div()
                            .min_w(px(0.0))
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("btn-nodes-autoping-toggle")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(if self.state.auto_ping.enabled {
                                        t.green_bg
                                    } else {
                                        t.bg_card
                                    })
                                    .border_1()
                                    .border_color(if self.state.auto_ping.enabled {
                                        t.green_border
                                    } else {
                                        t.border
                                    })
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(if self.state.auto_ping.enabled {
                                        t.green
                                    } else {
                                        t.text_dim
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_auto_ping();
                                        cx.notify();
                                    }))
                                    .child(if self.state.auto_ping.enabled {
                                        self.tr("Автопинг: Вкл", "Auto-Ping: On")
                                    } else {
                                        self.tr("Автопинг: Выкл", "Auto-Ping: Off")
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-nodes-autoping-iv")
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.cycle_auto_ping_interval();
                                        let norm = format_interval_short(
                                            this.state.auto_ping.interval_s,
                                            this.is_en(),
                                        );
                                        this.auto_ping_interval_input
                                            .update(cx, |s, cx| s.set_value(norm, window, cx));
                                        cx.notify();
                                    }))
                                    .child(format_interval_short(
                                        self.state.auto_ping.interval_s,
                                        self.is_en(),
                                    )),
                            )
                            .child(
                                div()
                                    .id("btn-nodes-autoping-scope")
                                    .px(px(7.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.5))
                                    .text_color(t.text_dim)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.toggle_auto_ping_all();
                                        cx.notify();
                                    }))
                                    .child(if self.state.auto_ping.all {
                                        self.tr("Все узлы", "All Nodes")
                                    } else {
                                        self.tr("Выбранные", "Selected")
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-nodes-ping-mode")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(if self.state.auto_ping.urltest_ping {
                                        t.accent_bg
                                    } else {
                                        t.bg_card
                                    })
                                    .border_1()
                                    .border_color(if self.state.auto_ping.urltest_ping {
                                        t.accent_border
                                    } else {
                                        t.border
                                    })
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(if self.state.auto_ping.urltest_ping {
                                        t.accent
                                    } else {
                                        t.text_soft
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.state.auto_ping.urltest_ping =
                                            !this.state.auto_ping.urltest_ping;
                                        this.state.save();
                                        cx.notify();
                                    }))
                                    .child(if self.state.auto_ping.urltest_ping {
                                        self.tr("Пинг: HTTPS", "Ping: HTTPS")
                                    } else {
                                        self.tr("Пинг: TCP", "Ping: TCP")
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-nodes-ping-all")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.ping_all_nodes();
                                        cx.notify();
                                    }))
                                    .child(self.tr("Замерить все", "Ping All")),
                            )
                            .child(
                                div()
                                    .id("btn-nodes-prune-dead")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.red_bg))
                                    .text_size(px(10.5))
                                    .text_color(t.red)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let before = this.state.servers.len();
                                        let prev_active = this.state.active_id.clone();
                                        let prev_relay = this.state.vpn_prefs.relay_id.clone();
                                        this.state.servers.retain(|s| {
                                            s.is_balancer || s.ping_ms.unwrap_or(1) > 0
                                        });
                                        let alive_ids: HashSet<String> = this
                                            .state
                                            .servers
                                            .iter()
                                            .map(|s| s.id.clone())
                                            .collect();
                                        this.state
                                            .auto_ping
                                            .ids
                                            .retain(|id| alive_ids.contains(id.as_str()));
                                        if !this.state.vpn_prefs.relay_id.is_empty()
                                            && !alive_ids.contains(this.state.vpn_prefs.relay_id.as_str())
                                        {
                                            this.state.vpn_prefs.relay_id.clear();
                                        }
                                        let removed = before.saturating_sub(this.state.servers.len());
                                        if !this
                                            .state
                                            .servers
                                            .iter()
                                            .any(|s| s.id == this.state.active_id)
                                        {
                                            this.state.active_id = this
                                                .state
                                                .servers
                                                .first()
                                                .map(|s| s.id.clone())
                                                .unwrap_or_default();
                                        }
                                        if prev_active != this.state.active_id
                                            || prev_relay != this.state.vpn_prefs.relay_id
                                        {
                                            this.reconnect_if_active();
                                        } else {
                                            this.state.save();
                                        }
                                        this.balancer_draft_ids
                                            .retain(|id| alive_ids.contains(id.as_str()));
                                        this.selected_balancer_ids
                                            .retain(|id| alive_ids.contains(id.as_str()));
                                        this.sanitize_draft_custom_rule_action();
                                        this.show_toast(if this.is_en() {
                                            format!("Removed unreachable nodes: {removed}")
                                        } else {
                                            format!("Удалено недоступных узлов: {removed}")
                                        });
                                        cx.notify();
                                    }))
                                    .child(self.tr("Очистить недоступные", "Prune Dead")),
                            )
                            .child({
                                let sort_lbl = match self.node_sort.as_str() {
                                    "ping" => self.tr("Сорт: Пинг", "Sort: Ping"),
                                    "name" => self.tr("Сорт: Имя", "Sort: Name"),
                                    "auto_first" => self.tr("Сорт: AUTO", "Sort: AUTO"),
                                    _ => self.tr("Сорт: Обычная", "Sort: Default"),
                                };
                                div()
                                    .id("btn-nodes-sort")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(if self.node_sort != "default" {
                                        t.accent_bg
                                    } else {
                                        t.bg_card
                                    })
                                    .border_1()
                                    .border_color(if self.node_sort != "default" {
                                        t.accent_border
                                    } else {
                                        t.border
                                    })
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.5))
                                    .text_color(if self.node_sort != "default" {
                                        t.accent
                                    } else {
                                        t.text_soft
                                    })
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        const STEPS: [&str; 4] =
                                            ["default", "ping", "name", "auto_first"];
                                        let pos = STEPS
                                            .iter()
                                            .position(|&s| s == this.node_sort)
                                            .unwrap_or(0);
                                        this.node_sort =
                                            STEPS[(pos + 1) % STEPS.len()].to_string();
                                        cx.notify();
                                    }))
                                    .child(sort_lbl)
                            })
                            .child({
                                let all_marked = self.state.auto_ping.all;
                                div()
                                    .id("btn-nodes-autoping-bulk-all")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if this.state.auto_ping.all {
                                            this.state.auto_ping.all = false;
                                            this.state.auto_ping.ids.clear();
                                            this.show_toast(this.tr(
                                                "Автопинг снят со всех узлов",
                                                "Auto-ping unchecked for all nodes",
                                            ));
                                        } else {
                                            this.state.auto_ping.all = true;
                                            this.state.auto_ping.ids.clear();
                                            this.show_toast(this.tr(
                                                "Автопинг включён для всех узлов",
                                                "Auto-ping enabled for all nodes",
                                            ));
                                        }
                                        this.state.save();
                                        cx.notify();
                                    }))
                                    .child(if all_marked {
                                        self.tr("Снять автопинг со всех", "Uncheck Auto-Ping")
                                    } else {
                                        self.tr("Автопинг для всех", "Auto-Ping All")
                                    })
                            })
                            .child(
                                div()
                                    .id("btn-nodes-reset")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.5))
                                    .text_color(t.text_dim)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.node_filter = "all".to_string();
                                        this.node_sort = "default".to_string();
                                        this.hide_ru_by = false;
                                        this.nodes_balancers_collapsed = false;
                                        this.nodes_servers_collapsed = false;
                                        this.balancer_select_mode = false;
                                        this.balancer_group_select_mode = false;
                                        this.balancer_draft_ids.clear();
                                        this.selected_balancer_ids.clear();
                                        this.state.auto_ping = AutoPingPrefs::default();
                                        let norm = format_interval_short(
                                            this.state.auto_ping.interval_s,
                                            this.is_en(),
                                        );
                                        this.auto_ping_interval_input
                                            .update(cx, |s, cx| s.set_value(norm, window, cx));
                                        this.state.save();
                                        this.show_toast(this.tr(
                                            "Фильтры, сортировка и настройки автопинга узлов сброшены",
                                            "Node filters, sorting and auto-ping reset to defaults",
                                        ));
                                        cx.notify();
                                    }))
                                    .child(self.tr("Сбросить", "Reset")),
                            ),
                    );

        let filtered_servers: Vec<&ServerNode> = self
            .state
            .servers
            .iter()
            .filter(|srv| {
                if self.hide_ru_by && matches!(srv.country.as_str(), "ru" | "by") {
                    return false;
                }
                match self.node_filter.as_str() {
                    "all" => true,
                    "alive" => srv.is_balancer || srv.ping_ms.unwrap_or(-1) > 0,
                    "AUTO" => !srv.is_balancer && is_auto_country(&srv.country),
                    other => matches_proto_filter(&srv.vless, srv.is_balancer, other),
                }
            })
            .collect();

        let mut balancers_vec: Vec<&ServerNode> = filtered_servers
            .iter()
            .copied()
            .filter(|s| s.is_balancer)
            .collect();
        let mut regular_vec: Vec<&ServerNode> = filtered_servers
            .iter()
            .copied()
            .filter(|s| !s.is_balancer)
            .collect();
        if self.node_sort != "default" {
            balancers_vec.sort_by(|a, b| compare_servers_by_sort(a, b, &self.node_sort));
            regular_vec.sort_by(|a, b| compare_servers_by_sort(a, b, &self.node_sort));
        }
        let balancer_visible_ids: Vec<String> =
            balancers_vec.iter().map(|s| s.id.clone()).collect();
        let regular_visible_ids: Vec<String> = regular_vec.iter().map(|s| s.id.clone()).collect();
        let selected_bal_count = self.selected_balancer_ids.len();
        let selected_srv_count = self.balancer_draft_ids.len();
        let bal_collapsed = self.nodes_balancers_collapsed;
        let srv_collapsed = self.nodes_servers_collapsed;

        let nodes_inner = div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .when(!balancers_vec.is_empty(), |el| {
                let bal_ids_all = balancer_visible_ids.clone();
                let bal_ids_ping = self.selected_balancer_ids.clone();
                el.child(
                    div()
                        .w_full()
                        .px(px(8.0))
                        .py(px(6.0))
                        .rounded(px(8.0))
                        .bg(t.bg_elev)
                        .border_1()
                        .border_color(t.border)
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("nodes-hdr-balancers")
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.nodes_balancers_collapsed =
                                        !this.nodes_balancers_collapsed;
                                    cx.notify();
                                }))
                                .child(
                                    svg()
                                        .path(if bal_collapsed {
                                            "icons/chevron_right.svg"
                                        } else {
                                            "icons/chevron_down.svg"
                                        })
                                        .size(px(12.0))
                                        .text_color(t.accent),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.accent)
                                        .child(if self.is_en() {
                                            format!("Balancers ({})", balancers_vec.len())
                                        } else {
                                            format!("Балансировщики ({})", balancers_vec.len())
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(5.0))
                                .child(
                                    div()
                                        .id("btn-bal-group-select")
                                        .px(px(7.0))
                                        .py(px(2.0))
                                        .rounded(px(5.0))
                                        .cursor_pointer()
                                        .bg(if self.balancer_group_select_mode {
                                            t.accent_bg
                                        } else {
                                            t.bg_card
                                        })
                                        .border_1()
                                        .border_color(if self.balancer_group_select_mode {
                                            t.accent_border
                                        } else {
                                            t.border
                                        })
                                        .text_size(px(10.0))
                                        .text_color(if self.balancer_group_select_mode {
                                            t.accent
                                        } else {
                                            t.text_soft
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.balancer_group_select_mode =
                                                !this.balancer_group_select_mode;
                                            if !this.balancer_group_select_mode {
                                                this.selected_balancer_ids.clear();
                                            }
                                            cx.notify();
                                        }))
                                        .child(if self.balancer_group_select_mode {
                                            if self.is_en() {
                                                format!("Selected ({selected_bal_count})")
                                            } else {
                                                format!("Выбрано ({selected_bal_count})")
                                            }
                                        } else {
                                            self.tr("Выбрать", "Select").to_string()
                                        }),
                                )
                                .when(self.balancer_group_select_mode, |ael| {
                                    let all_selected = !bal_ids_all.is_empty()
                                        && bal_ids_all
                                            .iter()
                                            .all(|id| self.selected_balancer_ids.contains(id));
                                    ael.child(
                                        div()
                                            .id("btn-bal-group-select-all")
                                            .px(px(7.0))
                                            .py(px(2.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(t.bg_card)
                                            .border_1()
                                            .border_color(t.border)
                                            .text_size(px(10.0))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if all_selected {
                                                    for id in &bal_ids_all {
                                                        this.selected_balancer_ids.remove(id);
                                                    }
                                                } else {
                                                    for id in &bal_ids_all {
                                                        this.selected_balancer_ids
                                                            .insert(id.clone());
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child(if all_selected {
                                                self.tr("Снять все", "Clear All")
                                            } else {
                                                self.tr("Выбрать все", "Select All")
                                            }),
                                    )
                                    .when(
                                        selected_bal_count > 0,
                                        |bel| {
                                            bel.child(
                                                div()
                                                    .id("btn-bal-group-ping")
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(t.bg_card)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .text_size(px(10.0))
                                                    .text_color(t.accent)
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        let mut member_ids = Vec::new();
                                                        for bal in
                                                            this.state.servers.iter().filter(|s| {
                                                                s.is_balancer
                                                                    && bal_ids_ping.contains(&s.id)
                                                            })
                                                        {
                                                            for mid in resolve_balancer_member_ids(
                                                                &this.state.servers,
                                                                bal,
                                                            ) {
                                                                if !member_ids.contains(&mid) {
                                                                    member_ids.push(mid);
                                                                }
                                                            }
                                                        }
                                                        if member_ids.is_empty() {
                                                            this.ping_all_nodes();
                                                        } else {
                                                            this.ping_nodes_by_ids(&member_ids);
                                                        }
                                                        this.show_toast(this.tr(
                                                        "Запущен пинг выбранных балансировщиков",
                                                        "Pinging selected balancers",
                                                    ));
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Пинг", "Ping")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-bal-group-delete")
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(t.red_bg)
                                                    .border_1()
                                                    .border_color(t.red)
                                                    .text_size(px(10.0))
                                                    .text_color(t.red)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let to_del =
                                                            this.selected_balancer_ids.clone();
                                                        let removed =
                                                            this.delete_nodes_by_ids(&to_del);
                                                        this.balancer_group_select_mode = false;
                                                        this.show_toast(if this.is_en() {
                                                            format!("Deleted balancers: {removed}")
                                                        } else {
                                                            format!(
                                                                "Удалено балансировщиков: {removed}"
                                                            )
                                                        });
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Удалить", "Delete")),
                                            )
                                        },
                                    )
                                }),
                        ),
                )
                .when(!bal_collapsed, |bel| {
                    bel.children(
                        balancers_vec
                            .iter()
                            .map(|srv| self.render_node_row_card(srv, t, cx)),
                    )
                })
            })
            .when(!regular_vec.is_empty(), |el| {
                let srv_ids_all = regular_visible_ids.clone();
                el.child(
                    div()
                        .w_full()
                        .mt(px(4.0))
                        .px(px(8.0))
                        .py(px(6.0))
                        .rounded(px(8.0))
                        .bg(t.bg_elev)
                        .border_1()
                        .border_color(t.border)
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .justify_between()
                        .gap(px(6.0))
                        .child(
                            div()
                                .id("nodes-hdr-servers")
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.nodes_servers_collapsed = !this.nodes_servers_collapsed;
                                    cx.notify();
                                }))
                                .child(
                                    svg()
                                        .path(if srv_collapsed {
                                            "icons/chevron_right.svg"
                                        } else {
                                            "icons/chevron_down.svg"
                                        })
                                        .size(px(12.0))
                                        .text_color(t.text_soft),
                                )
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(t.text_soft)
                                        .child(if self.is_en() {
                                            format!("Servers & Nodes ({})", regular_vec.len())
                                        } else {
                                            format!("Серверы и узлы ({})", regular_vec.len())
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(px(5.0))
                                .child(
                                    div()
                                        .id("btn-srv-group-select")
                                        .px(px(7.0))
                                        .py(px(2.0))
                                        .rounded(px(5.0))
                                        .cursor_pointer()
                                        .bg(if self.balancer_select_mode {
                                            t.accent_bg
                                        } else {
                                            t.bg_card
                                        })
                                        .border_1()
                                        .border_color(if self.balancer_select_mode {
                                            t.accent_border
                                        } else {
                                            t.border
                                        })
                                        .text_size(px(10.0))
                                        .text_color(if self.balancer_select_mode {
                                            t.accent
                                        } else {
                                            t.text_soft
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.balancer_select_mode = !this.balancer_select_mode;
                                            if !this.balancer_select_mode {
                                                this.balancer_draft_ids.clear();
                                            }
                                            cx.notify();
                                        }))
                                        .child(if self.balancer_select_mode {
                                            if self.is_en() {
                                                format!("Selected ({selected_srv_count})")
                                            } else {
                                                format!("Выбрано ({selected_srv_count})")
                                            }
                                        } else {
                                            self.tr("Выбрать", "Select").to_string()
                                        }),
                                )
                                .when(self.balancer_select_mode, |ael| {
                                    let all_selected = !srv_ids_all.is_empty()
                                        && srv_ids_all
                                            .iter()
                                            .all(|id| self.balancer_draft_ids.contains(id));
                                    ael.child(
                                        div()
                                            .id("btn-srv-group-select-all")
                                            .px(px(7.0))
                                            .py(px(2.0))
                                            .rounded(px(5.0))
                                            .cursor_pointer()
                                            .bg(t.bg_card)
                                            .border_1()
                                            .border_color(t.border)
                                            .text_size(px(10.0))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                if all_selected {
                                                    for id in &srv_ids_all {
                                                        this.balancer_draft_ids.remove(id);
                                                    }
                                                } else {
                                                    for id in &srv_ids_all {
                                                        this.balancer_draft_ids.insert(id.clone());
                                                    }
                                                }
                                                cx.notify();
                                            }))
                                            .child(if all_selected {
                                                self.tr("Снять все", "Clear All")
                                            } else {
                                                self.tr("Выбрать все", "Select All")
                                            }),
                                    )
                                    .when(
                                        selected_srv_count > 0,
                                        |bel| {
                                            bel.child(
                                                div()
                                                    .id("btn-srv-group-to-balancer")
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(t.accent_bg)
                                                    .border_1()
                                                    .border_color(t.accent_border)
                                                    .text_size(px(10.0))
                                                    .text_color(t.accent)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.create_custom_balancer_from_nodes();
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        self.tr("В балансировщик", "To Balancer"),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-srv-group-ping")
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(t.bg_card)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .text_size(px(10.0))
                                                    .text_color(t.accent)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let ids: Vec<String> = this
                                                            .balancer_draft_ids
                                                            .iter()
                                                            .cloned()
                                                            .collect();
                                                        this.ping_nodes_by_ids(&ids);
                                                        this.show_toast(this.tr(
                                                            "Запущен пинг выбранных узлов",
                                                            "Pinging selected nodes",
                                                        ));
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Пинг", "Ping")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-srv-group-autoping")
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(t.green_bg)
                                                    .border_1()
                                                    .border_color(t.green_border)
                                                    .text_size(px(10.0))
                                                    .text_color(t.green)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let sel: Vec<String> = this
                                                            .balancer_draft_ids
                                                            .iter()
                                                            .cloned()
                                                            .collect();
                                                        let all_in_ap = !sel.is_empty()
                                                            && sel.iter().all(|id| {
                                                                !this.state.auto_ping.all
                                                                    && this
                                                                        .state
                                                                        .auto_ping
                                                                        .ids
                                                                        .contains(id)
                                                            });
                                                        this.state.auto_ping.all = false;
                                                        if all_in_ap {
                                                            this.state
                                                                .auto_ping
                                                                .ids
                                                                .retain(|id| !sel.contains(id));
                                                            this.show_toast(this.tr(
                                                                "Автопинг отключён для выбранных",
                                                                "Auto-ping disabled for selected",
                                                            ));
                                                        } else {
                                                            for id in sel {
                                                                if !this
                                                                    .state
                                                                    .auto_ping
                                                                    .ids
                                                                    .contains(&id)
                                                                {
                                                                    this.state
                                                                        .auto_ping
                                                                        .ids
                                                                        .push(id);
                                                                }
                                                            }
                                                            this.show_toast(this.tr(
                                                                "Автопинг включён для выбранных",
                                                                "Auto-ping enabled for selected",
                                                            ));
                                                        }
                                                        this.state.save();
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Автопинг", "Auto-Ping")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-srv-group-delete")
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(t.red_bg)
                                                    .border_1()
                                                    .border_color(t.red)
                                                    .text_size(px(10.0))
                                                    .text_color(t.red)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let to_del =
                                                            this.balancer_draft_ids.clone();
                                                        let removed =
                                                            this.delete_nodes_by_ids(&to_del);
                                                        this.balancer_select_mode = false;
                                                        this.show_toast(if this.is_en() {
                                                            format!("Deleted nodes: {removed}")
                                                        } else {
                                                            format!("Удалено узлов: {removed}")
                                                        });
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Удалить", "Delete")),
                                            )
                                        },
                                    )
                                }),
                        ),
                )
                .when(!srv_collapsed, |sel| {
                    sel.children(
                        regular_vec
                            .iter()
                            .map(|srv| self.render_node_row_card(srv, t, cx)),
                    )
                })
            });

        let nodes_list = if scroll_outer {
            div().w_full().child(nodes_inner).into_any_element()
        } else {
            div()
                .id("nodes-full-scroll")
                .flex_1()
                .min_h(px(0.0))
                .w_full()
                .overflow_y_scrollbar()
                .id("nodes-full-scrollbar")
                .child(nodes_inner)
                .into_any_element()
        };

        if scroll_outer {
            div()
                .id("nodes-tab-scroll")
                .size_full()
                .overflow_y_scrollbar()
                .id("nodes-tab-scrollbar")
                .child(
                    div()
                        .w_full()
                        .px(px(if m.narrow { 10.0 } else { 16.0 }))
                        .py(px(8.0))
                        .flex()
                        .flex_col()
                        .gap(px(10.0))
                        .child(import_card)
                        .child(balancer_card)
                        .child(filter_bar)
                        .child(nodes_list),
                )
                .into_any_element()
        } else {
            div()
                .id("nodes-tab-scroll")
                .size_full()
                .px(px(if m.narrow { 10.0 } else { 16.0 }))
                .py(px(8.0))
                .flex()
                .flex_col()
                .gap(px(10.0))
                .child(import_card)
                .child(balancer_card)
                .child(filter_bar)
                .child(nodes_list)
                .into_any_element()
        }
    }

    fn render_node_row_card(
        &self,
        srv: &ServerNode,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_sel = srv.id == self.state.active_id;
        let is_relay = srv.id == self.state.vpn_prefs.relay_id;
        let sid = srv.id.clone();
        let sid_ping = srv.id.clone();
        let sid_del = srv.id.clone();
        let sid_relay = srv.id.clone();
        let sid_ap = srv.id.clone();
        let sid_info = srv.id.clone();
        let sid_edit = srv.id.clone();
        let sid_rename = srv.id.clone();
        let sid_draft = srv.id.clone();
        let sid_bal_sel = srv.id.clone();
        let in_draft = self.balancer_draft_ids.contains(&srv.id);
        let in_bal_sel = self.selected_balancer_ids.contains(&srv.id);
        let bal_tag = if srv.is_balancer {
            let bm = srv
                .balancer_mode
                .as_deref()
                .unwrap_or(&self.state.vpn_prefs.balancer_mode);
            let st = balancer_mode_short_label(bm, self.is_en());
            let cnt = srv.member_count.unwrap_or(0);
            Some(format!("{st} · {cnt}"))
        } else {
            None
        };
        let is_ap_sel = !srv.is_balancer
            && (self.state.auto_ping.all || self.state.auto_ping.ids.contains(&srv.id));
        let srv_uri = srv.vless.clone();
        let proto = detect_protocol_badge(&srv.vless);
        let stale_thresh = (self.state.auto_ping.interval_s * 2).max(300);
        let (ping_icon_col, ping_text_col, ping_label) = ping_badge_style(
            srv.ping_ms,
            srv.ping_at,
            now_unix_secs(),
            stale_thresh,
            self.is_en(),
            false,
            t,
        );

        div()
            .id(SharedString::from(format!("node-row-{}", srv.id)))
            .w_full()
            .p(px(10.0))
            .rounded(px(10.0))
            .bg(if is_sel {
                t.accent_bg
            } else if srv.is_balancer {
                t.bg_elev
            } else {
                t.bg_card
            })
            .border_1()
            .border_color(if is_sel {
                t.accent_border
            } else if srv.is_balancer {
                t.border_hi
            } else {
                t.border
            })
            .flex()
            .flex_wrap()
            .items_center()
            .justify_between()
            .gap(px(8.0))
            .child(
                div()
                    .id(SharedString::from(format!("node-sel-{}", srv.id)))
                    .flex_1()
                    .min_w(px(160.0))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.active_id = sid.clone();
                        this.reconnect_if_active();
                        cx.notify();
                    }))
                    .when(
                        (self.balancer_select_mode && !srv.is_balancer)
                            || (self.balancer_group_select_mode && srv.is_balancer),
                        |el| {
                            let is_bal = srv.is_balancer;
                            let is_checked = if is_bal { in_bal_sel } else { in_draft };
                            el.child(
                                div()
                                    .id(SharedString::from(format!("chk-node-sel-{}", srv.id)))
                                    .w(px(20.0))
                                    .h(px(20.0))
                                    .rounded(px(5.0))
                                    .bg(if is_checked { t.accent_bg } else { t.bg_elev })
                                    .border_1()
                                    .border_color(if is_checked {
                                        t.accent_border
                                    } else {
                                        t.border_hi
                                    })
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        if is_bal {
                                            if !this.selected_balancer_ids.remove(&sid_bal_sel) {
                                                this.selected_balancer_ids
                                                    .insert(sid_bal_sel.clone());
                                            }
                                        } else if !this.balancer_draft_ids.remove(&sid_draft) {
                                            this.balancer_draft_ids.insert(sid_draft.clone());
                                        }
                                        cx.notify();
                                    }))
                                    .when(is_checked, |cel| {
                                        cel.child(
                                            svg()
                                                .path("icons/check.svg")
                                                .size(px(11.0))
                                                .text_color(t.accent),
                                        )
                                    }),
                            )
                        },
                    )
                    .child(render_flag_badge(&srv.country, 22.0, t))
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(0.0))
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .w_full()
                                    .truncate()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text)
                                    .child(if self.state.vpn_prefs.privacy_mode {
                                        crate::privacy::mask_token(&srv.name)
                                    } else {
                                        srv.name.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .truncate()
                                            .text_size(px(10.0))
                                            .text_color(t.text_dim)
                                            .child(format!(
                                                "{} · {}",
                                                self.country_title(&srv.country),
                                                proto
                                            )),
                                    )
                                    .when_some(bal_tag, |el, bt| {
                                        el.child(
                                            div()
                                                .px(px(5.0))
                                                .py(px(1.0))
                                                .rounded(px(4.0))
                                                .bg(t.accent_bg)
                                                .text_size(px(9.0))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(t.accent)
                                                .child(bt),
                                        )
                                    }),
                            ),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(px(6.0))
                    .when(!srv.is_balancer, |el| {
                        el.child(
                            div()
                                .id(SharedString::from(format!("chk-autoping-{}", srv.id)))
                                .w(px(22.0))
                                .h(px(22.0))
                                .rounded(px(5.0))
                                .bg(if is_ap_sel { t.green_bg } else { t.bg_elev })
                                .border_1()
                                .border_color(if is_ap_sel { t.green_border } else { t.border })
                                .cursor_pointer()
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.toggle_ping_selected(&sid_ap);
                                    cx.notify();
                                }))
                                .when(is_ap_sel, |cel| {
                                    cel.child(
                                        svg()
                                            .path("icons/check.svg")
                                            .size(px(11.0))
                                            .text_color(t.green),
                                    )
                                }),
                        )
                    })
                    .child(
                        div()
                            .id(SharedString::from(format!("btn-node-ping-{}", srv.id)))
                            .px(px(7.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .bg(t.bg_elev)
                            .border_1()
                            .border_color(t.border)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .gap(px(4.0))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.ping_single_node(sid_ping.clone());
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/bolt.svg")
                                    .size(px(10.0))
                                    .text_color(ping_icon_col),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(ping_text_col)
                                    .child(ping_label),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("btn-relay-{}", srv.id)))
                            .px(px(7.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .cursor_pointer()
                            .bg(if is_relay { t.amber_bg } else { t.bg_elev })
                            .border_1()
                            .border_color(if is_relay { t.amber_border } else { t.border })
                            .text_size(px(10.0))
                            .text_color(if is_relay { t.amber } else { t.text_dim })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if this.state.vpn_prefs.relay_id == sid_relay {
                                    this.state.vpn_prefs.relay_id.clear();
                                } else {
                                    this.state.vpn_prefs.relay_id = sid_relay.clone();
                                }
                                this.reconnect_if_active();
                                cx.notify();
                            }))
                            .child(if is_relay {
                                self.tr("Каскад (Вход)", "Relay (Entry)")
                            } else {
                                self.tr("В каскад", "Set Relay")
                            }),
                    )
                    .when(srv.is_balancer, |el| {
                        el.child(
                            div()
                                .id(SharedString::from(format!("btn-edit-bal-{}", srv.id)))
                                .w(px(26.0))
                                .h(px(26.0))
                                .rounded(px(6.0))
                                .bg(t.bg_elev)
                                .border_1()
                                .border_color(t.border)
                                .cursor_pointer()
                                .hover(|s| s.bg(t.bg_hover))
                                .flex()
                                .items_center()
                                .justify_center()
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.open_balancer_editor(&sid_edit, window, cx);
                                    cx.notify();
                                }))
                                .child(
                                    svg()
                                        .path("icons/sliders.svg")
                                        .size(px(12.0))
                                        .text_color(t.accent),
                                ),
                        )
                    })
                    .child(
                        div()
                            .id(SharedString::from(format!("btn-rename-node-{}", srv.id)))
                            .w(px(26.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .bg(t.bg_elev)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .justify_center()
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.open_rename_node_modal(&sid_rename, window, cx);
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/edit.svg")
                                    .size(px(12.0))
                                    .text_color(t.text_soft),
                            ),
                    )
                    .child({
                        let qr_title = if self.state.vpn_prefs.privacy_mode {
                            crate::privacy::mask_token(&srv.name)
                        } else {
                            srv.name.clone()
                        };
                        let qr_uri = srv.vless.clone();
                        div()
                            .id(SharedString::from(format!("btn-node-qr-{}", srv.id)))
                            .w(px(26.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .bg(t.bg_elev)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .justify_center()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.open_qr_modal(qr_title.clone(), qr_uri.clone(), cx);
                            }))
                            .child(
                                svg()
                                    .path("icons/qr.svg")
                                    .size(px(12.0))
                                    .text_color(t.text_soft),
                            )
                    })
                    .child(
                        div()
                            .id(SharedString::from(format!("btn-node-info-{}", srv.id)))
                            .w(px(26.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .bg(t.bg_elev)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .justify_center()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.inspected_node_id = Some(sid_info.clone());
                                this.modal = ModalKind::NodeInspector;
                                this.on_open_node_inspector();
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/info.svg")
                                    .size(px(12.0))
                                    .text_color(t.text_soft),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("btn-copy-{}", srv.id)))
                            .w(px(26.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .bg(t.bg_elev)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.bg_hover))
                            .flex()
                            .items_center()
                            .justify_center()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(srv_uri.clone()));
                                this.show_toast(this.tr(
                                    "Ссылка скопирована в буфер обмена",
                                    "Link copied to clipboard",
                                ));
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/copy.svg")
                                    .size(px(12.0))
                                    .text_color(t.text_soft),
                            ),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("btn-del-{}", srv.id)))
                            .w(px(26.0))
                            .h(px(26.0))
                            .rounded(px(6.0))
                            .bg(t.bg_elev)
                            .cursor_pointer()
                            .hover(|s| s.bg(t.red_bg))
                            .flex()
                            .items_center()
                            .justify_center()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let ids = HashSet::from([sid_del.clone()]);
                                this.delete_nodes_by_ids(&ids);
                                cx.notify();
                            }))
                            .child(
                                svg()
                                    .path("icons/trash.svg")
                                    .size(px(12.0))
                                    .text_color(t.red),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_traffic_tab(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        div()
            .id("traffic-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .id("traffic-scrollbar")
            .child(
                div()
                    .w_full()
                    .px(px(if m.narrow { 10.0 } else { 16.0 }))
                    .py(px(8.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        // Top row: Speedtest + Diagnostics Matrix
                        div()
                            .w_full()
                            .flex()
                            .when(m.compact, |el| el.flex_col())
                            .gap(px(10.0))
                            .child(
                                // Speedtest card
                                div()
                                    .when(!m.compact, |el| el.flex_1())
                                    .when(m.compact, |el| el.w_full().flex_none())
                                    .min_w(px(0.0))
                                    .p(px(12.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Тест пропускной способности",
                                                "Throughput Speedtest",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(px(4.0))
                                            .children([25u32, 100, 500].into_iter().map(|sz| {
                                                let act = self.speedtest_size_mb == sz;
                                                div()
                                                    .id(SharedString::from(format!("st-sz-{sz}")))
                                                    .px(px(6.0))
                                                    .py(px(3.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(if act { t.accent_bg } else { t.bg_elev })
                                                    .text_size(px(10.0))
                                                    .text_color(if act {
                                                        t.accent
                                                    } else {
                                                        t.text_dim
                                                    })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.speedtest_size_mb = sz;
                                                        cx.notify();
                                                    }))
                                                    .child(if self.is_en() {
                                                        format!("{sz} MB")
                                                    } else {
                                                        format!("{sz} МБ")
                                                    })
                                            }))
                                            .child(
                                                div()
                                                    .id("btn-run-speedtest")
                                                    .px(px(10.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(if self.speedtest.running {
                                                        t.red_bg
                                                    } else {
                                                        t.accent_bg
                                                    })
                                                    .border_1()
                                                    .border_color(if self.speedtest.running {
                                                        t.red_border
                                                    } else {
                                                        t.accent_border
                                                    })
                                                    .cursor_pointer()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(if self.speedtest.running {
                                                        t.red
                                                    } else {
                                                        t.accent
                                                    })
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        if this.speedtest.running {
                                                            this.vpn.cancel_speedtest();
                                                            this.speedtest.running = false;
                                                        } else {
                                                            this.speedtest.running = true;
                                                            this.speedtest.progress = 0;
                                                            this.speedtest.error.clear();
                                                            this.speedtest.server.clear();
                                                            let sz = this.speedtest_size_mb;
                                                            let prov = this.speedtest_provider.clone();
                                                            let v = this.vpn.clone();
                                                            let eq = this.event_queue.clone();
                                                            this.rt.spawn(async move {
                                                                let res =
                                                                    v.run_speedtest(sz, &prov).await;
                                                                if let Ok(mut g) = eq.lock() {
                                                                    g.push(format!(
                                                                        "speedtest:result:{res}"
                                                                    ));
                                                                }
                                                            });
                                                        }
                                                        cx.notify();
                                                    }))
                                                    .child(if self.speedtest.running {
                                                        self.tr("Остановить", "Stop")
                                                    } else {
                                                        self.tr("Запустить", "Start")
                                                    }),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(20.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(if self.is_en() {
                                                format!(
                                                    "{:.1} Mbps  ({:.1} MB/s)",
                                                    self.speedtest.mbps, self.speedtest.mbs
                                                )
                                            } else {
                                                format!(
                                                    "{:.1} Мбит/с  ({:.1} МБ/с)",
                                                    self.speedtest.mbps, self.speedtest.mbs
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(11.0))
                                            .text_color(t.text_dim)
                                            .child(if self.is_en() {
                                                format!(
                                                    "Peak: {:.1} Mbps · TTFB: {} ms",
                                                    self.speedtest.peak_mbps, self.speedtest.ttfb_ms
                                                )
                                            } else {
                                                format!(
                                                    "Пик: {:.1} Мбит/с · TTFB: {} мс",
                                                    self.speedtest.peak_mbps, self.speedtest.ttfb_ms
                                                )
                                            }),
                                    ),
                            )
                            .when(self.speedtest.running || !self.speedtest.server.is_empty(), |el| {
                                let pct = self.speedtest.progress.min(100) as f32 / 100.0;
                                el.child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .when(self.speedtest.running, |cel| {
                                            cel.child(
                                                div()
                                                    .w_full()
                                                    .h(px(4.0))
                                                    .rounded(px(2.0))
                                                    .bg(t.bg_elev)
                                                    .overflow_hidden()
                                                    .child(
                                                        div()
                                                            .h_full()
                                                            .w(gpui::relative(pct))
                                                            .bg(t.accent),
                                                    ),
                                            )
                                        })
                                        .when(!self.speedtest.server.is_empty(), |cel| {
                                            cel.child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_dim)
                                                    .child(format!(
                                                        "{}: {} ({}%)",
                                                        self.tr("Узел теста", "Test server"),
                                                        self.speedtest.server,
                                                        self.speedtest.progress
                                                    )),
                                            )
                                        }),
                                )
                            })
                            .when(!self.speedtest.running && !self.speedtest.error.is_empty(), |el| {
                                el.child(
                                    div()
                                        .w_full()
                                        .px(px(8.0))
                                        .py(px(5.0))
                                        .rounded(px(6.0))
                                        .bg(t.red_bg)
                                        .text_size(px(10.5))
                                        .text_color(t.red)
                                        .child(self.speedtest.error.clone()),
                                )
                            }),
                    )
                    .child(
                        // Connectivity Matrix card
                        div()
                            .when(!m.compact, |el| el.flex_1())
                            .when(m.compact, |el| el.w_full().flex_none())
                            .min_w(px(0.0))
                            .p(px(12.0))
                            .rounded(px(12.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .justify_between()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .min_w(px(0.0))
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Матрица связности и самодиагностика",
                                                "Connectivity Matrix & Self-Check",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id("btn-run-selfcheck")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .text_size(px(10.5))
                                                    .text_color(t.accent)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.self_check_items.clear();
                                                        let v = this.vpn.clone();
                                                        this.rt.spawn(async move {
                                                            v.run_self_check().await;
                                                        });
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr(
                                                        "Самодиагностика",
                                                        "Self-Check",
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-run-diag-matrix")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .text_size(px(10.5))
                                                    .text_color(t.text_soft)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.diag_running = true;
                                                        let v = this.vpn.clone();
                                                        let eq = this.event_queue.clone();
                                                        this.rt.spawn(async move {
                                                            let res = v.run_diagnostics_matrix().await;
                                                            if let Ok(mut g) = eq.lock() {
                                                                g.push(format!("diag:matrix:{res}"));
                                                            }
                                                        });
                                                        cx.notify();
                                                    }))
                                                    .child(if self.diag_running {
                                                        self.tr("Проверка...", "Checking...")
                                                    } else {
                                                        self.tr("Маршруты", "Routes")
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-self-repair")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.amber_bg)
                                                    .border_1()
                                                    .border_color(t.amber_border)
                                                    .cursor_pointer()
                                                    .text_size(px(10.5))
                                                    .text_color(t.amber)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        if this.self_repair_running {
                                                            return;
                                                        }
                                                        this.self_repair_running = true;
                                                        let v = this.vpn.clone();
                                                        let eq = this.event_queue.clone();
                                                        this.rt.spawn(async move {
                                                            let res = v.self_repair_network().await;
                                                            if let Ok(mut g) = eq.lock() {
                                                                g.push(format!("diag:repair:{res}"));
                                                            }
                                                        });
                                                        cx.notify();
                                                    }))
                                                    .child(if self.self_repair_running {
                                                        self.tr("Восстановление...", "Repairing...")
                                                    } else {
                                                        self.tr("Восстановить сеть", "Repair Network")
                                                    }),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .children(self.diag_items.iter().map(|item| {
                                        div()
                                            .px(px(8.0))
                                            .py(px(4.0))
                                            .rounded(px(6.0))
                                            .bg(if item.ok { t.green_bg } else { t.red_bg })
                                            .text_size(px(10.5))
                                            .text_color(if item.ok { t.green } else { t.red })
                                            .child(format!(
                                                "{}: {} ({} {})",
                                                item.title,
                                                item.status,
                                                item.ms,
                                                self.tr("мс", "ms")
                                            ))
                                    }))
                                    .children(self.self_check_items.iter().map(|sc| {
                                        let ok = sc.get("status").and_then(Value::as_str) == Some("ok")
                                            || sc.get("ok").and_then(Value::as_bool) == Some(true);
                                        let title = sc
                                            .get("name")
                                            .or_else(|| sc.get("label"))
                                            .or_else(|| sc.get("title"))
                                            .and_then(Value::as_str)
                                            .unwrap_or(self.tr("Проверка", "Check"));
                                        let detail = sc
                                            .get("summary")
                                            .or_else(|| sc.get("detail"))
                                            .and_then(Value::as_str)
                                            .unwrap_or("");
                                        div()
                                            .px(px(8.0))
                                            .py(px(4.0))
                                            .rounded(px(6.0))
                                            .bg(if ok { t.accent_bg } else { t.amber_bg })
                                            .text_size(px(10.0))
                                            .text_color(if ok { t.accent } else { t.amber })
                                            .child(format!("{title}: {detail}"))
                                    })),
                            ),
                    ),
            )
            .child(
                // Kernel Inspector Card
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr("Инспектор ядра", "Kernel Inspector")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("input-diag-target")
                                            .w(px(if m.narrow { 150.0 } else { 200.0 }))
                                            .h(px(28.0))
                                            .child(styled_input(
                                                &self.diag_target_input_state,
                                                px(28.0),
                                                11.0,
                                                t,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id("btn-insp-route")
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(t.accent_bg)
                                            .border_1()
                                            .border_color(t.accent_border)
                                            .cursor_pointer()
                                            .text_size(px(10.5))
                                            .text_color(t.accent)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let tgt = this
                                                    .diag_target_input_state
                                                    .read(cx)
                                                    .value()
                                                    .trim()
                                                    .to_string();
                                                let target = if tgt.is_empty() {
                                                    "youtube.com".to_string()
                                                } else {
                                                    tgt
                                                };
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.diag_busy = true;
                                                this.rt.spawn(async move {
                                                    let msg = match v.route_check(&target, true).await {
                                                        Ok(s) => format!("diag:route:{s}"),
                                                        Err(e) => {
                                                            format!("diag:route:{}", json!({ "error": e }))
                                                        }
                                                    };
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(msg);
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(self.tr("Маршрут", "Route")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-insp-dns")
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .text_size(px(10.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let tgt = this
                                                    .diag_target_input_state
                                                    .read(cx)
                                                    .value()
                                                    .trim()
                                                    .to_string();
                                                let host = if tgt.is_empty() {
                                                    "example.com".to_string()
                                                } else {
                                                    tgt
                                                };
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.diag_busy = true;
                                                this.rt.spawn(async move {
                                                    let msg = match v.dns_check(&host).await {
                                                        Ok(s) => format!("diag:dns:{s}"),
                                                        Err(e) => {
                                                            format!("diag:dns:{}", json!({ "error": e }))
                                                        }
                                                    };
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(msg);
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child("DNS"),
                                    )
                                    .child(
                                        div()
                                            .id("btn-insp-leak")
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .text_size(px(10.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.diag_busy = true;
                                                this.rt.spawn(async move {
                                                    let msg = match v.leak_audit().await {
                                                        Ok(s) => format!("diag:leak:{s}"),
                                                        Err(e) => {
                                                            format!("diag:leak:{}", json!({ "error": e }))
                                                        }
                                                    };
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(msg);
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(self.tr("Аудит утечек", "Leak Audit")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-insp-mem")
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .text_size(px(10.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.diag_busy = true;
                                                this.rt.spawn(async move {
                                                    let msg = match v.memory_stats().await {
                                                        Ok(s) => format!("diag:mem:{s}"),
                                                        Err(e) => {
                                                            format!("diag:mem:{}", json!({ "error": e }))
                                                        }
                                                    };
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(msg);
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(self.tr("Память", "Memory")),
                                    )
                                    .child(
                                        div()
                                            .id("btn-insp-trim")
                                            .px(px(8.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .text_size(px(10.5))
                                            .text_color(t.amber)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.diag_busy = true;
                                                this.rt.spawn(async move {
                                                    let msg = match v.memory_trim().await {
                                                        Ok(s) => format!("diag:mem:{s}"),
                                                        Err(e) => {
                                                            format!("diag:mem:{}", json!({ "error": e }))
                                                        }
                                                    };
                                                    if let Ok(mut g) = eq.lock() {
                                                        g.push(msg);
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(self.tr("Сжать кэш", "Trim Cache")),
                                    ),
                            ),
                    )
                    .when(self.diag_busy || self.inspector_report.is_some(), |el| {
                        el.child(
                            div()
                                .w_full()
                                .min_w(px(0.0))
                                .px(px(10.0))
                                .py(px(6.0))
                                .rounded(px(6.0))
                                .bg(t.bg_elev)
                                .text_size(px(10.5))
                                .text_color(if self.diag_busy { t.amber } else { t.text_soft })
                                .child(if self.diag_busy {
                                    self.tr("Запрос к API ядра...", "Querying core API...")
                                        .to_string()
                                } else {
                                    self.inspector_report.clone().unwrap_or_default()
                                }),
                        )
                    }),
            )
            .child(
                // Active Connections Card
                div()
                    .w_full()
                    .min_h(px(280.0))
                    .p(px(12.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("btn-conns-mode-live")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(6.0))
                                            .cursor_pointer()
                                            .bg(if !self.traffic_flight_mode {
                                                t.accent_bg
                                            } else {
                                                t.bg_elev
                                            })
                                            .border_1()
                                            .border_color(if !self.traffic_flight_mode {
                                                t.accent_border
                                            } else {
                                                t.border
                                            })
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(if !self.traffic_flight_mode {
                                                t.accent
                                            } else {
                                                t.text_soft
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.traffic_flight_mode = false;
                                                cx.notify();
                                            }))
                                            .child(if self.is_en() {
                                                format!("Active ({})", self.connections.len())
                                            } else {
                                                format!("Активные ({})", self.connections.len())
                                            }),
                                    )
                                    .child(
                                        div()
                                            .id("btn-conns-mode-flight")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(6.0))
                                            .cursor_pointer()
                                            .bg(if self.traffic_flight_mode {
                                                t.accent_bg
                                            } else {
                                                t.bg_elev
                                            })
                                            .border_1()
                                            .border_color(if self.traffic_flight_mode {
                                                t.accent_border
                                            } else {
                                                t.border
                                            })
                                            .text_size(px(11.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(if self.traffic_flight_mode {
                                                t.accent
                                            } else {
                                                t.text_soft
                                            })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.traffic_flight_mode = true;
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                this.rt.spawn(async move {
                                                    if let Ok(s) = v.get_flight_recorder().await
                                                        && let Ok(mut g) = eq.lock()
                                                    {
                                                        g.push(format!("diag:flight:{s}"));
                                                    }
                                                });
                                                cx.notify();
                                            }))
                                            .child(if self.is_en() {
                                                format!(
                                                    "Flight Log ({})",
                                                    self.flight_entries.len()
                                                )
                                            } else {
                                                format!(
                                                    "Журнал ({})",
                                                    self.flight_entries.len()
                                                )
                                            }),
                                    )
                                    .when(!self.traffic_flight_mode, |el| {
                                        el.children(
                                            [
                                                ("all", self.tr("Все", "All")),
                                                ("PROXY", self.tr("Туннель", "Tunnel")),
                                                ("DESYNC", "Desync"),
                                                ("DIRECT", self.tr("Прямые", "Direct")),
                                            ]
                                            .into_iter()
                                            .map(|(cf, clabel)| {
                                                let act = self.conn_filter == cf;
                                                div()
                                                    .id(SharedString::from(format!("cf-chip-{cf}")))
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(if act { t.accent_bg } else { t.bg_elev })
                                                    .text_size(px(10.0))
                                                    .text_color(if act {
                                                        t.accent
                                                    } else {
                                                        t.text_dim
                                                    })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.conn_filter = cf.to_string();
                                                        cx.notify();
                                                    }))
                                                    .child(clabel)
                                            }),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("btn-refresh-conns")
                                            .px(px(8.0))
                                            .py(px(4.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .cursor_pointer()
                                            .text_size(px(11.0))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, _| {
                                                let v = this.vpn.clone();
                                                let eq = this.event_queue.clone();
                                                let flight = this.traffic_flight_mode;
                                                this.rt.spawn(async move {
                                                    if flight {
                                                        if let Ok(s) = v.get_flight_recorder().await
                                                            && let Ok(mut g) = eq.lock()
                                                        {
                                                            g.push(format!("diag:flight:{s}"));
                                                        }
                                                    } else {
                                                        let data = v.get_connections_json().await;
                                                        if let Ok(mut g) = eq.lock() {
                                                            g.push(format!("conn:data:{data}"));
                                                        }
                                                    }
                                                });
                                            }))
                                            .child(self.tr("Обновить", "Refresh")),
                                    )
                                    .when(!self.traffic_flight_mode, |el| {
                                        el.child(
                                            div()
                                                .id("btn-close-all-conns")
                                                .px(px(8.0))
                                                .py(px(4.0))
                                                .rounded(px(6.0))
                                                .bg(t.red_bg)
                                                .cursor_pointer()
                                                .text_size(px(11.0))
                                                .text_color(t.red)
                                                .on_click(cx.listener(|this, _, _, _| {
                                                    let v = this.vpn.clone();
                                                    let eq = this.event_queue.clone();
                                                    this.rt.spawn(async move {
                                                        v.close_connection(None).await;
                                                        let data = v.get_connections_json().await;
                                                        if let Ok(mut g) = eq.lock() {
                                                            g.push(format!("conn:data:{data}"));
                                                        }
                                                    });
                                                }))
                                                .child(self.tr("Сбросить все", "Close All")),
                                        )
                                    })
                                    .when(self.traffic_flight_mode, |el| {
                                        el.child(
                                            div()
                                                .id("btn-clear-flight")
                                                .px(px(8.0))
                                                .py(px(4.0))
                                                .rounded(px(6.0))
                                                .bg(t.red_bg)
                                                .cursor_pointer()
                                                .text_size(px(11.0))
                                                .text_color(t.red)
                                                .on_click(cx.listener(|this, _, _, _| {
                                                    let v = this.vpn.clone();
                                                    let eq = this.event_queue.clone();
                                                    this.rt.spawn(async move {
                                                        if v.clear_flight_recorder().await.is_ok()
                                                            && let Ok(mut g) = eq.lock()
                                                        {
                                                            g.push(
                                                                "diag:flight:cleared".to_string(),
                                                            );
                                                        }
                                                    });
                                                }))
                                                .child(self.tr("Очистить журнал", "Clear Log")),
                                        )
                                    }),
                            ),
                    )
                    .when(self.traffic_flight_mode, |el| {
                        el.child(
                            div()
                                .id("flight-list-scroll")
                                .w_full()
                                .min_h(px(180.0))
                                .max_h(px(460.0))
                                .overflow_y_scrollbar()
                                .id("flight-list-scrollbar")
                                .child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .flex_col()
                                        .gap(px(4.0))
                                        .when(self.flight_entries.is_empty(), |fel| {
                                            fel.child(
                                                div()
                                                    .py(px(12.0))
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_mute)
                                                    .child(self.tr(
                                                        "Записей в журнале пока нет.",
                                                        "No flight recorder entries yet.",
                                                    )),
                                            )
                                        })
                                        .children(self.flight_entries.iter().rev().take(80).map(|entry| {
                                            let net = entry
                                                .get("network")
                                                .and_then(Value::as_str)
                                                .unwrap_or("tcp")
                                                .to_ascii_uppercase();
                                            let host = entry
                                                .get("host")
                                                .and_then(Value::as_str)
                                                .filter(|s| !s.is_empty())
                                                .or_else(|| entry.get("destination").and_then(Value::as_str))
                                                .unwrap_or("—");
                                            let out = entry
                                                .get("outbound")
                                                .and_then(Value::as_str)
                                                .unwrap_or("—");
                                            let rule = entry
                                                .get("rule")
                                                .and_then(Value::as_str)
                                                .unwrap_or("final");
                                            let status = entry
                                                .get("status")
                                                .and_then(Value::as_str)
                                                .unwrap_or("");
                                            let dur = entry
                                                .get("duration_ms")
                                                .and_then(Value::as_u64)
                                                .unwrap_or(0);
                                            let dl = entry
                                                .get("download")
                                                .and_then(Value::as_u64)
                                                .unwrap_or(0);
                                            let ul = entry
                                                .get("upload")
                                                .and_then(Value::as_u64)
                                                .unwrap_or(0);
                                            div()
                                                .w_full()
                                                .px(px(8.0))
                                                .py(px(6.0))
                                                .rounded(px(6.0))
                                                .bg(t.bg_elev)
                                                .flex()
                                                .flex_wrap()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(6.0))
                                                .text_size(px(10.5))
                                                .child(
                                                    div()
                                                        .min_w(px(0.0))
                                                        .flex()
                                                        .flex_wrap()
                                                        .items_center()
                                                        .gap(px(6.0))
                                                        .child(
                                                            div()
                                                                .px(px(5.0))
                                                                .rounded(px(4.0))
                                                                .bg(t.bg_card)
                                                                .text_size(px(9.5))
                                                                .text_color(t.accent)
                                                                .child(net),
                                                        )
                                                        .child(
                                                            div()
                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                .text_color(t.text)
                                                                .child(truncate_str(
                                                                    &if self.state.vpn_prefs.privacy_mode {
                                                                        crate::privacy::mask_host(host)
                                                                    } else {
                                                                        host.to_string()
                                                                    },
                                                                    40,
                                                                )),
                                                        )
                                                        .child(
                                                            div()
                                                                .px(px(5.0))
                                                                .rounded(px(4.0))
                                                                .bg(t.bg_card)
                                                                .text_size(px(9.5))
                                                                .text_color(t.text_dim)
                                                                .child(format!("{out} · {rule}")),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(8.0))
                                                        .text_color(t.text_dim)
                                                        .child(format!(
                                                            "{status} · {dur} {} · ↓{} ↑{}",
                                                            self.tr("мс", "ms"),
                                                            format_bytes_human(dl, self.is_en()),
                                                            format_bytes_human(ul, self.is_en()),
                                                        )),
                                                )
                                        })),
                                ),
                        )
                    })
                    .when(!self.traffic_flight_mode, |el| {
                        el.child(
                        div()
                            .id("conns-list-scroll")
                            .w_full()
                            .min_h(px(180.0))
                            .max_h(px(460.0))
                            .overflow_y_scrollbar()
                            .id("conns-list-scrollbar")
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_col()
                                    .gap(px(4.0))
                                    .children(
                                self.connections
                                    .iter()
                                    .filter(|c| {
                                        if self.conn_filter == "all" {
                                            return true;
                                        }
                                        let ch = c.chain.to_uppercase();
                                        match self.conn_filter.as_str() {
                                            "PROXY" => ch.contains("PROXY") || ch.contains("VPN"),
                                            "DESYNC" => ch.contains("DESYNC"),
                                            "DIRECT" => ch.contains("DIRECT"),
                                            _ => true,
                                        }
                                    })
                                    .take(80)
                                    .enumerate()
                                    .map(|(idx, c)| {
                                        let host_for_rule = c
                                            .host
                                            .split(':')
                                            .next()
                                            .unwrap_or(&c.host)
                                            .to_string();
                                        let show_ip_sub = !c.ip_port.is_empty()
                                            && c.ip_port != c.host;
                                        div()
                                            .w_full()
                                            .px(px(8.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .flex_wrap()
                                            .gap(px(6.0))
                                            .text_size(px(11.0))
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .flex_wrap()
                                                    .gap(px(8.0))
                                                    .min_w(px(0.0))
                                                    .child(
                                                        div()
                                                            .px(px(5.0))
                                                            .rounded(px(4.0))
                                                            .bg(t.bg_card)
                                                            .text_size(px(9.5))
                                                            .text_color(t.accent)
                                                            .child(c.net.clone()),
                                                    )
                                                    .child(
                                                        div()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(t.text)
                                                            .child(truncate_str(
                                                                &if self.state.vpn_prefs.privacy_mode {
                                                                    crate::privacy::mask_host(&c.host)
                                                                } else {
                                                                    c.host.clone()
                                                                },
                                                                42,
                                                            )),
                                                    )
                                                    .when(show_ip_sub, |el| {
                                                        el.child(
                                                            div()
                                                                .text_size(px(10.0))
                                                                .text_color(t.text_dim)
                                                                .child(if self.state.vpn_prefs.privacy_mode {
                                                                    crate::privacy::mask_ip(&c.ip_port)
                                                                } else {
                                                                    c.ip_port.clone()
                                                                }),
                                                        )
                                                    })
                                                    .child(
                                                        div()
                                                            .px(px(5.0))
                                                            .py(px(1.0))
                                                            .rounded(px(4.0))
                                                            .bg(t.bg_card)
                                                            .text_size(px(9.5))
                                                            .text_color(t.text_mute)
                                                            .child(c.process.clone()),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .min_w(px(0.0))
                                                    .flex()
                                                    .flex_wrap()
                                                    .items_center()
                                                    .gap(px(8.0))
                                                    .child(
                                                        div()
                                                            .text_color(t.green)
                                                            .child(c.chain.clone()),
                                                    )
                                                    .child(div().text_color(t.text_dim).child(
                                                        format!(
                                                            "↓ {}  ↑ {}",
                                                            format_bytes_human(c.dl, self.is_en()),
                                                            format_bytes_human(c.ul, self.is_en())
                                                        ),
                                                    ))
                                                    .child(
                                                        div()
                                                            .id(SharedString::from(format!(
                                                                "conn-rule-vpn-{idx}"
                                                            )))
                                                            .px(px(6.0))
                                                            .py(px(2.0))
                                                            .rounded(px(4.0))
                                                            .bg(t.bg_card)
                                                            .cursor_pointer()
                                                            .text_size(px(9.5))
                                                            .text_color(t.accent)
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    let clean = host_for_rule
                                                                        .trim()
                                                                        .trim_start_matches('[')
                                                                        .trim_end_matches(']')
                                                                        .trim_end_matches('.')
                                                                        .to_lowercase();
                                                                    if !clean.is_empty() {
                                                                        let rtype = if is_ip_or_cidr(&clean) {
                                                                            "cidr"
                                                                        } else {
                                                                            "domain"
                                                                        };
                                                                        if let Some(ex) = this
                                                                            .state
                                                                            .custom_rules
                                                                            .iter_mut()
                                                                            .find(|r| {
                                                                                r.rule_type == rtype
                                                                                    && r.value
                                                                                        .eq_ignore_ascii_case(
                                                                                            &clean,
                                                                                        )
                                                                            })
                                                                        {
                                                                            ex.action =
                                                                                "vpn".to_string();
                                                                        } else {
                                                                            this.state
                                                                                .custom_rules
                                                                                .push(CustomRule {
                                                                                    id: gen_unique_id(
                                                                                        "rule",
                                                                                    ),
                                                                                    rule_type: rtype
                                                                                        .to_string(),
                                                                                    value: clean
                                                                                        .clone(),
                                                                                    action: "vpn"
                                                                                        .to_string(),
                                                                                    ..Default::default()
                                                                                });
                                                                        }
                                                                        this.show_toast(
                                                                            if this.is_en() {
                                                                                format!(
                                                                                    "{clean} added to Tunnel"
                                                                                )
                                                                            } else {
                                                                                format!(
                                                                                    "{clean} добавлен в Туннель"
                                                                                )
                                                                            },
                                                                        );
                                                                        this.reconnect_if_active();
                                                                        cx.notify();
                                                                    }
                                                                },
                                                            ))
                                                            .child(self.tr("+ Туннель", "+ Tunnel")),
                                                    ),
                                            )
                                    }),
                            )
                        )
                        )
                    }),
            )
            .child(self.render_traffic_smart_detect(t, cx)),
        )
    }

    fn render_options_tab(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let p = &self.state.vpn_prefs;

        div()
            .id("options-scroll")
            .size_full()
            .overflow_y_scrollbar()
            .id("options-scrollbar")
            .child(
                div()
                    .w_full()
                    .px(px(if m.narrow { 10.0 } else { 16.0 }))
                    .py(px(8.0))
                    .flex()
                    .when(m.compact, |el| el.flex_col())
                    .items_start()
                    .gap(px(12.0))
                    .child(
                        // Left column: Network & DNS
                        div()
                            .when(!m.compact, |el| el.flex_1())
                            .when(m.compact, |el| el.w_full().flex_none())
                            .min_w(px(0.0))
                            .p(px(14.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .children(self.render_reload_plan_banner(t, cx))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr(
                                        "Сеть, DNS и стек ядра TUN",
                                        "Network, DNS & Kernel TUN Stack",
                                    )),
                            )
                            .child(
                                div()
                                    .id("btn-run-dns-bench")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.5))
                                    .text_color(t.accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.dns_running = true;
                                        let v = this.vpn.clone();
                                        let eq = this.event_queue.clone();
                                        this.rt.spawn(async move {
                                            let res = v.run_dns_benchmark().await;
                                            if let Ok(mut g) = eq.lock() {
                                                g.push(format!("dns:bench:{res}"));
                                            }
                                        });
                                        cx.notify();
                                    }))
                                    .child(if self.dns_running {
                                        self.tr("Замер DNS...", "Testing DNS...")
                                    } else {
                                        self.tr("Замерить DNS", "Benchmark DNS")
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(t.text_dim)
                                    .child(self.tr(
                                        "Резолвер DNS (DoH / Защищённый DNS)",
                                        "DNS Resolver (DoH / Secure DNS)",
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .children(
                                        [
                                            ("1.1.1.1", "Cloudflare 1.1.1.1"),
                                            ("8.8.8.8", "Google 8.8.8.8"),
                                            ("9.9.9.9", "Quad9 9.9.9.9"),
                                            ("94.140.14.14", "AdGuard DNS"),
                                            ("77.88.8.8", "Yandex 77.88.8.8"),
                                            ("custom", self.tr("Свой DNS", "Custom DNS")),
                                        ]
                                        .into_iter()
                                        .map(|(dval, dlabel)| {
                                            let active = p.dns == dval;
                                            div()
                                                .id(SharedString::from(format!("dns-opt-{dval}")))
                                                .px(px(9.0))
                                                .py(px(4.0))
                                                .rounded(px(6.0))
                                                .cursor_pointer()
                                                .bg(if active { t.accent_bg } else { t.bg_elev })
                                                .border_1()
                                                .border_color(if active {
                                                    t.accent_border
                                                } else {
                                                    t.border
                                                })
                                                .text_size(px(10.5))
                                                .text_color(if active {
                                                    t.accent
                                                } else {
                                                    t.text_soft
                                                })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.dns = dval.to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(dlabel)
                                        }),
                                    ),
                            )
                            .when(p.dns == "custom", |el| {
                                el.child(
                                    div()
                                        .id("input-custom-dns")
                                        .w_full()
                                        .max_w(px(m.avail_w.min(420.0)))
                                        .h(px(30.0))
                                        .child(styled_input(
                                            &self.custom_dns_input_state,
                                            px(30.0),
                                            11.5,
                                            t,
                                        )),
                                )
                            })
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Транспорт DNS:", "DNS Transport:")),
                                    )
                                    .children(
                                        [
                                            ("https", "DoH (HTTPS)"),
                                            ("h3", "DoH3 (H3)"),
                                            ("quic", "DoQ (QUIC)"),
                                            ("tls", "DoT (TLS)"),
                                            ("udp", "UDP"),
                                        ]
                                        .into_iter()
                                        .map(|(dt, dl)| {
                                            let act = p.dns_transport == dt;
                                            div()
                                                .id(SharedString::from(format!("opt-dns-tr-{dt}")))
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .border_1()
                                                .border_color(if act {
                                                    t.accent_border
                                                } else {
                                                    t.border
                                                })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.dns_transport =
                                                        dt.to_string();
                                                    this.state.save();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(dl)
                                        }),
                                    ),
                            )
                            .when(!self.dns_bench.is_empty(), |el| {
                                el.child(
                                    div()
                                        .w_full()
                                        .flex()
                                        .flex_wrap()
                                        .gap(px(6.0))
                                        .children(self.dns_bench.iter().map(|b| {
                                            div()
                                                .px(px(7.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .bg(if b.ms > 0 { t.green_bg } else { t.red_bg })
                                                .text_size(px(10.0))
                                                .text_color(if b.ms > 0 { t.green } else { t.red })
                                                .child(format!(
                                                    "{}: {} {}",
                                                    b.name,
                                                    b.ms,
                                                    self.tr("мс", "ms")
                                                ))
                                        })),
                                )
                            }),
                    )
                    .child(
                        // DNS Route Mode + MTU selector row
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Маршрут DNS:", "DNS Route:")),
                                    )
                                    .children(
                                        [
                                            ("split_ru", self.tr("Split (.ru напрямую)", "Split (.ru direct)")),
                                            ("proxy", self.tr("Туннель", "Tunnel")),
                                            ("direct", self.tr("Напрямую", "Direct")),
                                        ]
                                        .into_iter()
                                        .map(|(drm, drl)| {
                                            let act = p.dns_route_mode == drm;
                                            div()
                                                .id(SharedString::from(format!("opt-drm-{drm}")))
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.dns_route_mode =
                                                        drm.to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(drl)
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .p(px(10.0))
                                    .rounded(px(8.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .flex()
                                    .flex_col()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .w_full()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .flex_wrap()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(t.text)
                                                    .child(self.tr(
                                                        "DNS для прямых запросов (Direct)",
                                                        "Direct DNS Resolver",
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .flex()
                                                    .items_center()
                                                    .flex_wrap()
                                                    .gap(px(4.0))
                                                    .children(
                                                        [
                                                            ("77.88.8.8", "Yandex 77.88.8.8"),
                                                            ("77.88.8.1", "Safe 77.88.8.1"),
                                                            ("1.1.1.1", "1.1.1.1"),
                                                            ("8.8.8.8", "8.8.8.8"),
                                                            ("9.9.9.9", "9.9.9.9"),
                                                        ]
                                                        .into_iter()
                                                        .map(|(ip_val, ip_lbl)| {
                                                            let act =
                                                                p.dns_bootstrap.trim() == ip_val;
                                                            div()
                                                                .id(SharedString::from(format!(
                                                                    "opt-direct-dns-{ip_val}"
                                                                )))
                                                                .px(px(6.0))
                                                                .py(px(2.0))
                                                                .rounded(px(4.0))
                                                                .cursor_pointer()
                                                                .bg(if act {
                                                                    t.accent_bg
                                                                } else {
                                                                    t.bg_card
                                                                })
                                                                .border_1()
                                                                .border_color(if act {
                                                                    t.accent_border
                                                                } else {
                                                                    t.border
                                                                })
                                                                .text_size(px(10.0))
                                                                .text_color(if act {
                                                                    t.accent
                                                                } else {
                                                                    t.text_dim
                                                                })
                                                                .on_click(cx.listener(
                                                                    move |this, _, window, cx| {
                                                                        this.state
                                                                            .vpn_prefs
                                                                            .dns_bootstrap =
                                                                            ip_val.to_string();
                                                                        this.direct_dns_input_state
                                                                            .update(cx, |s, cx| {
                                                                                s.set_value(
                                                                                    ip_val,
                                                                                    window,
                                                                                    cx,
                                                                                )
                                                                            });
                                                                        this.state.save();
                                                                        this.reconnect_if_active();
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child(ip_lbl)
                                                        }),
                                                    ),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w_full()
                                            .flex()
                                            .items_center()
                                            .gap(px(6.0))
                                            .child(
                                                div()
                                                    .id("input-direct-dns")
                                                    .flex_1()
                                                    .min_w(px(140.0))
                                                    .h(px(28.0))
                                                    .child(styled_input(
                                                        &self.direct_dns_input_state,
                                                        px(28.0),
                                                        11.0,
                                                        t,
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-apply-direct-dns")
                                                    .h(px(28.0))
                                                    .px(px(10.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_card)
                                                    .border_1()
                                                    .border_color(t.border)
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(t.bg_hover))
                                                    .flex()
                                                    .items_center()
                                                    .text_size(px(10.5))
                                                    .text_color(t.text_soft)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let val = this
                                                            .direct_dns_input_state
                                                            .read(cx)
                                                            .value()
                                                            .trim()
                                                            .to_string();
                                                        this.state.vpn_prefs.dns_bootstrap =
                                                            if val.is_empty() {
                                                                VpnPrefs::default().dns_bootstrap
                                                            } else {
                                                                val
                                                            };
                                                        this.state.save();
                                                        this.reconnect_if_active();
                                                        this.show_toast(this.tr(
                                                            "Прямой DNS применён",
                                                            "Direct DNS applied",
                                                        ));
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Применить", "Apply")),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child("MTU:"),
                                    )
                                    .children([1280u32, 1360, 1400, 1420, 1500].into_iter().map(
                                        |mval| {
                                            let act = p.tun_mtu == mval;
                                            div()
                                                .id(SharedString::from(format!("opt-mtu-{mval}")))
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.tun_mtu = mval;
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(mval.to_string())
                                        },
                                    )),
                            ),
                    )
                    .child(
                        // DNS Strategy + TUN Stack row
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(5.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Стратегия IP:", "IP Strategy:")),
                                    )
                                    .children(
                                        [
                                            ("prefer_ipv4", "Prefer IPv4"),
                                            ("ipv4_only", "IPv4 Only"),
                                            ("prefer_ipv6", "Prefer IPv6"),
                                        ]
                                        .into_iter()
                                        .map(|(st, sl)| {
                                            let act = p.dns_strategy == st;
                                            div()
                                                .id(SharedString::from(format!("opt-dns-st-{st}")))
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.accent } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.dns_strategy =
                                                        st.to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(sl)
                                        }),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr("Стек TUN:", "TUN Stack:")),
                                    )
                                    .children(
                                        [
                                            ("mixed", "Mixed"),
                                            ("system", "System"),
                                            ("gvisor", "gVisor"),
                                        ]
                                        .into_iter()
                                        .map(|(stk, sl)| {
                                            let act = p.tun_stack == stk;
                                            div()
                                                .id(SharedString::from(format!("opt-stk-{stk}")))
                                                .px(px(6.0))
                                                .py(px(3.0))
                                                .rounded(px(5.0))
                                                .cursor_pointer()
                                                .bg(if act { t.amber_bg } else { t.bg_elev })
                                                .text_size(px(10.0))
                                                .text_color(if act { t.amber } else { t.text_dim })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.tun_stack =
                                                        stk.to_string();
                                                    this.reconnect_if_active();
                                                    cx.notify();
                                                }))
                                                .child(sl)
                                        }),
                                    ),
                            ),
                    )
                    .child(self.render_toggle_row(
                        "opt-fake-ip",
                        self.tr(
                            "Виртуальный пул FakeIP (198.18.0.0/15)",
                            "Virtual FakeIP Pool (198.18.0.0/15)",
                        ),
                        self.tr(
                            "Мгновенный DNS-ответ и маршрутизация по доменным именам без задержки",
                            "Instant DNS response and zero-latency domain routing",
                        ),
                        p.fake_ip,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.fake_ip = !this.state.vpn_prefs.fake_ip;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-dns-revmap",
                        self.tr(
                            "Обратный кэш доменов DNS (Reverse Mapping)",
                            "DNS Reverse Domain Mapping",
                        ),
                        self.tr(
                            "Отображение реальных доменных имён в списке активных сессий",
                            "Display resolved domain names in active session monitor",
                        ),
                        p.dns_reverse_mapping,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.dns_reverse_mapping =
                                !this.state.vpn_prefs.dns_reverse_mapping;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_dns_advanced_controls(t, cx))
                    .child(self.render_toggle_row(
                        "opt-ru-bypass",
                        self.tr(
                            "Прямой маршрут для РФ (.ru / .рф / GeoIP RU)",
                            "Direct Route for RU (.ru / .рф / GeoIP RU)",
                        ),
                        self.tr(
                            "Сайты, банки и госсервисы РФ работают напрямую без задержки",
                            "Local sites, banking and domestic services connect directly",
                        ),
                        p.ru_bypass,
                        t,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.state.vpn_prefs.ru_bypass;
                            this.state.vpn_prefs.ru_bypass = next;
                            let val = if next { "direct" } else { "off" };
                            for k in ["ru_domains", "ru_only_inside"] {
                                this.state.list_modes.insert(k.to_string(), val.to_string());
                            }
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-sniff",
                        self.tr(
                            "Инспекция протоколов (TLS SNI / HTTP Sniffing)",
                            "Protocol Sniffing (TLS SNI / HTTP Host)",
                        ),
                        self.tr(
                            "Точное определение доменов из первых пакетов соединения",
                            "Accurate domain extraction from initial connection packets",
                        ),
                        p.sniff,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.sniff = !this.state.vpn_prefs.sniff;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-strict-route",
                        self.tr(
                            "Строгая маршрутизация TUN (Strict Route)",
                            "Strict TUN Routing (Strict Route)",
                        ),
                        self.tr(
                            "Защита от утечек DNS и WebRTC мимо виртуального адаптера",
                            "Prevent DNS and WebRTC leaks outside virtual adapter",
                        ),
                        p.strict_route,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.strict_route = !this.state.vpn_prefs.strict_route;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-ipv6",
                        self.tr(
                            "Поддержка IPv6 (TUN + FakeIPv6)",
                            "IPv6 Support (TUN + FakeIPv6)",
                        ),
                        self.tr(
                            "Включить двойной стек IPv6 в адаптере TUN и пуле FakeIPv6 (fc00::/18)",
                            "Enable dual-stack IPv6 in TUN interface and FakeIPv6 pool (fc00::/18)",
                        ),
                        p.ipv6_enabled,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.ipv6_enabled = !this.state.vpn_prefs.ipv6_enabled;
                            this.state.save();
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-ntp",
                        self.tr(
                            "Синхронизация времени NTP",
                            "NTP Time Synchronization",
                        ),
                        self.tr(
                            "Точное системное время для проверки TLS-сертификатов и токенов сессий",
                            "Accurate clock synchronization for TLS certificates and session validation",
                        ),
                        p.ntp_enabled,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.ntp_enabled = !this.state.vpn_prefs.ntp_enabled;
                            this.state.save();
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .when(p.ntp_enabled, |el| {
                        el.child(
                            div()
                                .w_full()
                                .flex()
                                .items_center()
                                .flex_wrap()
                                .gap(px(8.0))
                                .child(
                                    div()
                                        .text_size(px(10.5))
                                        .text_color(t.text_dim)
                                        .child(self.tr("Сервер NTP:", "NTP Server:")),
                                )
                                .child(
                                    div()
                                        .id("input-ntp-server")
                                        .w_full()
                                        .max_w(px(m.avail_w.min(300.0)))
                                        .h(px(30.0))
                                        .child(styled_input(
                                            &self.ntp_server_input_state,
                                            px(30.0),
                                            11.5,
                                            t,
                                        )),
                                ),
                        )
                    }),
            )
            .child(
                // Right column: Engine, Language, System & Updates
                div()
                    .when(!m.compact, |el| el.flex_1())
                    .when(m.compact, |el| el.w_full().flex_none())
                    .min_w(px(0.0))
                    .p(px(14.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr(
                                        "Движок, язык и система",
                                        "Engine, Language & System",
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .child(
                                        // Language selector in options
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(3.0))
                                            .children(
                                                [("ru", "Русский"), ("en", "English")]
                                                    .into_iter()
                                                    .map(|(lc, ltitle)| {
                                                        let act = if lc == "en" {
                                                            self.is_en()
                                                        } else {
                                                            !self.is_en()
                                                        };
                                                        div()
                                                            .id(SharedString::from(format!(
                                                                "opt-lang-{lc}"
                                                            )))
                                                            .px(px(7.0))
                                                            .py(px(2.0))
                                                            .rounded(px(4.0))
                                                            .cursor_pointer()
                                                            .bg(if act {
                                                                t.accent_bg
                                                            } else {
                                                                t.bg_elev
                                                            })
                                                            .text_size(px(10.0))
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(if act {
                                                                t.accent
                                                            } else {
                                                                t.text_dim
                                                            })
                                                            .on_click(cx.listener(
                                                                move |this, _, window, cx| {
                                                                    this.state.language =
                                                                        lc.to_string();
                                                                    this.state.save();
                                                                    this.sync_input_placeholders(
                                                                        window, cx,
                                                                    );
                                                                    crate::tray::update_status(
                                                                        this.vpn_status
                                                                            == "connected",
                                                                        this.is_en(),
                                                                    );
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(ltitle)
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(3.0))
                                            .children(
                                                ["warn", "info", "debug", "error"]
                                                    .into_iter()
                                                    .map(|lvl| {
                                                        let act = p.log_level == lvl;
                                                        div()
                                                            .id(SharedString::from(format!(
                                                                "opt-log-{lvl}"
                                                            )))
                                                            .px(px(6.0))
                                                            .py(px(2.0))
                                                            .rounded(px(4.0))
                                                            .cursor_pointer()
                                                            .bg(if act {
                                                                t.accent_bg
                                                            } else {
                                                                t.bg_elev
                                                            })
                                                            .text_size(px(10.0))
                                                            .text_color(if act {
                                                                t.accent
                                                            } else {
                                                                t.text_dim
                                                            })
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.state
                                                                        .vpn_prefs
                                                                        .log_level =
                                                                        lvl.to_string();
                                                                    this.log_filter_level =
                                                                        lvl.to_string();
                                                                    this.state.save();
                                                                    this.log_tail = this
                                                                        .vpn
                                                                        .get_log_tail_filtered(
                                                                            200,
                                                                            &this.log_filter_level,
                                                                        );
                                                                    if this.vpn_status == "connected"
                                                                    {
                                                                        let v = this.vpn.clone();
                                                                        let eq =
                                                                            this.event_queue.clone();
                                                                        let lvl_str =
                                                                            lvl.to_string();
                                                                        let is_en = this.is_en();
                                                                        this.rt.spawn(async move {
                                                                            let ok = v
                                                                                .set_live_log_level(
                                                                                    &lvl_str,
                                                                                )
                                                                                .await;
                                                                            let msg = if ok {
                                                                                if is_en {
                                                                                    format!("toast:Log level updated: {}", lvl_str.to_uppercase())
                                                                                } else {
                                                                                    format!("toast:Уровень лога изменён: {}", lvl_str.to_uppercase())
                                                                                }
                                                                            } else if is_en {
                                                                                "toast:Log level saved (applies on reconnect)".to_string()
                                                                            } else {
                                                                                "toast:Уровень лога сохранён (применится при переподключении)".to_string()
                                                                            };
                                                                            if let Ok(mut g) = eq.lock() {
                                                                                g.push(msg);
                                                                            }
                                                                        });
                                                                    }
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(lvl.to_uppercase())
                                                    }),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .id("btn-options-reset-defaults")
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(5.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .text_size(px(10.0))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let was_autostart = this.state.vpn_prefs.autostart;
                                        this.state.vpn_prefs = VpnPrefs::default();
                                        this.state.auto_ping = AutoPingPrefs::default();
                                        if was_autostart {
                                            crate::set_autostart(false);
                                        }
                                        crate::tray::set_autostart_state(false);
                                        this.close_to_tray_flag.store(
                                            this.state.vpn_prefs.close_to_tray,
                                            Ordering::Relaxed,
                                        );
                                        this.log_filter_level =
                                            this.state.vpn_prefs.log_level.clone();
                                        let custom_dns = this.state.vpn_prefs.custom_dns.clone();
                                        let direct_dns =
                                            this.state.vpn_prefs.dns_bootstrap.clone();
                                        let ntp_srv = this.state.vpn_prefs.ntp_server.clone();
                                        let bal_url = this.state.vpn_prefs.balancer_url.clone();
                                        let bal_inc =
                                            this.state.vpn_prefs.balancer_include_regex.clone();
                                        let bal_exc =
                                            this.state.vpn_prefs.balancer_exclude_regex.clone();
                                        let bal_words = this
                                            .state
                                            .vpn_prefs
                                            .balancer_excluded_countries
                                            .join(", ");
                                        let ap_iv = format_interval_short(
                                            this.state.auto_ping.interval_s,
                                            this.is_en(),
                                        );
                                        this.custom_dns_input_state.update(cx, |s, cx| {
                                            s.set_value(custom_dns, window, cx)
                                        });
                                        this.direct_dns_input_state.update(cx, |s, cx| {
                                            s.set_value(direct_dns, window, cx)
                                        });
                                        this.ntp_server_input_state.update(cx, |s, cx| {
                                            s.set_value(ntp_srv, window, cx)
                                        });
                                        this.bal_url_input_state
                                            .update(cx, |s, cx| s.set_value(bal_url, window, cx));
                                        this.bal_include_input_state
                                            .update(cx, |s, cx| s.set_value(bal_inc, window, cx));
                                        this.bal_exclude_input_state
                                            .update(cx, |s, cx| s.set_value(bal_exc, window, cx));
                                        this.bal_words_input_state
                                            .update(cx, |s, cx| s.set_value(bal_words, window, cx));
                                        this.auto_ping_interval_input
                                            .update(cx, |s, cx| s.set_value(ap_iv, window, cx));
                                        this.state.save();
                                        this.reconnect_if_active();
                                        this.show_toast(this.tr(
                                            "Настройки опций сброшены по умолчанию",
                                            "Options reset to defaults",
                                        ));
                                        cx.notify();
                                    }))
                                    .child(self.tr("Сбросить по умолчанию", "Reset Defaults")),
                            ),
                    )
                    .child(self.render_toggle_row(
                        "opt-find-process",
                        self.tr(
                            "Определение процессов (Safe Snapshot без OpenProcess)",
                            "Process Matching (Safe Snapshot without OpenProcess)",
                        ),
                        self.tr(
                            "Маршрутизация по приложениям без срабатывания античитов",
                            "Per-application routing safe for kernel anti-cheats",
                        ),
                        p.route_find_process,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.route_find_process =
                                !this.state.vpn_prefs.route_find_process;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-fullcone-nat",
                        self.tr(
                            "FullCone NAT для игр и голосовых вызовов",
                            "FullCone NAT for Gaming & Voice Calls",
                        ),
                        self.tr(
                            "Открытый тип NAT для UDP-сессий, WebRTC и мультиплеера",
                            "Open NAT mapping for UDP gaming, WebRTC and voice",
                        ),
                        p.route_fullcone_nat,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.route_fullcone_nat =
                                !this.state.vpn_prefs.route_fullcone_nat;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-smart-queue",
                        self.tr(
                            "Умная очередь пакетов (Smart Queue / Pacing)",
                            "Smart Packet Queue & Pacing",
                        ),
                        self.tr(
                            "Снижение джиттера и задержек при высокой загрузке канала",
                            "Reduce bufferbloat and jitter under heavy load",
                        ),
                        p.route_smart_queue,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.route_smart_queue =
                                !this.state.vpn_prefs.route_smart_queue;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-autostart",
                        self.tr("Запускать вместе с ОС", "Launch at OS Startup"),
                        self.tr(
                            "Автоматический старт Tachyon при входе в систему",
                            "Automatically start Tachyon when logging in",
                        ),
                        p.autostart,
                        t,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.state.vpn_prefs.autostart;
                            this.state.vpn_prefs.autostart = next;
                            this.state.save();
                            crate::tray::set_autostart_state(next);
                            std::thread::spawn(move || {
                                crate::set_autostart(next);
                            });
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-autoconnect",
                        self.tr("Автоподключение при старте", "Auto-Connect on Launch"),
                        self.tr(
                            "Сразу поднимать активный туннель при открытии клиента",
                            "Immediately connect active tunnel when app starts",
                        ),
                        p.auto_connect,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.auto_connect = !this.state.vpn_prefs.auto_connect;
                            this.state.save();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-allow-lan",
                        self.tr(
                            "Доступ из локальной сети (Allow LAN)",
                            "Allow LAN Connections",
                        ),
                        self.tr(
                            "Разрешить подключение других устройств домашней сети к прокси-порту",
                            "Allow other devices on local network to use proxy port",
                        ),
                        p.allow_lan,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.allow_lan = !this.state.vpn_prefs.allow_lan;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-adblock",
                        self.tr(
                            "Блокировка рекламы и телеметрии",
                            "Block Ads & Telemetry",
                        ),
                        self.tr(
                            "Фильтрация рекламных сетей на уровне маршрутизатора",
                            "Router-level filtering of ad and tracking domains",
                        ),
                        p.adblock,
                        t,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.state.vpn_prefs.adblock;
                            this.state.vpn_prefs.adblock = next;
                            let val = if next { "block" } else { "off" };
                            for k in ["ads_all", "adguard", "win_telemetry"] {
                                this.state.list_modes.insert(k.to_string(), val.to_string());
                            }
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(
                        div()
                            .w_full()
                            .p(px(10.0))
                            .rounded(px(8.0))
                            .bg(t.bg_elev)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .flex_col()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(t.text)
                                    .child(self.tr(
                                        "Пользовательские правила AdGuard / Hosts (||domain^, @@||allow^, 0.0.0.0 host)",
                                        "Custom AdGuard / Hosts rules (||domain^, @@||allow^, 0.0.0.0 host)",
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .flex_1()
                                            .h(px(30.0))
                                            .child(styled_input(&self.adblock_rules_input_state, px(30.0), 11.5, t)),
                                    )
                                    .child(
                                        div()
                                            .id("btn-apply-custom-adblock")
                                            .h(px(30.0))
                                            .px(px(12.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_hover)
                                            .border_1()
                                            .border_color(t.accent)
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let raw = this.adblock_rules_input_state.read(cx).value().to_string();
                                                let rules: Vec<String> = raw
                                                    .split([',', '\n', '\r', ';'])
                                                    .map(|s| s.trim().to_string())
                                                    .filter(|s| !s.is_empty())
                                                    .collect();
                                                this.state.vpn_prefs.adblock_custom_rules = rules;
                                                this.state.save();
                                                this.reconnect_if_active();
                                                this.show_toast(this.tr(
                                                    "Пользовательские правила фильтрации сохранены",
                                                    "Custom filtering rules saved",
                                                ));
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.accent)
                                                    .child(self.tr("Применить", "Apply")),
                                            ),
                                    ),
                            ),
                    )
                    .child(self.render_toggle_row(
                        "opt-close-to-tray",
                        self.tr(
                            "Сворачивать в трей при закрытии",
                            "Close Window to System Tray",
                        ),
                        self.tr(
                            "Кнопка закрытия окна скрывает клиент в область уведомлений вместо выхода",
                            "Clicking close hides the window to system tray instead of exiting",
                        ),
                        p.close_to_tray,
                        t,
                        cx.listener(|this, _, _, cx| {
                            let next = !this.state.vpn_prefs.close_to_tray;
                            this.state.vpn_prefs.close_to_tray = next;
                            this.close_to_tray_flag
                                .store(next, std::sync::atomic::Ordering::Relaxed);
                            this.state.save();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-minimize-to-tray",
                        self.tr(
                            "Сворачивать в трей при минимизации",
                            "Minimize Window to System Tray",
                        ),
                        self.tr(
                            "Кнопка сворачивания скрывает окно в область уведомлений",
                            "Minimize button hides the window into the system tray",
                        ),
                        p.minimize_to_tray,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.minimize_to_tray =
                                !this.state.vpn_prefs.minimize_to_tray;
                            this.state.save();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-start-minimized",
                        self.tr(
                            "Запускать свёрнутым в трей",
                            "Start Minimized to System Tray",
                        ),
                        self.tr(
                            "Не открывать главное окно при запуске программы — сразу скрывать клиент в область уведомлений",
                            "Hide the main window into the system tray automatically on startup",
                        ),
                        p.start_minimized,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.start_minimized =
                                !this.state.vpn_prefs.start_minimized;
                            this.state.save();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-lightning-in-balancer",
                        self.tr(
                            "Молния: искать внутри балансировщика",
                            "Lightning: Pick Within Active Balancer",
                        ),
                        self.tr(
                            "Если активен балансировщик, кнопка быстрого выбора находит лучший узел внутри его пула",
                            "When a balancer is active, the quick-select lightning button picks the fastest member inside its pool",
                        ),
                        p.lightning_in_balancer,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.lightning_in_balancer =
                                !this.state.vpn_prefs.lightning_in_balancer;
                            this.state.save();
                            cx.notify();
                        }),
                    ))
                    .child(
                        div()
                            .w_full()
                            .p(px(10.0))
                            .rounded(px(8.0))
                            .bg(t.bg_elev)
                            .border_1()
                            .border_color(t.border)
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w(px(150.0))
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.0))
                                    .child(
                                        div()
                                            .text_size(px(12.0))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Интервал автопинга узлов",
                                                "Node Auto-Ping Interval",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .text_size(px(10.5))
                                            .text_color(t.text_dim)
                                            .child(self.tr(
                                                "Задаётся в секундах, минутах или часах (например 60s, 10m, 1h)",
                                                "Enter seconds, minutes or hours (e.g. 60s, 10m, 1h)",
                                            )),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(4.0))
                                    .child(
                                        div()
                                            .id("input-autoping-interval")
                                            .w(px(84.0))
                                            .h(px(28.0))
                                            .child(styled_input(
                                                &self.auto_ping_interval_input,
                                                px(28.0),
                                                11.0,
                                                t,
                                            )),
                                    )
                                    .children(
                                        [15u64, 60, 300, 600, 1800, 3600]
                                            .into_iter()
                                            .map(|sec| {
                                                let act = self.state.auto_ping.interval_s == sec;
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "opt-ap-iv-{sec}"
                                                    )))
                                                    .px(px(6.0))
                                                    .py(px(3.0))
                                                    .rounded(px(4.0))
                                                    .cursor_pointer()
                                                    .bg(if act {
                                                        t.accent_bg
                                                    } else {
                                                        t.bg_card
                                                    })
                                                    .border_1()
                                                    .border_color(if act {
                                                        t.accent_border
                                                    } else {
                                                        t.border
                                                    })
                                                    .text_size(px(10.0))
                                                    .text_color(if act {
                                                        t.accent
                                                    } else {
                                                        t.text_dim
                                                    })
                                                    .on_click(cx.listener(
                                                        move |this, _, window, cx| {
                                                            this.state.auto_ping.interval_s = sec;
                                                            this.state.save();
                                                            let norm = format_interval_short(
                                                                sec,
                                                                this.is_en(),
                                                            );
                                                            this.auto_ping_interval_input.update(
                                                                cx,
                                                                |s, cx| {
                                                                    s.set_value(norm, window, cx)
                                                                },
                                                            );
                                                            cx.notify();
                                                        },
                                                    ))
                                                    .child(format_interval_short(
                                                        sec,
                                                        self.is_en(),
                                                    ))
                                            }),
                                    ),
                            ),
                    )
                    .children(self.render_macos_helper_row(t, cx))
                    .children(self.render_windows_service_row(t, cx))
                    .child(self.render_options_ecosystem_panels(t, cx))
                    .child(
                        div()
                            .w_full()
                            .pt(px(2.0))
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .flex_wrap()
                                    .gap(px(8.0))
                                    .child(
                                        div()
                                            .id("btn-check-updates")
                                            .px(px(12.0))
                                            .py(px(6.0))
                                            .rounded(px(8.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .hover(|s| s.bg(t.bg_hover))
                                            .text_size(px(11.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                let v = this.vpn.clone();
                                                let ch = this.state.vpn_prefs.update_channel.clone();
                                                this.rt.spawn(async move {
                                                    v.check_github_update_channel(false, &ch).await;
                                                });
                                                this.show_toast(this.tr(
                                                    "Проверка обновлений на GitHub...",
                                                    "Checking GitHub for updates...",
                                                ));
                                                cx.notify();
                                            }))
                                            .child(self.tr(
                                                "Проверить обновления",
                                                "Check for Updates",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id("btn-quit-app")
                                            .px(px(12.0))
                                            .py(px(6.0))
                                            .rounded(px(8.0))
                                            .bg(t.red_bg)
                                            .border_1()
                                            .border_color(t.red)
                                            .cursor_pointer()
                                            .hover(|s| s.opacity(0.9))
                                            .text_size(px(11.5))
                                            .text_color(t.red)
                                            .on_click(cx.listener(|this, _, _, _| {
                                                this.quit_app();
                                            }))
                                            .child(self.tr(
                                                "Выйти из Tachyon",
                                                "Quit Tachyon",
                                            )),
                                    ),
                            )
                            .when(self.update_banner.available, |el| {
                                let busy = self.update_banner.downloading;
                                el.child(
                                    div()
                                        .id("btn-install-update")
                                        .px(px(12.0))
                                        .py(px(6.0))
                                        .rounded(px(8.0))
                                        .bg(if busy { t.bg_elev } else { t.green })
                                        .cursor_pointer()
                                        .text_size(px(11.5))
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(if busy { t.text_soft } else { t.on_accent })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if this.update_banner.downloading {
                                                return;
                                            }
                                            this.update_banner.downloading = true;
                                            this.update_banner.progress_pct = 0;
                                            let v = this.vpn.clone();
                                            let ch = this.state.vpn_prefs.update_channel.clone();
                                            this.rt.spawn(async move {
                                                v.install_github_update_channel(&ch).await;
                                            });
                                            cx.notify();
                                        }))
                                        .child(if busy {
                                            if self.is_en() {
                                                format!(
                                                    "Downloading {}%...",
                                                    self.update_banner.progress_pct
                                                )
                                            } else {
                                                format!(
                                                    "Загрузка {}%...",
                                                    self.update_banner.progress_pct
                                                )
                                            }
                                        } else if self.is_en() {
                                            format!("Install {}", self.update_banner.tag)
                                        } else {
                                            format!("Установить {}", self.update_banner.tag)
                                        }),
                                )
                            }),
                    ),
                ),
            )
    }

    #[cfg(target_os = "macos")]
    fn render_macos_helper_row(&self, t: Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let installed = self.macos_helper_installed;
        let busy = self.macos_helper_busy;
        Some(
            div()
                .w_full()
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(t.bg_elev)
                .border_1()
                .border_color(if installed {
                    t.green_border
                } else {
                    t.border
                })
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(px(8.0))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(160.0))
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.text)
                                        .child(self.tr(
                                            "Системный помощник macOS",
                                            "macOS Privileged Helper",
                                        )),
                                )
                                .child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(if installed {
                                            t.green_bg
                                        } else {
                                            t.bg_card
                                        })
                                        .text_size(px(9.5))
                                        .text_color(if installed {
                                            t.green
                                        } else {
                                            t.text_dim
                                        })
                                        .child(if busy {
                                            self.tr("Выполняется...", "Working...")
                                        } else if installed {
                                            self.tr("Установлен", "Installed")
                                        } else {
                                            self.tr("Не установлен", "Not installed")
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(t.text_dim)
                                .child(self.tr(
                                    "LaunchDaemon для запуска TUN и маршрутов без повторного запроса пароля",
                                    "LaunchDaemon to manage TUN and routes without repeated admin prompts",
                                )),
                        ),
                )
                .child(
                    div()
                        .id("btn-macos-helper-action")
                        .px(px(10.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(if installed {
                            t.red_bg
                        } else {
                            t.accent_bg
                        })
                        .border_1()
                        .border_color(if installed {
                            t.red
                        } else {
                            t.accent_border
                        })
                        .cursor_pointer()
                        .hover(|s| s.opacity(0.9))
                        .text_size(px(11.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(if installed { t.red } else { t.accent })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.trigger_macos_helper_action(!installed);
                            cx.notify();
                        }))
                        .child(if installed {
                            self.tr("Удалить", "Uninstall")
                        } else {
                            self.tr("Установить", "Install")
                        }),
                )
                .into_any_element(),
        )
    }

    #[cfg(not(target_os = "macos"))]
    fn render_macos_helper_row(&self, _t: Theme, _cx: &mut Context<Self>) -> Option<AnyElement> {
        None
    }

    #[cfg(target_os = "windows")]
    fn render_windows_service_row(&self, t: Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        let installed = self.win_service_installed;
        let busy = self.win_service_busy;
        Some(
            div()
                .w_full()
                .p(px(10.0))
                .rounded(px(8.0))
                .bg(t.bg_elev)
                .border_1()
                .border_color(if installed { t.green_border } else { t.border })
                .flex()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap(px(8.0))
                .child(
                    div()
                        .flex_1()
                        .min_w(px(160.0))
                        .flex()
                        .flex_col()
                        .gap(px(2.0))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(6.0))
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.text)
                                        .child(self.tr(
                                            "Служба Windows (TachyonService)",
                                            "Windows Service (TachyonService)",
                                        )),
                                )
                                .child(
                                    div()
                                        .px(px(6.0))
                                        .py(px(1.0))
                                        .rounded(px(4.0))
                                        .bg(if installed { t.green_bg } else { t.bg_card })
                                        .text_size(px(9.5))
                                        .text_color(if installed { t.green } else { t.text_dim })
                                        .child(if busy {
                                            self.tr("Выполняется...", "Working...")
                                        } else if installed {
                                            self.tr("Активна", "Installed")
                                        } else {
                                            self.tr("Не установлена", "Not installed")
                                        }),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(10.5))
                                .text_color(t.text_dim)
                                .child(self.tr(
                                "Фоновая служба для запуска TUN и маршрутов без запросов UAC",
                                "Background service to manage TUN and routes without UAC prompts",
                            )),
                        ),
                )
                .child(
                    div()
                        .id("btn-win-service-action")
                        .px(px(10.0))
                        .py(px(5.0))
                        .rounded(px(6.0))
                        .bg(if installed { t.red_bg } else { t.accent_bg })
                        .border_1()
                        .border_color(if installed { t.red } else { t.accent_border })
                        .cursor_pointer()
                        .hover(|s| s.opacity(0.9))
                        .text_size(px(11.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(if installed { t.red } else { t.accent })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.trigger_windows_service_action(!installed);
                            cx.notify();
                        }))
                        .child(if installed {
                            self.tr("Удалить", "Uninstall")
                        } else {
                            self.tr("Установить", "Install")
                        }),
                )
                .into_any_element(),
        )
    }

    #[cfg(not(target_os = "windows"))]
    fn render_windows_service_row(&self, _t: Theme, _cx: &mut Context<Self>) -> Option<AnyElement> {
        None
    }

    pub(crate) fn render_toggle_row<F>(
        &self,
        id: &'static str,
        title: &'static str,
        subtitle: &'static str,
        checked: bool,
        t: Theme,
        on_click: F,
    ) -> impl IntoElement
    where
        F: Fn(&gpui::ClickEvent, &mut Window, &mut App) + 'static,
    {
        div()
            .id(id)
            .w_full()
            .flex_shrink_0()
            .p(px(10.0))
            .rounded(px(8.0))
            .bg(t.bg_elev)
            .border_1()
            .border_color(if checked { t.accent_border } else { t.border })
            .cursor_pointer()
            .on_click(on_click)
            .flex()
            .items_center()
            .justify_between()
            .gap(px(10.0))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .child(
                        div()
                            .w_full()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.text)
                            .child(title),
                    )
                    .child(
                        div()
                            .w_full()
                            .text_size(px(10.0))
                            .text_color(t.text_dim)
                            .child(subtitle),
                    ),
            )
            .child(
                div()
                    .w(px(34.0))
                    .h(px(18.0))
                    .flex_shrink_0()
                    .p(px(2.0))
                    .rounded(px(9.0))
                    .bg(if checked { t.accent } else { t.bg_card })
                    .flex()
                    .items_center()
                    .justify_end()
                    .when(!checked, |el| el.justify_start())
                    .child(
                        div()
                            .w(px(14.0))
                            .h(px(14.0))
                            .rounded(px(7.0))
                            .bg(if checked { t.on_accent } else { t.text_dim }),
                    ),
            )
    }

    // ───────────────────────── Balancer settings modal ─────────────────────────

    fn bal_chip(
        &self,
        key: String,
        label: String,
        active: bool,
        t: Theme,
        cx: &mut Context<Self>,
        on: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) -> AnyElement {
        div()
            .id(SharedString::from(format!("balc-{key}")))
            .px(px(7.0))
            .py(px(3.0))
            .rounded(px(5.0))
            .cursor_pointer()
            .border_1()
            .border_color(if active { t.accent_border } else { t.border })
            .bg(if active { t.accent_bg } else { t.bg_elev })
            .text_size(px(10.5))
            .text_color(if active { t.accent } else { t.text_dim })
            .on_click(cx.listener(move |this, _, window, cx| {
                on(this, window, cx);
                this.reconnect_if_active();
                cx.notify();
            }))
            .child(label)
            .into_any_element()
    }

    fn bal_title(text: &str, t: Theme) -> AnyElement {
        div()
            .pt(px(4.0))
            .text_size(px(11.0))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(t.text_soft)
            .child(text.to_string())
            .into_any_element()
    }

    fn bal_hint(text: &str, t: Theme) -> AnyElement {
        div()
            .text_size(px(10.0))
            .text_color(t.text_mute)
            .child(text.to_string())
            .into_any_element()
    }

    fn bal_row(chips: Vec<AnyElement>) -> AnyElement {
        div()
            .w_full()
            .flex()
            .flex_wrap()
            .gap(px(5.0))
            .children(chips)
            .into_any_element()
    }

    fn bal_toggle_in(list: &mut Vec<String>, value: &str) {
        if list.iter().any(|x| x.eq_ignore_ascii_case(value)) {
            list.retain(|x| !x.eq_ignore_ascii_case(value));
        } else {
            list.push(value.to_string());
        }
    }

    fn render_balancer_modal(
        &self,
        m: LayoutMetrics,
        t: Theme,
        max_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let en = self.is_en();
        let pf = &self.state.vpn_prefs;
        let mut body: Vec<AnyElement> = Vec::new();

        // Live status
        if self.vpn_status == "connected"
            && let Some(lb) = self.live_balancer.as_ref()
        {
            let mode = lb.get("mode").and_then(Value::as_str).unwrap_or("-");
            let now = lb
                .get("now")
                .or_else(|| lb.get("selected"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let cnt = lb
                .get("all")
                .and_then(Value::as_array)
                .map(|a| a.len())
                .unwrap_or(0);
            body.push(
                div()
                    .w_full()
                    .p(px(8.0))
                    .rounded(px(8.0))
                    .bg(t.green_bg)
                    .border_1()
                    .border_color(t.green_border)
                    .text_size(px(10.5))
                    .text_color(t.green)
                    .child(if en {
                        format!("Active node: {now} · core mode: {mode} · nodes in pool: {cnt}")
                    } else {
                        format!("Активный узел: {now} · режим ядра: {mode} · узлов: {cnt}")
                    })
                    .into_any_element(),
            );
        }

        // Multi-URL
        body.push(Self::bal_title(
            self.tr(
                "Мульти-URL балансировщик по сервисам",
                "Per-service multi-URL balancer",
            ),
            t,
        ));
        body.push(Self::bal_hint(
            self.tr(
                "Отдельный пул urltest со своим проверочным URL для каждого сервиса. Работает, когда выбран балансировщик.",
                "A dedicated urltest pool with its own probe URL per service. Active when a balancer is selected.",
            ),
            t,
        ));
        let multi_on = pf.balancer_multi_service;
        let mut svc_chips = vec![self.bal_chip(
            "multi-toggle".into(),
            if multi_on {
                self.tr("Включён", "Enabled").to_string()
            } else {
                self.tr("Выключен", "Disabled").to_string()
            },
            multi_on,
            t,
            cx,
            |this, _, _| {
                this.state.vpn_prefs.balancer_multi_service =
                    !this.state.vpn_prefs.balancer_multi_service;
            },
        )];
        for (sid, title) in [
            ("youtube", "YouTube"),
            ("telegram", "Telegram"),
            ("discord", "Discord"),
            ("instagram", "Instagram"),
            ("openai", "ChatGPT / AI"),
            ("https", "HTTPS"),
        ] {
            let active = pf.balancer_multi_services.iter().any(|x| x == sid);
            svc_chips.push(self.bal_chip(
                format!("svc-{sid}"),
                title.to_string(),
                active,
                t,
                cx,
                move |this, _, _| {
                    let list = &mut this.state.vpn_prefs.balancer_multi_services;
                    if list.iter().any(|x| x == sid) {
                        // хотя бы один сервис должен остаться выбранным
                        if list.len() > 1 {
                            list.retain(|x| x != sid);
                        }
                    } else {
                        list.push(sid.to_string());
                    }
                },
            ));
        }
        body.push(Self::bal_row(svc_chips));

        // Algorithms
        body.push(Self::bal_title(
            self.tr("Алгоритм выбора узла", "Node selection algorithm"),
            t,
        ));
        const MODES: [(&str, &str, &str, &str, &str, &str); 12] = [
            (
                "stability",
                "Стабильность (EWMA + Jitter)",
                "Stability (EWMA + Jitter)",
                "STABILITY",
                "Сглаженный пинг с учётом джиттера и автокарантином нестабильных узлов",
                "Smoothed latency with jitter and auto-quarantine of unstable nodes",
            ),
            (
                "least_test",
                "Минимальный пинг (Least Test)",
                "Lowest ping (Least Test)",
                "LEAST RTT",
                "Переключение на сервер с наименьшей задержкой отклика",
                "Switch to the server with the lowest response latency",
            ),
            (
                "sticky",
                "Липкие сессии (Sticky Hash)",
                "Sticky sessions (Sticky Hash)",
                "STICKY",
                "Привязка доменов и IP к одному узлу из пула без смены выходного адреса",
                "Pin domains and IPs to one pool node without changing the exit address",
            ),
            (
                "least_load",
                "Наименьшая нагрузка (Least Load)",
                "Least load",
                "LEAST LOAD",
                "Выбор менее загруженного узла с учётом активных соединений (Power of 2)",
                "Pick the less loaded node by active connections (Power of 2)",
            ),
            (
                "weighted",
                "Взвешенный (Smooth WRR)",
                "Weighted (Smooth WRR)",
                "WEIGHTED",
                "Распределение потоков пропорционально скорости отклика серверов",
                "Distribute flows proportionally to server response speed",
            ),
            (
                "hedged",
                "Параллельный старт (Hedged)",
                "Parallel start (Hedged)",
                "HEDGED",
                "Резервная попытка через второй узел при задержке рукопожатия",
                "Backup attempt via a second node when the handshake is slow",
            ),
            (
                "throughput",
                "Пиковая скорость (Throughput)",
                "Peak speed (Throughput)",
                "THROUGHPUT",
                "Приоритет узлу с максимальной измеренной пропускной способностью",
                "Prefer the node with the highest measured throughput",
            ),
            (
                "passive",
                "Пассивный (Zero Probes)",
                "Passive (Zero Probes)",
                "PASSIVE",
                "Без фоновых HTTP-проб, переключение только при ошибке соединения",
                "No background HTTP probes, switch only on connection failure",
            ),
            (
                "priority",
                "Приоритетный (Priority Tier)",
                "Priority (Priority Tier)",
                "PRIORITY",
                "Строгий порядок по списку с автовозвратом на основной сервер",
                "Strict list order with automatic return to the primary server",
            ),
            (
                "quota",
                "Квота трафика (Quota)",
                "Traffic quota (Quota)",
                "QUOTA",
                "Автоматическая ротация серверов по лимиту переданных мегабайт",
                "Rotate servers automatically by transferred megabytes",
            ),
            (
                "round_robin",
                "По кругу (Round Robin)",
                "Round Robin",
                "ROUND ROBIN",
                "Равномерное чередование быстрых серверов из Top-N пула",
                "Even rotation across the fastest servers of the Top-N pool",
            ),
            (
                "failover",
                "Отказоустойчивый (Failover)",
                "Failover",
                "FAILOVER",
                "Удержание текущего рабочего узла до полного отказа",
                "Keep the current working node until it fails completely",
            ),
        ];
        for (id, ru_t, en_t, badge, ru_s, en_s) in MODES {
            let active = pf.balancer_mode == id;
            body.push(
                div()
                    .id(SharedString::from(format!("balc-mode-{id}")))
                    .w_full()
                    .px(px(9.0))
                    .py(px(6.0))
                    .rounded(px(7.0))
                    .cursor_pointer()
                    .bg(if active { t.accent_bg } else { t.bg_elev })
                    .border_1()
                    .border_color(if active { t.accent_border } else { t.border })
                    .flex()
                    .flex_col()
                    .gap(px(2.0))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.vpn_prefs.balancer_mode = id.to_string();
                        this.reconnect_if_active();
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(if active { t.accent } else { t.text })
                                    .child(if en { en_t } else { ru_t }),
                            )
                            .child(
                                div()
                                    .px(px(4.0))
                                    .rounded(px(3.0))
                                    .bg(t.bg_card)
                                    .text_size(px(9.0))
                                    .text_color(if active { t.accent } else { t.text_mute })
                                    .child(badge),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(10.0))
                            .text_color(t.text_mute)
                            .child(if en { en_s } else { ru_s }),
                    )
                    .into_any_element(),
            );
        }

        // Pool / tolerance / interval
        body.push(Self::bal_title(
            self.tr("Кандидатов в пуле (Top-N)", "Candidates in pool (Top-N)"),
            t,
        ));
        body.push(Self::bal_row(
            [2usize, 3, 4, 6, 8, 12, 16, 24]
                .into_iter()
                .map(|n| {
                    self.bal_chip(
                        format!("pool-{n}"),
                        format!("Top-{n}"),
                        pf.balancer_pool == n,
                        t,
                        cx,
                        move |this, _, _| this.state.vpn_prefs.balancer_pool = n,
                    )
                })
                .collect(),
        ));
        body.push(Self::bal_title(
            self.tr(
                "Допуск гистерезиса по задержке",
                "Latency hysteresis tolerance",
            ),
            t,
        ));
        body.push(Self::bal_hint(
            self.tr(
                "Защищает от лишних переключений при небольших колебаниях пинга.",
                "Prevents needless switching on small ping fluctuations.",
            ),
            t,
        ));
        body.push(Self::bal_row(
            [30u32, 50, 80, 120, 200]
                .into_iter()
                .map(|ms| {
                    self.bal_chip(
                        format!("tol-{ms}"),
                        format!("{ms} ms"),
                        pf.balancer_tolerance == ms,
                        t,
                        cx,
                        move |this, _, _| this.state.vpn_prefs.balancer_tolerance = ms,
                    )
                })
                .collect(),
        ));
        body.push(Self::bal_title(
            self.tr("Интервал проверки доступности", "Probe interval"),
            t,
        ));
        body.push(Self::bal_row(
            ["15s", "30s", "1m", "3m", "5m"]
                .into_iter()
                .map(|iv| {
                    self.bal_chip(
                        format!("iv-{iv}"),
                        iv.to_string(),
                        pf.balancer_interval == iv,
                        t,
                        cx,
                        move |this, _, _| this.state.vpn_prefs.balancer_interval = iv.to_string(),
                    )
                })
                .collect(),
        ));

        // URL test
        body.push(Self::bal_title(
            self.tr(
                "URL проверки доступности (URL-Test)",
                "Probe URL (URL-Test)",
            ),
            t,
        ));
        body.push(Self::bal_row(
            [
                ("https://www.gstatic.com/generate_204", "Gstatic (HTTPS)"),
                ("http://cp.cloudflare.com/generate_204", "Cloudflare (HTTP)"),
                (
                    "https://cp.cloudflare.com/generate_204",
                    "Cloudflare (HTTPS)",
                ),
                (
                    "http://connectivitycheck.gstatic.com/generate_204",
                    "Connectivity check",
                ),
            ]
            .into_iter()
            .enumerate()
            .map(|(i, (url, label))| {
                self.bal_chip(
                    format!("url-{i}"),
                    label.to_string(),
                    pf.balancer_url == url,
                    t,
                    cx,
                    move |this, window, cx| {
                        this.state.vpn_prefs.balancer_url = url.to_string();
                        this.bal_url_input_state
                            .update(cx, |st, cx| st.set_value(url, window, cx));
                    },
                )
            })
            .collect(),
        ));
        body.push(
            div()
                .w_full()
                .h(px(30.0))
                .child(styled_input(&self.bal_url_input_state, px(30.0), 11.0, t))
                .into_any_element(),
        );
        body.push(Self::bal_hint(
            self.tr(
                "Свой http/https адрес (200/204). Применяется по Enter.",
                "Custom http/https address (200/204). Applied on Enter.",
            ),
            t,
        ));

        // Sticky keys
        if pf.balancer_mode == "sticky" {
            body.push(Self::bal_title(
                self.tr(
                    "Ключи консистентного хеширования (Sticky)",
                    "Consistent-hash keys (Sticky)",
                ),
                t,
            ));
            body.push(Self::bal_row(
                [
                    ("domain", "Домен (SNI)", "Domain (SNI)"),
                    ("dest_ip", "IP назначения", "Destination IP"),
                    ("dest_port", "Порт", "Port"),
                    ("source_ip", "IP источника", "Source IP"),
                    ("process", "Процесс", "Process"),
                ]
                .into_iter()
                .map(|(key, ru, enl)| {
                    let active = pf.balancer_sticky_hash.iter().any(|x| x == key);
                    self.bal_chip(
                        format!("sticky-{key}"),
                        (if en { enl } else { ru }).to_string(),
                        active,
                        t,
                        cx,
                        move |this, _, _| {
                            let list = &mut this.state.vpn_prefs.balancer_sticky_hash;
                            if list.iter().any(|x| x == key) {
                                if list.len() > 1 {
                                    list.retain(|x| x != key);
                                }
                            } else {
                                list.push(key.to_string());
                            }
                        },
                    )
                })
                .collect(),
            ));
        }

        // Quota
        if pf.balancer_mode == "quota" {
            body.push(Self::bal_title(
                self.tr("Квота трафика на один узел", "Traffic quota per node"),
                t,
            ));
            body.push(Self::bal_row(
                [0u32, 100, 256, 512, 1024, 2048]
                    .into_iter()
                    .map(|q| {
                        let lbl = if q == 0 {
                            self.tr("Выкл", "Off").to_string()
                        } else if q >= 1024 {
                            if en {
                                format!("{} GB", q / 1024)
                            } else {
                                format!("{} ГБ", q / 1024)
                            }
                        } else if en {
                            format!("{q} MB")
                        } else {
                            format!("{q} МБ")
                        };
                        self.bal_chip(
                            format!("quota-{q}"),
                            lbl,
                            pf.balancer_quota_mib == q,
                            t,
                            cx,
                            move |this, _, _| this.state.vpn_prefs.balancer_quota_mib = q,
                        )
                    })
                    .collect(),
            ));
        }

        // Filters: countries
        body.push(Self::bal_title(
            self.tr("Исключить страны", "Exclude countries"),
            t,
        ));
        let mut country_chips: Vec<AnyElement> = balancer_country_presets()
            .map(|(code, title)| {
                let active = pf
                    .balancer_excluded_countries
                    .iter()
                    .any(|x| x.eq_ignore_ascii_case(code));
                let _ = title;
                let flag_opt = flag_image(&code.to_ascii_lowercase());
                div()
                    .id(SharedString::from(format!("balc-cc-{code}")))
                    .px(px(7.0))
                    .py(px(3.0))
                    .rounded(px(5.0))
                    .cursor_pointer()
                    .border_1()
                    .border_color(if active { t.accent_border } else { t.border })
                    .bg(if active { t.accent_bg } else { t.bg_elev })
                    .flex()
                    .items_center()
                    .gap(px(4.0))
                    .text_size(px(10.5))
                    .text_color(if active { t.accent } else { t.text_dim })
                    .on_click(cx.listener(move |this, _, window, cx| {
                        Self::bal_toggle_in(
                            &mut this.state.vpn_prefs.balancer_excluded_countries,
                            code,
                        );
                        let txt = this.state.vpn_prefs.balancer_excluded_countries.join(", ");
                        this.bal_words_input_state
                            .update(cx, |st, cx| st.set_value(txt, window, cx));
                        this.reconnect_if_active();
                        cx.notify();
                    }))
                    .when_some(flag_opt, |el, fimg| {
                        el.child(img(fimg).w(px(14.0)).h(px(10.0)).rounded(px(2.0)))
                    })
                    .child(code.to_string())
                    .into_any_element()
            })
            .collect();
        country_chips.push(self.bal_chip(
            "cc-reset".into(),
            self.tr("Сбросить", "Reset").to_string(),
            false,
            t,
            cx,
            |this, window, cx| {
                this.state.vpn_prefs.balancer_excluded_countries.clear();
                this.bal_words_input_state
                    .update(cx, |st, cx| st.set_value("", window, cx));
            },
        ));
        body.push(Self::bal_row(country_chips));
        body.push(
            div()
                .w_full()
                .h(px(30.0))
                .child(styled_input(&self.bal_words_input_state, px(30.0), 11.0, t))
                .into_any_element(),
        );
        body.push(Self::bal_hint(
            self.tr(
                "Коды стран или слова через запятую. Применяется по Enter.",
                "Country codes or words separated by commas. Applied on Enter.",
            ),
            t,
        ));

        // Filters: protocols
        body.push(Self::bal_title(
            self.tr("Исключить протоколы", "Exclude protocols"),
            t,
        ));
        let mut proto_chips: Vec<AnyElement> = [
            ("vless", "VLESS"),
            ("tewfai", "Tewfai"),
            ("wdtt", "WDTT / CSQTT"),
            ("vmess", "VMess"),
            ("trojan", "Trojan"),
            ("shadowsocks", "Shadowsocks"),
            ("hysteria2", "Hysteria 2"),
            ("tuic", "TUIC"),
            ("wireguard", "WireGuard / AWG"),
            ("anytls", "AnyTLS"),
            ("naive", "NaiveProxy"),
            ("snell", "Snell"),
            ("shadowtls", "ShadowTLS"),
            ("fptn", "FPTN"),
            ("masque", "MASQUE"),
            ("mieru", "Mieru"),
            ("trusttunnel", "TrustTunnel"),
            ("openconnect", "OpenConnect"),
            ("openvpn-client", "OpenVPN"),
            ("tailscale", "Tailscale"),
            ("mtproto", "MTProto"),
            ("ssh", "SSH"),
            ("socks", "SOCKS / HTTP"),
        ]
        .into_iter()
        .map(|(id, label)| {
            let active = pf.balancer_excluded_protocols.iter().any(|x| x == id);
            self.bal_chip(
                format!("proto-{id}"),
                label.to_string(),
                active,
                t,
                cx,
                move |this, _, _| {
                    Self::bal_toggle_in(&mut this.state.vpn_prefs.balancer_excluded_protocols, id)
                },
            )
        })
        .collect();
        proto_chips.push(self.bal_chip(
            "proto-reset".into(),
            self.tr("Сбросить", "Reset").to_string(),
            false,
            t,
            cx,
            |this, _, _| this.state.vpn_prefs.balancer_excluded_protocols.clear(),
        ));
        body.push(Self::bal_row(proto_chips));

        // Filters: RegExp
        body.push(Self::bal_title(
            self.tr("Фильтр по регулярному выражению (RegExp)", "RegExp filter"),
            t,
        ));
        body.push(Self::bal_hint(
            self.tr(
                "Оставить только серверы с нужным шаблоном или скрыть лишние. Применяется по Enter.",
                "Keep only matching servers or hide unwanted ones. Applied on Enter.",
            ),
            t,
        ));
        body.push(Self::bal_hint(self.tr("Включить:", "Include:"), t));
        body.push(
            div()
                .w_full()
                .h(px(30.0))
                .child(styled_input(
                    &self.bal_include_input_state,
                    px(30.0),
                    11.0,
                    t,
                ))
                .into_any_element(),
        );
        body.push(Self::bal_hint(self.tr("Исключить:", "Exclude:"), t));
        body.push(
            div()
                .w_full()
                .h(px(30.0))
                .child(styled_input(
                    &self.bal_exclude_input_state,
                    px(30.0),
                    11.0,
                    t,
                ))
                .into_any_element(),
        );
        body.push(Self::bal_row(vec![self.bal_chip(
            "re-reset".into(),
            self.tr("Сбросить RegExp", "Reset RegExp").to_string(),
            false,
            t,
            cx,
            |this, window, cx| {
                this.state.vpn_prefs.balancer_include_regex.clear();
                this.state.vpn_prefs.balancer_exclude_regex.clear();
                this.bal_include_input_state
                    .update(cx, |st, cx| st.set_value("", window, cx));
                this.bal_exclude_input_state
                    .update(cx, |st, cx| st.set_value("", window, cx));
            },
        )]));

        div()
            .id("modal-backdrop-balancer")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(12.0))
            .occlude()
            .bg(gpui::rgba(0x000000A6))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.modal = ModalKind::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px((m.width - 32.0).clamp(300.0, 660.0)))
                    .h(px(max_h.min(640.0)))
                    .p(px(16.0))
                    .rounded(px(14.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border_hi)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(
                                        self.tr("Настройки балансировщика", "Balancer settings"),
                                    ),
                            )
                            .child(
                                div()
                                    .id("btn-close-balancer-modal")
                                    .w(px(26.0))
                                    .h(px(26.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let mut changed = false;
                                        let u = this
                                            .bal_url_input_state
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if (u.starts_with("http://") || u.starts_with("https://"))
                                            && u != this.state.vpn_prefs.balancer_url
                                        {
                                            this.state.vpn_prefs.balancer_url = u;
                                            changed = true;
                                        }
                                        let inc = this
                                            .bal_include_input_state
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if inc != this.state.vpn_prefs.balancer_include_regex {
                                            this.state.vpn_prefs.balancer_include_regex = inc;
                                            changed = true;
                                        }
                                        let exc = this
                                            .bal_exclude_input_state
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if exc != this.state.vpn_prefs.balancer_exclude_regex {
                                            this.state.vpn_prefs.balancer_exclude_regex = exc;
                                            changed = true;
                                        }
                                        let words: Vec<String> = this
                                            .bal_words_input_state
                                            .read(cx)
                                            .value()
                                            .split(',')
                                            .map(|x| x.trim().to_string())
                                            .filter(|x| !x.is_empty())
                                            .collect();
                                        if words != this.state.vpn_prefs.balancer_excluded_countries
                                        {
                                            this.state.vpn_prefs.balancer_excluded_countries =
                                                words;
                                            changed = true;
                                        }
                                        if changed {
                                            this.reconnect_if_active();
                                        }
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/close.svg")
                                            .size(px(12.0))
                                            .text_color(t.text_dim),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("balancer-modal-scroll")
                            .flex_1()
                            .min_h(px(0.0))
                            .w_full()
                            .overflow_y_scrollbar()
                            .id("balancer-modal-scrollbar")
                            .child(div().w_full().flex().flex_col().gap(px(7.0)).children(body)),
                    ),
            )
            .into_any_element()
    }

    fn apply_node_picker_action(&mut self, action: String) {
        let Some(target) = self.node_picker_target.take() else {
            self.modal = ModalKind::None;
            return;
        };
        match target {
            NodePickerTarget::CatalogList(eid) => {
                self.state.list_modes.insert(eid, action);
                self.reconnect_if_active();
            }
            NodePickerTarget::CustomRuleEdit(rid) => {
                if let Some(rule) = self.state.custom_rules.iter_mut().find(|r| r.id == rid) {
                    rule.action = action;
                    self.reconnect_if_active();
                }
            }
            NodePickerTarget::CustomRuleDraft => {
                self.custom_rule_action = action;
            }
        }
        self.modal = ModalKind::None;
    }

    fn render_node_inspector_modal(
        &self,
        m: LayoutMetrics,
        t: Theme,
        max_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let en = self.is_en();
        let srv_opt = self
            .inspected_node_id
            .as_deref()
            .and_then(|id| self.state.servers.iter().find(|s| s.id == id))
            .cloned();

        let mut rows: Vec<(String, String)> = Vec::new();
        let mut bal_members: Vec<(String, String)> = Vec::new();
        let mut copy_uri = String::new();
        let mut node_id_for_ping = String::new();
        let mut is_active_connected = false;

        if let Some(srv) = srv_opt.as_ref() {
            copy_uri = srv.vless.clone();
            node_id_for_ping = srv.id.clone();
            is_active_connected = srv.id == self.state.active_id && self.vpn_status == "connected";
            rows.push((
                self.tr("Название", "Name").to_string(),
                if self.state.vpn_prefs.privacy_mode {
                    crate::privacy::mask_token(&srv.name)
                } else {
                    srv.name.clone()
                },
            ));
            rows.push((
                self.tr("Страна", "Country").to_string(),
                self.country_title(&srv.country).to_string(),
            ));
            rows.push((
                self.tr("Протокол", "Protocol").to_string(),
                detect_protocol_badge(&srv.vless).to_string(),
            ));
            let source_lbl = match &srv.sub_id {
                Some(sub) => format!("{} ({sub})", self.tr("Подписка", "Subscription")),
                None => self.tr("Добавлен вручную", "Added manually").to_string(),
            };
            rows.push((self.tr("Источник", "Source").to_string(), source_lbl));

            let stale_thresh = (self.state.auto_ping.interval_s * 2).max(300);
            let (_, _, ping_lbl) = ping_badge_style(
                srv.ping_ms,
                srv.ping_at,
                now_unix_secs(),
                stale_thresh,
                en,
                false,
                t,
            );
            rows.push((
                self.tr("Прямой пинг (TCP/ICMP)", "Direct Ping (TCP/ICMP)")
                    .to_string(),
                ping_lbl,
            ));

            if srv.is_balancer {
                if let Some(bal) = decode_balancer_uri(&srv.vless) {
                    rows.push((
                        self.tr("Стратегия", "Strategy").to_string(),
                        format!(
                            "{} ({})",
                            balancer_mode_short_label(&bal.mode, en),
                            bal.mode
                        ),
                    ));
                    rows.push((
                        self.tr("URL проверки", "Probe URL").to_string(),
                        bal.url.clone(),
                    ));
                    rows.push((
                        self.tr("Интервал / Допуск", "Interval / Tolerance")
                            .to_string(),
                        format!("{} / {} ms (Top-{})", bal.interval, bal.tolerance, bal.pool),
                    ));
                    rows.push((
                        self.tr("Участников", "Members").to_string(),
                        bal.members.len().to_string(),
                    ));
                    for mem in bal.members {
                        let ep = extract_host_port_from_uri(&mem.vless)
                            .map(|(h, p)| {
                                if self.state.vpn_prefs.privacy_mode {
                                    format!("{}:{p}", crate::privacy::mask_host(&h))
                                } else {
                                    format!("{h}:{p}")
                                }
                            })
                            .unwrap_or_else(|| detect_protocol_badge(&mem.vless).to_string());
                        let mname = if self.state.vpn_prefs.privacy_mode {
                            crate::privacy::mask_token(&mem.name)
                        } else {
                            mem.name
                        };
                        bal_members.push((mname, ep));
                    }
                }
            } else {
                match parse_node_uri(&srv.vless) {
                    Ok(doc) => {
                        let ty = doc.get("type").and_then(Value::as_str).unwrap_or("-");
                        rows.push(("Core type".to_string(), ty.to_string()));
                        if let Some(flavor) = doc
                            .get("flavor")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            rows.push(("Flavor".to_string(), flavor.to_string()));
                        }
                        if let Some(host) = doc.get("server").and_then(Value::as_str) {
                            let port = doc.get("server_port").and_then(Value::as_u64).unwrap_or(0);
                            let disp = if self.state.vpn_prefs.privacy_mode {
                                crate::privacy::mask_host(host)
                            } else {
                                host.to_string()
                            };
                            rows.push((
                                self.tr("Адрес : Порт", "Server : Port").to_string(),
                                format!("{disp}:{port}"),
                            ));
                        } else if let Some(peers) = doc.get("peers").and_then(Value::as_array)
                            && let Some(first) = peers.first()
                            && let Some(addr) = first.get("address").and_then(Value::as_str)
                        {
                            let port = first.get("port").and_then(Value::as_u64).unwrap_or(0);
                            let disp = if self.state.vpn_prefs.privacy_mode {
                                crate::privacy::mask_host(addr)
                            } else {
                                addr.to_string()
                            };
                            rows.push((
                                self.tr("Конечная точка", "Endpoint").to_string(),
                                format!("{disp}:{port}"),
                            ));
                        }
                        if let Some(net) = doc.get("network").and_then(Value::as_str) {
                            rows.push(("Network".to_string(), net.to_string()));
                        }
                        if let Some(flow) = doc
                            .get("flow")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                        {
                            rows.push(("Flow".to_string(), flow.to_string()));
                        }
                        if let Some(tr) = doc.get("transport").and_then(Value::as_object) {
                            let tt = tr.get("type").and_then(Value::as_str).unwrap_or("-");
                            rows.push(("Transport".to_string(), tt.to_string()));
                            if let Some(path) = tr.get("path").and_then(Value::as_str) {
                                rows.push(("Transport path".to_string(), path.to_string()));
                            }
                            if let Some(sn) = tr.get("service_name").and_then(Value::as_str) {
                                rows.push(("gRPC service".to_string(), sn.to_string()));
                            }
                            if let Some(h) = tr.get("host").and_then(Value::as_str) {
                                rows.push(("Transport host".to_string(), h.to_string()));
                            }
                        }
                        if let Some(tls) = doc.get("tls").and_then(Value::as_object) {
                            let enabled =
                                tls.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                            rows.push((
                                "TLS".to_string(),
                                if enabled { "enabled" } else { "disabled" }.to_string(),
                            ));
                            if let Some(sni) = tls.get("server_name").and_then(Value::as_str) {
                                rows.push(("SNI".to_string(), sni.to_string()));
                            }
                            if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                                let vals: Vec<&str> =
                                    alpn.iter().filter_map(Value::as_str).collect();
                                if !vals.is_empty() {
                                    rows.push(("ALPN".to_string(), vals.join(", ")));
                                }
                            }
                            if let Some(fp) = tls
                                .get("utls")
                                .and_then(|u| u.get("fingerprint"))
                                .and_then(Value::as_str)
                            {
                                rows.push(("uTLS Fingerprint".to_string(), fp.to_string()));
                            }
                            if let Some(pbk) = tls
                                .get("reality")
                                .and_then(|r| r.get("public_key"))
                                .and_then(Value::as_str)
                            {
                                rows.push(("Reality PBK".to_string(), mask_secret(pbk)));
                            }
                        }
                        for (k, lbl) in [
                            ("uuid", "UUID"),
                            ("password", "Password"),
                            ("secret", "Secret"),
                            ("private_key", "Private Key"),
                        ] {
                            if let Some(val) = doc.get(k).and_then(Value::as_str)
                                && !val.is_empty()
                            {
                                rows.push((lbl.to_string(), mask_secret(val)));
                            }
                        }
                    }
                    Err(e) => {
                        rows.push((self.tr("Ошибка разбора", "Parse Error").to_string(), e));
                    }
                }
            }
        }

        div()
            .id("modal-backdrop-node-inspector")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(12.0))
            .occlude()
            .bg(gpui::rgba(0x000000A6))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.modal = ModalKind::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px((m.width - 32.0).clamp(300.0, 560.0)))
                    .max_h(px(max_h.min(620.0)))
                    .p(px(16.0))
                    .rounded(px(14.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border_hi)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr("Параметры узла", "Node Inspector")),
                            )
                            .child(
                                div()
                                    .id("btn-close-inspector-modal")
                                    .w(px(26.0))
                                    .h(px(26.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/close.svg")
                                            .size(px(12.0))
                                            .text_color(t.text_dim),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("node-inspector-scroll")
                            .flex_1()
                            .min_h(px(0.0))
                            .w_full()
                            .overflow_y_scrollbar()
                            .id("node-inspector-scrollbar")
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_col()
                                    .gap(px(5.0))
                                    .children(rows.into_iter().map(|(k, v)| {
                                        div()
                                            .w_full()
                                            .px(px(10.0))
                                            .py(px(6.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(10.0))
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .text_size(px(10.5))
                                                    .text_color(t.text_dim)
                                                    .child(k),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .truncate()
                                                    .text_size(px(11.0))
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .text_color(t.text)
                                                    .child(v),
                                            )
                                    }))
                                    .when(!bal_members.is_empty(), |el| {
                                        el.child(
                                            div()
                                                .pt(px(6.0))
                                                .text_size(px(10.5))
                                                .font_weight(FontWeight::BOLD)
                                                .text_color(t.text_soft)
                                                .child(self.tr("Состав пула", "Pool Members")),
                                        )
                                        .children(
                                            bal_members.into_iter().map(|(mname, mep)| {
                                                div()
                                                    .w_full()
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(5.0))
                                                    .bg(t.bg_elev)
                                                    .flex()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap(px(6.0))
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w(px(0.0))
                                                            .truncate()
                                                            .text_size(px(10.5))
                                                            .text_color(t.text)
                                                            .child(mname),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_shrink_0()
                                                            .text_size(px(10.0))
                                                            .text_color(t.text_dim)
                                                            .child(mep),
                                                    )
                                            }),
                                        )
                                    })
                                    .children(self.render_tailscale_inspector_section(
                                        &srv_opt,
                                        is_active_connected,
                                        t,
                                        cx,
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_end()
                            .gap(px(6.0))
                            .when(is_active_connected, |el| {
                                el.child(
                                    div()
                                        .id("btn-insp-https")
                                        .px(px(10.0))
                                        .py(px(6.0))
                                        .rounded(px(6.0))
                                        .bg(t.green_bg)
                                        .border_1()
                                        .border_color(t.green_border)
                                        .cursor_pointer()
                                        .text_size(px(11.0))
                                        .text_color(t.green)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.trigger_https_probe();
                                            cx.notify();
                                        }))
                                        .child(self.tr("Тест HTTPS", "Test HTTPS")),
                                )
                            })
                            .child(
                                div()
                                    .id("btn-insp-ping")
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if !node_id_for_ping.is_empty() {
                                            this.ping_single_node(node_id_for_ping.clone());
                                        }
                                        cx.notify();
                                    }))
                                    .child(self.tr("Замерить пинг", "Measure Ping")),
                            )
                            .child(
                                div()
                                    .id("btn-insp-copy")
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(t.accent)
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.on_accent)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if !copy_uri.is_empty() {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy_uri.clone(),
                                            ));
                                            this.show_toast(
                                                this.tr("Ссылка скопирована", "URI copied"),
                                            );
                                        }
                                        cx.notify();
                                    }))
                                    .child(self.tr("Скопировать URI", "Copy URI")),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_edit_balancer_modal(
        &self,
        m: LayoutMetrics,
        t: Theme,
        max_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let en = self.is_en();
        let is_creating = self.editing_balancer_id.is_none();
        let min_keep = if is_creating { 0 } else { 2 };
        let selected_rm_cnt = self.edit_bal_selected_remove.len();
        let can_batch_remove = selected_rm_cnt > 0
            && self.edit_bal_members.len().saturating_sub(selected_rm_cnt) >= min_keep;
        let present_uris: HashSet<&str> = self
            .edit_bal_members
            .iter()
            .map(|mem| mem.vless.as_str())
            .collect();
        let available_to_add: Vec<&ServerNode> = self
            .state
            .servers
            .iter()
            .filter(|s| {
                !s.is_balancer
                    && !is_mtproto_uri(&s.vless)
                    && !present_uris.contains(s.vless.as_str())
            })
            .collect();
        const MODES: [(&str, &str, &str); 12] = [
            ("stability", "Стабильность (EWMA)", "Stability (EWMA)"),
            ("least_test", "Мин. пинг (Least RTT)", "Least RTT"),
            ("failover", "Резерв (Failover)", "Failover"),
            ("round_robin", "По кругу (RR)", "Round Robin"),
            ("weighted", "Взвешенный", "Weighted"),
            ("least_load", "Мин. нагрузка", "Least Load"),
            ("sticky", "Липкие сессии", "Sticky"),
            ("hedged", "Параллельный (Hedged)", "Hedged"),
            ("throughput", "Пик. скорость", "Throughput"),
            ("passive", "Пассивный", "Passive"),
            ("priority", "Приоритетный", "Priority"),
            ("quota", "Квота трафика", "Quota"),
        ];

        div()
            .id("modal-backdrop-edit-balancer")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(12.0))
            .occlude()
            .bg(gpui::rgba(0x000000A6))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.modal = ModalKind::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px((m.width - 32.0).clamp(320.0, 580.0)))
                    .max_h(px(max_h.min(640.0)))
                    .p(px(16.0))
                    .rounded(px(14.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border_hi)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(if is_creating {
                                        self.tr("Создание балансировщика", "Create Balancer")
                                    } else {
                                        self.tr(
                                            "Редактирование балансировщика",
                                            "Edit Balancer",
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-close-edit-bal")
                                    .w(px(26.0))
                                    .h(px(26.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/close.svg")
                                            .size(px(12.0))
                                            .text_color(t.text_dim),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .id("edit-bal-scroll")
                            .flex_1()
                            .min_h(px(0.0))
                            .w_full()
                            .overflow_y_scrollbar()
                            .id("edit-bal-scrollbar")
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_col()
                                    .gap(px(8.0))
                                    .child(Self::bal_title(self.tr("Название", "Name"), t))
                                    .child(div().w_full().h(px(30.0)).child(styled_input(
                                        &self.edit_bal_name_input,
                                        px(30.0),
                                        11.5,
                                        t,
                                    )))
                                    .child(Self::bal_title(
                                        self.tr("Стратегия балансировки", "Balancing Strategy"),
                                        t,
                                    ))
                                    .child(Self::bal_row(
                                        MODES
                                            .into_iter()
                                            .map(|(code, ru, enl)| {
                                                let active = self.edit_bal_mode == code;
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "edit-bal-mode-{code}"
                                                    )))
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .cursor_pointer()
                                                    .bg(if active {
                                                        t.accent_bg
                                                    } else {
                                                        t.bg_elev
                                                    })
                                                    .border_1()
                                                    .border_color(if active {
                                                        t.accent_border
                                                    } else {
                                                        t.border
                                                    })
                                                    .text_size(px(10.5))
                                                    .text_color(if active {
                                                        t.accent
                                                    } else {
                                                        t.text_soft
                                                    })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.edit_bal_mode = code.to_string();
                                                        cx.notify();
                                                    }))
                                                    .child(if en { enl } else { ru })
                                                    .into_any_element()
                                            })
                                            .collect(),
                                    ))
                                    .child(Self::bal_title(
                                        self.tr("Интервал и допуск", "Interval & Tolerance"),
                                        t,
                                    ))
                                    .child(Self::bal_row(
                                        ["15s", "30s", "1m", "3m", "5m", "10m"]
                                            .into_iter()
                                            .map(|iv| {
                                                let active = self.edit_bal_interval == iv;
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "edit-bal-iv-{iv}"
                                                    )))
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .cursor_pointer()
                                                    .bg(if active {
                                                        t.accent_bg
                                                    } else {
                                                        t.bg_elev
                                                    })
                                                    .border_1()
                                                    .border_color(if active {
                                                        t.accent_border
                                                    } else {
                                                        t.border
                                                    })
                                                    .text_size(px(10.5))
                                                    .text_color(if active {
                                                        t.accent
                                                    } else {
                                                        t.text_soft
                                                    })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.edit_bal_interval = iv.to_string();
                                                        cx.notify();
                                                    }))
                                                    .child(iv)
                                                    .into_any_element()
                                            })
                                            .collect(),
                                    ))
                                    .child(Self::bal_row(
                                        [30u32, 50, 80, 120, 200]
                                            .into_iter()
                                            .map(|tol| {
                                                let active = self.edit_bal_tolerance == tol;
                                                div()
                                                    .id(SharedString::from(format!(
                                                        "edit-bal-tol-{tol}"
                                                    )))
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .cursor_pointer()
                                                    .bg(if active {
                                                        t.accent_bg
                                                    } else {
                                                        t.bg_elev
                                                    })
                                                    .border_1()
                                                    .border_color(if active {
                                                        t.accent_border
                                                    } else {
                                                        t.border
                                                    })
                                                    .text_size(px(10.5))
                                                    .text_color(if active {
                                                        t.accent
                                                    } else {
                                                        t.text_soft
                                                    })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.edit_bal_tolerance = tol;
                                                        cx.notify();
                                                    }))
                                                    .child(format!("{tol} ms"))
                                                    .into_any_element()
                                            })
                                            .collect(),
                                    ))
                                    .child(
                                        div()
                                            .w_full()
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(8.0))
                                            .child(Self::bal_title(
                                                if en {
                                                    "Pool Members"
                                                } else {
                                                    "Участники пула"
                                                },
                                                t,
                                            ))
                                            .when(selected_rm_cnt > 0, |el| {
                                                el.child(
                                                    div()
                                                        .id("btn-edit-bal-rm-selected")
                                                        .px(px(8.0))
                                                        .py(px(3.0))
                                                        .rounded(px(5.0))
                                                        .cursor_pointer()
                                                        .bg(if can_batch_remove {
                                                            t.red_bg
                                                        } else {
                                                            t.bg_elev
                                                        })
                                                        .border_1()
                                                        .border_color(if can_batch_remove {
                                                            t.red_border
                                                        } else {
                                                            t.border
                                                        })
                                                        .text_size(px(10.0))
                                                        .text_color(if can_batch_remove {
                                                            t.red
                                                        } else {
                                                            t.text_dim
                                                        })
                                                        .on_click(cx.listener(
                                                            move |this, _, _, cx| {
                                                                let keep_min = if this
                                                                    .editing_balancer_id
                                                                    .is_none()
                                                                {
                                                                    0
                                                                } else {
                                                                    2
                                                                };
                                                                let rm_cnt = this
                                                                    .edit_bal_selected_remove
                                                                    .len();
                                                                if this
                                                                    .edit_bal_members
                                                                    .len()
                                                                    .saturating_sub(rm_cnt)
                                                                    < keep_min
                                                                {
                                                                    this.show_error_toast(
                                                                        this.tr(
                                                                            "В балансировщике должно остаться минимум 2 узла",
                                                                            "At least 2 nodes must remain in balancer",
                                                                        ),
                                                                    );
                                                                    return;
                                                                }
                                                                let to_rm = std::mem::take(
                                                                    &mut this.edit_bal_selected_remove,
                                                                );
                                                                let mut idx = 0usize;
                                                                this.edit_bal_members.retain(|_| {
                                                                    let keep =
                                                                        !to_rm.contains(&idx);
                                                                    idx += 1;
                                                                    keep
                                                                });
                                                                cx.notify();
                                                            },
                                                        ))
                                                        .child(if en {
                                                            format!("Remove ({selected_rm_cnt})")
                                                        } else {
                                                            format!("Удалить ({selected_rm_cnt})")
                                                        }),
                                                )
                                            }),
                                    )
                                    .children(self.edit_bal_members.iter().enumerate().map(
                                        |(idx, mem)| {
                                            let checked =
                                                self.edit_bal_selected_remove.contains(&idx);
                                            div()
                                                .id(SharedString::from(format!(
                                                    "edit-bal-mem-{idx}"
                                                )))
                                                .w_full()
                                                .px(px(8.0))
                                                .py(px(5.0))
                                                .rounded(px(6.0))
                                                .bg(if checked { t.red_bg } else { t.bg_elev })
                                                .border_1()
                                                .border_color(if checked {
                                                    t.red_border
                                                } else {
                                                    t.border
                                                })
                                                .cursor_pointer()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(6.0))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if !this.edit_bal_selected_remove.remove(&idx) {
                                                        this.edit_bal_selected_remove.insert(idx);
                                                    }
                                                    cx.notify();
                                                }))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w(px(0.0))
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(6.0))
                                                        .child(
                                                            div()
                                                                .w(px(16.0))
                                                                .h(px(16.0))
                                                                .rounded(px(4.0))
                                                                .bg(if checked {
                                                                    t.red_bg
                                                                } else {
                                                                    t.bg_card
                                                                })
                                                                .border_1()
                                                                .border_color(if checked {
                                                                    t.red
                                                                } else {
                                                                    t.border_hi
                                                                })
                                                                .flex()
                                                                .items_center()
                                                                .justify_center()
                                                                .when(checked, |cel| {
                                                                    cel.child(
                                                                        svg()
                                                                            .path("icons/check.svg")
                                                                            .size(px(10.0))
                                                                            .text_color(t.red),
                                                                    )
                                                                }),
                                                        )
                                                        .child(render_flag_badge(
                                                            &mem.country,
                                                            16.0,
                                                            t,
                                                        ))
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w(px(0.0))
                                                                .truncate()
                                                                .text_size(px(11.0))
                                                                .text_color(t.text)
                                                                .child(mem.name.clone()),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_size(px(9.5))
                                                        .text_color(t.text_dim)
                                                        .child(detect_protocol_badge(&mem.vless)),
                                                )
                                        },
                                    ))
                                    .when(!available_to_add.is_empty(), |el| {
                                        el.child(Self::bal_title(
                                            self.tr(
                                                "Добавить узлы в пул",
                                                "Add Nodes to Pool",
                                            ),
                                            t,
                                        ))
                                        .children(available_to_add.into_iter().map(|srv| {
                                            let add_mem = BalancerMember {
                                                name: srv.name.clone(),
                                                vless: srv.vless.clone(),
                                                country: srv.country.clone(),
                                            };
                                            let proto = detect_protocol_badge(&srv.vless);
                                            div()
                                                .id(SharedString::from(format!(
                                                    "edit-bal-add-{}",
                                                    srv.id
                                                )))
                                                .w_full()
                                                .px(px(8.0))
                                                .py(px(5.0))
                                                .rounded(px(6.0))
                                                .bg(t.bg_card)
                                                .border_1()
                                                .border_color(t.border)
                                                .cursor_pointer()
                                                .hover(|s| s.bg(t.bg_hover))
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(6.0))
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    if !this
                                                        .edit_bal_members
                                                        .iter()
                                                        .any(|m| m.vless == add_mem.vless)
                                                    {
                                                        this.edit_bal_members.push(add_mem.clone());
                                                        this.edit_bal_selected_remove.clear();
                                                    }
                                                    cx.notify();
                                                }))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w(px(0.0))
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(6.0))
                                                        .child(render_flag_badge(
                                                            &srv.country,
                                                            16.0,
                                                            t,
                                                        ))
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_w(px(0.0))
                                                                .truncate()
                                                                .text_size(px(11.0))
                                                                .text_color(t.text)
                                                                .child(if self.state.vpn_prefs.privacy_mode {
                                                                    crate::privacy::mask_token(&srv.name)
                                                                } else {
                                                                    srv.name.clone()
                                                                }),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .flex()
                                                        .items_center()
                                                        .gap(px(6.0))
                                                        .child(
                                                            div()
                                                                .text_size(px(9.5))
                                                                .text_color(t.text_dim)
                                                                .child(proto),
                                                        )
                                                        .child(
                                                            svg()
                                                                .path("icons/plus.svg")
                                                                .size(px(12.0))
                                                                .text_color(t.accent),
                                                        ),
                                                )
                                        }))
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-cancel-edit-bal")
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .text_color(t.text_dim)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(self.tr("Отмена", "Cancel")),
                            )
                            .child(
                                div()
                                    .id("btn-save-edit-bal")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(t.accent)
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.on_accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let members = this.edit_bal_members.clone();
                                        if members.len() < 2 {
                                            this.show_error_toast(this.tr(
                                                "Для балансировщика требуется минимум 2 узла",
                                                "At least 2 nodes are required for a balancer",
                                            ));
                                            return;
                                        }
                                        let typed_name = this
                                            .edit_bal_name_input
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        let mode = this.edit_bal_mode.clone();
                                        let interval = this.edit_bal_interval.clone();
                                        let tolerance = this.edit_bal_tolerance;
                                        let pool = this.edit_bal_pool;
                                        if let Some(bal_id) = this.editing_balancer_id.clone() {
                                            let mut updated_active = false;
                                            if let Some(srv) = this
                                                .state
                                                .servers
                                                .iter_mut()
                                                .find(|s| s.id == bal_id)
                                            {
                                                let old = decode_balancer_uri(&srv.vless);
                                                let final_name = if typed_name.is_empty() {
                                                    srv.name.clone()
                                                } else {
                                                    typed_name
                                                };
                                                let payload = BalancerPayload {
                                                    name: final_name.clone(),
                                                    mode: mode.clone(),
                                                    url: old
                                                        .as_ref()
                                                        .map(|o| o.url.clone())
                                                        .unwrap_or_else(|| {
                                                            this.state
                                                                .vpn_prefs
                                                                .balancer_url
                                                                .clone()
                                                        }),
                                                    interval,
                                                    tolerance,
                                                    pool,
                                                    pool_tolerance: old
                                                        .as_ref()
                                                        .map(|o| o.pool_tolerance)
                                                        .unwrap_or(tolerance),
                                                    sticky_hash: old
                                                        .as_ref()
                                                        .map(|o| o.sticky_hash.clone())
                                                        .unwrap_or_else(|| {
                                                            this.state
                                                                .vpn_prefs
                                                                .balancer_sticky_hash
                                                                .clone()
                                                        }),
                                                    quota_mib: old
                                                        .as_ref()
                                                        .map(|o| o.quota_mib)
                                                        .unwrap_or(
                                                            this.state.vpn_prefs.balancer_quota_mib,
                                                        ),
                                                    members: members.clone(),
                                                };
                                                srv.name = final_name;
                                                srv.vless = encode_balancer_uri(&payload);
                                                srv.balancer_mode = Some(mode);
                                                srv.member_count = Some(members.len());
                                                updated_active = this.state.active_id == bal_id;
                                            }
                                            if updated_active {
                                                this.reconnect_if_active();
                                            } else {
                                                this.state.save();
                                            }
                                            this.show_toast(this.tr(
                                                "Балансировщик обновлён",
                                                "Balancer updated",
                                            ));
                                        } else {
                                            let final_name = if typed_name.is_empty() {
                                                if this.is_en() {
                                                    format!(
                                                        "Smart Balancer ({mode}, {} nodes)",
                                                        members.len()
                                                    )
                                                } else {
                                                    format!(
                                                        "Балансировщик ({mode}, {} узлов)",
                                                        members.len()
                                                    )
                                                }
                                            } else {
                                                typed_name
                                            };
                                            let payload = BalancerPayload {
                                                name: final_name.clone(),
                                                mode: mode.clone(),
                                                url: this.state.vpn_prefs.balancer_url.clone(),
                                                interval,
                                                tolerance,
                                                pool,
                                                pool_tolerance: tolerance,
                                                sticky_hash: this
                                                    .state
                                                    .vpn_prefs
                                                    .balancer_sticky_hash
                                                    .clone(),
                                                quota_mib: this.state.vpn_prefs.balancer_quota_mib,
                                                members: members.clone(),
                                            };
                                            let id = gen_unique_id("bal");
                                            this.state.servers.insert(
                                                0,
                                                ServerNode {
                                                    id: id.clone(),
                                                    name: final_name,
                                                    vless: encode_balancer_uri(&payload),
                                                    country: "xx".to_string(),
                                                    sub_id: None,
                                                    is_balancer: true,
                                                    balancer_mode: Some(mode),
                                                    member_count: Some(members.len()),
                                                    ping_ms: None,
                                                    ping_at: None,
                                                    alive: Some(true),
                                                },
                                            );
                                            this.state.active_id = id;
                                            this.reconnect_if_active();
                                            this.show_toast(this.tr(
                                                "Балансировщик создан",
                                                "Balancer created",
                                            ));
                                        }
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(self.tr("Сохранить", "Save")),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_node_picker_modal(
        &self,
        m: LayoutMetrics,
        t: Theme,
        max_h: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let is_catalog = matches!(
            self.node_picker_target,
            Some(NodePickerTarget::CatalogList(_))
        );
        let current_action = match &self.node_picker_target {
            Some(NodePickerTarget::CatalogList(eid)) => self
                .state
                .list_modes
                .get(eid)
                .cloned()
                .unwrap_or_else(|| "off".to_string()),
            Some(NodePickerTarget::CustomRuleEdit(rid)) => self
                .state
                .custom_rules
                .iter()
                .find(|r| r.id == *rid)
                .map(|r| r.action.clone())
                .unwrap_or_else(|| "vpn".to_string()),
            Some(NodePickerTarget::CustomRuleDraft) => self.custom_rule_action.clone(),
            None => String::new(),
        };

        let mut quick_actions = Vec::new();
        if is_catalog {
            quick_actions.push(("off", self.tr("Выкл", "Off")));
        }
        quick_actions.extend([
            ("vpn", self.tr("Туннель", "Tunnel")),
            ("desync", "Desync"),
            ("direct", self.tr("Прямой", "Direct")),
            ("block", self.tr("Блок", "Block")),
        ]);

        div()
            .id("modal-backdrop-node-picker")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(12.0))
            .occlude()
            .bg(gpui::rgba(0x000000A6))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.node_picker_target = None;
                    this.modal = ModalKind::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px((m.width - 32.0).clamp(300.0, 520.0)))
                    .max_h(px(max_h.min(580.0)))
                    .p(px(16.0))
                    .rounded(px(14.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border_hi)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(14.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr(
                                        "Выбор маршрута / узла для правила",
                                        "Choose Route / Node for Rule",
                                    )),
                            )
                            .child(
                                div()
                                    .id("btn-close-node-picker")
                                    .w(px(26.0))
                                    .h(px(26.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .cursor_pointer()
                                    .hover(|s| s.bg(t.bg_hover))
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.node_picker_target = None;
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(
                                        svg()
                                            .path("icons/close.svg")
                                            .size(px(12.0))
                                            .text_color(t.text_dim),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex_shrink_0()
                            .flex()
                            .flex_wrap()
                            .gap(px(6.0))
                            .children(quick_actions.into_iter().map(|(act, lbl)| {
                                let active = current_action == act;
                                div()
                                    .id(SharedString::from(format!("np-act-{act}")))
                                    .px(px(9.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .cursor_pointer()
                                    .bg(if active { t.accent_bg } else { t.bg_elev })
                                    .border_1()
                                    .border_color(if active { t.accent_border } else { t.border })
                                    .text_size(px(11.0))
                                    .text_color(if active { t.accent } else { t.text_soft })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.apply_node_picker_action(act.to_string());
                                        cx.notify();
                                    }))
                                    .child(lbl)
                            })),
                    )
                    .child(
                        div()
                            .id("node-picker-scroll")
                            .flex_1()
                            .min_h(px(0.0))
                            .w_full()
                            .overflow_y_scrollbar()
                            .id("node-picker-scrollbar")
                            .child(
                                div()
                                    .w_full()
                                    .flex()
                                    .flex_col()
                                    .gap(px(5.0))
                                    .when(self.state.servers.is_empty(), |el| {
                                        el.child(
                                            div()
                                                .p(px(12.0))
                                                .text_size(px(11.0))
                                                .text_color(t.text_dim)
                                                .child(self.tr(
                                                    "Список узлов пуст. Добавьте серверы во вкладке «Узлы».",
                                                    "No nodes available. Add servers in the Nodes tab.",
                                                )),
                                        )
                                    })
                                    .children(self.state.servers.iter().map(|srv| {
                                        let node_act = format!("NODE_{}", srv.id);
                                        let is_sel = current_action == node_act;
                                        let proto = detect_protocol_badge(&srv.vless);
                                        div()
                                            .id(SharedString::from(format!("np-srv-{}", srv.id)))
                                            .w_full()
                                            .px(px(10.0))
                                            .py(px(7.0))
                                            .rounded(px(8.0))
                                            .cursor_pointer()
                                            .bg(if is_sel { t.accent_bg } else { t.bg_elev })
                                            .border_1()
                                            .border_color(if is_sel {
                                                t.accent_border
                                            } else {
                                                t.border
                                            })
                                            .hover(|s| s.bg(t.bg_hover))
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .gap(px(8.0))
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.apply_node_picker_action(node_act.clone());
                                                cx.notify();
                                            }))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w(px(0.0))
                                                    .flex()
                                                    .items_center()
                                                    .gap(px(8.0))
                                                    .child(render_flag_badge(&srv.country, 18.0, t))
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w(px(0.0))
                                                            .truncate()
                                                            .text_size(px(11.5))
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(t.text)
                                                            .child(if self.state.vpn_prefs.privacy_mode {
                                                                crate::privacy::mask_token(&srv.name)
                                                            } else {
                                                                srv.name.clone()
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .text_size(px(10.0))
                                                    .text_color(t.text_dim)
                                                    .child(proto),
                                            )
                                    })),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_rename_node_modal(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        div()
            .id("modal-backdrop-rename-node")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(12.0))
            .occlude()
            .bg(gpui::rgba(0x000000A6))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.modal = ModalKind::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .w(px((m.width - 32.0).clamp(280.0, 420.0)))
                    .p(px(16.0))
                    .rounded(px(14.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border_hi)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .text_size(px(14.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text)
                            .child(self.tr("Переименовать узел", "Rename Node")),
                    )
                    .child(div().w_full().h(px(32.0)).child(styled_input(
                        &self.rename_node_input,
                        px(32.0),
                        12.0,
                        t,
                    )))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-cancel-rename-node")
                                    .px(px(10.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .text_color(t.text_dim)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(self.tr("Отмена", "Cancel")),
                            )
                            .child(
                                div()
                                    .id("btn-save-rename-node")
                                    .px(px(12.0))
                                    .py(px(6.0))
                                    .rounded(px(6.0))
                                    .bg(t.accent)
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.on_accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let new_name = this
                                            .rename_node_input
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if !new_name.is_empty()
                                            && let Some(nid) = this.renaming_node_id.clone()
                                            && let Some(srv) =
                                                this.state.servers.iter_mut().find(|s| s.id == nid)
                                        {
                                            srv.name = new_name.clone();
                                            if matches!(srv.country.as_str(), "xx" | "auto" | "") {
                                                let cc = detect_country_code(&new_name);
                                                if cc != "xx" {
                                                    srv.country = cc;
                                                }
                                            }
                                            this.state.save();
                                            this.show_toast(
                                                this.tr("Узел переименован", "Node renamed"),
                                            );
                                        }
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child(self.tr("Сохранить", "Save")),
                            ),
                    ),
            )
            .into_any_element()
    }

    fn render_modal_overlay(
        &self,
        m: LayoutMetrics,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let modal_max_h = (m.height - 48.0).max(260.0);
        match self.modal {
            ModalKind::None => None,
            ModalKind::Balancer => Some(self.render_balancer_modal(m, t, modal_max_h, cx)),
            ModalKind::NodeInspector => {
                Some(self.render_node_inspector_modal(m, t, modal_max_h, cx))
            }
            ModalKind::EditBalancer => {
                Some(self.render_edit_balancer_modal(m, t, modal_max_h, cx))
            }
            ModalKind::NodePicker => Some(self.render_node_picker_modal(m, t, modal_max_h, cx)),
            ModalKind::RenameNode => Some(self.render_rename_node_modal(m, t, cx)),
            ModalKind::AddOpenConnect => Some(self.render_openconnect_quick_modal(m, t, modal_max_h, cx)),
            ModalKind::Subscriptions => Some(
                div()
                    .id("modal-backdrop-subs")
                    .absolute()
                    .top_0()
                    .left_0()
                    .size_full()
                    .p(px(12.0))
                    .occlude()
                    .bg(gpui::rgba(0x000000A6))
                    .flex()
                    .items_center()
                    .justify_center()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.vpn.stop_logs_ws();
                            this.modal = ModalKind::None;
                            cx.notify();
                        }),
                    )
                    .child(
                        div()
                            .w(px((m.width - 32.0).clamp(300.0, 620.0)))
                            .max_h(px(modal_max_h.min(520.0)))
                            .p(px(16.0))
                            .rounded(px(14.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border_hi)
                            .flex()
                            .flex_col()
                            .gap(px(10.0))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .child(
                                div()
                                    .w_full()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(14.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Управление подписками и контейнерами",
                                                "Manage Subscriptions & Containers",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .id("btn-close-subs-modal")
                                            .w(px(26.0))
                                            .h(px(26.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.modal = ModalKind::None;
                                                cx.notify();
                                            }))
                                            .child(
                                                svg()
                                                    .path("icons/close.svg")
                                                    .size(px(12.0))
                                                    .text_color(t.text_dim),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex_shrink_0()
                                    .flex()
                                    .gap(px(8.0))
                                    .child({
                                        let view_entity = cx.entity().clone();
                                        let sub_url_entity = self.sub_url_input_state.clone();
                                        div().id("input-sub-url").flex_1().h(px(32.0)).child(
                                            styled_input(
                                                &self.sub_url_input_state,
                                                px(32.0),
                                                11.5,
                                                t,
                                            )
                                            .on_paste(move |clip, window, cx| {
                                                if let Some(raw_text) = clip.text() {
                                                    let normalized = raw_text.replace('\r', "");
                                                    if normalized.contains('\n') {
                                                        let preview = normalized
                                                            .trim()
                                                            .replace('\n', " ↵ ");
                                                        sub_url_entity.update(cx, |s, cx| {
                                                            s.set_value(
                                                                preview.clone(),
                                                                window,
                                                                cx,
                                                            );
                                                        });
                                                        view_entity.update(cx, |this, cx| {
                                                            this.pasted_sub_multiline =
                                                                Some(normalized);
                                                            this.sub_url_input = preview;
                                                            cx.notify();
                                                        });
                                                        return true;
                                                    }
                                                }
                                                false
                                            }),
                                        )
                                    })
                                    .child(
                                        div()
                                            .id("btn-add-sub-submit")
                                            .px(px(14.0))
                                            .h(px(32.0))
                                            .rounded(px(6.0))
                                            .bg(t.accent)
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .text_size(px(11.5))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.on_accent)
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.submit_sub_url_ui(window, cx);
                                                cx.notify();
                                            }))
                                            .child(self.tr("Подключить", "Add")),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(4.0))
                                            .child(
                                                div()
                                                    .text_size(px(10.5))
                                                    .text_color(t.text_dim)
                                                    .child(self.tr("Автообновление:", "Auto-update:")),
                                            )
                                            .children([0u32, 6, 12, 24, 72].into_iter().map(|h| {
                                                let act = self.state.vpn_prefs.sub_auto_update_hours == h;
                                                div()
                                                    .id(SharedString::from(format!("sub-auto-h-{h}")))
                                                    .px(px(6.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .cursor_pointer()
                                                    .bg(if act { t.accent_bg } else { t.bg_elev })
                                                    .text_size(px(10.0))
                                                    .text_color(if act { t.accent } else { t.text_dim })
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.state.vpn_prefs.sub_auto_update_hours = h;
                                                        this.state.save();
                                                        cx.notify();
                                                    }))
                                                    .child(if h == 0 {
                                                        self.tr("Выкл", "Off").to_string()
                                                    } else {
                                                        format!("{h}h")
                                                    })
                                            })),
                                    )
                                    .when(self.state.vpn_prefs.merged_subscription_ids.len() >= 2, |el| {
                                        el.child(
                                            div()
                                                .id("btn-create-merged-sub-bal")
                                                .px(px(8.0))
                                                .py(px(3.0))
                                                .rounded(px(6.0))
                                                .bg(t.accent_bg)
                                                .border_1()
                                                .border_color(t.accent_border)
                                                .cursor_pointer()
                                                .text_size(px(10.5))
                                                .text_color(t.accent)
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let ids = this.state.vpn_prefs.merged_subscription_ids.clone();
                                                    let members: Vec<BalancerMember> = this
                                                        .state
                                                        .servers
                                                        .iter()
                                                        .filter(|s| {
                                                            !s.is_balancer
                                                                && s.sub_id
                                                                    .as_ref()
                                                                    .is_some_and(|sid| ids.contains(sid))
                                                        })
                                                        .map(|s| BalancerMember {
                                                            name: s.name.clone(),
                                                            vless: s.vless.clone(),
                                                            country: s.country.clone(),
                                                        })
                                                        .collect();
                                                    if members.len() >= 2 {
                                                        let payload = BalancerPayload {
                                                            name: "Объединённые подписки".to_string(),
                                                            mode: this.state.vpn_prefs.balancer_mode.clone(),
                                                            interval: this.state.vpn_prefs.balancer_interval.clone(),
                                                            tolerance: this.state.vpn_prefs.balancer_tolerance,
                                                            pool: this.state.vpn_prefs.balancer_pool as u32,
                                                            pool_tolerance: this.state.vpn_prefs.balancer_tolerance,
                                                            quota_mib: this.state.vpn_prefs.balancer_quota_mib,
                                                            url: this.state.vpn_prefs.balancer_url.clone(),
                                                            sticky_hash: this.state.vpn_prefs.balancer_sticky_hash.clone(),
                                                            members,
                                                        };
                                                        let uri = encode_balancer_uri(&payload);
                                                        let cnt = payload.members.len();
                                                        let id = gen_unique_id("bal");
                                                        this.state.servers.insert(
                                                            0,
                                                            ServerNode {
                                                                id: id.clone(),
                                                                name: payload.name,
                                                                country: "auto".to_string(),
                                                                vless: uri,
                                                                sub_id: None,
                                                                is_balancer: true,
                                                                balancer_mode: Some(payload.mode),
                                                                member_count: Some(cnt),
                                                                ping_ms: None,
                                                                ping_at: None,
                                                                alive: None,
                                                            },
                                                        );
                                                        this.state.active_id = id;
                                                        this.reconnect_if_active();
                                                        this.modal = ModalKind::None;
                                                        this.show_toast(this.tr(
                                                            "Создан объединённый балансировщик",
                                                            "Merged balancer created",
                                                        ));
                                                    }
                                                    cx.notify();
                                                }))
                                                .child(self.tr("Собрать объединённый узел", "Create Merged Group")),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .id("subs-modal-scroll")
                                    .flex_1()
                                    .min_h(px(0.0))
                                    .w_full()
                                    .overflow_y_scrollbar()
                                    .id("subs-modal-scrollbar")
                                    .child(div().w_full().flex().flex_col().gap(px(6.0)).children(
                                        self.state.subscriptions.iter().map(|sub| {
                                            let sub_url = sub.url.clone();
                                            let sub_handle = sub.handle.clone();
                                            let sid = sub.id.clone();
                                            let meta_line = sub.meta.as_ref().and_then(|meta| {
                                                let mut parts = Vec::new();
                                                if meta.total_bytes > 0 {
                                                    parts.push(format!(
                                                        "{} / {}",
                                                        format_bytes_human(
                                                            meta.used_bytes,
                                                            self.is_en()
                                                        ),
                                                        format_bytes_human(
                                                            meta.total_bytes,
                                                            self.is_en()
                                                        )
                                                    ));
                                                } else if meta.used_bytes > 0 {
                                                    parts.push(format_bytes_human(
                                                        meta.used_bytes,
                                                        self.is_en(),
                                                    ));
                                                }
                                                if meta.expire_unix > 0 {
                                                    let now = now_unix_secs();
                                                    if meta.expire_unix <= now {
                                                        parts.push(
                                                            self.tr("истекла", "expired")
                                                                .to_string(),
                                                        );
                                                    } else {
                                                        let days =
                                                            (meta.expire_unix - now) / 86_400;
                                                        parts.push(if self.is_en() {
                                                            format!("{}d left", days.max(1))
                                                        } else {
                                                            format!("осталось {} д.", days.max(1))
                                                        });
                                                    }
                                                }
                                                if parts.is_empty() {
                                                    None
                                                } else {
                                                    Some(parts.join(" · "))
                                                }
                                            });
                                            div()
                                                .w_full()
                                                .p(px(10.0))
                                                .rounded(px(8.0))
                                                .bg(t.bg_elev)
                                                .border_1()
                                                .border_color(t.border)
                                                .flex()
                                                .flex_wrap()
                                                .items_center()
                                                .justify_between()
                                                .gap(px(6.0))
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w(px(0.0))
                                                        .flex()
                                                        .flex_col()
                                                        .child(
                                                            div()
                                                                .w_full()
                                                                .truncate()
                                                                .text_size(px(12.0))
                                                                .font_weight(FontWeight::BOLD)
                                                                .text_color(t.text)
                                                                .child(if self.state.vpn_prefs.privacy_mode {
                                                                    crate::privacy::mask_token(&sub.handle)
                                                                } else {
                                                                    sub.handle.clone()
                                                                }),
                                                        )
                                                        .child(
                                                            div()
                                                                .w_full()
                                                                .truncate()
                                                                .text_size(px(10.5))
                                                                .text_color(t.text_dim)
                                                                .child(format!(
                                                                    "{}: {} · {}",
                                                                    self.tr("Узлов", "Nodes"),
                                                                    sub.count,
                                                                    if self.state.vpn_prefs.privacy_mode {
                                                                        crate::privacy::mask_url(&sub.url)
                                                                    } else {
                                                                        truncate_str(&sub.url, 44)
                                                                    }
                                                                )),
                                                        )
                                                        .when_some(meta_line, |el, ml| {
                                                            el.child(
                                                                div()
                                                                    .w_full()
                                                                    .truncate()
                                                                    .text_size(px(10.0))
                                                                    .text_color(t.accent)
                                                                    .child(ml),
                                                            )
                                                        }),
                                                )
                                                .child({
                                                    let sid_merge = sid.clone();
                                                    let is_merged = self
                                                        .state
                                                        .vpn_prefs
                                                        .merged_subscription_ids
                                                        .contains(&sid_merge);
                                                    let qr_sub_title = if self.state.vpn_prefs.privacy_mode {
                                                        crate::privacy::mask_token(&sub_handle)
                                                    } else {
                                                        sub_handle.clone()
                                                    };
                                                    let qr_sub_url = sub_url.clone();
                                                    div()
                                                        .flex_shrink_0()
                                                        .flex()
                                                        .gap(px(6.0))
                                                        .child(
                                                            div()
                                                                .id(SharedString::from(format!(
                                                                    "merge-sub-{sid_merge}"
                                                                )))
                                                                .px(px(7.0))
                                                                .py(px(4.0))
                                                                .rounded(px(6.0))
                                                                .bg(if is_merged {
                                                                    t.accent_bg
                                                                } else {
                                                                    t.bg_card
                                                                })
                                                                .cursor_pointer()
                                                                .text_size(px(10.0))
                                                                .text_color(if is_merged {
                                                                    t.accent
                                                                } else {
                                                                    t.text_dim
                                                                })
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        let list = &mut this
                                                                            .state
                                                                            .vpn_prefs
                                                                            .merged_subscription_ids;
                                                                        if let Some(pos) = list
                                                                            .iter()
                                                                            .position(|x| x == &sid_merge)
                                                                        {
                                                                            list.remove(pos);
                                                                        } else {
                                                                            list.push(sid_merge.clone());
                                                                        }
                                                                        this.state.save();
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child(self.tr("Слить", "Merge")),
                                                        )
                                                        .child(
                                                            div()
                                                                .id(SharedString::from(format!(
                                                                    "qr-sub-{sid}"
                                                                )))
                                                                .px(px(6.0))
                                                                .py(px(4.0))
                                                                .rounded(px(6.0))
                                                                .bg(t.bg_card)
                                                                .cursor_pointer()
                                                                .flex()
                                                                .items_center()
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        this.open_qr_modal(
                                                                            qr_sub_title.clone(),
                                                                            qr_sub_url.clone(),
                                                                            cx,
                                                                        );
                                                                    },
                                                                ))
                                                                .child(
                                                                    svg()
                                                                        .path("icons/qr.svg")
                                                                        .size(px(12.0))
                                                                        .text_color(t.text_soft),
                                                                ),
                                                        )
                                                        .child(
                                                            div()
                                                                .id(SharedString::from(format!(
                                                                    "refresh-sub-{sid}"
                                                                )))
                                                                .px(px(8.0))
                                                                .py(px(4.0))
                                                                .rounded(px(6.0))
                                                                .bg(t.bg_card)
                                                                .cursor_pointer()
                                                                .text_size(px(10.5))
                                                                .text_color(t.accent)
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        let custom = (sub_handle
                                                                            .trim()
                                                                            != "Подписка")
                                                                            .then_some(
                                                                                sub_handle.as_str(),
                                                                            );
                                                                        this.add_single_server_uri(
                                                                            &sub_url, custom,
                                                                        );
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child(
                                                                    self.tr("Обновить", "Update"),
                                                                ),
                                                        )
                                                        .child(
                                                            div()
                                                                .id(SharedString::from(format!(
                                                                    "del-sub-{sid}"
                                                                )))
                                                                .px(px(8.0))
                                                                .py(px(4.0))
                                                                .rounded(px(6.0))
                                                                .bg(t.red_bg)
                                                                .cursor_pointer()
                                                                .text_size(px(10.5))
                                                                .text_color(t.red)
                                                                .on_click(cx.listener(
                                                                    move |this, _, _, cx| {
                                                                        let prev_active = this
                                                                            .state
                                                                            .active_id
                                                                            .clone();
                                                                        let prev_relay = this
                                                                            .state
                                                                            .vpn_prefs
                                                                            .relay_id
                                                                            .clone();
                                                                        this.state
                                                                            .subscriptions
                                                                            .retain(|s| {
                                                                                s.id != sid
                                                                            });
                                                                        this.state.servers.retain(
                                                                            |s| {
                                                                                s.sub_id.as_deref()
                                                                                    != Some(
                                                                                        sid.as_str(
                                                                                        ),
                                                                                    )
                                                                            },
                                                                        );
                                                                        let valid_ids: HashSet<
                                                                            &str,
                                                                        > = this
                                                                            .state
                                                                            .servers
                                                                            .iter()
                                                                            .map(|s| s.id.as_str())
                                                                            .collect();
                                                                        this.state
                                                                            .auto_ping
                                                                            .ids
                                                                            .retain(|id| {
                                                                                valid_ids.contains(
                                                                                    id.as_str(),
                                                                                )
                                                                            });
                                                                        if !valid_ids.contains(
                                                                            this.state
                                                                                .active_id
                                                                                .as_str(),
                                                                        ) {
                                                                            this.state.active_id =
                                                                                this.state
                                                                                    .servers
                                                                                    .first()
                                                                                    .map(|s| {
                                                                                        s.id.clone()
                                                                                    })
                                                                                    .unwrap_or_default();
                                                                        }
                                                                        if !this
                                                                            .state
                                                                            .vpn_prefs
                                                                            .relay_id
                                                                            .is_empty()
                                                                            && !valid_ids.contains(
                                                                                this.state
                                                                                    .vpn_prefs
                                                                                    .relay_id
                                                                                    .as_str(),
                                                                            )
                                                                        {
                                                                            this.state
                                                                                .vpn_prefs
                                                                                .relay_id
                                                                                .clear();
                                                                        }
                                                                        if prev_active
                                                                            != this.state.active_id
                                                                            || prev_relay
                                                                                != this
                                                                                    .state
                                                                                    .vpn_prefs
                                                                                    .relay_id
                                                                        {
                                                                            this.reconnect_if_active();
                                                                        } else {
                                                                            this.state.save();
                                                                        }
                                                                        cx.notify();
                                                                    },
                                                                ))
                                                                .child(
                                                                    self.tr("Удалить", "Delete"),
                                                                ),
                                                        )
                                                })
                                        }),
                                    )),
                            ),
                    )
                    .into_any_element(),
            ),
            ModalKind::KernelLog => Some(
                div()
                    .id("modal-backdrop-log")
                    .absolute()
                    .top_0()
                    .left_0()
                    .size_full()
                    .p(px(12.0))
                    .occlude()
                    .bg(gpui::rgba(0x000000A6))
                    .flex()
                    .items_center()
                    .justify_center()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.vpn.stop_logs_ws();
                            this.modal = ModalKind::None;
                            cx.notify();
                        }),
                    )
                    .child(
                        div()
                            .w(px((m.width - 32.0).clamp(300.0, 760.0)))
                            .h(px(modal_max_h.min(480.0)))
                            .p(px(16.0))
                            .rounded(px(14.0))
                            .bg(t.bg_card)
                            .border_1()
                            .border_color(t.border_hi)
                            .flex()
                            .flex_col()
                            .gap(px(10.0))
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .child(
                                div()
                                    .w_full()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .flex_wrap()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .text_size(px(14.0))
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(t.text)
                                            .child(self.tr(
                                                "Журнал ядра tachyon-core",
                                                "tachyon-core Kernel Log",
                                            )),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .flex_wrap()
                                            .items_center()
                                            .gap(px(6.0))
                                            .children(
                                                ["all", "debug", "info", "warn", "error"]
                                                    .into_iter()
                                                    .map(|flvl| {
                                                        let act = this_log_filter_eq(
                                                            &self.log_filter_level,
                                                            flvl,
                                                        );
                                                        div()
                                                            .id(SharedString::from(format!(
                                                                "log-flt-{flvl}"
                                                            )))
                                                            .px(px(7.0))
                                                            .py(px(3.0))
                                                            .rounded(px(5.0))
                                                            .cursor_pointer()
                                                            .bg(if act {
                                                                t.accent_bg
                                                            } else {
                                                                t.bg_elev
                                                            })
                                                            .border_1()
                                                            .border_color(if act {
                                                                t.accent_border
                                                            } else {
                                                                t.border
                                                            })
                                                            .text_size(px(10.0))
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(if act {
                                                                t.accent
                                                            } else {
                                                                t.text_dim
                                                            })
                                                            .on_click(cx.listener(
                                                                move |this, _, _, cx| {
                                                                    this.log_filter_level =
                                                                        flvl.to_string();
                                                                    this.open_kernel_log_modal();
                                                                    cx.notify();
                                                                },
                                                            ))
                                                            .child(if flvl == "all" {
                                                                self.tr("Все", "All").to_string()
                                                            } else {
                                                                flvl.to_uppercase()
                                                            })
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-refresh-log")
                                                    .px(px(10.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .cursor_pointer()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_soft)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.open_kernel_log_modal();
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Обновить", "Refresh")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-clear-log")
                                                    .px(px(10.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .cursor_pointer()
                                                    .hover(|s| s.bg(t.red_bg))
                                                    .text_size(px(11.0))
                                                    .text_color(t.red)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.vpn.clear_log_file();
                                                        this.log_tail.clear();
                                                        this.show_toast(
                                                            this.tr("Журнал очищен", "Log cleared"),
                                                        );
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Очистить", "Clear")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-copy-log")
                                                    .px(px(10.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .cursor_pointer()
                                                    .text_size(px(11.0))
                                                    .text_color(t.accent)
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let filtered: String = this
                                                            .log_tail
                                                            .lines()
                                                            .filter(|line| {
                                                                matches_log_display_filter(
                                                                    line,
                                                                    &this.log_search_query,
                                                                    this.log_hide_noise,
                                                                )
                                                            })
                                                            .collect::<Vec<_>>()
                                                            .join("\n");
                                                        let text = if this.state.vpn_prefs.privacy_mode {
                                                            filtered
                                                                .lines()
                                                                .map(crate::privacy::redact_log_line)
                                                                .collect::<Vec<_>>()
                                                                .join("\n")
                                                        } else {
                                                            filtered
                                                        };
                                                        cx.write_to_clipboard(
                                                            ClipboardItem::new_string(text),
                                                        );
                                                        this.show_toast(
                                                            this.tr("Лог скопирован", "Log copied"),
                                                        );
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Копировать", "Copy")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-open-log-folder")
                                                    .px(px(10.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .cursor_pointer()
                                                    .text_size(px(11.0))
                                                    .text_color(t.text_soft)
                                                    .on_click(cx.listener(|this, _, _, _cx| {
                                                        this.vpn.open_log_folder();
                                                    }))
                                                    .child(self.tr("Папка", "Folder")),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-close-log-modal")
                                                    .w(px(26.0))
                                                    .h(px(26.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.bg_elev)
                                                    .cursor_pointer()
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.vpn.stop_logs_ws();
                                                        this.modal = ModalKind::None;
                                                        cx.notify();
                                                    }))
                                                    .child(
                                                        svg()
                                                            .path("icons/close.svg")
                                                            .size(px(12.0))
                                                            .text_color(t.text_dim),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.0))
                                    .child(
                                        div().id("input-log-search").flex_1().h(px(26.0)).child(
                                            styled_input(
                                                &self.log_search_input_state,
                                                px(26.0),
                                                10.5,
                                                t,
                                            ),
                                        ),
                                    )
                                    .child({
                                        let active = self.log_hide_noise;
                                        div()
                                            .id("btn-log-hide-noise")
                                            .px(px(8.0))
                                            .h(px(26.0))
                                            .rounded(px(6.0))
                                            .cursor_pointer()
                                            .flex()
                                            .items_center()
                                            .bg(if active { t.accent_bg } else { t.bg_elev })
                                            .border_1()
                                            .border_color(if active {
                                                t.accent_border
                                            } else {
                                                t.border
                                            })
                                            .text_size(px(10.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(if active { t.accent } else { t.text_dim })
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.log_hide_noise = !this.log_hide_noise;
                                                cx.notify();
                                            }))
                                            .child(self.tr(
                                                "Без шума (137/mDNS)",
                                                "Hide noise",
                                            ))
                                    }),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_h(px(0.0))
                                    .w_full()
                                    .rounded(px(8.0))
                                    .bg(t.bg)
                                    .border_1()
                                    .border_color(t.border)
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .id("log-modal-scroll")
                                            .size_full()
                                            .p(px(10.0))
                                            .overflow_y_scrollbar()
                                            .id("log-modal-scrollbar")
                                    .font_family(if cfg!(target_os = "macos") {
                                        "Menlo"
                                    } else if cfg!(target_os = "windows") {
                                        "Consolas"
                                    } else {
                                        "monospace"
                                    })
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .child(if self.log_tail.trim().is_empty() {
                                        div()
                                            .w_full()
                                            .flex()
                                            .flex_col()
                                            .gap(px(4.0))
                                            .text_color(t.text_dim)
                                            .child(
                                                self.tr("Журнал пуст.", "Log is empty.")
                                                    .to_string(),
                                            )
                                            .child(
                                                div()
                                                    .text_size(px(10.0))
                                                    .child(format!(
                                                        "{}: {}",
                                                        self.tr("Файл лога", "Log file"),
                                                        self.vpn.log_path().display()
                                                    )),
                                            )
                                            .into_any_element()
                                    } else {
                                        let visible_lines: Vec<&str> = self
                                            .log_tail
                                            .lines()
                                            .filter(|line| {
                                                matches_log_display_filter(
                                                    line,
                                                    &self.log_search_query,
                                                    self.log_hide_noise,
                                                )
                                            })
                                            .collect();
                                        if visible_lines.is_empty() {
                                            div()
                                                .w_full()
                                                .text_color(t.text_dim)
                                                .child(
                                                    self.tr(
                                                        "Нет строк по текущему фильтру.",
                                                        "No log lines match the filter.",
                                                    )
                                                    .to_string(),
                                                )
                                                .into_any_element()
                                        } else {
                                            div()
                                                .w_full()
                                                .flex()
                                                .flex_col()
                                                .gap(px(2.0))
                                                .children(visible_lines.into_iter().map(|line| {
                                                    let col = if line.contains("[ERROR]")
                                                        || line.contains("[FATAL]")
                                                    {
                                                        t.red
                                                    } else if line.contains("[WARN]")
                                                        || line.contains("[WARNING]")
                                                    {
                                                        t.amber
                                                    } else if line.contains("[DEBUG]") {
                                                        t.text_dim
                                                    } else {
                                                        t.text_soft
                                                    };
                                                    let rendered_line =
                                                        if self.state.vpn_prefs.privacy_mode {
                                                            crate::privacy::redact_log_line(line)
                                                        } else {
                                                            line.to_string()
                                                        };
                                                    div()
                                                        .w_full()
                                                        .text_color(col)
                                                        .child(rendered_line)
                                                }))
                                                .into_any_element()
                                        }
                                    }),
                                    ),
                            ),
                    )
                    .into_any_element(),
            ),
            ModalKind::CommandPalette => Some(self.render_command_palette_modal(t, cx)),
            ModalKind::QrExport => Some(self.render_qr_export_modal(t, cx)),
        }
    }
}

impl Render for TachyonApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = Theme::for_mode(self.state.light_theme);
        let vp = window.viewport_size();
        let width = f32::from(vp.width);
        let height = f32::from(vp.height);
        let narrow = width < 640.0;
        let m = LayoutMetrics {
            width,
            height,
            avail_w: (width - if narrow { 20.0 } else { 32.0 } - 8.0).max(260.0),
            narrow,
            compact: width < 960.0,
            short: height < 640.0,
            wide: width >= 1200.0,
            is_maximized: window.is_maximized(),
        };

        div()
            .id("tachyon-root")
            .size_full()
            .overflow_hidden()
            .bg(t.bg)
            .text_color(t.text)
            .relative()
            .flex()
            .flex_col()
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| {
                let key_low = ev.keystroke.key.to_ascii_lowercase();
                if key_low == "escape" && this.modal != ModalKind::None {
                    this.modal = ModalKind::None;
                    cx.notify();
                } else if key_low == "p" && ev.keystroke.modifiers.alt {
                    this.state.vpn_prefs.privacy_mode = !this.state.vpn_prefs.privacy_mode;
                    this.state.save();
                    this.show_toast(if this.state.vpn_prefs.privacy_mode {
                        this.tr("Режим приватности включён", "Privacy mode enabled")
                    } else {
                        this.tr("Режим приватности выключен", "Privacy mode disabled")
                    });
                    cx.notify();
                } else if key_low == "k"
                    && (ev.keystroke.modifiers.control || ev.keystroke.modifiers.platform)
                {
                    this.modal = if this.modal == ModalKind::CommandPalette {
                        ModalKind::None
                    } else {
                        ModalKind::CommandPalette
                    };
                    cx.notify();
                }
            }))
            .child(self.render_titlebar(m, t, cx))
            .children(self.render_update_top_banner(t, cx))
            .child(self.render_navbar(m, t, cx))
            .child(
                div()
                    .flex_1()
                    .min_h(px(0.0))
                    .w_full()
                    .overflow_hidden()
                    .child(match self.tab {
                        Tab::Tunnel => self.render_tunnel_tab(m, t, cx).into_any_element(),
                        Tab::Desync => self.render_desync_tab(m, t, cx).into_any_element(),
                        Tab::Routes => self.render_routes_tab(m, t, cx).into_any_element(),
                        Tab::Nodes => self.render_nodes_tab(m, t, cx).into_any_element(),
                        Tab::Traffic => self.render_traffic_tab(m, t, cx).into_any_element(),
                        Tab::Options => self.render_options_tab(m, t, cx).into_any_element(),
                    }),
            )
            .child(self.render_footer(m, t, cx))
            .when_some(self.toast.as_ref(), |el, (msg, kind, _)| {
                let is_err = *kind == ToastKind::Error;
                el.child(
                    div()
                        .absolute()
                        .bottom(px(40.0))
                        .left_0()
                        .w_full()
                        .flex()
                        .justify_center()
                        .child(
                            div()
                                .px(px(14.0))
                                .py(px(7.0))
                                .rounded(px(99.0))
                                .bg(t.bg_elev)
                                .border_1()
                                .border_color(if is_err { t.red_border } else { t.border_hi })
                                .flex()
                                .items_center()
                                .gap(px(8.0))
                                .child(div().w(px(7.0)).h(px(7.0)).rounded(px(4.0)).bg(if is_err {
                                    t.red
                                } else {
                                    t.green
                                }))
                                .child(
                                    div()
                                        .text_size(px(11.5))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(t.text)
                                        .child(msg.clone()),
                                ),
                        ),
                )
            })
            .children(self.render_modal_overlay(m, t, cx))
    }
}

pub fn decode_text_bytes_smart(raw: &[u8]) -> String {
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&raw[3..]).into_owned();
    }
    if raw.starts_with(&[0xFF, 0xFE]) && raw.len() >= 2 {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if raw.starts_with(&[0xFE, 0xFF]) && raw.len() >= 2 {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(raw).into_owned()
}

fn read_text_file_smart(path: &std::path::Path) -> Result<String, String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    Ok(decode_text_bytes_smart(&raw))
}

pub fn parse_picked_paths_output(raw: &str) -> Vec<PathBuf> {
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            if let Some(b64_payload) = trimmed.strip_prefix("B64:") {
                let bytes = B64.decode(b64_payload.trim()).ok()?;
                let decoded = String::from_utf8(bytes).ok()?;
                let p = decoded.trim();
                return (!p.is_empty()).then(|| PathBuf::from(p));
            }
            Some(PathBuf::from(trimmed))
        })
        .collect()
}

fn pick_conf_files_native() -> Vec<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'Tachyon Profiles (*.conf;*.ovpn;*.json;*.txt)|*.conf;*.ovpn;*.json;*.txt|All files (*.*)|*.*'; $d.Multiselect = $true; $d.RestoreDirectory = $true; if ($d.ShowDialog() -eq 'OK') { foreach ($f in $d.FileNames) { [Console]::WriteLine('B64:' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($f))) } }"#;
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Sta", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_picked_paths_output(&text);
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("zenity")
            .args(["--file-selection", "--multiple", "--separator=\n"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_picked_paths_output(&text);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let script = r#"set chosen to choose file with prompt "Выберите файл конфигурации (.conf)" with multiple selections allowed
set outText to ""
repeat with f in chosen
    set outText to outText & POSIX path of f & linefeed
end repeat
return outText"#;
        if let Ok(out) = Command::new("osascript").args(["-e", script]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_picked_paths_output(&text);
        }
    }
    Vec::new()
}

fn pick_qr_png_native() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ps = r#"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Filter = 'QR Images (*.png)|*.png|All files (*.*)|*.*'; $d.Multiselect = $false; $d.RestoreDirectory = $true; if ($d.ShowDialog() -eq 'OK') { [Console]::WriteLine('B64:' + [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($d.FileName))) }"#;
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Sta", "-Command", ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_picked_paths_output(&text).into_iter().next();
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("zenity")
            .args(["--file-selection", "--file-filter=*.png"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_picked_paths_output(&text).into_iter().next();
        }
    }
    #[cfg(target_os = "macos")]
    {
        let script =
            r#"POSIX path of (choose file of type {"public.png"} with prompt "Select QR PNG")"#;
        if let Ok(out) = Command::new("osascript").args(["-e", script]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_picked_paths_output(&text).into_iter().next();
        }
    }
    None
}

fn this_log_filter_eq(cur: &str, candidate: &str) -> bool {
    cur.trim().eq_ignore_ascii_case(candidate)
}

pub(crate) fn is_auto_country(cc: &str) -> bool {
    let lower = cc.trim().to_ascii_lowercase();
    lower.is_empty() || lower == "auto" || lower == "xx"
}

pub(crate) fn normalize_country_group(cc: &str) -> String {
    if is_auto_country(cc) {
        "auto".to_string()
    } else {
        cc.trim().to_ascii_lowercase()
    }
}

pub(crate) fn collect_tunnel_country_codes(servers: &[ServerNode]) -> Vec<String> {
    let mut codes = Vec::new();
    let mut has_auto = false;
    for srv in servers {
        if srv.is_balancer {
            continue;
        }
        let norm = normalize_country_group(&srv.country);
        if norm == "auto" {
            has_auto = true;
        } else if !codes.contains(&norm) {
            codes.push(norm);
        }
    }
    codes.sort();
    if has_auto {
        codes.push("auto".to_string());
    }
    codes
}

pub(crate) fn matches_proto_filter(uri: &str, is_balancer: bool, filter: &str) -> bool {
    let p = detect_protocol_badge(uri);
    match filter {
        "alive" => true,
        "AUTO" => false,
        "AWG" => matches!(p, "AWG" | "WG"),
        "REALITY" => matches!(p, "REALITY" | "VLESS"),
        "XHTTP" => matches!(p, "XHTTP" | "WS" | "GRPC" | "HTTPUP"),
        "HY2" => matches!(
            p,
            "HY2" | "TUIC" | "WDTT" | "QUIC" | "QWDTT" | "CSQTT" | "MASQUE"
        ),
        "TEWFAI" => matches!(p, "TEWFAI" | "MIERU" | "TRUST" | "TRUSTTUNNEL" | "JUICITY"),
        "VMESS" => matches!(
            p,
            "VMESS"
                | "TROJAN"
                | "SS"
                | "ANYTLS"
                | "SHADOWTLS"
                | "NAIVE"
                | "FPTN"
                | "TOR"
                | "SSH"
                | "SNELL"
                | "OPENCONNECT"
                | "MTPROTO"
                | "SUDOKU"
                | "TAILSCALE"
                | "SOCKS"
                | "SOCKS5"
                | "HTTP"
        ),
        "BALANCER" => is_balancer || p == "BALANCER" || p == "CHAIN" || p == "NODE",
        _ => true,
    }
}

pub(crate) fn compare_servers_by_sort(
    a: &ServerNode,
    b: &ServerNode,
    sort: &str,
) -> std::cmp::Ordering {
    match sort {
        "ping" => {
            let pa = a.ping_ms.filter(|&m| m > 0).unwrap_or(i64::MAX);
            let pb = b.ping_ms.filter(|&m| m > 0).unwrap_or(i64::MAX);
            pa.cmp(&pb)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        }
        "name" => a
            .name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id)),
        "auto_first" => {
            let aa = is_auto_country(&a.country);
            let ab = is_auto_country(&b.country);
            ab.cmp(&aa).then_with(|| {
                let pa = a.ping_ms.filter(|&m| m > 0).unwrap_or(i64::MAX);
                let pb = b.ping_ms.filter(|&m| m > 0).unwrap_or(i64::MAX);
                pa.cmp(&pb)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            })
        }
        _ => std::cmp::Ordering::Equal,
    }
}

pub(crate) fn resolve_balancer_member_ids(
    servers: &[ServerNode],
    balancer: &ServerNode,
) -> Vec<String> {
    let Some(payload) = decode_balancer_uri(&balancer.vless) else {
        return Vec::new();
    };
    let mut ids = Vec::new();
    for m in &payload.members {
        let matched = servers
            .iter()
            .find(|s| !s.is_balancer && s.vless == m.vless)
            .or_else(|| servers.iter().find(|s| !s.is_balancer && s.name == m.name));
        if let Some(srv) = matched
            && !ids.contains(&srv.id)
        {
            ids.push(srv.id.clone());
        }
    }
    ids
}

pub(crate) fn select_fastest_node_id(
    servers: &[ServerNode],
    active_id: &str,
    prefer_balancer_members: bool,
) -> (Option<String>, bool, Vec<String>) {
    if prefer_balancer_members
        && let Some(active_bal) = servers.iter().find(|s| s.id == active_id && s.is_balancer)
    {
        let member_ids = resolve_balancer_member_ids(servers, active_bal);
        let id_set: HashSet<&str> = member_ids.iter().map(String::as_str).collect();
        let best = servers
            .iter()
            .filter(|s| {
                !s.is_balancer && id_set.contains(s.id.as_str()) && s.ping_ms.unwrap_or(-1) > 0
            })
            .min_by_key(|s| s.ping_ms.unwrap_or(999_999))
            .map(|s| s.id.clone());
        return (best, true, member_ids);
    }

    let best = servers
        .iter()
        .filter(|s| !s.is_balancer && s.ping_ms.unwrap_or(-1) > 0)
        .min_by_key(|s| s.ping_ms.unwrap_or(999_999))
        .map(|s| s.id.clone());
    (best, false, Vec::new())
}

pub(crate) fn reset_desync_tcp_tls(d: &mut DesyncPrefs, vpn_prefs: &mut VpnPrefs) {
    let def = DesyncPrefs::default();
    let vpn_def = VpnPrefs::default();
    d.tlsrec_first = def.tlsrec_first;
    d.auto_direct = def.auto_direct;
    d.auto_tune = def.auto_tune;
    d.seqovl = def.seqovl;
    d.syndata = def.syndata;
    d.wsize = def.wsize;
    d.wscale = def.wscale;
    d.host_fake = def.host_fake;
    d.mode = def.mode;
    d.fooling = def.fooling;
    d.split_pos = def.split_pos;
    d.fake_ttl = def.fake_ttl;
    d.fake_sni = def.fake_sni;
    d.repeats = def.repeats;
    d.split_delay_ms = def.split_delay_ms;
    d.tls_split = def.tls_split;
    d.oob = def.oob;
    d.host_mixed_case = def.host_mixed_case;
    d.domain_padding = def.domain_padding;
    d.fake_payload = def.fake_payload;
    vpn_prefs.tls_fragment = vpn_def.tls_fragment;
}

pub(crate) fn reset_desync_udp_quic(d: &mut DesyncPrefs) {
    let def = DesyncPrefs::default();
    d.anticheat_bypass = def.anticheat_bypass;
    d.lists_override_game_bypass = def.lists_override_game_bypass;
    d.quic_fake = def.quic_fake;
    d.udp_fake = def.udp_fake;
    d.quic_repeats = def.quic_repeats;
    d.udp_repeats = def.udp_repeats;
    d.udp_fake_ttl = def.udp_fake_ttl;
    d.block_quic = def.block_quic;
    d.discord_udp_fake = def.discord_udp_fake;
    d.stun_fake = def.stun_fake;
    d.ipfrag = def.ipfrag;
    d.udplen = def.udplen;
    d.udp_keep_socket = def.udp_keep_socket;
    d.udp_out_range = def.udp_out_range;
    d.udp_fake_payload = def.udp_fake_payload;
}

fn matches_log_display_filter(line: &str, query: &str, hide_noise: bool) -> bool {
    let lower = line.to_ascii_lowercase();
    if hide_noise
        && (lower.contains("rejected by rule") || lower.contains("dropped by rule"))
        && [
            ":135", ":137", ":138", ":139", ":1900", ":3702", ":5353", ":5355",
        ]
        .iter()
        .any(|port| lower.contains(port))
    {
        return false;
    }
    for tok in query.split_whitespace() {
        if let Some(neg) = tok.strip_prefix('-') {
            if !neg.is_empty() && lower.contains(&neg.to_ascii_lowercase()) {
                return false;
            }
        } else if !lower.contains(&tok.to_ascii_lowercase()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::{
        adaptive_card_width, balancer_mode_short_label, collect_tunnel_country_codes,
        compare_servers_by_sort, connect_stage_label, decode_text_bytes_smart, format_bytes_human,
        is_auto_country, is_valid_time_window, mask_secret, matches_log_display_filter,
        parse_custom_rule_entries, parse_duration_secs, parse_picked_paths_output,
        reset_desync_tcp_tls, reset_desync_udp_quic, select_fastest_node_id,
    };
    use crate::state::{DesyncPrefs, ServerNode, VpnPrefs};
    use crate::vpn::{BalancerMember, BalancerPayload, encode_balancer_uri};

    #[test]
    fn test_adaptive_card_width_fits_all_viewports() {
        let gap = 8.0_f32;
        for vp_w in [460.0_f32, 620.0, 800.0, 940.0, 1120.0, 1440.0, 1920.0] {
            let narrow = vp_w < 640.0;
            let avail = (vp_w - if narrow { 20.0 } else { 32.0 } - 8.0).max(260.0);
            for (min_card, max_cols) in [(175.0_f32, 5usize), (255.0, 4), (220.0, 5)] {
                let card_w = adaptive_card_width(avail - 8.0, min_card, max_cols, gap);
                let inner_avail = (avail - 8.0).max(200.0);
                let cols = if inner_avail <= min_card + 20.0 {
                    1usize
                } else {
                    (((inner_avail + gap) / (min_card + gap)).floor() as usize).clamp(1, max_cols)
                };
                assert!(cols >= 1);
                let total_row_w = (cols as f32) * card_w + ((cols.saturating_sub(1)) as f32) * gap;
                assert!(
                    total_row_w <= inner_avail + 0.01,
                    "overflow at vp={vp_w}, avail={inner_avail}: cols={cols}, card_w={card_w}, row={total_row_w}"
                );
            }
        }
    }

    #[test]
    fn test_parse_custom_rule_entries() {
        assert_eq!(
            parse_custom_rule_entries("domain", "https://Example.COM/path?q=1"),
            vec![("domain".to_string(), "example.com".to_string())]
        );
        assert_eq!(
            parse_custom_rule_entries("domain", "example.com, 1.2.3.0/24, game.exe"),
            vec![
                ("domain".to_string(), "example.com".to_string()),
                ("cidr".to_string(), "1.2.3.0/24".to_string()),
                ("process".to_string(), "game.exe".to_string()),
            ]
        );
        assert_eq!(
            parse_custom_rule_entries("domain", "http://198.51.100.10:8443/api"),
            vec![("cidr".to_string(), "198.51.100.10".to_string())]
        );
        assert_eq!(
            parse_custom_rule_entries("cidr", "10.0.0.0/8, 192.168.1.1"),
            vec![
                ("cidr".to_string(), "10.0.0.0/8".to_string()),
                ("cidr".to_string(), "192.168.1.1".to_string()),
            ]
        );
        assert_eq!(
            parse_custom_rule_entries("process", r"C:\Games\Shooter\game.exe"),
            vec![("process".to_string(), "game.exe".to_string())]
        );
        assert_eq!(
            parse_custom_rule_entries("domain", "keyword:googlevideo"),
            vec![("domain".to_string(), "keyword:googlevideo".to_string())]
        );
    }

    #[test]
    fn test_parse_duration_secs() {
        assert_eq!(parse_duration_secs("60"), Some(60));
        assert_eq!(parse_duration_secs("60s"), Some(60));
        assert_eq!(parse_duration_secs("60с"), Some(60));
        assert_eq!(parse_duration_secs("10m"), Some(600));
        assert_eq!(parse_duration_secs("10м"), Some(600));
        assert_eq!(parse_duration_secs("1h"), Some(3600));
        assert_eq!(parse_duration_secs("2ч"), Some(7200));
        assert_eq!(parse_duration_secs("2"), Some(5));
        assert_eq!(parse_duration_secs("48h"), Some(86_400));
        assert_eq!(parse_duration_secs("0"), None);
        assert_eq!(parse_duration_secs(""), None);
        assert_eq!(parse_duration_secs("abc"), None);
    }

    #[test]
    fn test_is_valid_time_window() {
        assert!(is_valid_time_window(""));
        assert!(is_valid_time_window("09:00-18:30"));
        assert!(is_valid_time_window("23:59-00:00"));
        assert!(!is_valid_time_window("24:00-12:00"));
        assert!(!is_valid_time_window("09:60-18:00"));
        assert!(!is_valid_time_window("invalid"));
    }

    #[test]
    fn test_format_bytes_human_bilingual() {
        assert_eq!(format_bytes_human(512, false), "512 Б");
        assert_eq!(format_bytes_human(512, true), "512 B");
        assert_eq!(format_bytes_human(2048, false), "2 КБ");
        assert_eq!(format_bytes_human(2048, true), "2 KB");
        assert_eq!(format_bytes_human(5 * 1024 * 1024, true), "5.0 MB");
    }

    #[test]
    fn test_custom_rule_validation_rejects_bad_cidr_and_port() {
        assert!(parse_custom_rule_entries("cidr", "not-an-ip, 10.0.0.0/8").len() == 1);
        assert!(
            parse_custom_rule_entries("port", "0, 99999, 443-80, 80-443")
                == vec![("port".to_string(), "80:443".to_string())]
        );
        assert!(parse_custom_rule_entries("domain_regex", "[unclosed\n^youtube\\.com$").len() == 1);
    }

    #[test]
    fn test_balancer_mode_short_label_and_mask_secret() {
        assert_eq!(balancer_mode_short_label("stability", true), "EWMA");
        assert_eq!(balancer_mode_short_label("least_test", false), "MIN RTT");
        assert_eq!(balancer_mode_short_label("failover", true), "FAILOVER");
        assert_eq!(balancer_mode_short_label("failover", false), "РЕЗЕРВ");
        assert_eq!(balancer_mode_short_label("round_robin", true), "RR");

        assert_eq!(mask_secret(""), "—");
        assert_eq!(mask_secret("short"), "••••••••");
        assert_eq!(mask_secret("1234567890abcdef"), "1234••••cdef");
        assert_eq!(mask_secret("абвгдеёжзиклмн"), "абвг••••клмн");

        assert!(!connect_stage_label("rulesets", false).is_empty());
        assert!(!connect_stage_label("tun", true).is_empty());
    }

    #[test]
    fn test_conf_file_picker_and_bom_decoders() {
        use super::B64;
        use base64::Engine as _;
        let p1 = r"C:\Users\Тест Пользователь\Desktop\Нидерланды wg0.conf";
        let p2 = "/tmp/my config.conf";
        let raw = format!("B64:{}\n{p2}\n", B64.encode(p1.as_bytes()));
        let parsed = parse_picked_paths_output(&raw);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].to_string_lossy(), p1);
        assert_eq!(parsed[1].to_string_lossy(), p2);

        let utf8_bom = [0xEF, 0xBB, 0xBF, b'[', b'I', b']'];
        assert_eq!(decode_text_bytes_smart(&utf8_bom), "[I]");
        let utf16_le = [0xFF, 0xFE, b'[', 0, b'I', 0, b']', 0];
        assert_eq!(decode_text_bytes_smart(&utf16_le), "[I]");
    }

    fn make_test_node(
        id: &str,
        name: &str,
        vless: &str,
        country: &str,
        ping_ms: Option<i64>,
        is_balancer: bool,
    ) -> ServerNode {
        ServerNode {
            id: id.to_string(),
            name: name.to_string(),
            vless: vless.to_string(),
            country: country.to_string(),
            sub_id: None,
            is_balancer,
            balancer_mode: None,
            member_count: None,
            ping_ms,
            ping_at: None,
            alive: None,
        }
    }

    #[test]
    fn test_tunnel_sort_countries_and_lightning_in_balancer() {
        assert!(is_auto_country(""));
        assert!(is_auto_country("auto"));
        assert!(is_auto_country("XX"));
        assert!(!is_auto_country("de"));

        let s_de = make_test_node(
            "de-1",
            "DE-Fast",
            "vless://a@1.1.1.1:443",
            "de",
            Some(45),
            false,
        );
        let s_nl = make_test_node(
            "nl-1",
            "NL-Slow",
            "vless://b@2.2.2.2:443",
            "nl",
            Some(90),
            false,
        );
        let s_us = make_test_node(
            "us-1",
            "US-Top",
            "vless://c@3.3.3.3:443",
            "us",
            Some(12),
            false,
        );
        let s_auto = make_test_node(
            "au-1",
            "Unknown",
            "vless://d@4.4.4.4:443",
            "auto",
            Some(80),
            false,
        );

        let bal_uri = encode_balancer_uri(&BalancerPayload {
            name: "EU Pool".to_string(),
            mode: "stability".to_string(),
            url: "https://www.gstatic.com/generate_204".to_string(),
            interval: "3m".to_string(),
            tolerance: 80,
            pool: 2,
            pool_tolerance: 80,
            sticky_hash: vec![],
            quota_mib: 0,
            members: vec![
                BalancerMember {
                    name: s_de.name.clone(),
                    vless: s_de.vless.clone(),
                    country: s_de.country.clone(),
                },
                BalancerMember {
                    name: s_nl.name.clone(),
                    vless: s_nl.vless.clone(),
                    country: s_nl.country.clone(),
                },
            ],
        });
        let bal = make_test_node("bal-eu", "EU Pool", &bal_uri, "xx", None, true);
        let all = vec![
            bal,
            s_nl.clone(),
            s_de.clone(),
            s_us.clone(),
            s_auto.clone(),
        ];

        assert_eq!(
            collect_tunnel_country_codes(&all),
            vec!["de", "nl", "us", "auto"]
        );

        let (best_in_bal, from_bal, members) = select_fastest_node_id(&all, "bal-eu", true);
        assert!(from_bal);
        assert_eq!(members, vec!["de-1", "nl-1"]);
        assert_eq!(best_in_bal.as_deref(), Some("de-1"));

        let (best_global, from_bal_off, _) = select_fastest_node_id(&all, "bal-eu", false);
        assert!(!from_bal_off);
        assert_eq!(best_global.as_deref(), Some("us-1"));

        let mut sorted_ping = [s_nl, s_us.clone(), s_de.clone()];
        sorted_ping.sort_by(|a, b| compare_servers_by_sort(a, b, "ping"));
        assert_eq!(
            sorted_ping
                .iter()
                .map(|s| s.id.as_str())
                .collect::<Vec<_>>(),
            vec!["us-1", "de-1", "nl-1"]
        );

        let mut sorted_auto = [s_us, s_auto, s_de];
        sorted_auto.sort_by(|a, b| compare_servers_by_sort(a, b, "auto_first"));
        assert_eq!(sorted_auto[0].id, "au-1");
    }

    #[test]
    fn test_desync_section_resets_preserve_other_section() {
        let mut d = DesyncPrefs {
            tlsrec_first: false,
            fake_ttl: 11,
            fake_sni: "custom.example".to_string(),
            udp_repeats: 12,
            block_quic: true,
            udp_out_range: "1-5".to_string(),
            ..DesyncPrefs::default()
        };
        let mut vpn = VpnPrefs {
            tls_fragment: false,
            ..VpnPrefs::default()
        };

        reset_desync_tcp_tls(&mut d, &mut vpn);
        let def = DesyncPrefs::default();
        assert_eq!(d.tlsrec_first, def.tlsrec_first);
        assert_eq!(d.fake_ttl, def.fake_ttl);
        assert_eq!(d.fake_sni, def.fake_sni);
        assert!(vpn.tls_fragment);
        assert_eq!(d.udp_repeats, 12);
        assert!(d.block_quic);
        assert_eq!(d.udp_out_range, "1-5");

        reset_desync_udp_quic(&mut d);
        assert_eq!(d.udp_repeats, def.udp_repeats);
        assert_eq!(d.block_quic, def.block_quic);
        assert_eq!(d.udp_out_range, def.udp_out_range);
    }

    #[test]
    fn test_parse_custom_rule_entries_process_path_regex_and_validation() {
        let parsed = parse_custom_rule_entries(
            "process_path_regex",
            "Steam/steamapps/common/.*\n  \nC:/Games/App\\d{1,3}/.*\\.exe\n[unclosed",
        );
        assert_eq!(
            parsed,
            vec![
                (
                    "process_path_regex".to_string(),
                    "Steam/steamapps/common/.*".to_string()
                ),
                (
                    "process_path_regex".to_string(),
                    "C:/Games/App\\d{1,3}/.*\\.exe".to_string()
                ),
            ]
        );
    }

    #[test]
    fn test_log_display_filter_positive_negative_and_noise() {
        let l137 = "[WARNING] inbound tun-in 172.19.0.1:137 -> 172.19.0.3:137 udp failed: rejected by rule";
        let l_mdns = "[WARNING] inbound tun-in 172.19.0.1:5353 -> 224.0.0.251:5353 udp failed: dropped by rule";
        let l_err = "[ERROR] outbound vless connection reset by peer 1.2.3.4:443";

        assert!(matches_log_display_filter(l137, "", false));
        assert!(!matches_log_display_filter(l137, "", true));
        assert!(!matches_log_display_filter(l_mdns, "", true));
        assert!(matches_log_display_filter(l_err, "", true));

        assert!(!matches_log_display_filter(l137, "-137", false));
        assert!(matches_log_display_filter(l_err, "vless 443 -137", false));
        assert!(!matches_log_display_filter(l_err, "vless 8443", false));
    }
}
