//! Дополнительные панели UI для `tachyon-desktop`:
//! - Глобальный верхний баннер обновлений + выбор канала (`auto` / `stable` / `beta`)
//! - Command Palette (`Ctrl+K`)
//! - Модалка QR-экспорта (`qr::encode_qr_png`)
//! - Генератор стратегий сегментации (32/192 КиБ), визуализатор разрезов ClientHello, профили процессов
//! - Smart Detect 2.0 (аномалии), 2-фазный DNS-бенчмарк, `dns_overrides`, MtuAutoScan
//! - Kill Switch, Домашний Wi-Fi, Smart Failover, глобальный хоткей, бэкап, история и Support Bundle

use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui::component::scroll::ScrollableElement as _;
use gpui::prelude::*;
use gpui::{AnyElement, ClipboardItem, Context, FontWeight, SharedString, div, img, px};
use serde_json::{Value, json};

use crate::backup::{
    ConfigRevisionMeta, build_support_bundle, export_backup_json, import_backup_json,
    list_revisions, load_revision_state,
};
use crate::desync_gen::{NamedDesyncProfile, StrategyGeneratorReport, inspect_client_hello_slices};
use crate::network_utils::{MtuScanResult, TwoPhaseDnsBenchReport, detect_current_wifi_ssid};
use crate::privacy;
use crate::qr::encode_qr_png;
use crate::state::CustomRule;
use crate::theme::Theme;
use crate::ui::{ModalKind, Tab, TachyonApp, now_unix_secs, styled_input, truncate_str};
use crate::vpn::app_data_dir;

impl TachyonApp {
    pub fn open_qr_modal(&mut self, title: String, payload: String, cx: &mut Context<Self>) {
        match encode_qr_png(&payload, 6) {
            Ok(bytes) => {
                self.qr_modal_title = title;
                self.qr_modal_payload = payload;
                self.qr_modal_image = Some(Arc::new(gpui::Image::from_bytes(
                    gpui::ImageFormat::Png,
                    bytes,
                )));
                self.modal = ModalKind::QrExport;
            }
            Err(e) => {
                self.show_error_toast(format!("QR: {e}"));
            }
        }
        cx.notify();
    }

    pub fn trigger_two_phase_dns_bench(&mut self, cx: &mut Context<Self>) {
        if self.two_phase_dns_busy {
            return;
        }
        self.two_phase_dns_busy = true;
        let v = self.vpn.clone();
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let raw = v.run_two_phase_dns_bench().await;
            if let Ok(mut g) = eq.lock() {
                g.push(format!("dns2:bench:{raw}"));
            }
        });
        cx.notify();
    }

    pub fn trigger_mtu_auto_scan(&mut self, cx: &mut Context<Self>) {
        if self.mtu_scan_busy {
            return;
        }
        self.mtu_scan_busy = true;
        let v = self.vpn.clone();
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let raw = v.run_mtu_auto_scan("1.1.1.1").await;
            if let Ok(mut g) = eq.lock() {
                g.push(format!("mtu:scan:{raw}"));
            }
        });
        cx.notify();
    }

    pub fn trigger_strategy_generator(&mut self, verify_192k: bool, cx: &mut Context<Self>) {
        if self.desync_gen_busy {
            return;
        }
        let raw_dom = self
            .desync_probe_input_state
            .read(cx)
            .value()
            .trim()
            .to_string();
        let domain = if raw_dom.is_empty() {
            "www.youtube.com".to_string()
        } else {
            raw_dom
        };
        self.desync_gen_busy = true;
        let d_opts = crate::vpn::ConnectOptions::parse(&self.state.build_connect_payload(None))
            .map(|c| c.desync)
            .unwrap_or_default();
        let v = self.vpn.clone();
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let msg = match v
                .run_desync_strategy_generator(&domain, &d_opts, verify_192k, 12)
                .await
            {
                Ok(s) => format!("desync:gen:{s}"),
                Err(e) => format!("desync:gen:{}", json!({ "error": e })),
            };
            if let Ok(mut g) = eq.lock() {
                g.push(msg);
            }
        });
        cx.notify();
    }

    pub fn trigger_smart_detect_refresh(&mut self, cx: &mut Context<Self>) {
        if self.smart_detect_busy {
            return;
        }
        self.smart_detect_busy = true;
        let v = self.vpn.clone();
        let eq = self.event_queue.clone();
        self.rt.spawn(async move {
            let msg = match v.fetch_anomalies().await {
                Ok(s) => format!("anomalies:{s}"),
                Err(e) => format!("anomalies:{}", json!({ "error": e })),
            };
            if let Ok(mut g) = eq.lock() {
                g.push(msg);
            }
        });
        cx.notify();
    }

    pub fn trigger_support_bundle(&mut self, cx: &mut Context<Self>) {
        let dir = app_data_dir();
        let flight = serde_json::to_string(&self.flight_entries).unwrap_or_else(|_| "[]".into());
        let diag = serde_json::to_string(&self.diag_items).unwrap_or_else(|_| "[]".into());
        let core_ver = option_env!("TACHYON_CORE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
        match build_support_bundle(
            &dir,
            &self.state,
            &self.log_tail,
            &flight,
            &diag,
            env!("CARGO_PKG_VERSION"),
            core_ver,
        ) {
            Ok((text, path)) => {
                cx.write_to_clipboard(ClipboardItem::new_string(text));
                self.show_toast(if self.is_en() {
                    format!("Support bundle copied & saved: {}", path.display())
                } else {
                    format!("Support Bundle скопирован и сохранён: {}", path.display())
                });
            }
            Err(e) => self.show_error_toast(format!("Support Bundle: {e}")),
        }
        cx.notify();
    }

    pub fn export_backup_to_clipboard(&mut self, cx: &mut Context<Self>) {
        match export_backup_json(&self.state) {
            Ok(raw) => {
                cx.write_to_clipboard(ClipboardItem::new_string(raw));
                self.show_toast(self.tr(
                    "Резервная копия JSON скопирована в буфер обмена",
                    "Backup JSON copied to clipboard",
                ));
            }
            Err(e) => self.show_error_toast(format!("Backup: {e}")),
        }
        cx.notify();
    }

    pub fn import_backup_from_clipboard(&mut self, cx: &mut Context<Self>) {
        let Some(clip) = cx.read_from_clipboard() else {
            self.show_error_toast(self.tr("Буфер обмена пуст", "Clipboard is empty"));
            return;
        };
        let Some(txt) = clip.text() else {
            self.show_error_toast(self.tr("В буфере нет текста JSON", "No JSON text in clipboard"));
            return;
        };
        match import_backup_json(&txt) {
            Ok(restored) => {
                self.state = restored;
                self.state.save();
                self.refresh_config_revisions();
                self.reconnect_if_active();
                self.show_toast(self.tr(
                    "Конфигурация восстановлена из резервной копии",
                    "Configuration restored from backup",
                ));
            }
            Err(e) => self.show_error_toast(format!("Import: {e}")),
        }
        cx.notify();
    }

    pub fn refresh_config_revisions(&mut self) {
        self.config_revisions = list_revisions(&app_data_dir());
    }

    pub fn restore_config_revision(&mut self, path: &str, cx: &mut Context<Self>) {
        match load_revision_state(std::path::Path::new(path)) {
            Ok(restored) => {
                self.state = restored;
                self.state.save();
                self.refresh_config_revisions();
                self.reconnect_if_active();
                self.show_toast(self.tr("Ревизия конфигурации восстановлена", "Revision restored"));
            }
            Err(e) => self.show_error_toast(format!("Restore: {e}")),
        }
        cx.notify();
    }

    pub fn poll_background_timers(&mut self) {
        // 1. Домашний Wi-Fi (проверка раз в 10 секунд)
        if self.state.vpn_prefs.home_wifi_enabled
            && self.last_wifi_check.elapsed() >= Duration::from_secs(10)
        {
            self.last_wifi_check = Instant::now();
            let trusted = self.state.vpn_prefs.trusted_wifi_ssids.clone();
            let eq = self.event_queue.clone();
            self.rt.spawn(async move {
                let ssid = tokio::task::spawn_blocking(detect_current_wifi_ssid)
                    .await
                    .ok()
                    .flatten();
                let payload = json!({
                    "ssid": ssid,
                    "trusted": trusted,
                });
                if let Ok(mut g) = eq.lock() {
                    g.push(format!("wifi:poll:{payload}"));
                }
            });
        }

        // 2. Автообновление подписок по расписанию (проверка раз в 60 секунд)
        if self.last_sub_auto_check.elapsed() >= Duration::from_secs(60) {
            self.last_sub_auto_check = Instant::now();
            let now = now_unix_secs();
            let global_h = self.state.vpn_prefs.sub_auto_update_hours;
            let mut due: Vec<(String, String, String)> = Vec::new();
            for sub in &mut self.state.subscriptions {
                let hours = if sub.auto_update_hours > 0 {
                    sub.auto_update_hours
                } else {
                    global_h
                };
                if hours == 0 {
                    continue;
                }
                let period = u64::from(hours) * 3600;
                if now.saturating_sub(sub.last_updated_unix) >= period {
                    sub.last_updated_unix = now;
                    due.push((sub.id.clone(), sub.url.clone(), sub.handle.clone()));
                }
            }
            if !due.is_empty() {
                self.state.save();
                let v = self.vpn.clone();
                self.rt.spawn(async move {
                    for (_id, url, handle) in due {
                        let payload = json!({ "url": url, "handle": handle }).to_string();
                        v.import_subscription(payload).await;
                    }
                });
            }
        }
    }

    pub fn handle_extra_backend_event(&mut self, msg: &str) -> bool {
        if let Some(raw) = msg.strip_prefix("dns2:bench:") {
            self.two_phase_dns_busy = false;
            if let Ok(rep) = serde_json::from_str::<TwoPhaseDnsBenchReport>(raw) {
                self.two_phase_dns_report = Some(rep);
                self.show_toast(self.tr(
                    "Двухфазный DNS-бенчмарк завершён",
                    "Two-phase DNS benchmark complete",
                ));
            }
            return true;
        }
        if let Some(raw) = msg.strip_prefix("mtu:scan:") {
            self.mtu_scan_busy = false;
            if let Ok(rep) = serde_json::from_str::<MtuScanResult>(raw) {
                self.mtu_scan_report = Some(rep.clone());
                self.show_toast(if self.is_en() {
                    format!("Recommended MTU: {}", rep.recommended_mtu)
                } else {
                    format!("Рекомендуемый MTU: {}", rep.recommended_mtu)
                });
            }
            return true;
        }
        if let Some(raw) = msg.strip_prefix("desync:gen:") {
            self.desync_gen_busy = false;
            if let Ok(v) = serde_json::from_str::<Value>(raw)
                && let Some(err) = v.get("error").and_then(Value::as_str)
            {
                self.show_error_toast(err.to_string());
                return true;
            }
            if let Ok(rep) = serde_json::from_str::<StrategyGeneratorReport>(raw) {
                self.show_toast(if self.is_en() {
                    format!(
                        "Generator: {}/{} recipes passed",
                        rep.passed_count, rep.tested_count
                    )
                } else {
                    format!(
                        "Генератор: прошло {}/{} рецептов",
                        rep.passed_count, rep.tested_count
                    )
                });
                self.desync_gen_report = Some(rep);
            }
            return true;
        }
        if let Some(raw) = msg.strip_prefix("anomalies:") {
            self.smart_detect_busy = false;
            if let Ok(v) = serde_json::from_str::<Value>(raw)
                && let Some(arr) = v.get("anomalies").and_then(Value::as_array)
            {
                self.smart_detect_anomalies = arr.clone();
            }
            return true;
        }
        if let Some(raw) = msg.strip_prefix("wifi:poll:") {
            if let Ok(v) = serde_json::from_str::<Value>(raw) {
                let ssid_opt = v.get("ssid").and_then(Value::as_str).map(str::to_string);
                self.current_wifi_ssid = ssid_opt.clone();
                let is_trusted = ssid_opt.as_ref().is_some_and(|s| {
                    self.state
                        .vpn_prefs
                        .trusted_wifi_ssids
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(s))
                });
                if is_trusted && (self.vpn_status == "connected" || self.vpn_status == "connecting")
                {
                    self.paused_by_home_wifi = true;
                    let v_mgr = self.vpn.clone();
                    self.rt.spawn(async move {
                        v_mgr.disconnect().await;
                    });
                    self.show_toast(self.tr(
                        "Домашний Wi-Fi: туннель поставлен на паузу",
                        "Home Wi-Fi: tunnel paused",
                    ));
                } else if !is_trusted
                    && self.paused_by_home_wifi
                    && self.vpn_status == "disconnected"
                {
                    self.paused_by_home_wifi = false;
                    let payload = self.state.build_connect_payload(None);
                    let v_mgr = self.vpn.clone();
                    self.rt.spawn(async move {
                        v_mgr.connect(payload).await;
                    });
                    self.show_toast(self.tr(
                        "Выход из домашнего Wi-Fi: туннель возобновлён",
                        "Left Home Wi-Fi: tunnel resumed",
                    ));
                }
            }
            return true;
        }
        false
    }

    pub fn render_update_top_banner(&self, t: Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        if !self.update_banner.available {
            return None;
        }
        let busy = self.update_banner.downloading;
        let tag = self.update_banner.tag.clone();
        let ch = self.state.vpn_prefs.update_channel.clone();
        Some(
            div()
                .w_full()
                .px(px(16.0))
                .py(px(6.0))
                .bg(t.accent_bg)
                .border_b_1()
                .border_color(t.accent_border)
                .flex()
                .items_center()
                .justify_between()
                .gap(px(10.0))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .text_size(px(11.5))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.text)
                        .child(if self.is_en() {
                            format!("Update available: v{tag} ({ch})")
                        } else {
                            format!("Доступно обновление Tachyon v{tag} (канал: {ch})")
                        }),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.0))
                        .child(
                            div()
                                .id("btn-top-install-update")
                                .px(px(10.0))
                                .py(px(4.0))
                                .rounded(px(6.0))
                                .bg(if busy { t.bg_elev } else { t.green })
                                .cursor_pointer()
                                .text_size(px(11.0))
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
                                    format!("{}%", self.update_banner.progress_pct)
                                } else {
                                    self.tr("Установить", "Install").to_string()
                                }),
                        )
                        .child(
                            div()
                                .id("btn-top-dismiss-update")
                                .px(px(6.0))
                                .py(px(3.0))
                                .rounded(px(5.0))
                                .cursor_pointer()
                                .text_size(px(11.0))
                                .text_color(t.text_dim)
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.update_banner.available = false;
                                    cx.notify();
                                }))
                                .child("×"),
                        ),
                )
                .into_any_element(),
        )
    }

    pub fn render_command_palette_modal(&self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let q = self.command_palette_query.trim().to_ascii_lowercase();
        let commands: Vec<(&'static str, &'static str, &'static str)> = vec![
            (
                "toggle_vpn",
                "Переключить туннель (Вкл / Выкл)",
                "Toggle Tunnel",
            ),
            (
                "privacy",
                "Переключить режим приватности (Alt+P)",
                "Toggle Privacy Mode (Alt+P)",
            ),
            ("tab_tunnel", "Открыть вкладку Туннель", "Go to Tunnel"),
            ("tab_desync", "Открыть вкладку Desync", "Go to Desync"),
            ("tab_routes", "Открыть вкладку Маршруты", "Go to Routes"),
            ("tab_nodes", "Открыть вкладку Узлы", "Go to Nodes"),
            ("tab_traffic", "Открыть вкладку Трафик", "Go to Traffic"),
            ("tab_options", "Открыть вкладку Опции", "Go to Settings"),
            ("check_updates", "Проверить обновления", "Check for Updates"),
            (
                "dns_bench",
                "Запустить 2-фазный DNS-бенчмарк",
                "Run 2-Phase DNS Benchmark",
            ),
            ("mtu_scan", "Запустить MtuAutoScan", "Run MtuAutoScan"),
            (
                "support_bundle",
                "Собрать Support Bundle (без секретов)",
                "Create Support Bundle",
            ),
            (
                "export_backup",
                "Экспорт бэкапа в буфер обмена",
                "Export Backup to Clipboard",
            ),
            (
                "import_backup",
                "Импорт бэкапа из буфера обмена",
                "Import Backup from Clipboard",
            ),
            ("logs", "Открыть лог ядра", "Open Core Log"),
        ];
        let en = self.is_en();
        let filtered: Vec<_> = commands
            .into_iter()
            .filter(|(_, ru, en_s)| {
                q.is_empty()
                    || ru.to_ascii_lowercase().contains(&q)
                    || en_s.to_ascii_lowercase().contains(&q)
            })
            .collect();

        div()
            .id("modal-backdrop-cmd")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(16.0))
            .occlude()
            .bg(gpui::rgba(0x000000A6))
            .flex()
            .items_start()
            .justify_center()
            .pt(px(72.0))
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.modal = ModalKind::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("modal-cmd-card")
                    .w_full()
                    .max_w(px(520.0))
                    .p(px(14.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border_hi)
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(
                                        self.tr(
                                            "Палитра команд (Ctrl+K)",
                                            "Command Palette (Ctrl+K)",
                                        ),
                                    ),
                            )
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(t.text_dim)
                                    .child("ESC"),
                            ),
                    )
                    .child(
                        div()
                            .id("input-cmd-palette")
                            .w_full()
                            .h(px(32.0))
                            .child(styled_input(
                                &self.command_palette_input_state,
                                px(32.0),
                                12.0,
                                t,
                            )),
                    )
                    .child(
                        div()
                            .id("cmd-list-scroll")
                            .w_full()
                            .max_h(px(320.0))
                            .overflow_y_scrollbar()
                            .child(div().w_full().flex().flex_col().gap(px(4.0)).children(
                                filtered.into_iter().map(|(cid, ru, en_s)| {
                                    div()
                                        .id(SharedString::from(format!("cmd-item-{cid}")))
                                        .w_full()
                                        .px(px(10.0))
                                        .py(px(7.0))
                                        .rounded(px(7.0))
                                        .bg(t.bg_elev)
                                        .hover(|s| s.bg(t.bg_hover))
                                        .cursor_pointer()
                                        .text_size(px(11.5))
                                        .text_color(t.text)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.modal = ModalKind::None;
                                            match cid {
                                                "toggle_vpn" => this.toggle_connection(),
                                                "privacy" => {
                                                    this.state.vpn_prefs.privacy_mode =
                                                        !this.state.vpn_prefs.privacy_mode;
                                                    this.state.save();
                                                }
                                                "tab_tunnel" => this.tab = Tab::Tunnel,
                                                "tab_desync" => this.tab = Tab::Desync,
                                                "tab_routes" => this.tab = Tab::Routes,
                                                "tab_nodes" => this.tab = Tab::Nodes,
                                                "tab_traffic" => this.tab = Tab::Traffic,
                                                "tab_options" => this.tab = Tab::Options,
                                                "check_updates" => {
                                                    let v = this.vpn.clone();
                                                    let ch =
                                                        this.state.vpn_prefs.update_channel.clone();
                                                    this.rt.spawn(async move {
                                                        v.check_github_update_channel(false, &ch)
                                                            .await;
                                                    });
                                                }
                                                "dns_bench" => this.trigger_two_phase_dns_bench(cx),
                                                "mtu_scan" => this.trigger_mtu_auto_scan(cx),
                                                "support_bundle" => this.trigger_support_bundle(cx),
                                                "export_backup" => {
                                                    this.export_backup_to_clipboard(cx)
                                                }
                                                "import_backup" => {
                                                    this.import_backup_from_clipboard(cx)
                                                }
                                                "logs" => {
                                                    this.modal = ModalKind::KernelLog;
                                                    this.refresh_log_async(false);
                                                }
                                                _ => {}
                                            }
                                            cx.notify();
                                        }))
                                        .child(if en { en_s } else { ru })
                                }),
                            )),
                    ),
            )
            .into_any_element()
    }

    pub fn render_qr_export_modal(&self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let preview = if self.state.vpn_prefs.privacy_mode {
            privacy::mask_url(&self.qr_modal_payload)
        } else {
            truncate_str(&self.qr_modal_payload, 72)
        };
        div()
            .id("modal-backdrop-qr")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .p(px(16.0))
            .occlude()
            .bg(gpui::rgba(0x000000A6))
            .flex()
            .items_center()
            .justify_center()
            .on_mouse_down(
                gpui::MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    this.modal = ModalKind::None;
                    cx.notify();
                }),
            )
            .child(
                div()
                    .id("modal-qr-card")
                    .w_full()
                    .max_w(px(360.0))
                    .p(px(16.0))
                    .rounded(px(12.0))
                    .bg(t.bg_card)
                    .border_1()
                    .border_color(t.border_hi)
                    .flex()
                    .flex_col()
                    .items_center()
                    .gap(px(10.0))
                    .on_mouse_down(gpui::MouseButton::Left, |_, _, cx| {
                        cx.stop_propagation();
                    })
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_size(px(13.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.qr_modal_title.clone()),
                            )
                            .child(
                                div()
                                    .id("btn-close-qr")
                                    .px(px(8.0))
                                    .py(px(3.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .cursor_pointer()
                                    .text_size(px(11.0))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.modal = ModalKind::None;
                                        cx.notify();
                                    }))
                                    .child("×"),
                            ),
                    )
                    .when_some(self.qr_modal_image.clone(), |el, qr_img| {
                        el.child(
                            div()
                                .p(px(8.0))
                                .rounded(px(10.0))
                                .bg(gpui::rgb(0xFFFFFF))
                                .child(img(qr_img).w(px(220.0)).h(px(220.0))),
                        )
                    })
                    .child(
                        div()
                            .w_full()
                            .text_size(px(10.0))
                            .text_color(t.text_dim)
                            .child(preview),
                    )
                    .child(
                        div()
                            .id("btn-copy-qr-payload")
                            .px(px(12.0))
                            .py(px(6.0))
                            .rounded(px(8.0))
                            .bg(t.accent_bg)
                            .border_1()
                            .border_color(t.accent_border)
                            .cursor_pointer()
                            .text_size(px(11.0))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(t.accent)
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    this.qr_modal_payload.clone(),
                                ));
                                this.show_toast(this.tr("Ссылка скопирована", "Link copied"));
                                cx.notify();
                            }))
                            .child(self.tr("Копировать ссылку", "Copy Link")),
                    ),
            )
            .into_any_element()
    }

    pub fn render_desync_generator_and_profiles(
        &self,
        t: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let slice_preview = inspect_client_hello_slices(
            if self.desync_probe_domain.trim().is_empty() {
                "www.youtube.com"
            } else {
                &self.desync_probe_domain
            },
            &self.state.desync_prefs.split_pos,
        );
        let pkt_len = slice_preview.packet_len.max(1);
        let sni_pct =
            ((slice_preview.host_offset as f32 / pkt_len as f32) * 100.0).clamp(5.0, 85.0);
        let sni_w_pct = ((slice_preview.host_len as f32 / pkt_len as f32) * 100.0).clamp(6.0, 50.0);

        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                div()
                    .w_full()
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
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(12.0))
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(t.text)
                                    .child(self.tr(
                                        "Генератор стратегий (32/192 КиБ) и разрезы ClientHello",
                                        "Strategy Generator (32/192 KiB) & ClientHello Slices",
                                    )),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id("btn-desync-gen-32k")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(t.accent_bg)
                                            .border_1()
                                            .border_color(t.accent_border)
                                            .cursor_pointer()
                                            .text_size(px(10.5))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.accent)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.trigger_strategy_generator(false, cx);
                                            }))
                                            .child(if self.desync_gen_busy {
                                                self.tr("Подбор...", "Scanning...")
                                            } else {
                                                self.tr("Подобрать (32 КиБ)", "Auto-Pick (32 KiB)")
                                            }),
                                    )
                                    .child(
                                        div()
                                            .id("btn-desync-gen-192k")
                                            .px(px(10.0))
                                            .py(px(5.0))
                                            .rounded(px(6.0))
                                            .bg(t.bg_elev)
                                            .border_1()
                                            .border_color(t.border)
                                            .cursor_pointer()
                                            .text_size(px(10.5))
                                            .text_color(t.text_soft)
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.trigger_strategy_generator(true, cx);
                                            }))
                                            .child(self.tr("Проверить 192 КиБ", "Verify 192 KiB")),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .p(px(8.0))
                            .rounded(px(8.0))
                            .bg(t.bg_elev)
                            .flex()
                            .flex_col()
                            .gap(px(5.0))
                            .child(
                                div()
                                    .text_size(px(10.5))
                                    .text_color(t.text_dim)
                                    .child(format!(
                                        "TLS ClientHello ({} B) · SNI @{}..{} · midSLD @{} · cuts: {:?}",
                                        slice_preview.packet_len,
                                        slice_preview.host_offset,
                                        slice_preview.endhost_offset,
                                        slice_preview.midsld_offset,
                                        slice_preview.split_offsets
                                    )),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .h(px(10.0))
                                    .rounded(px(4.0))
                                    .bg(t.bg_card)
                                    .relative()
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .absolute()
                                            .top_0()
                                            .left(gpui::relative(sni_pct / 100.0))
                                            .w(gpui::relative(sni_w_pct / 100.0))
                                            .h_full()
                                            .bg(t.accent_bg),
                                    )
                                    .children(slice_preview.split_offsets.iter().map(|&off| {
                                        let pos = (off as f32 / pkt_len as f32).clamp(0.02, 0.98);
                                        div()
                                            .absolute()
                                            .top_0()
                                            .left(gpui::relative(pos))
                                            .w(px(2.0))
                                            .h_full()
                                            .bg(t.amber)
                                    })),
                            ),
                    )
                    .when_some(self.desync_gen_report.as_ref(), |el, rep| {
                        let best_m = rep.best_mode.clone();
                        let best_f = rep.best_fooling.clone();
                        let best_s = rep.best_split_pos.clone();
                        let best_tls = rep.best_tlsrec_first;
                        el.child(
                            div()
                                .w_full()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .when(best_m.is_some(), |b| {
                                    let bm = best_m.clone().unwrap_or_default();
                                    let bf = best_f.clone().unwrap_or_default();
                                    let bs = best_s.clone().unwrap_or_default();
                                    b.child(
                                        div()
                                            .w_full()
                                            .p(px(8.0))
                                            .rounded(px(7.0))
                                            .bg(t.green_bg)
                                            .flex()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                div()
                                                    .text_size(px(11.0))
                                                    .text_color(t.green)
                                                    .child(format!(
                                                        "{}: {bm} / {bf} / {bs} ({}/{})",
                                                        self.tr("Победитель", "Best"),
                                                        rep.passed_count,
                                                        rep.tested_count
                                                    )),
                                            )
                                            .child(
                                                div()
                                                    .id("btn-apply-gen-best")
                                                    .px(px(8.0))
                                                    .py(px(4.0))
                                                    .rounded(px(6.0))
                                                    .bg(t.green)
                                                    .cursor_pointer()
                                                    .text_size(px(10.5))
                                                    .font_weight(FontWeight::BOLD)
                                                    .text_color(t.on_accent)
                                                    .on_click(cx.listener(move |this, _, _, cx| {
                                                        this.state.desync_prefs.preset = "custom".to_string();
                                                        this.state.desync_prefs.mode = bm.clone();
                                                        this.state.desync_prefs.fooling = bf.clone();
                                                        this.state.desync_prefs.split_pos = bs.clone();
                                                        this.state.desync_prefs.tlsrec_first = best_tls;
                                                        this.reconnect_if_active();
                                                        this.show_toast(this.tr(
                                                            "Стратегия применена",
                                                            "Strategy applied",
                                                        ));
                                                        cx.notify();
                                                    }))
                                                    .child(self.tr("Применить", "Apply")),
                                            ),
                                    )
                                })
                                .children(rep.results.iter().take(6).map(|r| {
                                    div()
                                        .w_full()
                                        .px(px(8.0))
                                        .py(px(4.0))
                                        .rounded(px(5.0))
                                        .bg(t.bg_elev)
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .text_size(px(10.5))
                                        .child(
                                            div()
                                                .text_color(if r.ok { t.green } else { t.text_dim })
                                                .child(r.title.clone()),
                                        )
                                        .child(
                                            div()
                                                .text_color(t.text_dim)
                                                .child(format!("{} ms · {} B", r.rtt_ms, r.rx_bytes)),
                                        )
                                })),
                        )
                    }),
            )
            .child(
                // Именованные профили сегментации и привязка процессов
                div()
                    .w_full()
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
                            .child(self.tr(
                                "Именованные профили и привязка к процессам",
                                "Named Profiles & Per-App Strategies",
                            )),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("input-desync-prof-name")
                                    .flex_1()
                                    .h(px(28.0))
                                    .child(styled_input(
                                        &self.desync_prof_name_input_state,
                                        px(28.0),
                                        11.0,
                                        t,
                                    )),
                            )
                            .child(
                                div()
                                    .id("btn-save-desync-prof")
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
                                    .text_color(t.accent)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let name = this
                                            .desync_prof_name_input_state
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if name.is_empty() {
                                            return;
                                        }
                                        let id = format!("p{}", now_unix_secs());
                                        let d = &this.state.desync_prefs;
                                        this.state.vpn_prefs.custom_desync_profiles.push(
                                            NamedDesyncProfile {
                                                id,
                                                name,
                                                mode: d.mode.clone(),
                                                fooling: d.fooling.clone(),
                                                split_pos: d.split_pos.clone(),
                                                fake_ttl: d.fake_ttl,
                                                fake_sni: d.fake_sni.clone(),
                                                repeats: d.repeats,
                                                udp_fake: d.udp_fake,
                                                tlsrec_first: d.tlsrec_first,
                                            },
                                        );
                                        this.desync_prof_name_input_state
                                            .update(cx, |s, cx| s.set_value("", window, cx));
                                        this.state.save();
                                        cx.notify();
                                    }))
                                    .child(self.tr("Сохранить текущий", "Save Current")),
                            ),
                    )
                    .children(self.state.vpn_prefs.custom_desync_profiles.iter().map(|p| {
                        let pid = p.id.clone();
                        let pm = p.mode.clone();
                        let pf = p.fooling.clone();
                        let ps = p.split_pos.clone();
                        div()
                            .w_full()
                            .px(px(8.0))
                            .py(px(5.0))
                            .rounded(px(6.0))
                            .bg(t.bg_elev)
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(10.5))
                            .child(div().text_color(t.text).child(format!(
                                "{} ({pm}/{pf}/{ps})",
                                p.name
                            )))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(6.0))
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("use-prof-{pid}")))
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(t.accent_bg)
                                            .cursor_pointer()
                                            .text_color(t.accent)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.desync_prefs.preset = "custom".to_string();
                                                this.state.desync_prefs.mode = pm.clone();
                                                this.state.desync_prefs.fooling = pf.clone();
                                                this.state.desync_prefs.split_pos = ps.clone();
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(self.tr("Активировать", "Use")),
                                    )
                                    .child(
                                        div()
                                            .id(SharedString::from(format!("del-prof-{pid}")))
                                            .px(px(6.0))
                                            .py(px(2.0))
                                            .rounded(px(4.0))
                                            .bg(t.red_bg)
                                            .cursor_pointer()
                                            .text_color(t.red)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state
                                                    .vpn_prefs
                                                    .custom_desync_profiles
                                                    .retain(|x| x.id != pid);
                                                this.state.save();
                                                cx.notify();
                                            }))
                                            .child("×"),
                                    ),
                            )
                    }))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("input-app-strat-proc")
                                    .flex_1()
                                    .h(px(28.0))
                                    .child(styled_input(
                                        &self.app_strat_proc_input_state,
                                        px(28.0),
                                        11.0,
                                        t,
                                    )),
                            )
                            .children(["desync", "direct", "vpn", "block"].into_iter().map(|act| {
                                div()
                                    .id(SharedString::from(format!("btn-app-strat-{act}")))
                                    .px(px(8.0))
                                    .h(px(28.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_elev)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .text_size(px(10.0))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(move |this, _, window, cx| {
                                        let proc_n = this
                                            .app_strat_proc_input_state
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if !proc_n.is_empty() {
                                            this.state
                                                .vpn_prefs
                                                .app_strategies
                                                .insert(proc_n, act.to_string());
                                            this.app_strat_proc_input_state
                                                .update(cx, |s, cx| s.set_value("", window, cx));
                                            this.reconnect_if_active();
                                            cx.notify();
                                        }
                                    }))
                                    .child(act)
                            })),
                    )
                    .children(self.state.vpn_prefs.app_strategies.iter().map(|(proc_n, tgt)| {
                        let pn = proc_n.clone();
                        div()
                            .w_full()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(t.bg_elev)
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(10.5))
                            .child(div().text_color(t.text).child(format!("{proc_n} → {tgt}")))
                            .child(
                                div()
                                    .id(SharedString::from(format!("del-app-strat-{pn}")))
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(t.red_bg)
                                    .cursor_pointer()
                                    .text_color(t.red)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.state.vpn_prefs.app_strategies.remove(&pn);
                                        this.reconnect_if_active();
                                        cx.notify();
                                    }))
                                    .child("×"),
                            )
                    })),
            )
            .into_any_element()
    }

    pub fn render_traffic_smart_detect(&self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        div()
            .w_full()
            .p(px(12.0))
            .rounded(px(10.0))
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
                    .child(
                        div()
                            .text_size(px(12.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text)
                            .child("Smart Detect 2.0"),
                    )
                    .child(
                        div()
                            .id("btn-smart-detect-scan")
                            .px(px(9.0))
                            .py(px(4.0))
                            .rounded(px(6.0))
                            .bg(t.accent_bg)
                            .border_1()
                            .border_color(t.accent_border)
                            .cursor_pointer()
                            .text_size(px(10.5))
                            .text_color(t.accent)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.trigger_smart_detect_refresh(cx);
                            }))
                            .child(if self.smart_detect_busy {
                                self.tr("Анализ...", "Scanning...")
                            } else {
                                self.tr("Проверить аномалии", "Scan Anomalies")
                            }),
                    ),
            )
            .when(self.smart_detect_anomalies.is_empty(), |el| {
                el.child(
                    div()
                        .text_size(px(10.5))
                        .text_color(t.text_dim)
                        .child(self.tr(
                            "Сбоев доставки доменов не обнаружено.",
                            "No route anomalies detected.",
                        )),
                )
            })
            .children(self.smart_detect_anomalies.iter().take(12).map(|item| {
                let raw_host = item
                    .get("host")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let display_host = if self.state.vpn_prefs.privacy_mode {
                    privacy::mask_host(&raw_host)
                } else {
                    raw_host.clone()
                };
                let hits = item.get("hits").and_then(Value::as_u64).unwrap_or(1);
                let reason = item
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("dial_error")
                    .to_string();
                let add_host = raw_host.clone();
                div()
                    .w_full()
                    .px(px(8.0))
                    .py(px(5.0))
                    .rounded(px(6.0))
                    .bg(t.bg_elev)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(8.0))
                    .text_size(px(10.5))
                    .child(
                        div()
                            .text_color(t.text)
                            .child(format!("{display_host} ({hits}× · {reason})")),
                    )
                    .child(
                        div()
                            .id(SharedString::from(format!("smart-add-{raw_host}")))
                            .px(px(7.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .bg(t.accent_bg)
                            .cursor_pointer()
                            .text_color(t.accent)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !add_host.is_empty() {
                                    this.state.custom_rules.push(CustomRule {
                                        id: format!("sd_{}", now_unix_secs()),
                                        rule_type: "domain".to_string(),
                                        value: add_host.clone(),
                                        action: "vpn".to_string(),
                                        time_window: String::new(),
                                    });
                                    this.reconnect_if_active();
                                    this.show_toast(format!("+ {add_host} → VPN"));
                                    cx.notify();
                                }
                            }))
                            .child(self.tr("+ В правила", "+ Add Rule")),
                    )
            }))
            .into_any_element()
    }

    pub fn render_options_ecosystem_panels(&self, t: Theme, cx: &mut Context<Self>) -> AnyElement {
        let p = &self.state.vpn_prefs;
        div()
            .w_full()
            .flex()
            .flex_col()
            .gap(px(10.0))
            .child(
                // Каналы обновлений, Privacy Mode, Kill Switch, Smart Failover, Хоткей
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(10.0))
                    .bg(t.bg_elev)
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
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(t.text)
                                    .child(self.tr("Канал обновлений:", "Update Channel:")),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(5.0))
                                    .children(
                                        [
                                            ("auto", self.tr("Авто", "Auto")),
                                            ("stable", "Stable"),
                                            ("beta", "Beta + RC"),
                                        ]
                                        .into_iter()
                                        .map(|(ch_id, ch_lbl)| {
                                            let act = p.update_channel == ch_id;
                                            div()
                                                .id(SharedString::from(format!("opt-upd-ch-{ch_id}")))
                                                .px(px(8.0))
                                                .py(px(4.0))
                                                .rounded(px(6.0))
                                                .cursor_pointer()
                                                .bg(if act { t.accent_bg } else { t.bg_card })
                                                .border_1()
                                                .border_color(if act { t.accent_border } else { t.border })
                                                .text_size(px(10.5))
                                                .text_color(if act { t.accent } else { t.text_soft })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    this.state.vpn_prefs.update_channel =
                                                        ch_id.to_string();
                                                    this.state.save();
                                                    let v = this.vpn.clone();
                                                    let ch = ch_id.to_string();
                                                    this.rt.spawn(async move {
                                                        v.check_github_update_channel(false, &ch).await;
                                                    });
                                                    cx.notify();
                                                }))
                                                .child(ch_lbl)
                                        }),
                                    ),
                            ),
                    )
                    .child(self.render_toggle_row(
                        "opt-privacy-mode",
                        self.tr("Режим приватности (Alt+P)", "Privacy Mode (Alt+P)"),
                        self.tr(
                            "Скрывает IP, названия серверов, URL подписок и потоки (не скрывает тестовые домены)",
                            "Masks IPs, server names, subscription URLs and flows",
                        ),
                        p.privacy_mode,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.privacy_mode = !this.state.vpn_prefs.privacy_mode;
                            this.state.save();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-kill-switch",
                        "Kill Switch",
                        self.tr(
                            "Блокирует исходящий трафик мимо туннеля (с сохранением LAN, DHCP и узлов)",
                            "Blocks outbound traffic outside the tunnel (keeping LAN, DHCP and node IPs)",
                        ),
                        p.kill_switch,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.kill_switch = !this.state.vpn_prefs.kill_switch;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-smart-failover",
                        self.tr("Smart Failover Watchdog", "Smart Failover Watchdog"),
                        self.tr(
                            "Автопереключение или реконнект при залипании входящего трафика",
                            "Auto-failover or reconnect when tunnel traffic stalls",
                        ),
                        p.smart_failover_enabled,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.smart_failover_enabled =
                                !this.state.vpn_prefs.smart_failover_enabled;
                            this.state.save();
                            cx.notify();
                        }),
                    ))
                    .when(cfg!(target_os = "windows"), |el| {
                        el.child(self.render_toggle_row(
                            "opt-global-hotkey",
                            self.tr("Глобальный хоткей (Ctrl+Alt+T)", "Global Hotkey (Ctrl+Alt+T)"),
                            self.tr(
                                "Переключает туннель из любого приложения в системе",
                                "Toggles tunnel connection system-wide",
                            ),
                            p.global_hotkey_enabled,
                            t,
                            cx.listener(|this, _, _, cx| {
                                let next = !this.state.vpn_prefs.global_hotkey_enabled;
                                this.state.vpn_prefs.global_hotkey_enabled = next;
                                crate::tray::set_global_hotkey(next);
                                this.state.save();
                                cx.notify();
                            }),
                        ))
                    }),
            )
            .child(
                // Домашний Wi-Fi
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(10.0))
                    .bg(t.bg_elev)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(6.0))
                    .child(self.render_toggle_row(
                        "opt-home-wifi",
                        self.tr(
                            "Домашний Wi-Fi (авто-пауза на доверенной сети)",
                            "Home Wi-Fi (auto-pause on trusted SSID)",
                        ),
                        self.tr(
                            "Автоматически ставит клиентский туннель на паузу под домашним роутером",
                            "Automatically pauses client tunnel on trusted home Wi-Fi",
                        ),
                        p.home_wifi_enabled,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.home_wifi_enabled =
                                !this.state.vpn_prefs.home_wifi_enabled;
                            this.state.save();
                            cx.notify();
                        }),
                    ))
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
                                    .text_size(px(10.5))
                                    .text_color(t.text_dim)
                                    .child(match &self.current_wifi_ssid {
                                        Some(s) if !p.privacy_mode => format!("Wi-Fi: {s}"),
                                        Some(_) => "Wi-Fi: ***".to_string(),
                                        None => self.tr("Wi-Fi не подключён", "Wi-Fi not detected").to_string(),
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-add-current-ssid")
                                    .px(px(8.0))
                                    .py(px(4.0))
                                    .rounded(px(6.0))
                                    .bg(t.accent_bg)
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(t.accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(ssid) = detect_current_wifi_ssid()
                                            && !this
                                                .state
                                                .vpn_prefs
                                                .trusted_wifi_ssids
                                                .iter()
                                                .any(|s| s.eq_ignore_ascii_case(&ssid))
                                        {
                                            this.state.vpn_prefs.trusted_wifi_ssids.push(ssid);
                                            this.state.save();
                                        }
                                        cx.notify();
                                    }))
                                    .child(self.tr("+ Текущий SSID", "+ Current SSID")),
                            ),
                    )
                    .children(p.trusted_wifi_ssids.iter().map(|ssid| {
                        let s_cl = ssid.clone();
                        div()
                            .w_full()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(t.bg_card)
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(10.5))
                            .child(div().text_color(t.text).child(if p.privacy_mode {
                                privacy::mask_token(ssid)
                            } else {
                                ssid.clone()
                            }))
                            .child(
                                div()
                                    .id(SharedString::from(format!("del-ssid-{s_cl}")))
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(t.red_bg)
                                    .cursor_pointer()
                                    .text_color(t.red)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.state
                                            .vpn_prefs
                                            .trusted_wifi_ssids
                                            .retain(|x| x != &s_cl);
                                        this.state.save();
                                        cx.notify();
                                    }))
                                    .child("×"),
                            )
                    })),
            )
            .child(
                // 2-фазный DNS-бенчмарк, DoH Desync, SVCB Strip, dns_overrides и MtuAutoScan
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(10.0))
                    .bg(t.bg_elev)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(self.render_toggle_row(
                        "opt-dns-desync-doh",
                        self.tr("Сегментация DoH/DoT (desync_doh_dot)", "DoH/DoT Desync"),
                        self.tr(
                            "Направлять шифрованные DNS-запросы через контур десинхронизации без VPN-узла",
                            "Route encrypted DNS queries through desync when no proxy node is active",
                        ),
                        p.dns_desync_doh_dot,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.dns_desync_doh_dot =
                                !this.state.vpn_prefs.dns_desync_doh_dot;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(self.render_toggle_row(
                        "opt-dns-strip-svcb",
                        self.tr("Очистка SVCB/HTTPS hints", "Strip SVCB/HTTPS Hints"),
                        self.tr(
                            "Подавляет HTTPS/SVCB DNS-подсказки (ECH/ipv4hint) для предсказуемой маршрутизации",
                            "Suppresses SVCB/HTTPS DNS hints for predictable routing",
                        ),
                        p.dns_strip_svcb_hints,
                        t,
                        cx.listener(|this, _, _, cx| {
                            this.state.vpn_prefs.dns_strip_svcb_hints =
                                !this.state.vpn_prefs.dns_strip_svcb_hints;
                            this.reconnect_if_active();
                            cx.notify();
                        }),
                    ))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("input-dns-override")
                                    .flex_1()
                                    .h(px(28.0))
                                    .child(styled_input(
                                        &self.dns_override_input_state,
                                        px(28.0),
                                        11.0,
                                        t,
                                    )),
                            )
                            .child(
                                div()
                                    .id("btn-add-dns-override")
                                    .px(px(9.0))
                                    .h(px(28.0))
                                    .rounded(px(6.0))
                                    .bg(t.accent_bg)
                                    .cursor_pointer()
                                    .flex()
                                    .items_center()
                                    .text_size(px(10.5))
                                    .text_color(t.accent)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        let val = this
                                            .dns_override_input_state
                                            .read(cx)
                                            .value()
                                            .trim()
                                            .to_string();
                                        if !val.is_empty() {
                                            this.state.vpn_prefs.dns_overrides.push(val);
                                            this.dns_override_input_state
                                                .update(cx, |s, cx| s.set_value("", window, cx));
                                            this.reconnect_if_active();
                                            cx.notify();
                                        }
                                    }))
                                    .child(self.tr("+ Хост", "+ Host")),
                            ),
                    )
                    .children(p.dns_overrides.iter().enumerate().map(|(idx, line)| {
                        div()
                            .w_full()
                            .px(px(8.0))
                            .py(px(3.0))
                            .rounded(px(5.0))
                            .bg(t.bg_card)
                            .flex()
                            .items_center()
                            .justify_between()
                            .text_size(px(10.5))
                            .child(div().text_color(t.text).child(line.clone()))
                            .child(
                                div()
                                    .id(SharedString::from(format!("del-dns-ov-{idx}")))
                                    .px(px(6.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(t.red_bg)
                                    .cursor_pointer()
                                    .text_color(t.red)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if idx < this.state.vpn_prefs.dns_overrides.len() {
                                            this.state.vpn_prefs.dns_overrides.remove(idx);
                                            this.reconnect_if_active();
                                            cx.notify();
                                        }
                                    }))
                                    .child("×"),
                            )
                    }))
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .gap(px(8.0))
                            .child(
                                div()
                                    .id("btn-two-phase-dns-bench")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.trigger_two_phase_dns_bench(cx);
                                    }))
                                    .child(if self.two_phase_dns_busy {
                                        self.tr("DNS-бенчмарк...", "Benchmarking DNS...")
                                    } else {
                                        self.tr("2-фазный DNS-бенчмарк", "2-Phase DNS Benchmark")
                                    }),
                            )
                            .child(
                                div()
                                    .id("btn-mtu-autoscan")
                                    .px(px(10.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.trigger_mtu_auto_scan(cx);
                                    }))
                                    .child(if self.mtu_scan_busy {
                                        self.tr("Сканирование MTU...", "Scanning MTU...")
                                    } else {
                                        "MtuAutoScan"
                                    }),
                            ),
                    )
                    .when_some(self.two_phase_dns_report.as_ref(), |el, rep| {
                        el.when_some(rep.recommendation.as_ref(), |rel, rec| {
                            let addr = rec.primary_address.clone();
                            let tr = rec.primary_transport.clone();
                            let bs = rec.bootstrap_ip.clone();
                            rel.child(
                                div()
                                    .w_full()
                                    .p(px(8.0))
                                    .rounded(px(6.0))
                                    .bg(t.green_bg)
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .text_size(px(10.5))
                                    .child(div().text_color(t.green).child(format!(
                                        "{}: {} ({} мс) · Bootstrap: {}",
                                        self.tr("Рекомендация", "Recommended"),
                                        rec.primary_label,
                                        rec.rtt_ms,
                                        rec.bootstrap_ip
                                    )))
                                    .child(
                                        div()
                                            .id("btn-apply-dns-rec")
                                            .px(px(8.0))
                                            .py(px(3.0))
                                            .rounded(px(5.0))
                                            .bg(t.green)
                                            .cursor_pointer()
                                            .text_color(t.on_accent)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.state.vpn_prefs.dns = "custom".to_string();
                                                this.state.vpn_prefs.custom_dns = addr.clone();
                                                this.state.vpn_prefs.dns_transport = tr.clone();
                                                this.state.vpn_prefs.dns_bootstrap = bs.clone();
                                                this.reconnect_if_active();
                                                cx.notify();
                                            }))
                                            .child(self.tr("Применить", "Apply")),
                                    ),
                            )
                        })
                    })
                    .when_some(self.mtu_scan_report.as_ref(), |el, rep| {
                        let best_mtu = rep.recommended_mtu;
                        el.child(
                            div()
                                .w_full()
                                .p(px(8.0))
                                .rounded(px(6.0))
                                .bg(t.bg_card)
                                .flex()
                                .items_center()
                                .justify_between()
                                .text_size(px(10.5))
                                .child(div().text_color(t.text).child(format!(
                                    "MtuAutoScan: {} ({})",
                                    best_mtu, rep.target_host
                                )))
                                .child(
                                    div()
                                        .id("btn-apply-scanned-mtu")
                                        .px(px(8.0))
                                        .py(px(3.0))
                                        .rounded(px(5.0))
                                        .bg(t.accent_bg)
                                        .cursor_pointer()
                                        .text_color(t.accent)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.state.vpn_prefs.tun_mtu = best_mtu;
                                            this.reconnect_if_active();
                                            cx.notify();
                                        }))
                                        .child(self.tr("Применить MTU", "Apply MTU")),
                                ),
                        )
                    }),
            )
            .child(
                // Бэкап, история ревизий, Support Bundle
                div()
                    .w_full()
                    .p(px(12.0))
                    .rounded(px(10.0))
                    .bg(t.bg_elev)
                    .border_1()
                    .border_color(t.border)
                    .flex()
                    .flex_col()
                    .gap(px(8.0))
                    .child(
                        div()
                            .text_size(px(11.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.text)
                            .child(self.tr(
                                "Резервные копии, история конфигураций и Support Bundle",
                                "Backups, Config History & Support Bundle",
                            )),
                    )
                    .child(
                        div()
                            .w_full()
                            .flex()
                            .flex_wrap()
                            .gap(px(6.0))
                            .child(
                                div()
                                    .id("btn-export-backup-clip")
                                    .px(px(9.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.export_backup_to_clipboard(cx);
                                    }))
                                    .child(self.tr("Экспорт бэкапа", "Export Backup")),
                            )
                            .child(
                                div()
                                    .id("btn-import-backup-clip")
                                    .px(px(9.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.import_backup_from_clipboard(cx);
                                    }))
                                    .child(self.tr("Импорт бэкапа", "Import Backup")),
                            )
                            .child(
                                div()
                                    .id("btn-support-bundle")
                                    .px(px(9.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(t.accent_bg)
                                    .border_1()
                                    .border_color(t.accent_border)
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(t.accent)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.trigger_support_bundle(cx);
                                    }))
                                    .child("Support Bundle"),
                            )
                            .child(
                                div()
                                    .id("btn-refresh-revisions")
                                    .px(px(9.0))
                                    .py(px(5.0))
                                    .rounded(px(6.0))
                                    .bg(t.bg_card)
                                    .border_1()
                                    .border_color(t.border)
                                    .cursor_pointer()
                                    .text_size(px(10.5))
                                    .text_color(t.text_soft)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.refresh_config_revisions();
                                        cx.notify();
                                    }))
                                    .child(self.tr("Обновить историю", "Refresh History")),
                            ),
                    )
                    .children(self.config_revisions.iter().take(5).map(|rev: &ConfigRevisionMeta| {
                        let rpath = rev.path.clone();
                        div()
                            .w_full()
                            .px(px(8.0))
                            .py(px(4.0))
                            .rounded(px(5.0))
                            .bg(t.bg_card)
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap(px(6.0))
                            .text_size(px(10.0))
                            .child(
                                div()
                                    .flex_1()
                                    .truncate()
                                    .text_color(t.text_dim)
                                    .child(format!("{} · {}", rev.id, rev.summary)),
                            )
                            .child(
                                div()
                                    .id(SharedString::from(format!("restore-rev-{}", rev.id)))
                                    .px(px(7.0))
                                    .py(px(2.0))
                                    .rounded(px(4.0))
                                    .bg(t.accent_bg)
                                    .cursor_pointer()
                                    .text_color(t.accent)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.restore_config_revision(&rpath, cx);
                                    }))
                                    .child(self.tr("Откатить", "Restore")),
                            )
                    })),
            )
            .into_any_element()
    }
}
