//! Decoupled tunnel health & recovery state machine.
//!
//! Recovery lives outside `start_stats_loop` so a temporary TUN/start failure
//! still schedules exponential backoff retries even while the stats loop is stopped.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::network_monitor::{NetworkChangeKind, NetworkSnapshot, diff_snapshots};

pub const RETRY_SECS: [u64; 5] = [2, 5, 10, 30, 60];

pub fn retry_delay(attempt: usize) -> Duration {
    let index = attempt.min(RETRY_SECS.len() - 1);
    Duration::from_secs(RETRY_SECS[index])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryState {
    Disconnected,
    WaitingForNetwork,
    CheckingTunnel,
    Connected,
    Reconnecting,
    Backoff { attempt: usize, delay_secs: u64 },
    Failed { reason: String },
}

impl RecoveryState {
    pub fn as_wire_str(&self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::WaitingForNetwork => "waiting_for_network",
            Self::CheckingTunnel => "checking_tunnel",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Backoff { .. } => "backoff",
            Self::Failed { .. } => "failed",
        }
    }

    pub fn localized_label(&self, is_en: bool, user_disconnected: bool) -> String {
        match self {
            Self::Disconnected => {
                if user_disconnected {
                    if is_en {
                        "Disconnected by user".to_string()
                    } else {
                        "Отключено пользователем".to_string()
                    }
                } else if is_en {
                    "Disconnected".to_string()
                } else {
                    "Отключено".to_string()
                }
            }
            Self::WaitingForNetwork => {
                if is_en {
                    "Waiting for network".to_string()
                } else {
                    "Ожидание сети".to_string()
                }
            }
            Self::CheckingTunnel => {
                if is_en {
                    "Checking connection".to_string()
                } else {
                    "Проверяем соединение".to_string()
                }
            }
            Self::Connected => {
                if is_en {
                    "Connected".to_string()
                } else {
                    "Подключено".to_string()
                }
            }
            Self::Reconnecting => {
                if is_en {
                    "Recovering".to_string()
                } else {
                    "Восстановление".to_string()
                }
            }
            Self::Backoff { delay_secs, .. } => {
                if is_en {
                    format!("Retry in {delay_secs} s")
                } else {
                    format!("Повтор через {delay_secs} с")
                }
            }
            Self::Failed { .. } => {
                if is_en {
                    "Failed to recover".to_string()
                } else {
                    "Не удалось восстановить".to_string()
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeResult {
    Healthy {
        latency_ms: u64,
    },
    #[allow(dead_code)]
    PartialFailure {
        latency_ms: u64,
        primary_ok: bool,
        failed_tags: Vec<String>,
    },
    NoRoute,
    LocalApiUnavailable,
    OutboundFailed,
    Inconclusive,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsProbeResult {
    Ok,
    ApiError,
    NoAnswer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    Started,
    TransientError(String),
    PermanentError(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryPolicy {
    /// Allows reconnecting the current profile on transient tunnel/start failures.
    pub auto_reconnect: bool,
    /// Separate from `auto_reconnect`: allows switching to another node (unless core balancer owns it).
    pub smart_failover_enabled: bool,
    /// When `true`, direct network probes bypassing the tunnel must not be performed.
    pub kill_switch: bool,
    /// Whether the core's internal balancer already manages automatic node switching.
    pub core_balancer_active: bool,
}

impl Default for RecoveryPolicy {
    fn default() -> Self {
        Self {
            auto_reconnect: true,
            smart_failover_enabled: false,
            kill_switch: false,
            core_balancer_active: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryEvent {
    UserConnect {
        generation: u64,
        policy: RecoveryPolicy,
    },
    UserDisconnect {
        generation: u64,
    },
    ProbeReported {
        generation: u64,
        result: ProbeResult,
    },
    #[allow(dead_code)]
    DnsProbeReported {
        generation: u64,
        result: DnsProbeResult,
    },
    /// Local `/traffic` telemetry tick; must NEVER overwrite recovery/warning state.
    TrafficStatsTick {
        generation: u64,
    },
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    NetworkChanged {
        snapshot: NetworkSnapshot,
        wake: bool,
    },
    StartCompleted {
        generation: u64,
        outcome: StartOutcome,
    },
    BackoffElapsed {
        generation: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    None,
    CancelTimers,
    ProbeNow,
    ProbeDnsOnly,
    RestartCurrent {
        expected_gen: u64,
    },
    ScheduleBackoff {
        generation: u64,
        attempt: usize,
        delay: Duration,
    },
    CheckLocalService {
        expected_gen: u64,
    },
}

/// Atomically reserves the next generation for a delayed recovery task ONLY if
/// `connect_gen` still equals `expected_gen`. Returns `Some(new_gen)` on success,
/// or `None` if a manual disconnect or newer connect superseded the task.
pub fn reserve_recovery_generation(connect_gen: &AtomicU64, expected_gen: u64) -> Option<u64> {
    let next = expected_gen.wrapping_add(1);
    connect_gen
        .compare_exchange(expected_gen, next, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| next)
}

/// Classifies a tunnel/core start error into permanent (permissions/auth/config — stop immediately)
/// vs transient (network/device/helper busy — eligible for backoff retry).
pub fn classify_start_error(err: &str) -> StartOutcome {
    let low = err.to_ascii_lowercase();
    let is_permanent = low.contains("отказ uac")
        || low.contains("uac")
        || low.contains("user canceled")
        || low.contains("user cancelled")
        || low.contains("cancelled")
        || low.contains("отменено пользователем")
        || low.contains("permission denied")
        || low.contains("operation not permitted")
        || low.contains("access is denied")
        || low.contains("выдать права администратора")
        || low.contains("invalid config")
        || low.contains("некорректн")
        || low.contains("ошибка конфигурации")
        || low.contains("не найден узел")
        || low.contains("нет выбранного сервера")
        || low.contains("expected ")
        || low.contains("parse ")
        || low.contains("authentication failed")
        || low.contains("not authorized");

    let sanitized = sanitize_reason(err);
    if is_permanent {
        StartOutcome::PermanentError(sanitized)
    } else {
        StartOutcome::TransientError(sanitized)
    }
}

/// Removes potential URLs, credentials, IP addresses, or sensitive tokens from a log/UI reason.
pub fn sanitize_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "tunnel_error".to_string();
    }
    let mut out = String::with_capacity(trimmed.len().min(180));
    for word in trimmed.split_whitespace() {
        let low = word.to_ascii_lowercase();
        if low.contains("://")
            || low.contains("token=")
            || low.contains("secret=")
            || low.contains("password=")
            || low.contains("uuid=")
        {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str("[redacted]");
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.len() >= 180 {
            break;
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct RecoveryMachine {
    pub user_wants_connected: bool,
    pub user_disconnected: bool,
    pub generation: u64,
    pub state: RecoveryState,
    pub policy: RecoveryPolicy,
    pub consecutive_outbound_failures: u8,
    pub warning_active: bool,
    pub last_reason: Option<String>,
    pub last_snapshot: Option<NetworkSnapshot>,
    pub attempt: usize,
    pub recovery_in_flight: bool,
}

impl Default for RecoveryMachine {
    fn default() -> Self {
        Self {
            user_wants_connected: false,
            user_disconnected: false,
            generation: 0,
            state: RecoveryState::Disconnected,
            policy: RecoveryPolicy::default(),
            consecutive_outbound_failures: 0,
            warning_active: false,
            last_reason: None,
            last_snapshot: None,
            attempt: 0,
            recovery_in_flight: false,
        }
    }
}

impl RecoveryMachine {
    #[allow(dead_code)]
    pub fn should_desktop_switch_node(&self) -> bool {
        self.policy.smart_failover_enabled && !self.policy.core_balancer_active
    }

    pub fn handle(&mut self, event: RecoveryEvent) -> RecoveryAction {
        match event {
            RecoveryEvent::UserConnect { generation, policy } => {
                self.user_wants_connected = true;
                self.user_disconnected = false;
                self.generation = generation;
                self.policy = policy;
                self.consecutive_outbound_failures = 0;
                self.warning_active = false;
                self.last_reason = None;
                self.attempt = 0;
                self.recovery_in_flight = true;
                self.state = RecoveryState::Reconnecting;
                RecoveryAction::CancelTimers
            }

            RecoveryEvent::UserDisconnect { generation } => {
                self.user_wants_connected = false;
                self.user_disconnected = true;
                self.generation = generation;
                self.consecutive_outbound_failures = 0;
                self.warning_active = false;
                self.last_reason = Some("user_disconnected".to_string());
                self.attempt = 0;
                self.recovery_in_flight = false;
                self.state = RecoveryState::Disconnected;
                RecoveryAction::CancelTimers
            }

            RecoveryEvent::TrafficStatsTick { generation } => {
                if generation != self.generation || !self.user_wants_connected {
                    return RecoveryAction::None;
                }
                // Stats ticks never reset warning / checking / recovery states.
                RecoveryAction::None
            }

            RecoveryEvent::StartCompleted {
                generation,
                outcome,
            } => {
                if !self.user_wants_connected || generation != self.generation {
                    return RecoveryAction::None;
                }
                self.recovery_in_flight = false;
                match outcome {
                    StartOutcome::Started => {
                        self.state = RecoveryState::Connected;
                        self.consecutive_outbound_failures = 0;
                        self.warning_active = false;
                        self.last_reason = None;
                        self.attempt = 0;
                        RecoveryAction::CancelTimers
                    }
                    StartOutcome::PermanentError(reason) => {
                        self.state = RecoveryState::Failed {
                            reason: reason.clone(),
                        };
                        self.warning_active = true;
                        self.last_reason = Some(reason);
                        RecoveryAction::CancelTimers
                    }
                    StartOutcome::TransientError(reason) => {
                        self.warning_active = true;
                        self.last_reason = Some(reason.clone());
                        if !self.policy.auto_reconnect {
                            self.state = RecoveryState::Failed { reason };
                            return RecoveryAction::CancelTimers;
                        }
                        if self
                            .last_snapshot
                            .as_ref()
                            .is_some_and(|s| !s.path_available)
                        {
                            self.state = RecoveryState::WaitingForNetwork;
                            return RecoveryAction::CancelTimers;
                        }
                        let delay = retry_delay(self.attempt);
                        let attempt = self.attempt;
                        self.attempt = self.attempt.saturating_add(1);
                        self.state = RecoveryState::Backoff {
                            attempt,
                            delay_secs: delay.as_secs(),
                        };
                        RecoveryAction::ScheduleBackoff {
                            generation: self.generation,
                            attempt,
                            delay,
                        }
                    }
                }
            }

            RecoveryEvent::ProbeReported { generation, result } => {
                if !self.user_wants_connected || generation != self.generation {
                    return RecoveryAction::None;
                }
                match result {
                    ProbeResult::Healthy { .. } => {
                        self.state = RecoveryState::Connected;
                        self.consecutive_outbound_failures = 0;
                        self.warning_active = false;
                        self.last_reason = None;
                        self.attempt = 0;
                        self.recovery_in_flight = false;
                        RecoveryAction::CancelTimers
                    }
                    ProbeResult::PartialFailure {
                        primary_ok: true,
                        failed_tags,
                        ..
                    } => {
                        self.state = RecoveryState::Connected;
                        self.consecutive_outbound_failures = 0;
                        self.warning_active = true;
                        self.last_reason = Some(format!(
                            "partial_outbound_degraded:{}",
                            failed_tags.join(",")
                        ));
                        self.attempt = 0;
                        self.recovery_in_flight = false;
                        RecoveryAction::CancelTimers
                    }
                    ProbeResult::PartialFailure {
                        primary_ok: false,
                        failed_tags,
                        ..
                    } => {
                        self.consecutive_outbound_failures =
                            self.consecutive_outbound_failures.saturating_add(1);
                        self.warning_active = true;
                        self.last_reason =
                            Some(format!("primary_outbound_failed:{}", failed_tags.join(",")));
                        if self.consecutive_outbound_failures < 2 {
                            return RecoveryAction::None;
                        }
                        self.state = RecoveryState::CheckingTunnel;
                        if !self.policy.auto_reconnect || self.recovery_in_flight {
                            return RecoveryAction::None;
                        }
                        self.consecutive_outbound_failures = 0;
                        self.recovery_in_flight = true;
                        self.state = RecoveryState::Reconnecting;
                        RecoveryAction::RestartCurrent {
                            expected_gen: self.generation,
                        }
                    }
                    ProbeResult::NoRoute => {
                        self.state = RecoveryState::WaitingForNetwork;
                        self.warning_active = true;
                        self.last_reason = Some("no_route".to_string());
                        self.consecutive_outbound_failures = 0;
                        self.recovery_in_flight = false;
                        RecoveryAction::CancelTimers
                    }
                    ProbeResult::LocalApiUnavailable => {
                        self.state = RecoveryState::CheckingTunnel;
                        self.warning_active = true;
                        self.last_reason = Some("local_api_unavailable".to_string());
                        if self.recovery_in_flight {
                            return RecoveryAction::None;
                        }
                        RecoveryAction::CheckLocalService {
                            expected_gen: self.generation,
                        }
                    }
                    ProbeResult::Inconclusive => {
                        // Single probe URL unreachable or captive portal: never restart healthy tunnel.
                        self.warning_active = true;
                        self.last_reason = Some("probe_inconclusive".to_string());
                        if matches!(self.state, RecoveryState::Connected) {
                            self.state = RecoveryState::CheckingTunnel;
                        }
                        RecoveryAction::None
                    }
                    ProbeResult::OutboundFailed => {
                        self.consecutive_outbound_failures =
                            self.consecutive_outbound_failures.saturating_add(1);
                        if self.consecutive_outbound_failures < 2 {
                            return RecoveryAction::None;
                        }
                        self.warning_active = true;
                        self.last_reason = Some("outbound_probe_failed".to_string());
                        self.state = RecoveryState::CheckingTunnel;

                        if !self.policy.auto_reconnect {
                            return RecoveryAction::None;
                        }
                        if self.recovery_in_flight {
                            return RecoveryAction::None;
                        }
                        self.consecutive_outbound_failures = 0;
                        self.recovery_in_flight = true;
                        self.state = RecoveryState::Reconnecting;
                        RecoveryAction::RestartCurrent {
                            expected_gen: self.generation,
                        }
                    }
                }
            }

            RecoveryEvent::DnsProbeReported { generation, result } => {
                if !self.user_wants_connected || generation != self.generation {
                    return RecoveryAction::None;
                }
                match result {
                    DnsProbeResult::Ok => {
                        if self.last_reason.as_deref() == Some("dns_probe_failed") {
                            self.warning_active = false;
                            self.last_reason = None;
                        }
                        RecoveryAction::None
                    }
                    DnsProbeResult::NoAnswer => {
                        self.warning_active = true;
                        self.last_reason = Some("dns_probe_failed".to_string());
                        RecoveryAction::None
                    }
                    DnsProbeResult::ApiError => {
                        self.warning_active = true;
                        self.last_reason = Some("local_api_unavailable".to_string());
                        self.state = RecoveryState::CheckingTunnel;
                        if !self.recovery_in_flight {
                            RecoveryAction::CheckLocalService {
                                expected_gen: self.generation,
                            }
                        } else {
                            RecoveryAction::None
                        }
                    }
                }
            }

            RecoveryEvent::NetworkChanged { snapshot, wake } => {
                let norm = snapshot.normalized();
                let change = diff_snapshots(self.last_snapshot.as_ref(), &norm, wake);
                self.last_snapshot = Some(norm);

                if !self.user_wants_connected {
                    return RecoveryAction::None;
                }

                match change {
                    NetworkChangeKind::NoChange => RecoveryAction::None,
                    NetworkChangeKind::RouteLost => {
                        self.state = RecoveryState::WaitingForNetwork;
                        self.warning_active = true;
                        self.last_reason = Some("network_lost".to_string());
                        self.consecutive_outbound_failures = 0;
                        self.recovery_in_flight = false;
                        RecoveryAction::CancelTimers
                    }
                    NetworkChangeKind::DnsOnlyChanged => {
                        // DNS-only change: check DNS resolution without restarting TUN.
                        RecoveryAction::ProbeDnsOnly
                    }
                    NetworkChangeKind::RouteRestored => {
                        self.last_reason = Some("network_restored".to_string());
                        if self.recovery_in_flight {
                            return RecoveryAction::None;
                        }
                        match self.state {
                            RecoveryState::WaitingForNetwork | RecoveryState::Backoff { .. } => {
                                self.state = RecoveryState::CheckingTunnel;
                                RecoveryAction::ProbeNow
                            }
                            RecoveryState::Failed { .. } if self.policy.auto_reconnect => {
                                self.state = RecoveryState::CheckingTunnel;
                                RecoveryAction::ProbeNow
                            }
                            _ => RecoveryAction::ProbeNow,
                        }
                    }
                    NetworkChangeKind::RouteChanged | NetworkChangeKind::WakeVerify => {
                        if self.recovery_in_flight {
                            return RecoveryAction::None;
                        }
                        self.last_reason = Some(if wake {
                            "system_wake".to_string()
                        } else {
                            "route_changed".to_string()
                        });
                        // Verify tunnel first; healthy tunnel is NOT restarted.
                        if matches!(
                            self.state,
                            RecoveryState::Backoff { .. } | RecoveryState::WaitingForNetwork
                        ) {
                            self.state = RecoveryState::CheckingTunnel;
                        }
                        RecoveryAction::ProbeNow
                    }
                }
            }

            RecoveryEvent::BackoffElapsed { generation } => {
                if !self.user_wants_connected
                    || generation != self.generation
                    || !self.policy.auto_reconnect
                    || self.recovery_in_flight
                {
                    return RecoveryAction::None;
                }
                if !matches!(self.state, RecoveryState::Backoff { .. }) {
                    return RecoveryAction::None;
                }
                if self
                    .last_snapshot
                    .as_ref()
                    .is_some_and(|s| !s.path_available)
                {
                    self.state = RecoveryState::WaitingForNetwork;
                    return RecoveryAction::CancelTimers;
                }
                self.recovery_in_flight = true;
                self.state = RecoveryState::Reconnecting;
                RecoveryAction::RestartCurrent {
                    expected_gen: self.generation,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn snap(
        iface: Option<&str>,
        gw: Option<Ipv4Addr>,
        ip: Option<Ipv4Addr>,
        dns: Option<Ipv4Addr>,
        avail: bool,
    ) -> NetworkSnapshot {
        NetworkSnapshot {
            interface: iface.map(str::to_string),
            gateways: gw.map(std::net::IpAddr::V4).into_iter().collect(),
            local_ips: ip.map(std::net::IpAddr::V4).into_iter().collect(),
            dns_servers: dns.map(std::net::IpAddr::V4).into_iter().collect(),
            path_available: avail,
        }
    }

    fn connected_machine(policy: RecoveryPolicy) -> RecoveryMachine {
        let mut m = RecoveryMachine::default();
        m.handle(RecoveryEvent::UserConnect {
            generation: 1,
            policy,
        });
        m.handle(RecoveryEvent::StartCompleted {
            generation: 1,
            outcome: StartOutcome::Started,
        });
        assert_eq!(m.state, RecoveryState::Connected);
        m
    }

    #[test]
    fn scenario_01_two_probe_failures_then_traffic_stats_preserves_warning() {
        let mut m = connected_machine(RecoveryPolicy {
            auto_reconnect: false,
            smart_failover_enabled: false,
            ..Default::default()
        });
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::None
        );
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::None
        );
        assert_eq!(m.state, RecoveryState::CheckingTunnel);
        assert!(m.warning_active);

        // Subsequent /traffic telemetry must NOT clear warning or overwrite state.
        assert_eq!(
            m.handle(RecoveryEvent::TrafficStatsTick { generation: 1 }),
            RecoveryAction::None
        );
        assert_eq!(m.state, RecoveryState::CheckingTunnel);
        assert!(m.warning_active);
    }

    #[test]
    fn scenario_02_offline_90s_with_wake_and_route_events_zero_restarts_then_single_probe() {
        let mut m = connected_machine(RecoveryPolicy::default());
        let wifi = snap(
            Some("en0"),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        );
        m.last_snapshot = Some(wifi.clone());

        let offline = snap(None, None, None, None, false);
        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: offline.clone(),
                wake: false,
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(m.state, RecoveryState::WaitingForNetwork);
        assert_eq!(m.attempt, 0);

        // Multiple wakes and empty route events while offline -> zero restarts!
        for _ in 0..5 {
            assert_eq!(
                m.handle(RecoveryEvent::NetworkChanged {
                    snapshot: offline.clone(),
                    wake: true,
                }),
                RecoveryAction::None
            );
            assert_eq!(m.state, RecoveryState::WaitingForNetwork);
            assert_eq!(m.attempt, 0);
        }

        // Network returns -> single ProbeNow
        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: wifi,
                wake: false,
            }),
            RecoveryAction::ProbeNow
        );
        assert_eq!(m.state, RecoveryState::CheckingTunnel);
    }

    #[test]
    fn scenario_03_same_en0_new_ip_and_gateway_healthy_outbound_no_restart() {
        let mut m = connected_machine(RecoveryPolicy::default());
        m.last_snapshot = Some(snap(
            Some("en0"),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        ));
        let hotspot = snap(
            Some("en0"),
            Some(Ipv4Addr::new(172, 20, 10, 1)),
            Some(Ipv4Addr::new(172, 20, 10, 4)),
            Some(Ipv4Addr::new(172, 20, 10, 1)),
            true,
        );
        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: hotspot,
                wake: false,
            }),
            RecoveryAction::ProbeNow
        );
        // Outbound is healthy -> stays Connected with zero restarts
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::Healthy { latency_ms: 42 },
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(m.state, RecoveryState::Connected);
    }

    #[test]
    fn scenario_04_bssid_only_and_own_utun_changes_do_not_reconnect() {
        let mut m = connected_machine(RecoveryPolicy::default());
        let wifi = snap(
            Some("en0"),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        );
        m.last_snapshot = Some(wifi.clone());

        // BSSID roam keeping identical IP/gateway/DNS -> NoChange
        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: wifi,
                wake: false,
            }),
            RecoveryAction::None
        );

        // Own utun interface update normalized out -> does not trigger restart loop
        let own_utun = snap(
            Some("utun5"),
            None,
            Some(Ipv4Addr::new(172, 19, 0, 1)),
            None,
            true,
        );
        assert_eq!(own_utun.normalized().interface, None);
    }

    #[test]
    fn scenario_05_stalled_tun_transient_start_error_retries_with_backoff_and_recovers() {
        let mut m = connected_machine(RecoveryPolicy {
            auto_reconnect: true,
            smart_failover_enabled: false,
            ..Default::default()
        });
        // Two probe failures trigger restart of current profile
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::None
        );
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::RestartCurrent { expected_gen: 1 }
        );
        assert_eq!(m.state, RecoveryState::Reconnecting);

        // First TUN startup attempt returns a transient error -> Backoff 2s (independent of stats loop!)
        assert_eq!(
            m.handle(RecoveryEvent::StartCompleted {
                generation: 1,
                outcome: StartOutcome::TransientError("utun busy".to_string()),
            }),
            RecoveryAction::ScheduleBackoff {
                generation: 1,
                attempt: 0,
                delay: Duration::from_secs(2),
            }
        );
        assert_eq!(
            m.state,
            RecoveryState::Backoff {
                attempt: 0,
                delay_secs: 2,
            }
        );

        // Backoff timer fires -> second attempt starts
        assert_eq!(
            m.handle(RecoveryEvent::BackoffElapsed { generation: 1 }),
            RecoveryAction::RestartCurrent { expected_gen: 1 }
        );
        // Second attempt succeeds -> Connected, counters reset
        assert_eq!(
            m.handle(RecoveryEvent::StartCompleted {
                generation: 1,
                outcome: StartOutcome::Started,
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(m.state, RecoveryState::Connected);
        assert_eq!(m.attempt, 0);
    }

    #[test]
    fn scenario_06_manual_disconnect_races_scheduled_recovery_atomic_generation_guard() {
        let connect_gen = AtomicU64::new(1);
        let mut m = connected_machine(RecoveryPolicy::default());

        // User disconnects manually -> bumps generation to 2
        let new_gen = connect_gen.fetch_add(1, Ordering::AcqRel) + 1;
        assert_eq!(new_gen, 2);
        assert_eq!(
            m.handle(RecoveryEvent::UserDisconnect {
                generation: new_gen
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(m.state, RecoveryState::Disconnected);

        // Delayed recovery task from gen 1 tries to reserve generation atomically -> rejected!
        assert_eq!(reserve_recovery_generation(&connect_gen, 1), None);
        assert_eq!(connect_gen.load(Ordering::Acquire), 2);

        // Stale gen 1 StartCompleted / ProbeReported cannot return state to Connected!
        assert_eq!(
            m.handle(RecoveryEvent::StartCompleted {
                generation: 1,
                outcome: StartOutcome::Started,
            }),
            RecoveryAction::None
        );
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::Healthy { latency_ms: 20 },
            }),
            RecoveryAction::None
        );
        assert_eq!(m.state, RecoveryState::Disconnected);
    }

    #[test]
    fn scenario_07_backoff_schedule_matches_2_5_10_30_60_cap() {
        assert_eq!(retry_delay(0), Duration::from_secs(2));
        assert_eq!(retry_delay(1), Duration::from_secs(5));
        assert_eq!(retry_delay(2), Duration::from_secs(10));
        assert_eq!(retry_delay(3), Duration::from_secs(30));
        assert_eq!(retry_delay(4), Duration::from_secs(60));
        assert_eq!(retry_delay(99), Duration::from_secs(60));
    }

    #[test]
    fn scenario_08_autoreconnect_off_smart_failover_off_shows_warning_no_auto_restart() {
        let mut m = connected_machine(RecoveryPolicy {
            auto_reconnect: false,
            smart_failover_enabled: false,
            ..Default::default()
        });
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::None
        );
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::None
        );
        assert_eq!(m.state, RecoveryState::CheckingTunnel);
        assert!(m.warning_active);
        assert!(!m.recovery_in_flight);
    }

    #[test]
    fn scenario_09_wake_same_ip_and_gateway_verifies_new_connection_without_restarting_healthy() {
        let mut m = connected_machine(RecoveryPolicy::default());
        let wifi = snap(
            Some("en0"),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        );
        m.last_snapshot = Some(wifi.clone());

        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: wifi,
                wake: true,
            }),
            RecoveryAction::ProbeNow
        );
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::Healthy { latency_ms: 35 },
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(m.state, RecoveryState::Connected);
    }

    #[test]
    fn scenario_10_network_returns_right_before_backoff_timer_single_active_attempt() {
        let mut m = connected_machine(RecoveryPolicy::default());
        m.last_snapshot = Some(snap(None, None, None, None, false));
        m.state = RecoveryState::Backoff {
            attempt: 1,
            delay_secs: 5,
        };
        let wifi = snap(
            Some("en0"),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        );
        // Network arrives just before backoff timer -> transitions to CheckingTunnel + ProbeNow
        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: wifi,
                wake: false,
            }),
            RecoveryAction::ProbeNow
        );
        // Stale backoff timer fires a moment later -> ignored because state is no longer Backoff!
        assert_eq!(
            m.handle(RecoveryEvent::BackoffElapsed { generation: 1 }),
            RecoveryAction::None
        );
    }

    #[test]
    fn scenario_11_permission_or_config_error_stops_without_retries() {
        let mut m = connected_machine(RecoveryPolicy::default());
        let outcome = classify_start_error("Отменено пользователем (отказ UAC)");
        assert!(matches!(outcome, StartOutcome::PermanentError(_)));
        assert_eq!(
            m.handle(RecoveryEvent::StartCompleted {
                generation: 1,
                outcome
            }),
            RecoveryAction::CancelTimers
        );
        assert!(matches!(m.state, RecoveryState::Failed { .. }));
        assert_eq!(
            m.handle(RecoveryEvent::BackoffElapsed { generation: 1 }),
            RecoveryAction::None
        );
    }

    #[test]
    fn scenario_12_dns_only_or_captive_portal_inconclusive_never_restarts_healthy_nodes() {
        let mut m = connected_machine(RecoveryPolicy::default());
        let wifi = snap(
            Some("en0"),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        );
        m.last_snapshot = Some(wifi.clone());

        let mut wifi_dns2 = wifi;
        wifi_dns2.dns_servers = vec![std::net::IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))];
        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: wifi_dns2,
                wake: false,
            }),
            RecoveryAction::ProbeDnsOnly
        );
        assert_eq!(m.state, RecoveryState::Connected);

        // Captive portal / single test URL blocked -> Inconclusive, no restart
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::Inconclusive,
            }),
            RecoveryAction::None
        );
        assert_eq!(m.state, RecoveryState::CheckingTunnel);
        assert!(!m.recovery_in_flight);
    }

    #[test]
    fn sanitize_reason_redacts_urls_and_tokens() {
        let clean = sanitize_reason("dial failed https://sub.example.com/key?token=abc123 timeout");
        assert!(!clean.contains("sub.example.com"));
        assert!(!clean.contains("abc123"));
        assert!(clean.contains("[redacted]"));
    }

    #[test]
    fn scenario_13_hot_reload_generation_drops_stale_probes_and_accepts_new() {
        let mut m = connected_machine(RecoveryPolicy::default());
        assert_eq!(m.generation, 1);

        // Hot reload bumps generation from 1 -> 2 and finishes startup
        assert_eq!(
            m.handle(RecoveryEvent::UserConnect {
                generation: 2,
                policy: RecoveryPolicy::default(),
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(
            m.handle(RecoveryEvent::StartCompleted {
                generation: 2,
                outcome: StartOutcome::Started,
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(m.state, RecoveryState::Connected);

        // Stale gen 1 failures are dropped completely
        for _ in 0..3 {
            assert_eq!(
                m.handle(RecoveryEvent::ProbeReported {
                    generation: 1,
                    result: ProbeResult::OutboundFailed,
                }),
                RecoveryAction::None
            );
        }
        assert_eq!(m.state, RecoveryState::Connected);
        assert_eq!(m.consecutive_outbound_failures, 0);
        assert!(!m.warning_active);

        // Current gen 2 failures are accepted normally
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 2,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::None
        );
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 2,
                result: ProbeResult::OutboundFailed,
            }),
            RecoveryAction::RestartCurrent { expected_gen: 2 }
        );
        assert_eq!(m.state, RecoveryState::Reconnecting);
    }

    #[test]
    fn scenario_14_multi_outbound_partial_failure_distinguishes_primary_vs_auxiliary() {
        // (a) Primary works, auxiliary tag fails -> warning set, stays Connected, no restart
        let mut m = connected_machine(RecoveryPolicy::default());
        for _ in 0..3 {
            assert_eq!(
                m.handle(RecoveryEvent::ProbeReported {
                    generation: 1,
                    result: ProbeResult::PartialFailure {
                        latency_ms: 48,
                        primary_ok: true,
                        failed_tags: vec!["aux-eu".to_string()],
                    },
                }),
                RecoveryAction::CancelTimers
            );
            assert_eq!(m.state, RecoveryState::Connected);
            assert!(m.warning_active);
            assert_eq!(
                m.last_reason.as_deref(),
                Some("partial_outbound_degraded:aux-eu")
            );
            assert_eq!(m.consecutive_outbound_failures, 0);
            assert!(!m.recovery_in_flight);
        }

        // (b) Primary fails while auxiliary tag succeeds -> 2 failures trigger RestartCurrent
        let mut m2 = connected_machine(RecoveryPolicy::default());
        assert_eq!(
            m2.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::PartialFailure {
                    latency_ms: 0,
                    primary_ok: false,
                    failed_tags: vec!["proxy".to_string()],
                },
            }),
            RecoveryAction::None
        );
        assert!(m2.warning_active);
        assert_eq!(
            m2.last_reason.as_deref(),
            Some("primary_outbound_failed:proxy")
        );
        assert_eq!(m2.consecutive_outbound_failures, 1);

        assert_eq!(
            m2.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::PartialFailure {
                    latency_ms: 0,
                    primary_ok: false,
                    failed_tags: vec!["proxy".to_string()],
                },
            }),
            RecoveryAction::RestartCurrent { expected_gen: 1 }
        );
        assert_eq!(m2.state, RecoveryState::Reconnecting);
        assert!(m2.recovery_in_flight);
    }

    #[test]
    fn scenario_15_dns_probe_reported_handles_no_answer_api_error_stale_and_ok() {
        let mut m = connected_machine(RecoveryPolicy::default());

        // Stale generation ignored
        assert_eq!(
            m.handle(RecoveryEvent::DnsProbeReported {
                generation: 99,
                result: DnsProbeResult::NoAnswer,
            }),
            RecoveryAction::None
        );
        assert!(!m.warning_active);

        // NoAnswer sets dns_probe_failed warning without restarting TUN
        assert_eq!(
            m.handle(RecoveryEvent::DnsProbeReported {
                generation: 1,
                result: DnsProbeResult::NoAnswer,
            }),
            RecoveryAction::None
        );
        assert_eq!(m.state, RecoveryState::Connected);
        assert!(m.warning_active);
        assert_eq!(m.last_reason.as_deref(), Some("dns_probe_failed"));
        assert!(!m.recovery_in_flight);

        // Ok clears dns_probe_failed warning
        assert_eq!(
            m.handle(RecoveryEvent::DnsProbeReported {
                generation: 1,
                result: DnsProbeResult::Ok,
            }),
            RecoveryAction::None
        );
        assert_eq!(m.state, RecoveryState::Connected);
        assert!(!m.warning_active);
        assert_eq!(m.last_reason, None);

        // ApiError triggers CheckLocalService when not already recovering
        assert_eq!(
            m.handle(RecoveryEvent::DnsProbeReported {
                generation: 1,
                result: DnsProbeResult::ApiError,
            }),
            RecoveryAction::CheckLocalService { expected_gen: 1 }
        );
        assert_eq!(m.state, RecoveryState::CheckingTunnel);
        assert!(m.warning_active);
        assert_eq!(m.last_reason.as_deref(), Some("local_api_unavailable"));

        // If recovery is in flight, ApiError does not spawn duplicate CheckLocalService
        m.recovery_in_flight = true;
        assert_eq!(
            m.handle(RecoveryEvent::DnsProbeReported {
                generation: 1,
                result: DnsProbeResult::ApiError,
            }),
            RecoveryAction::None
        );
    }

    #[test]
    fn scenario_16_short_wake_unchanged_ip_triggers_probe_and_stays_connected() {
        let mut m = connected_machine(RecoveryPolicy::default());
        let wifi = snap(
            Some("en0"),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some(Ipv4Addr::new(192, 168, 1, 10)),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            true,
        );
        m.last_snapshot = Some(wifi.clone());

        assert_eq!(
            m.handle(RecoveryEvent::NetworkChanged {
                snapshot: wifi,
                wake: true,
            }),
            RecoveryAction::ProbeNow
        );
        assert_eq!(
            m.handle(RecoveryEvent::ProbeReported {
                generation: 1,
                result: ProbeResult::Healthy { latency_ms: 28 },
            }),
            RecoveryAction::CancelTimers
        );
        assert_eq!(m.state, RecoveryState::Connected);
        assert!(!m.warning_active);
        assert!(!m.recovery_in_flight);
    }
}
