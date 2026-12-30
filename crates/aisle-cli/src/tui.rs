//! 本机运维 TUI（`ratatui` + `crossterm`）：纯状态 reducer、按键动作与四视图渲染。
//!
//! 视图从不直接执行 RPC：reducer/按键函数只返回 `TuiAction`，由 `execute_action`
//! 调用注入的 `AdminClient` 并把结果写进全局 toast。所有上屏文本都经过秘密脱敏。

use std::io::Stdout;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{self, Event as CEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Gauge, Paragraph, Row, Table, Tabs, Wrap,
};

use crate::admin::{
    AdminClient, AdminEvent, AppStatus, CapabilityApprovalEvent, LogEvent, Member, NodeStatus,
    RevisionEvent, TrafficEvent, WatchFilter, redact_secrets,
};
use crate::error::{CliError, CliResult};
use crate::proto::v1::RevisionPhase;

pub const MIN_HEALTHY_VOTERS: u32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    #[default]
    Overview,
    Apps,
    PublishProgress,
    Approvals,
}

impl View {
    pub const ALL: [Self; 4] = [Self::Overview, Self::Apps, Self::PublishProgress, Self::Approvals];

    pub fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Apps => 1,
            Self::PublishProgress => 2,
            Self::Approvals => 3,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "集群概览",
            Self::Apps => "应用详情",
            Self::PublishProgress => "发布进度",
            Self::Approvals => "权限审批",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemberView {
    pub endpoint_id: String,
    pub name: String,
    pub groups: Vec<String>,
    pub lease: String,
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevisionView {
    pub app_id: String,
    pub service: String,
    pub revision_name: String,
    pub phase: String,
    pub progress_percent: u32,
    pub traffic_percent: u32,
    pub replicas_ready: u32,
    pub replicas_desired: u32,
    pub health: String,
    pub restarts: u32,
    pub failure_reason: String,
}

impl RevisionView {
    pub fn is_failed(&self) -> bool {
        self.phase.eq_ignore_ascii_case("failed") || !self.failure_reason.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppView {
    pub app_id: String,
    pub version: String,
    pub revisions: Vec<RevisionView>,
    pub serving_revision: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageStatus {
    Pending,
    Running,
    Done,
    Failed,
}

impl StageStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "等待",
            Self::Running => "进行",
            Self::Done => "完成",
            Self::Failed => "失败",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageView {
    pub name: &'static str,
    pub status: StageStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishProgress {
    pub app_id: String,
    pub stages: Vec<StageView>,
    pub logs: Vec<String>,
    pub log_scroll: u16,
    pub failed: Option<String>,
}

impl Default for PublishProgress {
    fn default() -> Self {
        Self {
            app_id: String::new(),
            stages: vec![
                StageView { name: "打包 bundle", status: StageStatus::Pending },
                StageView { name: "构建", status: StageStatus::Pending },
                StageView { name: "部署", status: StageStatus::Pending },
                StageView { name: "切流", status: StageStatus::Pending },
            ],
            logs: Vec::new(),
            log_scroll: 0,
            failed: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApprovalView {
    pub id: String,
    pub instance_id: String,
    pub app_id: String,
    pub resources: Vec<String>,
    pub operations: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toast {
    pub message: String,
    pub is_error: bool,
    pub ttl_ticks: u8,
}

impl Toast {
    pub fn success(message: impl Into<String>) -> Self {
        Self { message: message.into(), is_error: false, ttl_ticks: 60 }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self { message: message.into(), is_error: true, ttl_ticks: 80 }
    }
}

#[derive(Debug, Clone)]
pub struct TuiState {
    pub active_view: View,
    pub network_name: String,
    pub endpoint_id: String,
    pub members: Vec<MemberView>,
    pub voters_online: u32,
    pub relay_mode: String,
    pub relay_urls: Vec<String>,
    pub apps: Vec<AppView>,
    pub selected_app: usize,
    pub selected_revision: usize,
    pub publish: PublishProgress,
    pub approvals: Vec<ApprovalView>,
    pub selected_approval: usize,
    pub toast: Option<Toast>,
    /// 必须在上屏前替换掉的秘密字符串（如已解锁过的 token）。
    pub secrets: Vec<String>,
    pub should_quit: bool,
}

impl Default for TuiState {
    fn default() -> Self {
        Self {
            active_view: View::Overview,
            network_name: String::new(),
            endpoint_id: String::new(),
            members: Vec::new(),
            voters_online: 0,
            relay_mode: "局域网直连 / 本地发现".into(),
            relay_urls: Vec::new(),
            apps: Vec::new(),
            selected_app: 0,
            selected_revision: 0,
            publish: PublishProgress::default(),
            approvals: Vec::new(),
            selected_approval: 0,
            toast: None,
            secrets: Vec::new(),
            should_quit: false,
        }
    }
}

impl TuiState {
    pub fn register_secret(&mut self, secret: impl Into<String>) {
        let secret = secret.into();
        if !secret.is_empty() {
            self.secrets.push(secret);
        }
    }

    pub fn redact(&self, text: &str) -> String {
        redact_all(text, &self.secrets)
    }

    pub fn show_toast(&mut self, toast: Toast) {
        self.toast = Some(toast);
    }

    pub fn apply_event(&mut self, event: TuiEvent) -> Option<TuiAction> {
        apply_event(self, event)
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> Option<TuiAction> {
        handle_key(self, key)
    }
}

fn redact_all(text: &str, secrets: &[String]) -> String {
    let mut out = redact_secrets(text, secrets);
    // 同时兜底屏蔽后续 Bearer 片段与 age 私钥标识。
    let marker = "Bearer ";
    let hidden = "<已隐藏>";
    let mut pos = 0;
    while let Some(rel) = out[pos..].find(marker) {
        let idx = pos + rel;
        let after = &out[idx + marker.len()..];
        if after.starts_with(hidden) {
            pos = idx + marker.len() + hidden.len();
            continue;
        }
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        out.replace_range(idx..idx + marker.len() + end, "Bearer <已隐藏>");
        pos = idx + "Bearer <已隐藏>".len();
    }
    if let Some(idx) = out.find("AGE-SECRET-KEY-") {
        let after = &out[idx..];
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        out.replace_range(idx..idx + end, "<已隐藏私钥>");
    }
    out
}

/// TUI 内部事件：既可由 proto `AdminEvent` 转换，也可在测试中直接构造。
#[derive(Debug, Clone, PartialEq)]
pub enum TuiEvent {
    Status(NodeStatus),
    Members(Vec<Member>),
    AppsStatus(Vec<AppStatus>),
    Revision(RevisionEvent),
    Log(LogEvent),
    CapabilityApproval(CapabilityApprovalEvent),
    Traffic(TrafficEvent),
    Notice { message: String, is_error: bool },
    Tick,
}

pub use TuiEvent as Event;

impl From<AdminEvent> for TuiEvent {
    fn from(value: AdminEvent) -> Self {
        match value {
            AdminEvent::Revision(r) => Self::Revision(r),
            AdminEvent::Log(l) => Self::Log(l),
            AdminEvent::CapabilityApproval(c) => Self::CapabilityApproval(c),
            AdminEvent::Traffic(t) => Self::Traffic(t),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiAction {
    Quit,
    SwitchView(View),
    Approve { id: String },
    Deny { id: String },
    Rollback { app: String, rev: String },
    Refresh,
}

fn phase_label(phase: RevisionPhase) -> &'static str {
    match phase {
        RevisionPhase::Building => "Building",
        RevisionPhase::Pending => "Pending",
        RevisionPhase::Ready => "Ready",
        RevisionPhase::Failed => "Failed",
        RevisionPhase::Unspecified => "Unknown",
    }
}

fn status_phase(status: &str) -> String {
    match status.to_ascii_lowercase().as_str() {
        "building" => "Building".into(),
        "pending" => "Pending".into(),
        "ready" => "Ready".into(),
        "failed" | "error" => "Failed".into(),
        other if !other.is_empty() => {
            let mut c = other.chars();
            c.next().map(|first| first.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
        _ => "Unknown".into(),
    }
}

fn pick_serving(app: &AppView) -> Option<String> {
    app.revisions
        .iter()
        .filter(|r| r.traffic_percent > 0 && !r.is_failed())
        .max_by_key(|r| r.traffic_percent)
        .or_else(|| app.revisions.iter().find(|r| r.phase == "Ready" && !r.is_failed()))
        .map(|r| r.revision_name.clone())
}

/// 「事件 -> 视图状态」纯 reducer：不做任何网络或终端副作用。
pub fn apply_event(state: &mut TuiState, event: TuiEvent) -> Option<TuiAction> {
    match event {
        TuiEvent::Status(s) => {
            state.network_name = s.network_name;
            state.endpoint_id = s.endpoint_id_hex;
            state.relay_mode = relay_mode_label(&s.relay_urls).to_string();
            state.relay_urls = s.relay_urls;
        }
        TuiEvent::Members(members) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut online = 0u32;
            let mut rows = Vec::new();
            for m in members {
                let is_online = !m.revoked && (m.expires_at_unix == 0 || m.expires_at_unix > now);
                if is_online {
                    online += 1;
                }
                let lease = if m.expires_at_unix == 0 {
                    "未提供".to_string()
                } else {
                    m.expires_at_unix.to_string()
                };
                rows.push(MemberView {
                    endpoint_id: m.endpoint_id_hex,
                    name: m.display_name,
                    groups: m.groups,
                    lease,
                    online: is_online,
                });
            }
            state.voters_online = online;
            state.members = rows;
        }
        TuiEvent::AppsStatus(apps) => {
            state.apps = apps.into_iter().map(app_view_from_status).collect();
            if state.selected_app >= state.apps.len() && !state.apps.is_empty() {
                state.selected_app = state.apps.len() - 1;
            }
        }
        TuiEvent::Revision(r) => {
            let failed = r.phase == RevisionPhase::Failed || !r.failure_reason.is_empty();
            if state.publish.app_id.is_empty() || state.publish.app_id == r.app_id {
                state.publish.app_id = r.app_id.clone();
                advance_stages(&mut state.publish, r.phase, failed);
            }
            let app_idx = match state.apps.iter().position(|a| a.app_id == r.app_id) {
                Some(idx) => idx,
                None => {
                    state.apps.push(AppView {
                        app_id: r.app_id.clone(),
                        version: String::new(),
                        revisions: Vec::new(),
                        serving_revision: None,
                    });
                    state.apps.len() - 1
                }
            };
            let app = &mut state.apps[app_idx];
            let phase = phase_label(r.phase).to_string();
            if let Some(existing) = app
                .revisions
                .iter_mut()
                .find(|rev| rev.revision_name == r.revision_name)
            {
                existing.phase = phase;
                existing.progress_percent = r.progress_percent;
                existing.replicas_ready = r.ready_replicas;
                existing.replicas_desired = r.desired_replicas;
                existing.restarts = r.restart_count;
                existing.health = if r.healthy { "healthy".into() } else { "unhealthy".into() };
                if !r.failure_reason.is_empty() || failed {
                    existing.failure_reason = r.failure_reason.clone();
                }
            } else {
                app.revisions.push(RevisionView {
                    app_id: r.app_id.clone(),
                    service: r.service.clone(),
                    revision_name: r.revision_name.clone(),
                    phase,
                    progress_percent: r.progress_percent,
                    traffic_percent: 0,
                    replicas_ready: r.ready_replicas,
                    replicas_desired: r.desired_replicas,
                    health: if r.healthy { "healthy".into() } else { "unhealthy".into() },
                    restarts: r.restart_count,
                    failure_reason: r.failure_reason.clone(),
                });
            }
            if app.serving_revision.is_none() {
                app.serving_revision = pick_serving(app);
            }
            if failed {
                let msg = format!(
                    "Revision {} 失败：{}",
                    r.revision_name,
                    if r.failure_reason.is_empty() { "未返回具体原因" } else { &r.failure_reason }
                );
                state.toast = Some(Toast::error(redact_all(&msg, &state.secrets)));
            }
        }
        TuiEvent::Log(l) => {
            let tag = if l.build_log { "build" } else { "run" };
            let line = format!("[{} {}/{}] {}", tag, l.service, l.revision_name, l.line);
            state.publish.logs.push(redact_all(&line, &state.secrets));
            const MAX_LOGS: usize = 2000;
            if state.publish.logs.len() > MAX_LOGS {
                let drop_n = state.publish.logs.len() - MAX_LOGS;
                state.publish.logs.drain(0..drop_n);
            }
            state.publish.log_scroll = state.publish.logs.len().saturating_sub(1) as u16;
        }
        TuiEvent::CapabilityApproval(c) => {
            let instance_id = if c.instance_id.is_empty() { c.app_id.clone() } else { c.instance_id.clone() };
            let operations = if c.rights.is_empty() {
                c.operations.clone()
            } else {
                c.rights.clone()
            };
            let item = ApprovalView {
                id: instance_id.clone(),
                instance_id,
                app_id: c.app_id,
                resources: c.resources,
                operations,
                reason: c.reason,
            };
            if let Some(old) = state.approvals.iter_mut().find(|i| i.id == item.id) {
                *old = item;
            } else {
                state.approvals.push(item);
            }
        }
        TuiEvent::Traffic(t) => {
            if let Some(app) = state.apps.iter_mut().find(|a| a.app_id == t.app_id) {
                for rev in &mut app.revisions {
                    rev.traffic_percent = t
                        .splits
                        .iter()
                        .find(|(name, _)| name == &rev.revision_name)
                        .map(|(_, pct)| *pct)
                        .unwrap_or(0);
                }
                app.serving_revision = pick_serving(app);
            }
        }
        TuiEvent::Notice { message, is_error } => {
            let clean = redact_all(&message, &state.secrets);
            state.toast = Some(if is_error { Toast::error(clean) } else { Toast::success(clean) });
        }
        TuiEvent::Tick => {
            if let Some(toast) = state.toast.as_mut() {
                toast.ttl_ticks = toast.ttl_ticks.saturating_sub(1);
                if toast.ttl_ticks == 0 {
                    state.toast = None;
                }
            }
        }
    }
    None
}

fn relay_mode_label(urls: &[String]) -> &'static str {
    if urls.iter().any(|u| u.contains("n0")) {
        "n0 公共服务（公网 relay/发现）"
    } else if urls.is_empty() {
        "局域网直连 / 本地发现（未配置外部 relay）"
    } else {
        "自建/指定 relay + 局域网直连"
    }
}

fn advance_stages(pub_state: &mut PublishProgress, phase: RevisionPhase, failed: bool) {
    use pb_stage_idx as idx;
    let mark = |i: usize, st: StageStatus, p: &mut PublishProgress| {
        if let Some(s) = p.stages.get_mut(i) {
            s.status = st;
        }
    };
    if failed {
        if phase == RevisionPhase::Building {
            mark(idx::BUILD, StageStatus::Failed, pub_state);
        } else if phase == RevisionPhase::Pending {
            mark(idx::DEPLOY, StageStatus::Failed, pub_state);
        } else {
            mark(idx::TRAFFIC, StageStatus::Failed, pub_state);
        }
        pub_state.failed = Some("Revision 未进入 Ready，见应用详情失败原因".into());
        return;
    }
    match phase {
        RevisionPhase::Building => {
            mark(idx::BUNDLE, StageStatus::Done, pub_state);
            mark(idx::BUILD, StageStatus::Running, pub_state);
        }
        RevisionPhase::Pending => {
            mark(idx::BUNDLE, StageStatus::Done, pub_state);
            mark(idx::BUILD, StageStatus::Done, pub_state);
            mark(idx::DEPLOY, StageStatus::Running, pub_state);
        }
        RevisionPhase::Ready => {
            mark(idx::BUNDLE, StageStatus::Done, pub_state);
            mark(idx::BUILD, StageStatus::Done, pub_state);
            mark(idx::DEPLOY, StageStatus::Done, pub_state);
            mark(idx::TRAFFIC, StageStatus::Done, pub_state);
            pub_state.failed = None;
        }
        _ => {}
    }
}

mod pb_stage_idx {
    pub const BUNDLE: usize = 0;
    pub const BUILD: usize = 1;
    pub const DEPLOY: usize = 2;
    pub const TRAFFIC: usize = 3;
}

fn app_view_from_status(a: AppStatus) -> AppView {
    let revisions: Vec<RevisionView> = a
        .revisions
        .into_iter()
        .map(|r| RevisionView {
            app_id: a.app_id.clone(),
            service: r.service,
            revision_name: r.revision_name.clone(),
            traffic_percent: a.traffic_percent.get(&r.revision_name).copied().unwrap_or(0),
            phase: status_phase(&r.status),
            progress_percent: r.build_progress_percent,
            replicas_ready: if r.health == "healthy" { r.replicas_assigned } else { 0 },
            replicas_desired: r.replicas_assigned,
            health: r.health,
            restarts: r.restarts,
            failure_reason: r.failure_reason,
        })
        .collect();
    let mut app = AppView {
        app_id: a.app_id,
        version: a.version,
        revisions,
        serving_revision: None,
    };
    app.serving_revision = pick_serving(&app);
    app
}

/// 纯按键映射：不修改状态、不产生副作用。
pub fn key_to_action(state: &TuiState, key: KeyEvent) -> Option<TuiAction> {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return Some(TuiAction::Quit);
    }
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => Some(TuiAction::Quit),
        KeyCode::Char('1') => Some(TuiAction::SwitchView(View::Overview)),
        KeyCode::Char('2') => Some(TuiAction::SwitchView(View::Apps)),
        KeyCode::Char('3') => Some(TuiAction::SwitchView(View::PublishProgress)),
        KeyCode::Char('4') => Some(TuiAction::SwitchView(View::Approvals)),
        KeyCode::Char('a') if state.active_view == View::Approvals => state
            .approvals
            .get(state.selected_approval.min(state.approvals.len().saturating_sub(1)))
            .map(|item| TuiAction::Approve { id: item.id.clone() }),
        KeyCode::Char('d') if state.active_view == View::Approvals => state
            .approvals
            .get(state.selected_approval.min(state.approvals.len().saturating_sub(1)))
            .map(|item| TuiAction::Deny { id: item.id.clone() }),
        KeyCode::Char('r') if state.active_view == View::Apps => {
            let app = state.apps.get(state.selected_app)?;
            let failed = app
                .revisions
                .iter()
                .find(|r| r.is_failed())
                .or_else(|| app.revisions.get(state.selected_revision))?;
            Some(TuiAction::Rollback {
                app: app.app_id.clone(),
                rev: failed.revision_name.clone(),
            })
        }
        _ => None,
    }
}

/// 处理导航键并返回需要外部执行的动作。
pub fn handle_key(state: &mut TuiState, key: KeyEvent) -> Option<TuiAction> {
    match key.code {
        KeyCode::Tab => {
            let next = (state.active_view.index() + 1) % View::ALL.len();
            state.active_view = View::ALL[next];
            return None;
        }
        KeyCode::BackTab => {
            let next = (state.active_view.index() + View::ALL.len() - 1) % View::ALL.len();
            state.active_view = View::ALL[next];
            return None;
        }
        KeyCode::Up => match state.active_view {
            View::Approvals => {
                state.selected_approval = state.selected_approval.saturating_sub(1);
                return None;
            }
            View::Apps => {
                state.selected_revision = state.selected_revision.saturating_sub(1);
                return None;
            }
            View::PublishProgress => {
                state.publish.log_scroll = state.publish.log_scroll.saturating_sub(1);
                return None;
            }
            View::Overview => {}
        },
        KeyCode::Down => match state.active_view {
            View::Approvals => {
                if !state.approvals.is_empty() {
                    state.selected_approval =
                        (state.selected_approval + 1).min(state.approvals.len() - 1);
                }
                return None;
            }
            View::Apps => {
                if let Some(app) = state.apps.get(state.selected_app) {
                    if !app.revisions.is_empty() {
                        state.selected_revision =
                            (state.selected_revision + 1).min(app.revisions.len() - 1);
                    }
                }
                return None;
            }
            View::PublishProgress => {
                let max = state.publish.logs.len().saturating_sub(1) as u16;
                state.publish.log_scroll = state.publish.log_scroll.saturating_add(1).min(max);
                return None;
            }
            View::Overview => {}
        },
        _ => {}
    }

    if let Some(action) = key_to_action(state, key) {
        match &action {
            TuiAction::Quit => state.should_quit = true,
            TuiAction::SwitchView(v) => state.active_view = *v,
            _ => {}
        }
        return Some(action);
    }
    None
}

/// 执行按键/回调动作：审批调用 `AdminClient::decide_capability`，结果写入 toast。
pub async fn execute_action(
    client: &dyn AdminClient,
    state: &mut TuiState,
    action: TuiAction,
) -> bool {
    match action {
        TuiAction::Quit => {
            state.should_quit = true;
            true
        }
        TuiAction::SwitchView(view) => {
            state.active_view = view;
            true
        }
        TuiAction::Refresh => match client.get_apps_status(None).await {
            Ok(apps) => {
                apply_event(state, TuiEvent::AppsStatus(apps));
                true
            }
            Err(err) => {
                let msg = redact_all(&err.explain(), &state.secrets);
                state.show_toast(Toast::error(msg));
                false
            }
        },
        TuiAction::Approve { id } => execute_approval(client, state, id, true).await,
        TuiAction::Deny { id } => execute_approval(client, state, id, false).await,
        TuiAction::Rollback { app, rev } => {
            match client.rollback_app(&app, &rev).await {
                Ok(outcome) => {
                    let msg = format!("应用 {app} 已回滚到 {}，流量已切换", outcome.active_revision);
                    state.show_toast(Toast::success(redact_all(&msg, &state.secrets)));
                    if let Ok(apps) = client.get_apps_status(Some(&app)).await {
                        for new_app in apps {
                            let view = app_view_from_status(new_app);
                            if let Some(slot) = state.apps.iter_mut().find(|a| a.app_id == view.app_id) {
                                *slot = view;
                            }
                        }
                    }
                    true
                }
                Err(err) => {
                    let msg = format!("回滚 {app} -> {rev} 失败：{}", err.explain());
                    state.show_toast(Toast::error(redact_all(&msg, &state.secrets)));
                    false
                }
            }
        }
    }
}

/// 审批动作的内部统一实现（批准或拒绝）。
async fn execute_approval(
    client: &dyn AdminClient,
    state: &mut TuiState,
    id: String,
    approve: bool,
) -> bool {
    let item = state.approvals.iter().find(|i| i.id == id).cloned();
    let app_id = item
        .as_ref()
        .map(|i| if i.app_id.is_empty() { i.instance_id.clone() } else { i.app_id.clone() })
        .unwrap_or_else(|| id.clone());
    let instance_id = item
        .as_ref()
        .map(|i| i.instance_id.clone())
        .unwrap_or_else(|| id.clone());
    match client.decide_capability_item(&app_id, &instance_id, approve, 900).await {
        Ok(()) => {
            state.approvals.retain(|i| i.id != id);
            if state.selected_approval >= state.approvals.len() && !state.approvals.is_empty() {
                state.selected_approval = state.approvals.len() - 1;
            }
            let verb = if approve { "已批准" } else { "已拒绝" };
            let msg = format!("{verb} {id} 的权限申请");
            state.show_toast(Toast::success(redact_all(&msg, &state.secrets)));
            true
        }
        Err(err) => {
            let verb = if approve { "批准" } else { "拒绝" };
            let msg = format!("{verb} {id} 失败：{}", err.explain());
            state.show_toast(Toast::error(redact_all(&msg, &state.secrets)));
            false
        }
    }
}

/// 把任意 `TuiState` 渲染到给定 ratatui `Frame`。
pub fn render(frame: &mut ratatui::Frame<'_>, state: &TuiState) {
    render_inner(frame, state);
}

pub fn render_inner(frame: &mut ratatui::Frame<'_>, state: &TuiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5), Constraint::Length(3)])
        .split(frame.area());

    let titles: Vec<Line<'_>> = View::ALL
        .iter()
        .enumerate()
        .map(|(i, v)| Line::from(format!("{} {}", i + 1, v.title())))
        .collect();
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title("aisle 控制台"))
        .select(state.active_view.index())
        .highlight_style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));
    frame.render_widget(tabs, chunks[0]);

    match state.active_view {
        View::Overview => render_overview(frame, chunks[1], state),
        View::Apps => render_apps(frame, chunks[1], state),
        View::PublishProgress => render_publish(frame, chunks[1], state),
        View::Approvals => render_approvals(frame, chunks[1], state),
    }

    let toast = match &state.toast {
        Some(t) => {
            let style = if t.is_error {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Green)
            };
            Paragraph::new(state.redact(&t.message))
                .style(style)
                .block(Block::default().borders(Borders::ALL).title("提示"))
                .wrap(Wrap { trim: true })
        }
        None => Paragraph::new("q 退出 | Tab/1-4 切换视图 | 审批页 a 批准 / d 拒绝")
            .style(Style::default().fg(Color::DarkGray))
            .block(Block::default().borders(Borders::ALL).title("快捷键")),
    };
    frame.render_widget(toast, chunks[2]);
}

fn render_overview(frame: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, state: &TuiState) {
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(4), Constraint::Length(4)])
        .split(area);

    let voter_ok = state.voters_online >= MIN_HEALTHY_VOTERS;
    let voter_style = if voter_ok {
        Style::default().fg(Color::Green)
    } else {
        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
    };
    let voter_line = if voter_ok {
        format!("Voters 在线：{}（健康，>=3）", state.voters_online)
    } else {
        format!("Voters 红字警告：voters 少于 3（当前在线 {}，强一致组风险）", state.voters_online)
    };
    let header = Paragraph::new(vec![
        Line::from(format!(
            "网络：{}  本机：{}",
            state.redact(&state.network_name),
            state.redact(&state.endpoint_id)
        )),
        Line::styled(voter_line, voter_style),
    ])
    .block(Block::default().borders(Borders::ALL).title("集群健康"));
    frame.render_widget(header, parts[0]);

    let rows: Vec<Row<'_>> = state
        .members
        .iter()
        .map(|m| {
            let label = if m.name.is_empty() {
                state.redact(&m.endpoint_id)
            } else {
                format!("{} ({})", state.redact(&m.name), state.redact(&m.endpoint_id))
            };
            Row::new(vec![
                Cell::from(label),
                Cell::from(state.redact(&m.groups.join(","))),
                Cell::from(state.redact(&m.lease)),
                Cell::from(if m.online { "在线" } else { "离线/吊销" }).style(
                    if m.online { Style::default().fg(Color::Green) } else { Style::default().fg(Color::Red) },
                ),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Percentage(42),
            Constraint::Percentage(20),
            Constraint::Percentage(20),
            Constraint::Percentage(18),
        ],
    )
    .header(Row::new(vec!["成员", "Group", "租约/有效期", "状态"]).style(Style::default().add_modifier(Modifier::BOLD)))
    .block(Block::default().borders(Borders::ALL).title(format!("成员列表（{}）", state.members.len())));
    frame.render_widget(table, parts[1]);

    let n0 = state.relay_urls.iter().any(|u| u.contains("n0"));
    let relay_style = if n0 {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Cyan)
    };
    let relay_urls = if state.relay_urls.is_empty() {
        "无外部 relay".to_string()
    } else {
        state.redact(&state.relay_urls.join(", "))
    };
    let relay = Paragraph::new(vec![
        Line::styled(format!("Relay/发现模式：{}", state.redact(&state.relay_mode)), relay_style),
        Line::from(format!("地址：{relay_urls}{}", if n0 { "（醒目提示：正在使用 n0 公共服务）" } else { "" })),
    ])
    .block(Block::default().borders(Borders::ALL).title("Relay / Discovery"))
    .wrap(Wrap { trim: true });
    frame.render_widget(relay, parts[2]);
}

fn render_apps(frame: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, state: &TuiState) {
    let Some(app) = state.apps.get(state.selected_app) else {
        frame.render_widget(
            Paragraph::new("暂无已发布应用（可运行 `aisle app publish`）").block(Block::default().borders(Borders::ALL).title("应用详情")),
            area,
        );
        return;
    };

    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(5), Constraint::Length(9)])
        .split(area);

    frame.render_widget(
        Paragraph::new(format!("应用：{}   Version：{}", state.redact(&app.app_id), state.redact(&app.version)))
            .block(Block::default().borders(Borders::ALL).title("应用详情")),
        parts[0],
    );

    let rows: Vec<Row<'_>> = app
        .revisions
        .iter()
        .map(|r| {
            let failed = r.is_failed();
            let phase_style = match r.phase.as_str() {
                "Ready" => Style::default().fg(Color::Green),
                "Failed" => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                "Building" | "Pending" => Style::default().fg(Color::Yellow),
                _ => Style::default(),
            };
            let phase_text = if r.phase == "Building" {
                format!("Building {}%", r.progress_percent)
            } else {
                r.phase.clone()
            };
            let _ = failed;
            Row::new(vec![
                Cell::from(state.redact(&r.revision_name)),
                Cell::from(state.redact(&phase_text)).style(phase_style),
                Cell::from(format!("{}%", r.traffic_percent)),
                Cell::from(format!("{}/{}", r.replicas_ready, r.replicas_desired)),
                Cell::from(r.restarts.to_string()),
                Cell::from(state.redact(&r.health)),
            ])
        })
        .collect();
    frame.render_widget(
        Table::new(
            rows,
            [
                Constraint::Percentage(26),
                Constraint::Percentage(18),
                Constraint::Percentage(12),
                Constraint::Percentage(20),
                Constraint::Percentage(10),
                Constraint::Percentage(14),
            ],
        )
        .header(
            Row::new(vec!["Revision", "状态", "Traffic", "副本 ready/目标", "重启", "健康"])
                .style(Style::default().add_modifier(Modifier::BOLD)),
        )
        .block(Block::default().borders(Borders::ALL).title("Revision 与流量")),
        parts[1],
    );

    let mut lines = Vec::new();
    let serving = app.serving_revision.as_deref().unwrap_or("旧稳定版本");
    let failed_revs: Vec<&RevisionView> = app.revisions.iter().filter(|r| r.is_failed()).collect();
    if failed_revs.is_empty() {
        lines.push(Line::from(format!(
            "当前对外服务 Revision：{}（按 r 回滚选中 Revision）",
            state.redact(serving)
        )));
        for r in &app.revisions {
            lines.push(Line::from(format!(
                "{}：{}，流量 {}%，副本 {}/{}，重启 {} 次",
                state.redact(&r.revision_name),
                state.redact(&r.phase),
                r.traffic_percent,
                r.replicas_ready,
                r.replicas_desired,
                r.restarts
            )));
        }
    } else {
        for r in failed_revs {
            let reason = if r.failure_reason.is_empty() {
                "未返回具体失败原因".to_string()
            } else {
                state.redact(&r.failure_reason)
            };
            lines.push(Line::styled(
                format!("Revision {} 失败原因：{reason}", state.redact(&r.revision_name)),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ));
            lines.push(Line::styled(
                format!("旧 Revision 仍在服务：{}（流量未全部切走）", state.redact(serving)),
                Style::default().fg(Color::Yellow),
            ));
            lines.push(Line::styled(
                format!(
                    "回滚建议：aisle app rollback {}   （完整命令：aisle app rollback {} {}）",
                    state.redact(&r.revision_name),
                    state.redact(&app.app_id),
                    state.redact(&r.revision_name)
                ),
                Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
            ));
        }
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title("失败诊断与回滚建议"))
            .wrap(Wrap { trim: false }),
        parts[2],
    );
}

fn render_publish(frame: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, state: &TuiState) {
    let parts = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Length(3), Constraint::Min(4)])
        .split(area);

    let mut spans = vec![Span::raw("阶段：")];
    for (idx, s) in state.publish.stages.iter().enumerate() {
        let style = match s.status {
            StageStatus::Done => Style::default().fg(Color::Green),
            StageStatus::Running => Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
            StageStatus::Failed => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            StageStatus::Pending => Style::default().fg(Color::DarkGray),
        };
        if idx > 0 {
            spans.push(Span::raw("  ->  "));
        }
        spans.push(Span::styled(format!("{} [{}]", s.name, s.status.label()), style));
    }
    let mut stage_lines = vec![Line::from(spans)];
    if let Some(reason) = &state.publish.failed {
        stage_lines.push(Line::styled(
            format!("发布失败：{}", state.redact(reason)),
            Style::default().fg(Color::Red),
        ));
    } else {
        stage_lines.push(Line::from(format!("应用：{}", state.redact(&state.publish.app_id))));
    }
    frame.render_widget(
        Paragraph::new(stage_lines).block(Block::default().borders(Borders::ALL).title("发布阶段")),
        parts[0],
    );

    let done_count = state.publish.stages.iter().filter(|s| s.status == StageStatus::Done).count();
    let running_bonus = state.publish.stages.iter().filter(|s| s.status == StageStatus::Running).count() as f64 * 0.5;
    let ratio = ((done_count as f64 + running_bonus) / state.publish.stages.len().max(1) as f64).clamp(0.0, 1.0);
    frame.render_widget(
        Gauge::default()
            .block(Block::default().borders(Borders::ALL).title("总进度"))
            .gauge_style(Style::default().fg(if state.publish.failed.is_some() { Color::Red } else { Color::Green }))
            .ratio(ratio),
        parts[1],
    );

    let visible: Vec<Line<'_>> = state
        .publish
        .logs
        .iter()
        .map(|l| Line::from(state.redact(l)))
        .collect();
    let log_count = visible.len();
    let scroll = if log_count == 0 {
        0
    } else {
        let max_scroll = log_count.saturating_sub(parts[2].height.saturating_sub(2) as usize);
        (state.publish.log_scroll as usize).min(max_scroll) as u16
    };
    frame.render_widget(
        Paragraph::new(visible)
            .block(Block::default().borders(Borders::ALL).title(format!("构建日志（共 {log_count} 行，↑/↓ 滚动）")))
            .scroll((scroll, 0))
            .wrap(Wrap { trim: false }),
        parts[2],
    );
}

fn render_approvals(frame: &mut ratatui::Frame<'_>, area: ratatui::layout::Rect, state: &TuiState) {
    let mut lines = vec![Line::styled(
        format!("待审批申请：{}（按 a 批准 / 按 d 拒绝，↑/↓ 选择）", state.approvals.len()),
        Style::default().add_modifier(Modifier::BOLD),
    )];
    if state.approvals.is_empty() {
        lines.push(Line::from("当前没有待审批的权限申请"));
    }
    for (idx, item) in state.approvals.iter().enumerate() {
        let selected = idx == state.selected_approval;
        let marker = if selected { ">" } else { " " };
        let style = if selected {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(Line::styled(
            format!(
                "{marker} instance_id：{}（申请标识 {}）",
                state.redact(&item.instance_id),
                state.redact(&item.id)
            ),
            style,
        ));
        let resources = if item.resources.is_empty() { "-".into() } else { state.redact(&item.resources.join("、")) };
        let ops = if item.operations.is_empty() { "-".into() } else { state.redact(&item.operations.join("、")) };
        lines.push(Line::from(format!("    资源：{resources}    操作/权限：{ops}")));
        lines.push(Line::from(format!("    原因：{}", state.redact(&item.reason))));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .block(Block::default().borders(Borders::ALL).title("权限审批面板"))
            .wrap(Wrap { trim: false }),
        area,
    );
}

/// 非 TTY 环境的一条事件纯文本渲染（自动去掉换行并脱敏 Bearer 片段）。
pub fn render_plain_event(event: &TuiEvent) -> String {
    render_plain_event_with_secrets(event, &[])
}

pub fn render_plain_event_with_secrets(event: &TuiEvent, secrets: &[String]) -> String {
    let clean = |s: &str| redact_all(s, secrets).replace(['\n', '\r'], " ");
    match event {
        TuiEvent::Status(s) => format!(
            "status network={} endpoint={} members={} running={} relays={}",
            clean(&s.network_name),
            clean(&s.endpoint_id_hex),
            s.member_count,
            s.running_instances,
            clean(&s.relay_urls.join(","))
        ),
        TuiEvent::Members(ms) => format!("members count={}", ms.len()),
        TuiEvent::AppsStatus(apps) => {
            let mut out = String::from("apps-status");
            for a in apps {
                out.push_str(&format!(" app={} ({})", clean(&a.app_id), clean(&a.version)));
            }
            out
        }
        TuiEvent::Revision(r) => format!(
            "revision app={} rev={} phase={} progress={}% replicas={}/{} failure={}",
            clean(&r.app_id),
            clean(&r.revision_name),
            phase_label(r.phase),
            r.progress_percent,
            r.ready_replicas,
            r.desired_replicas,
            clean(&r.failure_reason)
        ),
        TuiEvent::Log(l) => format!("log [{}] {}: {}", if l.build_log { "build" } else { "run" }, clean(&l.service), clean(&l.line)),
        TuiEvent::CapabilityApproval(c) => format!(
            "approval instance={} rights={} reason={}",
            clean(&if c.instance_id.is_empty() { &c.app_id } else { &c.instance_id }),
            clean(&c.rights.join(",")),
            clean(&c.reason)
        ),
        TuiEvent::Traffic(t) => {
            let splits: Vec<String> = t.splits.iter().map(|(r, p)| format!("{}={}%", clean(r), p)).collect();
            format!("traffic app={} {}", clean(&t.app_id), splits.join(" "))
        }
        TuiEvent::Notice { message, is_error } => format!("notice(error={is_error}) {}", clean(message)),
        TuiEvent::Tick => "tick".into(),
    }
}

/// 当前仪表盘的非 TTY 纯文本快照。
pub fn render_plain_dashboard(state: &TuiState) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "网络：{}  节点：{}\n",
        state.redact(&state.network_name),
        state.redact(&state.endpoint_id)
    ));
    out.push_str(&format!("Voters 在线：{}（阈值 >=3）\n", state.voters_online));
    out.push_str(&format!("Relay/发现：{}\n", state.redact(&state.relay_mode)));
    for m in &state.members {
        out.push_str(&format!(
            "成员 {} ({}) group={} lease={} {}\n",
            state.redact(&m.name),
            state.redact(&m.endpoint_id),
            state.redact(&m.groups.join(",")),
            state.redact(&m.lease),
            if m.online { "在线" } else { "离线" }
        ));
    }
    for app in &state.apps {
        out.push_str(&format!("应用 {} ({})：\n", state.redact(&app.app_id), state.redact(&app.version)));
        for r in &app.revisions {
            out.push_str(&format!(
                "  {} {} traffic={}% 副本 {}/{} 重启={} 原因={}\n",
                state.redact(&r.revision_name),
                state.redact(&r.phase),
                r.traffic_percent,
                r.replicas_ready,
                r.replicas_desired,
                r.restarts,
                state.redact(&r.failure_reason)
            ));
        }
    }
    for a in &state.approvals {
        out.push_str(&format!(
            "审批 instance={} 资源={} 操作={} 原因={}\n",
            state.redact(&a.instance_id),
            state.redact(&a.resources.join(",")),
            state.redact(&a.operations.join(",")),
            state.redact(&a.reason)
        ));
    }
    if let Some(t) = &state.toast {
        out.push_str(&format!("提示：{}\n", state.redact(&t.message)));
    }
    out
}

struct TerminalRestore {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl Drop for TerminalRestore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

/// 进入交互式 TUI，订阅 `AdminClient::watch` 事件并处理键盘动作。
pub async fn run_tui(client: Arc<dyn AdminClient>, mut state: TuiState) -> CliResult<()> {
    enable_raw_mode().map_err(|e| CliError::config(format!("开启终端 raw mode 失败：{e}")))?;
    let mut stdout = std::io::stdout();
    if let Err(e) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        return Err(CliError::config(format!("进入 TUI 备用屏幕失败：{e}")));
    }
    let backend = CrosstermBackend::new(stdout);
    let mut guard = TerminalRestore {
        terminal: Terminal::new(backend).map_err(|e| CliError::config(format!("初始化 TUI 失败：{e}")))?,
    };

    let filter = WatchFilter {
        include_logs: true,
        include_build_logs: true,
        include_capability_requests: true,
        ..WatchFilter::default()
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let stream_res = client.watch(filter).await;
    if let Ok(mut stream) = stream_res {
        tokio::spawn(async move {
            use futures::StreamExt;
            while let Some(item) = stream.next().await {
                match item {
                    Ok(ev) => {
                        if tx.send(TuiEvent::from(ev)).is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(TuiEvent::Notice { message: err.explain(), is_error: true });
                        break;
                    }
                }
            }
        });
    }

    while !state.should_quit {
        guard
            .terminal
            .draw(|frame| render_inner(frame, &state))
            .map_err(|e| CliError::config(format!("TUI 绘制失败：{e}")))?;

        tokio::select! {
            maybe = rx.recv() => {
                if let Some(ev) = maybe {
                    apply_event(&mut state, ev);
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                if event::poll(Duration::from_millis(0)).unwrap_or(false) {
                    if let Ok(CEvent::Key(key)) = event::read() {
                        if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                            if let Some(action) = handle_key(&mut state, key) {
                                execute_action(client.as_ref(), &mut state, action).await;
                            }
                        }
                    }
                }
                apply_event(&mut state, TuiEvent::Tick);
            }
        }
    }
    Ok(())
}
