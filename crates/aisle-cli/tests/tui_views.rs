//! TUI 四视图、崩溃回滚提示、审批按键 reducer 与秘密不上屏测试（`TestBackend`）。

use std::collections::BTreeMap;
use std::sync::Mutex;

use aisle_cli::admin::{
    AdminClient, AppStatus, LogEvent, Member, NodeStatus, RevisionEvent,
};
use aisle_cli::error::AdminError;
use aisle_cli::proto::v1::RevisionPhase;
use aisle_cli::tui::{
    self, ApprovalView, Event, TuiAction, TuiEvent, TuiState, View, apply_event, execute_action,
    handle_key, render, render_plain_event,
};
use async_trait::async_trait;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::style::Color;

const FAKE_SECRET: &str = "super-secret-capability-token-7f3a9c2e1b";

struct FakeOpsClient {
    decisions: Mutex<Vec<(String, bool)>>,
    fail_approval: bool,
}

#[async_trait]
impl AdminClient for FakeOpsClient {
    async fn decide_capability(
        &self,
        app_id: &str,
        approve: bool,
        _ttl_seconds: u64,
    ) -> Result<(), AdminError> {
        self.decisions.lock().unwrap().push((app_id.to_string(), approve));
        if self.fail_approval {
            Err(AdminError::PermissionDenied {
                detail: format!("后台拒绝，意外回显凭证 {FAKE_SECRET}"),
            })
        } else {
            Ok(())
        }
    }

    async fn rollback_app(
        &self,
        app: &str,
        revision: &str,
    ) -> Result<aisle_cli::admin::RollbackOutcome, AdminError> {
        Ok(aisle_cli::admin::RollbackOutcome {
            app: app.into(),
            active_revision: revision.into(),
            traffic_percent: BTreeMap::from([(revision.to_string(), 100)]),
        })
    }
}

fn render_lines(state: &TuiState) -> (String, Vec<ratatui::buffer::Cell>) {
    let backend = TestBackend::new(160, 44);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| render(frame, state)).unwrap();
    let buffer = terminal.backend().buffer().clone();
    let width = buffer.area.width as usize;
    let mut rows = Vec::new();
    use unicode_width::UnicodeWidthStr as _;
    for row in buffer.content.chunks(width) {
        let mut line = String::new();
        let mut skip_continuation = 0usize;
        for cell in row {
            if skip_continuation > 0 {
                skip_continuation -= 1;
                continue;
            }
            let symbol = cell.symbol();
            line.push_str(symbol);
            let w = symbol.width();
            if w > 1 {
                skip_continuation = w - 1;
            }
        }
        rows.push(line);
    }
    (rows.join("\n"), buffer.content)
}

fn sample_state() -> TuiState {
    let mut state = TuiState::default();
    state.register_secret(FAKE_SECRET);
    apply_event(
        &mut state,
        Event::Status(NodeStatus {
            endpoint_id_hex: "ab".repeat(32),
            network_name: "home-lab".into(),
            member_count: 2,
            running_instances: 3,
            node_version: "0.1.0".into(),
            relay_urls: vec!["https://n0-relay.example".into()],
            node_labels: vec![],
            virtual_ipv6: String::new(),
            virtual_prefix_hex: String::new(),
        }),
    );
    apply_event(
        &mut state,
        Event::Members(vec![
            Member {
                endpoint_id_hex: "11".repeat(32),
                display_name: "node-alpha".into(),
                groups: vec!["voters".into()],
                expires_at_unix: 0,
                revoked: false,
            },
            Member {
                endpoint_id_hex: "22".repeat(32),
                display_name: "node-beta".into(),
                groups: vec!["workers".into()],
                expires_at_unix: 1_900_000_000,
                revoked: false,
            },
        ]),
    );
    state
}

#[test]
fn overview_view_shows_voters_warning_and_n0_relay() {
    let mut state = sample_state();
    state.active_view = View::Overview;
    let (text, cells) = render_lines(&state);
    assert!(text.contains("集群概览"), "{text}");
    assert!(text.contains("home-lab"));
    assert!(text.contains("node-alpha"));
    assert!(text.contains("voters"));
    assert!(text.contains("voters 少于 3"), "{text}");
    assert!(text.contains("n0"));
    assert!(text.contains("公共服务"));
    assert!(cells.iter().any(|c| c.fg == Color::Red), "少于 3 voters 必须有红字单元格");

    let mut healthy = state.clone();
    apply_event(
        &mut healthy,
        Event::Members(vec![
            Member { endpoint_id_hex: "1".into(), display_name: "n1".into(), groups: vec!["v".into()], expires_at_unix: 0, revoked: false },
            Member { endpoint_id_hex: "2".into(), display_name: "n2".into(), groups: vec!["v".into()], expires_at_unix: 0, revoked: false },
            Member { endpoint_id_hex: "3".into(), display_name: "n3".into(), groups: vec!["v".into()], expires_at_unix: 0, revoked: false },
        ]),
    );
    let (healthy_text, _) = render_lines(&healthy);
    assert!(healthy_text.contains("健康，>=3"), "{healthy_text}");
}

#[test]
fn app_view_shows_revision_traffic_and_crash_rollback_hint() {
    let mut state = sample_state();
    apply_event(
        &mut state,
        Event::AppsStatus(vec![AppStatus {
            app_id: "web".into(),
            version: "0.1.0".into(),
            revisions: vec![
                aisle_cli::admin::AppRevision {
                    revision_name: "rev-old".into(),
                    service: "api".into(),
                    node_endpoint_id: "n1".into(),
                    status: "Ready".into(),
                    source_blob_hash: "aa".into(),
                    build_progress_percent: 100,
                    replicas_assigned: 3,
                    health: "healthy".into(),
                    restarts: 0,
                    failure_reason: String::new(),
                },
                aisle_cli::admin::AppRevision {
                    revision_name: "rev-new".into(),
                    service: "api".into(),
                    node_endpoint_id: "n2".into(),
                    status: "Building".into(),
                    source_blob_hash: "bb".into(),
                    build_progress_percent: 55,
                    replicas_assigned: 3,
                    health: "starting".into(),
                    restarts: 1,
                    failure_reason: String::new(),
                },
            ],
            traffic_percent: BTreeMap::from([("rev-old".into(), 100), ("rev-new".into(), 0)]),
        }]),
    );
    state.active_view = View::Apps;
    let (text, _) = render_lines(&state);
    assert!(text.contains("rev-old") && text.contains("rev-new"), "{text}");
    assert!(text.contains("Ready") && text.contains("Building"));
    assert!(text.contains("100%"));
    assert!(text.contains("Traffic"));

    // 模拟新 Revision 崩溃事件：必须显示原因、旧 Revision 在服务与回滚命令。
    apply_event(
        &mut state,
        Event::Revision(RevisionEvent {
            app_id: "web".into(),
            service: "api".into(),
            revision_name: "rev-new".into(),
            endpoint_id_hex: "n2".into(),
            phase: RevisionPhase::Failed,
            progress_percent: 100,
            desired_replicas: 3,
            ready_replicas: 0,
            healthy: false,
            restart_count: 5,
            failure_reason: "OOMKilled: 内存超过 512MiB 限制".into(),
        }),
    );
    // 注入旧 Revision 流量标记，确认在视图展示旧版本号。
    let app = state.apps.get_mut(0).unwrap();
    for r in &mut app.revisions {
        r.traffic_percent = if r.revision_name == "rev-old" { 100 } else { 0 };
    }

    let (crash_text, _) = render_lines(&state);
    assert!(crash_text.contains("OOMKilled"), "{crash_text}");
    assert!(crash_text.contains("旧 Revision 仍在服务"), "{crash_text}");
    assert!(crash_text.contains("rev-old"));
    assert!(crash_text.contains("aisle app rollback"), "{crash_text}");
    assert!(crash_text.contains("aisle app rollback rev-new"));
    assert!(crash_text.contains("aisle app rollback web rev-new"));
    assert!(!crash_text.contains("RevisionEvent {"));
}

#[test]
fn publish_progress_view_shows_stage_bar_and_scrollable_logs() {
    let mut state = sample_state();
    state.active_view = View::PublishProgress;
    apply_event(
        &mut state,
        Event::Revision(RevisionEvent {
            app_id: "web".into(),
            revision_name: "rev-2".into(),
            phase: RevisionPhase::Building,
            ..RevisionEvent::default()
        }),
    );
    for i in 0..80 {
        apply_event(
            &mut state,
            Event::Log(LogEvent {
                app_id: "web".into(),
                service: "builder".into(),
                revision_name: "rev-2".into(),
                build_log: true,
                line: format!("build step {i}: compiling crate-demo"),
                ..LogEvent::default()
            }),
        );
    }
    let (text, _) = render_lines(&state);
    for stage in ["打包 bundle", "构建", "部署", "切流"] {
        assert!(text.contains(stage), "缺少阶段 {stage}：{text}");
    }
    assert!(text.contains("构建日志"));
    assert!(text.contains("build step 79"), "应自动滚到底部最新日志：{text}");

    // 纯按键向上滚动日志不触发外部动作。
    let action = handle_key(&mut state, KeyEvent::new(KeyCode::Up, KeyModifiers::NONE));
    assert!(action.is_none());
}

#[tokio::test]
async fn approval_view_keys_a_d_and_toast_results_work_and_redact_secret() {
    let mut state = sample_state();
    state.active_view = View::Approvals;
    apply_event(
        &mut state,
        Event::CapabilityApproval(aisle_cli::admin::CapabilityApprovalEvent {
            app_id: "photo-app".into(),
            instance_id: "inst-photo-01".into(),
            developer_key_hex: "abcd".into(),
            rights: vec!["kv:read".into(), "db:write".into()],
            resources: vec!["photos".into(), "kv:cache".into()],
            operations: vec!["read".into()],
            reason: format!("渲染滤镜需要访问；误带秘密 {FAKE_SECRET}"),
        }),
    );

    let (text, _) = render_lines(&state);
    assert!(text.contains("权限审批"));
    assert!(text.contains("inst-photo-01"));
    assert!(text.contains("photos"));
    assert!(text.contains("kv:read"));
    assert!(text.contains("渲染滤镜"));
    assert!(!text.contains(FAKE_SECRET), "秘密绝不上屏");

    // a 批准 action + 执行成功 toast。
    let client = FakeOpsClient {
        decisions: Mutex::new(Vec::new()),
        fail_approval: false,
    };
    let a_action = handle_key(&mut state, KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    assert_eq!(a_action, Some(TuiAction::Approve { id: "inst-photo-01".into() }));
    assert!(execute_action(&client, &mut state, a_action.unwrap()).await);
    assert_eq!(client.decisions.lock().unwrap().as_slice(), &[("photo-app".into(), true)]);
    assert!(state.approvals.is_empty());
    let (after_a, _) = render_lines(&state);
    assert!(after_a.contains("已批准 inst-photo-01"), "{after_a}");

    // d 拒绝 action。
    state.approvals.push(ApprovalView {
        id: "inst-shell-02".into(),
        instance_id: "inst-shell-02".into(),
        app_id: "shell-app".into(),
        resources: vec!["shell".into()],
        operations: vec!["exec".into()],
        reason: "需要执行诊断脚本".into(),
    });
    state.selected_approval = 0;
    let d_action = handle_key(&mut state, KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    assert_eq!(d_action, Some(TuiAction::Deny { id: "inst-shell-02".into() }));

    // 后端失败时 toast 报错且仍然不泄露 state.secrets 中的秘密。
    let failing = FakeOpsClient {
        decisions: Mutex::new(Vec::new()),
        fail_approval: true,
    };
    assert!(!execute_action(&failing, &mut state, d_action.unwrap()).await);
    assert_eq!(state.approvals.len(), 1, "失败时保留待审批项");
    let (fail_text, flat_cells) = render_lines(&state);
    assert!(fail_text.contains("拒绝 inst-shell-02 失败"), "{fail_text}");
    assert!(!fail_text.contains(FAKE_SECRET));
    let all_symbols: String = flat_cells.iter().map(|c| c.symbol()).collect();
    assert!(!all_symbols.contains(FAKE_SECRET));

    // q / Ctrl-C 返回 Quit。
    assert_eq!(key_quit(), Some(TuiAction::Quit));
}

fn key_quit() -> Option<TuiAction> {
    let s = TuiState::default();
    tui::key_to_action(&s, KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE))
}

#[test]
fn plain_event_and_dashboard_render_without_tui_and_without_secrets() {
    let event = TuiEvent::Log(LogEvent {
        service: "api".into(),
        line: format!("request with Bearer {FAKE_SECRET} done"),
        ..LogEvent::default()
    });
    let plain = render_plain_event(&event);
    assert!(plain.contains("log [run] api:"), "{plain}");
    assert!(!plain.contains(FAKE_SECRET));

    let mut state = sample_state();
    state.show_toast(tui::Toast::error(format!("连接失败 token={FAKE_SECRET}")));
    let dash = tui::render_plain_dashboard(&state);
    assert!(dash.contains("home-lab"));
    assert!(!dash.contains(FAKE_SECRET));

    // apply_event 对 Notice 事件同样返回 Option<TuiAction> 且无自动副作用。
    assert_eq!(
        apply_event(&mut state, TuiEvent::Notice { message: "ok".into(), is_error: false }),
        None
    );
}
