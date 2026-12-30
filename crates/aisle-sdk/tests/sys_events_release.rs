//! 验证 sys 受控能力（peer_info / 受控文件 / 白名单命令）与 events CloudEvent + ce-id 幂等。

mod support;

use std::time::Duration;

use aisle_sdk::app::RuntimeTransport;
use aisle_sdk::events::{
    CeIdDedup, CloudEventSpec, PING_TYPE, ce_headers, encode_http_post_request, event_from_http,
    is_success_status, parse_http_status,
};
use aisle_sdk::sys::{is_program_allowed, path_within_prefix};
use aisle_sdk::{AppContext, InstanceDeclaration, SdkError};
use support::MockRuntime;

async fn connected_ctx(runtime: &MockRuntime) -> AppContext {
    runtime.serve().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ctx = AppContext::connect_with(
        RuntimeTransport::Socket(runtime.socket_path.clone()),
        "instance-sys",
        InstanceDeclaration::default(),
    )
    .await
    .expect("connect");
    ctx.cancel_auto_renew().await;
    ctx
}

#[tokio::test]
async fn sys_peer_info_file_and_whitelisted_exec() {
    let runtime = MockRuntime::new(support::temp_socket_path("sys"));
    let ctx = connected_ctx(&runtime).await;
    let mut sys = ctx.sys().await.expect("sys connect");

    let info = sys.peer_info("").await.expect("peer_info");
    assert!(info.online);
    assert_eq!(info.arch, "x86_64");
    assert_eq!(info.labels, vec![("gpu".to_string(), "true".to_string())]);
    assert_eq!(info.rtt, Duration::from_micros(1234));
    assert_eq!(
        runtime.captured.last_authorization.lock().unwrap().clone(),
        Some(ctx.authorization_header().unwrap())
    );

    // 受控文件读取：前缀内通过，前缀外本地拒绝。
    let (content, truncated) = sys
        .read_file("/srv/data/app/config.json", "/srv/data/app", Some(1024))
        .await
        .expect("authorized read");
    assert!(!truncated);
    assert_eq!(content, b"/srv/data/app/config.json".to_vec());
    assert_eq!(
        sys.list_dir("/srv/data/app", "/srv/data/app")
            .await
            .unwrap()
            .len(),
        1
    );
    let denied = sys
        .read_file("/srv/data/other/secret", "/srv/data/app", None)
        .await
        .expect_err("outside prefix");
    assert!(matches!(denied, SdkError::PermissionDenied(_)));
    let traversal = sys
        .read_file("/srv/data/app/../other/secret", "/srv/data/app", None)
        .await
        .expect_err("path traversal");
    assert!(matches!(traversal, SdkError::PermissionDenied(_)));

    // 白名单命令：允许的程序发到服务端；裸 shell / 带路径在本地即被拒绝。
    let out = sys
        .exec("uname", vec!["-a".into()], None)
        .await
        .expect("whitelisted exec");
    assert_eq!(out.exit_code, 0);
    assert_eq!(out.stdout, b"ran uname".to_vec());
    for forbidden in ["sh", "bash", "/bin/sh", "../cat", ""] {
        let err = sys
            .exec(forbidden, vec![], None)
            .await
            .expect_err("not whitelisted");
        assert!(matches!(err, SdkError::PermissionDenied(_)), "{forbidden}");
    }
    assert_eq!(
        runtime.captured.last_exec_program.lock().unwrap().clone(),
        Some("uname".to_string()),
        "rejected programs must not reach the service"
    );
}

#[test]
fn sys_whitelist_and_prefix_helpers() {
    assert!(is_program_allowed("cat"));
    assert!(is_program_allowed("cargo"));
    assert!(!is_program_allowed("rm"));
    assert!(!is_program_allowed("/usr/bin/cat"));
    assert!(path_within_prefix("/a/b/c", "/a/b"));
    assert!(path_within_prefix("/a/b", "/a/b"));
    assert!(!path_within_prefix("/a/bc", "/a/b"));
    assert!(!path_within_prefix("/a/b/../../etc/passwd", "/a/b"));
}

#[test]
fn cloud_event_binary_http_binding_and_ce_id_dedup() {
    let spec = CloudEventSpec::new("urn:aisle:queue", PING_TYPE, Some("ce-id-1".into()))
        .with_subject("jobs")
        .with_data("application/json", br#"{"hello":"world"}"#.to_vec());
    let headers = ce_headers(&spec).unwrap();
    assert_eq!(
        headers.get("ce-specversion").unwrap().to_str().unwrap(),
        "1.0"
    );
    assert_eq!(headers.get("ce-id").unwrap().to_str().unwrap(), "ce-id-1");
    assert_eq!(headers.get("ce-type").unwrap().to_str().unwrap(), PING_TYPE);
    assert_eq!(
        headers.get("ce-source").unwrap().to_str().unwrap(),
        "urn:aisle:queue"
    );
    assert_eq!(headers.get("ce-subject").unwrap().to_str().unwrap(), "jobs");

    // 往返：HTTP 编码 → 再从标准头还原出同一 CloudEvent。
    let request_bytes = encode_http_post_request("/hook", &spec).unwrap();
    let text = String::from_utf8_lossy(&request_bytes);
    assert!(text.starts_with("POST /hook HTTP/1.1\r\n"));
    assert!(text.contains("ce-id: ce-id-1\r\n"));
    // 还原（用 cloudevents 官方 http binding 反序列化）。
    let mut map = http::HeaderMap::new();
    for (k, v) in headers.iter() {
        map.insert(k.clone(), v.clone());
    }
    let event = event_from_http(&map, br#"{"hello":"world"}"#.to_vec()).unwrap();
    use cloudevents::AttributesReader;
    assert_eq!(event.id(), "ce-id-1");
    assert_eq!(event.ty(), PING_TYPE);

    // ce-id 幂等：同一事件只生效一次（重投被识别为重复）。
    let dedup = CeIdDedup::new();
    assert!(dedup.check_and_record("ce-id-1"));
    assert!(!dedup.check_and_record("ce-id-1"));
    assert!(dedup.contains("ce-id-1"));
    assert!(dedup.check_and_record("ce-id-2"));
    assert_eq!(dedup.len(), 2);
    assert!(!dedup.is_empty());
}

#[tokio::test]
async fn cloud_event_post_to_local_loopback_http_endpoint() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, Vec<u8>)>::new()));
    let received_clone = received.clone();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = socket.read(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        let body_start = text.find("\r\n\r\n").map(|i| i + 4).unwrap_or(n);
        received_clone
            .lock()
            .unwrap()
            .push((text[..body_start].to_string(), buf[body_start..n].to_vec()));
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let spec = CloudEventSpec::new("urn:aisle:queue", "aisle.queue.message", None)
        .with_data("application/json", br#"{"job":1}"#.to_vec());
    let status = aisle_sdk::events::post_event(&format!("http://{addr}/events"), &spec)
        .await
        .expect("post event");
    assert_eq!(status, 200);
    assert!(is_success_status(status));

    let captured = received.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    let (head, body) = &captured[0];
    assert!(head.starts_with("POST /events HTTP/1.1"));
    assert!(head.contains("ce-specversion: 1.0"));
    assert!(head.contains(&format!("ce-id: {}", spec.id)));
    assert_eq!(body, br#"{"job":1}"#);
    assert_eq!(
        parse_http_status(b"HTTP/1.1 503 Service Unavailable\r\n"),
        Some(503)
    );
    assert!(!is_success_status(503));
}
