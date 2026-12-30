//! 每实例 `service.sock` 单 socket 多路协议嗅探 + `AppContext` 真实链路端到端测试：
//! - `ctx.db`（gRPC over HTTP/2）走真实 3 voter Raft + SQLite；
//! - `ctx.kv` / `Kv::from_stream`（RESP）走缓存 ACL，越权 namespace 返回 NOPERM；
//! - `ctx.sys`（gRPC `SysService`）离线验签 + sys 权限校验 + 目录沙箱 + 命令白名单。

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use aisle_proto::sys::v1 as sys_pb;
use aisle_proto::sys::v1::sys_service_client::SysServiceClient as RawSysClient;
use aisle_sdk::app::{AppContext, InstanceDeclaration, RuntimeTransport};
use aisle_sdk::db::DbValue;
use aisle_sdk::error::SdkError;
use aisle_sdk::kv::Kv;
use tonic::{Code, Request};

use support::{connect_uds_channel, start_3node_cluster};

fn assert_permission_denied_sdk(res: Result<impl std::fmt::Debug, SdkError>, what: &str) {
    match res {
        Err(SdkError::PermissionDenied(_)) => {}
        other => panic!("expected PermissionDenied for {what}, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_socket_sdk_db_kv_sys_e2e() {
    tokio::time::timeout(Duration::from_secs(85), async {
        let mut cluster = start_3node_cluster("aisle-service-sock-e2e", &["main"]).await;
        let node = &cluster.nodes[0];
        let state_dir = node.node_dir.clone();

        let ctx = AppContext::connect_with(
            RuntimeTransport::Socket(node.runtime_sock("main")),
            "main",
            InstanceDeclaration {
                app_id: "shop".into(),
                service_name: "orders-svc".into(),
                requested_capabilities: vec![
                    "kv:demo".into(),
                    "db:orders".into(),
                    "sys:read".into(),
                    "sys:exec".into(),
                ],
                placements: vec![],
            },
        )
        .await
        .expect("AppContext register on main runtime.sock");

        let service_addr = ctx.service_address().to_string();
        assert!(service_addr.ends_with("/instances/main/service.sock"), "service_address={service_addr}");
        let service_path = Path::new(&service_addr);
        assert!(service_path.exists(), "service.sock must exist after register");
        assert_eq!(fs::metadata(service_path).unwrap().permissions().mode() & 0o777, 0o660);
        assert_eq!(fs::metadata(service_path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);

        // 1) AppContext::db 走 gRPC over service.sock + 真实 Raft/SQLite 参数化建表/插入/查询。
        let db = ctx.db("orders").await.expect("ctx.db connect");
        db.execute(
            "CREATE TABLE IF NOT EXISTS sdk_orders (id TEXT PRIMARY KEY, qty INTEGER NOT NULL, tag TEXT)",
            vec![],
        )
        .await
        .expect("create table via service.sock");
        for (id, qty, tag) in [("ord-1", 7i64, "blue"), ("ord-2", 12, "red"), ("ord-3", 3, "green")] {
            db.execute(
                "INSERT INTO sdk_orders (id, qty, tag) VALUES (?1, ?2, ?3)",
                vec![DbValue::Text(id.into()), DbValue::Int(qty), DbValue::Text(tag.into())],
            )
            .await
            .unwrap_or_else(|e| panic!("insert {id} failed: {e}"));
        }
        let qres = db
            .query(
                "SELECT id, qty, tag FROM sdk_orders WHERE qty > ?1 ORDER BY id",
                vec![DbValue::Int(5)],
            )
            .await
            .expect("parameterized query via service.sock");
        assert_eq!(qres.rows.len(), 2, "rows: {:?}", qres.rows);
        assert_eq!(qres.rows[0][0], DbValue::Text("ord-1".into()));
        assert_eq!(qres.rows[0][1], DbValue::Int(7));
        assert_eq!(qres.rows[1][0], DbValue::Text("ord-2".into()));

        // 2) 同一 service.sock 上同时/并发跑 RESP KV（ctx.kv 与 Kv::from_stream 双连接）。
        let kv = ctx.kv("demo").await.expect("ctx.kv demo");
        kv.set_ex("k1", b"v1", 60).await.expect("set_ex demo:k1");
        assert_eq!(kv.get("k1").await.unwrap().as_deref(), Some("v1"));
        assert!(kv.hset("h1", "field-a", b"hash-v").await.unwrap());
        assert_eq!(kv.hget("h1", "field-a").await.unwrap().as_deref(), Some("hash-v"));

        let raw_uds = tokio::net::UnixStream::connect(&service_addr).await.unwrap();
        let kv2 = Kv::from_stream("demo", raw_uds).await.expect("Kv::from_stream on service.sock");
        kv2.set_ex("k2", b"from-second-stream", 60).await.unwrap();
        assert_eq!(kv2.get("k2").await.unwrap().as_deref(), Some("from-second-stream"));
        assert_eq!(kv.get("k2").await.unwrap().as_deref(), Some("from-second-stream"));

        // 未授权 namespace（SDK key 自动加 `secret:` 前缀）必须被服务端 NOPERM 拒绝。
        let kv_forbidden = ctx.kv("secret").await.expect("ctx.kv secret");
        let set_err = kv_forbidden.set_ex("token", b"nope", 60).await.expect_err("unauthorized SET must fail");
        assert!(format!("{set_err:?}").to_lowercase().contains("noperm"), "unexpected err: {set_err:?}");
        let get_err = kv_forbidden.get("token").await.expect_err("unauthorized GET must fail");
        assert!(format!("{get_err:?}").to_lowercase().contains("noperm"), "unexpected err: {get_err:?}");

        // NOPERM 后合法 namespace 与同 socket gRPC DB 均不受影响（无协议串包/断连）。
        kv.set_ex("after-acl", b"still-good", 60).await.unwrap();
        assert_eq!(kv.get("after-acl").await.unwrap().as_deref(), Some("still-good"));
        let cnt = db.query("SELECT count(*) FROM sdk_orders", vec![]).await.unwrap();
        assert_eq!(cnt.rows[0][0], DbValue::Int(3));

        // 3) SysService 正向能力。
        let mut sys = ctx.sys().await.expect("ctx.sys");
        let info = sys.peer_info("").await.expect("peer_info with sys:read");
        assert_eq!(info.node, ctx.endpoint_id());
        assert!(info.online);
        assert_eq!(info.arch, std::env::consts::ARCH);

        let inst_dir = state_dir.join("instances").join("main");
        let data_dir = inst_dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let note_path = data_dir.join("note.txt");
        fs::write(&note_path, b"hello-sys-capability").unwrap();
        let data_prefix = data_dir.canonicalize().unwrap().to_string_lossy().to_string();
        let note_str = note_path.to_string_lossy().to_string();

        let (content, truncated) = sys.read_file(&note_str, &data_prefix, Some(64)).await.unwrap();
        assert_eq!(content, b"hello-sys-capability");
        assert!(!truncated);
        let (short, truncated) = sys.read_file(&note_str, &data_prefix, Some(5)).await.unwrap();
        assert_eq!(short, b"hello");
        assert!(truncated, "max_bytes truncation flag must be set");

        let entries = sys.list_dir(&data_prefix, &data_prefix).await.unwrap();
        assert!(entries.iter().any(|e| e.name == "note.txt" && !e.is_dir));

        // 目录沙箱：SDK 本地预检通过后，服务端 canonicalize 仍拒绝越界路径。
        assert_permission_denied_sdk(
            sys.read_file("/etc/passwd", "/", Some(4096)).await,
            "/etc/passwd escape",
        );
        let sibling_file = state_dir.join("instances").join("default").join("data").join("sibling-secret.txt");
        fs::create_dir_all(sibling_file.parent().unwrap()).unwrap();
        fs::write(&sibling_file, b"sibling-only").unwrap();
        let state_root_str = state_dir.canonicalize().unwrap().to_string_lossy().to_string();
        assert_permission_denied_sdk(
            sys.read_file(&sibling_file.to_string_lossy(), &state_root_str, None).await,
            "sibling instance file",
        );
        assert_permission_denied_sdk(
            sys.list_dir(&sibling_file.parent().unwrap().to_string_lossy(), &state_root_str).await,
            "sibling instance dir list",
        );

        // 白名单与裸 shell 拒绝（SDK 本地拒绝 + 原始服务端请求同样 PermissionDenied）。
        let uname = sys.exec("uname", vec!["-s".into()], Some(Duration::from_secs(5))).await.unwrap();
        assert_eq!(uname.exit_code, 0, "stderr={:?}", uname.stderr);
        assert!(!uname.stdout.is_empty());
        assert!(!uname.timed_out);
        assert_permission_denied_sdk(
            sys.exec("sh", vec!["-c".into(), "id".into()], None).await,
            "sh via SDK",
        );

        let raw_channel = connect_uds_channel(service_path).await;
        let mut raw_sys = RawSysClient::new(raw_channel);
        let mut exec_req = Request::new(sys_pb::ExecRequest {
            program: "bash".into(),
            args: vec!["-c".into(), "echo pwned".into()],
            timeout_ms: 2000,
        });
        exec_req.metadata_mut().insert(
            "authorization",
            ctx.authorization_header().unwrap().parse().unwrap(),
        );
        let st = raw_sys.exec(exec_req).await.expect_err("bash on server must be denied");
        assert_eq!(st.code(), Code::PermissionDenied, "{st}");

        // 只有 kv 权限、无 sys 权限的实例令牌：kv 可用，sys 全部 PermissionDenied。
        let kv_only_ctx = AppContext::connect_with(
            RuntimeTransport::Socket(node.runtime_sock("default")),
            "default",
            InstanceDeclaration {
                app_id: "plain-app".into(),
                service_name: "plain-svc".into(),
                requested_capabilities: vec!["kv:demo".into()],
                placements: vec![],
            },
        )
        .await
        .expect("default AppContext");
        let kv_ok = kv_only_ctx.kv("demo").await.unwrap();
        kv_ok.set_ex("allowed", b"1", 30).await.unwrap();
        let mut kv_only_sys = kv_only_ctx.sys().await.unwrap();
        assert_permission_denied_sdk(kv_only_sys.peer_info("").await, "kv-only peer_info");
        assert_permission_denied_sdk(
            kv_only_sys.exec("uname", vec![], Some(Duration::from_secs(2))).await,
            "kv-only exec",
        );
        let default_file = state_dir.join("instances").join("default").join("data").join("own.txt");
        fs::write(&default_file, b"own-data").unwrap();
        let default_data_prefix = default_file.parent().unwrap().canonicalize().unwrap().to_string_lossy().to_string();
        assert_permission_denied_sdk(
            kv_only_sys.read_file(&default_file.to_string_lossy(), &default_data_prefix, None).await,
            "kv-only read_file",
        );

        // 同一只有 kv 权限的实例也不能访问数据库（服务端 Biscuit db:<database> 权限拦截）。
        let kv_only_db = kv_only_ctx.db("orders").await.unwrap();
        let db_err = kv_only_db.query("SELECT 1", vec![]).await.expect_err("kv-only db query must be denied");
        assert!(
            matches!(&db_err, aisle_sdk::SdkError::PermissionDenied(_)) || matches!(&db_err, aisle_sdk::SdkError::Db(s) if s.code() == tonic::Code::PermissionDenied),
            "expected PermissionDenied from DbService ACL, got {db_err:?}"
        );
        drop(kv_only_db);

        drop(kv_only_sys);
        drop(sys);
        drop(kv_only_ctx);
        drop(ctx);

        let pids: Vec<u32> = cluster.nodes.iter().filter_map(|n| n.pid()).collect();
        cluster.kill_all().await;
        for pid in pids {
            assert!(!Path::new(&format!("/proc/{pid}")).exists(), "process {pid} still alive after kill+wait");
        }
    })
    .await
    .expect("service_socket_sdk_db_kv_sys_e2e timed out");
}
