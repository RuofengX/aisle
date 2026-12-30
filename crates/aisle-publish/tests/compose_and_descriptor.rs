//! Compose Spec 子集 + `x-aisle` 强类型解析校验，以及发布描述规范 JSON / 版本不回退。

use aisle_publish::compose::ComposeFile;
use aisle_publish::descriptor::{ReleaseDescriptor, ReleaseHistory, FORMAT_VERSION};

const VALID: &str = r#"
services:
  api:
    command: ["./api-server", "--debug"]
    environment:
      APP_ENV: "production"
      PORT_HINT: 8080
    ports:
      - "8080:8080"
      - "127.0.0.1:9090:9090/udp"
    healthcheck:
      test: ["HTTP", "/_/health"]
      interval: 10s
      timeout: 3s
    deploy:
      replicas: 3
      placement:
        constraints:
          - node.labels.region == east
    x-aisle:
      source: "https://example.internal/team/api.git"
      capabilities:
        db: ["orders_db"]
        kv: ["cache:*"]
        services: ["inventory"]
      scale:
        min-scale: 1
        max-scale: 10
      traffic:
        - percent: 90
          latestRevision: true
        - percent: 10
          revisionName: "rev-previous"
      triggers:
        - id: nightly
          type: ping-source
          schedule: "0 3 * * *"
          timezone: "Asia/Shanghai"
          data:
            kind: nightly
        - id: jobs
          type: queue
          queue: jobs
          timeout_seconds: 15
          workers: 2
"#;

#[test]
fn parses_full_compose_subset_and_x_aisle() {
    let file = ComposeFile::parse(VALID).unwrap();
    let svc = file.services.get("api").unwrap();
    assert_eq!(svc.command, vec!["./api-server", "--debug"]);
    assert_eq!(svc.environment.get("APP_ENV").unwrap(), "production");
    assert_eq!(svc.environment.get("PORT_HINT").unwrap(), "8080");
    assert_eq!(svc.ports.len(), 2);
    assert_eq!(svc.ports[0].published, 8080);
    assert_eq!(svc.ports[0].target, 8080);
    assert_eq!(svc.ports[1].host_ip.as_deref(), Some("127.0.0.1"));
    assert_eq!(svc.ports[1].protocol, aisle_publish::compose::Protocol::Udp);
    let hc = svc.healthcheck.as_ref().unwrap();
    assert_eq!(hc.test, vec!["HTTP", "/_/health"]);
    assert_eq!(hc.interval.as_secs(), 10);
    assert_eq!(hc.timeout.as_secs(), 3);
    assert_eq!(svc.deploy.replicas, Some(aisle_publish::compose::Replicas::Absolute(3)));
    assert_eq!(svc.deploy.constraints[0].label, "region");
    assert_eq!(svc.deploy.constraints[0].value, "east");
    let ext = &svc.x_aisle;
    assert_eq!(ext.source, "https://example.internal/team/api.git");
    assert_eq!(
        ext.capabilities.flatten(),
        vec!["db:orders_db", "kv:cache:*", "services:inventory"]
    );
    assert_eq!(ext.scale.min_scale, 1);
    assert_eq!(ext.scale.max_scale, 10);
    assert_eq!(ext.traffic.len(), 2);
    assert!(ext.traffic[0].latest_revision);
    assert_eq!(ext.traffic[1].revision_name.as_deref(), Some("rev-previous"));
    assert_eq!(ext.triggers.len(), 2);
}

#[test]
fn deploy_replicas_accepts_absolute_count_or_percent_of_member_nodes() {
    // 绝对个数。
    let abs = ComposeFile::parse(
        "services:\n  api:\n    deploy:\n      replicas: 2\n    x-aisle:\n      source: s\n",
    )
    .unwrap();
    assert_eq!(
        abs.services["api"].deploy.replicas,
        Some(aisle_publish::compose::Replicas::Absolute(2))
    );

    // 百分比（占符合约束的成员节点数）：100% = 每个节点都部署。
    let pct = ComposeFile::parse(
        "services:\n  api:\n    deploy:\n      replicas: \"100%\"\n    x-aisle:\n      source: s\n",
    )
    .unwrap();
    assert_eq!(
        pct.services["api"].deploy.replicas,
        Some(aisle_publish::compose::Replicas::Percent(100))
    );
    assert_eq!(
        aisle_publish::compose::Replicas::Percent(100).resolve_node_count(5),
        5,
        "100% 覆盖所有合格节点"
    );
    let half = ComposeFile::parse(
        "services:\n  api:\n    deploy:\n      replicas: \"50%\"\n    x-aisle:\n      source: s\n",
    )
    .unwrap();
    assert_eq!(
        half.services["api"].deploy.replicas,
        Some(aisle_publish::compose::Replicas::Percent(50))
    );
    assert_eq!(
        aisle_publish::compose::Replicas::Percent(50).resolve_node_count(5),
        3,
        "50% of 5 向上取整为 3"
    );
    assert_eq!(aisle_publish::compose::Replicas::Percent(50).resolve_node_count(4), 2);

    // 非法写法一律报错并带字段路径（不静默降级）。
    for bad in ["0", "\"0%\"", "\"101%\"", "\"50\"", "\"abc%\"", "1.5"] {
        let err = ComposeFile::parse(&format!(
            "services:\n  api:\n    deploy:\n      replicas: {bad}\n    x-aisle:\n      source: s\n"
        ))
        .unwrap_err();
        assert!(err.to_string().contains("deploy.replicas"), "{bad}: {err}");
    }
}

#[test]
fn rejects_unknown_fields_and_bad_semantics_with_field_paths() {
    // 未知顶层字段（拼写错误 service）。
    let err = ComposeFile::parse("service:\n  api: {}\n").unwrap_err();
    assert!(err.to_string().contains("service"), "{err}");

    // 未知服务字段。
    let err = ComposeFile::parse(
        "services:\n  api:\n    image: nginx\n    x-aisle:\n      source: s\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("image"), "{err}");

    // 缺 x-aisle。
    let err = ComposeFile::parse("services:\n  api:\n    command: [a]\n").unwrap_err();
    assert!(err.to_string().contains("x-aisle"), "{err}");

    // x-aisle 未知字段（deny_unknown_fields）。
    let err = ComposeFile::parse(
        "services:\n  api:\n    x-aisle:\n      source: s\n      bogus: 1\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("bogus"), "{err}");

    // traffic 总和不等于 100。
    let err = ComposeFile::parse(
        "services:\n  api:\n    x-aisle:\n      source: s\n      traffic:\n        - {percent: 90, latestRevision: true}\n        - {percent: 20, revisionName: rev-1}\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("100"), "{err}");

    // max-scale < min-scale。
    let err = ComposeFile::parse(
        "services:\n  api:\n    x-aisle:\n      source: s\n      scale: {min-scale: 5, max-scale: 2}\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("max-scale"), "{err}");

    // 非法 cron。
    let err = ComposeFile::parse(
        "services:\n  api:\n    x-aisle:\n      source: s\n      triggers:\n        - {id: t1, type: ping-source, schedule: 'not a cron'}\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("cron"), "{err}");

    // 重复触发器 id。
    let err = ComposeFile::parse(
        "services:\n  api:\n    x-aisle:\n      source: s\n      triggers:\n        - {id: t1, type: ping-source, schedule: '0 3 * * *'}\n        - {id: t1, type: queue, queue: q}\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("重复"), "{err}");

    // 环境变量裸 key（不隐式透传）。
    let err = ComposeFile::parse(
        "services:\n  api:\n    environment: [FOO]\n    x-aisle:\n      source: s\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("KEY=VALUE"), "{err}");
}

#[test]
fn top_level_name_is_accepted_as_optional_standard_field() {
    // 设计稿 §8 示例：顶层 `name: aisle-vpn` 必须被接受。
    let file = ComposeFile::parse(
        "name: aisle-vpn\nservices:\n  vpn:\n    command: [\"./aisle-vpn\"]\n    x-aisle:\n      source: ./\n",
    )
    .unwrap();
    assert_eq!(file.name.as_deref(), Some("aisle-vpn"));
    assert!(file.services.contains_key("vpn"));

    // 缺省仍为 None，行为不变。
    let file = ComposeFile::parse("services:\n  api:\n    x-aisle:\n      source: s\n").unwrap();
    assert_eq!(file.name, None);

    // 空字符串与非字符串均拒绝（带字段路径）。
    let err = ComposeFile::parse("name: ''\nservices:\n  api:\n    x-aisle:\n      source: s\n")
        .unwrap_err();
    assert!(err.to_string().contains("name"), "{err}");
    let err = ComposeFile::parse("name: 123\nservices:\n  api:\n    x-aisle:\n      source: s\n")
        .unwrap_err();
    assert!(err.to_string().contains("name"), "{err}");

    // 未知顶层字段仍被拒绝。
    let err = ComposeFile::parse("bogus: x\nservices:\n  api:\n    x-aisle:\n      source: s\n")
        .unwrap_err();
    assert!(err.to_string().contains("bogus"), "{err}");

    // canonical_bytes 受 name 影响：有 name 与无 name 不同。
    let with_name = ComposeFile::parse(
        "name: a\nservices:\n  api:\n    x-aisle:\n      source: s\n",
    )
    .unwrap();
    let without = ComposeFile::parse("services:\n  api:\n    x-aisle:\n      source: s\n").unwrap();
    assert_ne!(with_name.canonical_bytes(), without.canonical_bytes());
}

fn sample_descriptor() -> ReleaseDescriptor {
    ReleaseDescriptor {
        format_version: FORMAT_VERSION,
        app_id: "team.api".into(),
        version: "1.2.3".into(),
        revision_seq: 2,
        commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
        source_blob_hash: "a".repeat(64),
        vendor_blob_hash: Some("b".repeat(64)),
        build_digest: "c".repeat(64),
        requested_capabilities: vec!["db:orders_db".into(), "kv:cache:*".into()],
    }
}

#[test]
fn descriptor_has_fixed_fields_and_canonical_serialization() {
    let d = sample_descriptor();
    let bytes = d.canonical_bytes().unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let obj = json.as_object().unwrap();
    // 字段集合固定且与 publish.md §3 一致（按集合比较，序列化字节序另行断言）。
    let mut keys: Vec<&str> = obj.keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    let mut expected = vec![
        "format_version",
        "app_id",
        "version",
        "revision_seq",
        "commit_oid",
        "source_blob_hash",
        "vendor_blob_hash",
        "build_digest",
        "requested_capabilities",
    ];
    expected.sort_unstable();
    assert_eq!(keys, expected);
    // 字节级字段顺序固定（签名的就是这串字节，结构体字段顺序即规范序）。
    let raw = String::from_utf8(bytes.clone()).unwrap();
    let expected_raw = format!(
        concat!(
            "{{\"format_version\":1,\"app_id\":\"team.api\",\"version\":\"1.2.3\",",
            "\"revision_seq\":2,\"commit_oid\":\"0123456789abcdef0123456789abcdef01234567\",",
            "\"source_blob_hash\":\"{s}\",\"vendor_blob_hash\":\"{v}\",",
            "\"build_digest\":\"{d}\",",
            "\"requested_capabilities\":[\"db:orders_db\",\"kv:cache:*\"]}}"
        ),
        s = "a".repeat(64),
        v = "b".repeat(64),
        d = "c".repeat(64),
    );
    assert_eq!(raw, expected_raw, "规范序列化字节序必须稳定且与字段顺序一致");
    // 规范字节可往返。
    let back = ReleaseDescriptor::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(back, d);
    assert_eq!(back.canonical_bytes().unwrap(), bytes);
    // 拒绍多余字段。
    let mut bad = serde_json::to_value(&d).unwrap();
    bad.as_object_mut().unwrap().insert("extra".into(), serde_json::json!(1));
    assert!(ReleaseDescriptor::from_canonical_bytes(&serde_json::to_vec(&bad).unwrap()).is_err());
}

#[test]
fn descriptor_rejects_malformed_fields() {
    let mut d = sample_descriptor();
    d.format_version = 2;
    assert!(d.validate().unwrap_err().to_string().contains("format_version"));

    let mut d = sample_descriptor();
    d.version = "1.2".into();
    assert!(d.validate().unwrap_err().to_string().contains("语义版本"));

    let mut d = sample_descriptor();
    d.commit_oid = "HEAD".into();
    assert!(d.validate().unwrap_err().to_string().contains("commit_oid"));

    let mut d = sample_descriptor();
    d.source_blob_hash = "short".into();
    assert!(d.validate().unwrap_err().to_string().contains("source_blob_hash"));

    let mut d = sample_descriptor();
    d.revision_seq = 0;
    assert!(d.validate().unwrap_err().to_string().contains("revision_seq"));

    let mut d = sample_descriptor();
    d.app_id = "bad id!".into();
    assert!(d.validate().unwrap_err().to_string().contains("app_id"));
}

#[test]
fn versions_never_regress() {
    let mut history = ReleaseHistory::new();
    let v1 = sample_descriptor(); // 1.2.3, seq 2
    history.record(v1.clone());

    // 更高版本可以发布。
    let mut newer = v1.clone();
    newer.version = "1.3.0".into();
    newer.revision_seq = 3;
    assert!(newer.check_no_regress(&history).is_ok());

    // 更低 semver 被拒（即使 revision_seq 更大）。
    let mut lower = v1.clone();
    lower.version = "1.2.2".into();
    lower.revision_seq = 99;
    let err = lower.check_no_regress(&history).unwrap_err();
    assert!(err.to_string().contains("版本回退"), "{err}");

    // 同版本但 revision_seq 回退被拒。
    let mut seq_back = v1.clone();
    seq_back.revision_seq = 1;
    let err = seq_back.check_no_regress(&history).unwrap_err();
    assert!(err.to_string().contains("revision_seq 回退"), "{err}");

    // 不同 app_id 不受影响。
    let mut other = v1.clone();
    other.app_id = "other.app".into();
    other.version = "0.1.0".into();
    other.revision_seq = 1;
    assert!(other.check_no_regress(&history).is_ok());
}
