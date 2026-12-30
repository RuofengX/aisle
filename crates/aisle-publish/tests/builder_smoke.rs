//! 沙箱构建：真实 `cargo build` fixture，定位 binary，不可变 `Revision` 目录。
//!
//! 验证：
//! - 无 justfile 时回退 `cargo build --release --locked --frozen`；
//! - 经 `cargo metadata` 定位产物（不硬编码 `target/release/xxx`）；
//! - 不可变 `revisions/<commit_oid>-<build_digest>/<binary>`，同参数重复构建不覆写；
//! - vendor 包解包后离线构建成功（`--frozen`）；
//! - 超时与取消杀进程组，日志实时采集。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aisle_publish::builder::{
    install_immutable_revision, Builder, JustAvailability, probe_just,
};
use aisle_publish::sandbox::{
    cancel_pair, BuildSandbox, LocalProcessSandbox, LogLine, LogStream, SandboxSpec,
};
use aisle_publish::vendor::{read_vendor_config, vendor_and_pack};
use aisle_publish::compose::ComposeFile;
use aisle_publish::publisher::PublishRequest;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust-service")
}

#[tokio::test]
async fn builds_real_fixture_with_cargo_and_locates_binary_via_metadata() {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    // 复制 fixture 源码到干净临时目录（不污染仓库）。
    copy_dir(&fixture_dir(), &src);
    // 生成 Cargo.lock（离线可用，零外部依赖）。
    let status = std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&src)
        .status()
        .expect("cargo 可用");
    assert!(status.success());

    // 用本地进程沙箱跑真实 cargo build（无内核沙箱，能力边界如实标为 ProcessOnly）。
    let sandbox = LocalProcessSandbox::new();
    assert_eq!(sandbox.isolation(), aisle_publish::sandbox::Isolation::ProcessOnly);
    let builder = Builder::new(&sandbox);
    let (cancel, _h) = cancel_pair();
    let logs: Arc<Mutex<Vec<LogLine>>> = Arc::new(Mutex::new(Vec::new()));
    let logs_clone = logs.clone();
    let sink: aisle_publish::sandbox::LogSink = Arc::new(move |line| {
        logs_clone.lock().unwrap().push(line);
    });
    let mut spec = SandboxSpec::build_default(&src);
    spec.timeout = Duration::from_secs(180);
    let out = builder
        .build(&src, None, spec, Some(sink), &cancel)
        .await
        .expect("真实 cargo build --release --locked --frozen 应成功");
    assert_eq!(out.strategy, aisle_publish::builder::BuildStrategy::Cargo);
    assert_eq!(out.binary.name, "rust-service");
    assert!(out.binary.path.ends_with("target/release/rust-service"), "metadata 定位的产物路径: {}", out.binary.path.display());
    assert!(out.binary.path.exists(), "构建产物存在");
    // 日志被实时采集。
    assert!(!logs.lock().unwrap().is_empty(), "应采集到 cargo 输出日志");
    assert!(out.logs.iter().any(|l| l.line.contains("Compiling") || l.line.contains("Finished") || l.line.contains("rust-service")));

    // 安装到不可变 Revision 目录。
    let rev_root = work.path().join("revisions");
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let digest = "c".repeat(64);
    let installed = install_immutable_revision(&rev_root, commit, &digest, &out.binary, &out.binary.path).unwrap();
    assert_eq!(installed.binary_name, "rust-service");
    assert!(installed.dir.ends_with(format!("{commit}-{digest}")));
    assert!(installed.binary_path.exists());
    assert_eq!(installed.binary_blake3.len(), 64);
    let first_ba3 = installed.binary_blake3.clone();

    // 重复安装不覆写（不可变）：手动把产物内容改一下再 install，应保留原名文件而不变。
    std::fs::write(&installed.binary_path, b"tampered").unwrap();
    let again = install_immutable_revision(&rev_root, commit, &digest, &out.binary, &out.binary.path).unwrap();
    assert_eq!(std::fs::read(&installed.binary_path).unwrap(), b"tampered");
    assert_ne!(again.binary_blake3, first_ba3, "目录已存在时不覆写，哈希反映现状");

    // 验证产物真能按 OpenFaaS 契约运行（stdout/stderr 不继承管道，测试结束前显式杀掉并等待回收）。
    let port = aisle_publish::runtime::LocalProcessSupervisor::allocate_loopback_port().unwrap();
    let mut child = tokio::process::Command::new(&out.binary.path)
        .env("PORT", port.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("启动编译出的二进制");
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut ready = false;
    for _ in 0..100 {
        if aisle_publish::runtime::probe(&client, port, "/_/health", Duration::from_millis(200)).await
            == aisle_publish::runtime::ReadyProbe::Ready
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(ready, "fixture 应监听 PORT 并提供 /_/health");
    assert_eq!(
        aisle_publish::runtime::probe(&client, port, "/_/ready", Duration::from_secs(1)).await,
        aisle_publish::runtime::ReadyProbe::Ready
    );
    child.kill().await.unwrap();
    let _ = child.wait().await;
}

#[tokio::test]
async fn vendor_pack_offline_build_works_with_config_toml_and_hash() {
    // 使用一个带真实 crates.io 依赖（libc）的小项目，确保 vendor 目录非空，
    // 且构建在 --frozen 下完全不访问外网。
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    copy_dir(&fixture_dir(), &src);
    // 在 fixture 的 Cargo.toml 加入一个本地 cargo cache 已有的固定版本依赖。
    let mut cargo_toml = std::fs::read_to_string(src.join("Cargo.toml")).unwrap();
    cargo_toml.push_str("libc = \"=0.2.192\"\n");
    std::fs::write(src.join("Cargo.toml"), cargo_toml).unwrap();
    let gen = std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&src)
        .status()
        .unwrap();
    assert!(gen.success(), "离线生成 lockfile 成功");
    let out_dir = work.path().join("vendor-out");
    let vendored = vendor_and_pack("cargo", &src, &out_dir).unwrap();
    assert!(vendored.archive_path.exists());
    assert!(vendored.cargo_config.contains("replace-with = \"vendored-sources\""));
    assert!(vendored.cargo_config.contains("directory = \"./vendor\""));
    let cfg = read_vendor_config(&vendored.archive_path).unwrap();
    assert!(cfg.contains("[source.crates-io]"));
    assert!(cfg.contains("[source.vendored-sources]"));
    // 源目录不残留 vendor/。
    assert!(!src.join("vendor").exists());

    // 解包后用 --frozen 离线构建成功（本地没有 .cargo 全局替换，只靠沙箱内 .cargo/config.toml）。
    let sandbox = LocalProcessSandbox::new();
    let builder = Builder::new(&sandbox);
    let (cancel, _h) = cancel_pair();
    let mut spec = SandboxSpec::build_default(&src);
    spec.timeout = Duration::from_secs(180);
    let out = builder
        .build(&src, Some(&vendored.archive_path), spec, None, &cancel)
        .await
        .unwrap();
    assert_eq!(out.binary.name, "rust-service");
    assert!(src.join(".cargo/config.toml").exists(), "vendor config 已解入工作树");
    assert!(src.join("vendor/libc").is_dir(), "vendored 依赖已解入 vendor/libc");
}

#[test]
fn build_digest_changes_when_justfile_changes() {    // PRD: build_digest 必须包含构建相关配置与 justfile 内容。
    let work = tempfile::tempdir().unwrap();
    let repo = work.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("Cargo.toml"), "[package]\nname=\"x\"\nversion=\"0.1.0\"\n").unwrap();
    let compose = ComposeFile::parse(COMPOSE_MIN).unwrap();
    let mut req = PublishRequest {
        app_id: "x".into(),
        version: "0.1.0".into(),
        revision_seq: 1,
        repo_dir: repo.clone(),
        revspec: "HEAD".into(),
        base_commit: None,
        vendor: false,
        work_dir: work.path().to_path_buf(),
        compose,
        service: "api".into(),
    };
    let svc = req.compose.services.get("api").unwrap().clone();
    let d0 = aisle_publish::publisher::compute_build_digest(&req, &svc).unwrap();
    std::fs::write(repo.join("justfile"), "build:\n    cargo build --release\n").unwrap();
    let d1 = aisle_publish::publisher::compute_build_digest(&req, &svc).unwrap();
    assert_ne!(d0, d1, "justfile 内容变化必须改变 build_digest");
    std::fs::write(repo.join("justfile"), "build:\n    cargo build --release --locked\n").unwrap();
    let d2 = aisle_publish::publisher::compute_build_digest(&req, &svc).unwrap();
    assert_ne!(d1, d2, "justfile 不同内容必须得到不同 build_digest");
    // 内容无关：同一 justfile 重复算结果相同。
    assert_eq!(d2, aisle_publish::publisher::compute_build_digest(&req, &svc).unwrap());
    let _ = &mut req;
}

const COMPOSE_MIN: &str = r#"
services:
  api:
    x-aisle:
      source: local://x
"#;

#[tokio::test]
async fn build_timeout_cancels_and_reports_timeout() {
    let work = tempfile::tempdir().unwrap();
    let sandbox = LocalProcessSandbox::new();
    let (cancel, _h) = cancel_pair();
    let mut spec = SandboxSpec::build_default(work.path());
    spec.timeout = Duration::from_millis(150);
    let start = std::time::Instant::now();
    let err = sandbox
        .run("sh", &["-c".to_string(), "sleep 30".to_string()], &spec, None, &cancel)
        .await
        .unwrap_err();
    assert!(matches!(err, aisle_publish::Error::BuildTimeout { .. }), "{err}");
    assert!(start.elapsed() < Duration::from_secs(5), "超时后及时杀掉子进程组，不等 30 秒");
}

#[tokio::test]
async fn build_cancel_token_kills_process_group() {
    let work = tempfile::tempdir().unwrap();
    let sandbox = LocalProcessSandbox::new();
    let (cancel, handle) = cancel_pair();
    let mut spec = SandboxSpec::build_default(work.path());
    spec.timeout = Duration::from_secs(30);
    let task = tokio::spawn({
        let spec = spec.clone();
        let cancel = cancel.clone();
        async move {
            sandbox
                .run("sh", &["-c".to_string(), "sleep 30".to_string()], &spec, None, &cancel)
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let start = std::time::Instant::now();
    handle.cancel();
    let err = task.await.unwrap().unwrap_err();
    assert!(matches!(err, aisle_publish::Error::BuildCancelled), "{err}");
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn build_failure_reports_exit_code_and_tail_logs() {
    let work = tempfile::tempdir().unwrap();
    let sandbox = LocalProcessSandbox::new();
    let (cancel, _h) = cancel_pair();
    let mut spec = SandboxSpec::build_default(work.path());
    spec.timeout = Duration::from_secs(10);
    // 用一个必然编译失败的项目。
    let src = work.path().join("bad");
    std::fs::create_dir_all(src.join("src")).unwrap();
    std::fs::write(
        src.join("Cargo.toml"),
        "[package]\nname = \"bad\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(src.join("src/main.rs"), "fn main() { this_does_not_compile }\n").unwrap();
    std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&src)
        .status()
        .unwrap();
    let builder = Builder::new(&sandbox);
    let err = builder
        .build(&src, None, spec, None, &cancel)
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("失败"), "{msg}");
    // 日志尾部应带编译错误。
    let logs: Arc<Mutex<Vec<LogLine>>> = Arc::new(Mutex::new(Vec::new()));
    let l2 = logs.clone();
    let sink: aisle_publish::sandbox::LogSink = Arc::new(move |line| l2.lock().unwrap().push(line));
    let mut spec = SandboxSpec::build_default(&src);
    spec.timeout = Duration::from_secs(60);
    let err = builder.build(&src, None, spec, Some(sink), &cancel).await.unwrap_err();
    assert!(err.to_string().contains("this_does_not_compile") || err.to_string().contains("error"), "{err}");
    assert!(logs.lock().unwrap().iter().any(|l| l.stream == LogStream::Stderr));
}

#[test]
fn probe_just_reports_availability_truthfully() {
    // 本机可能未装 just；只断言它不 panic 且返回两种合法之一。
    let avail = probe_just();
    assert!(matches!(avail, JustAvailability::Available | JustAvailability::Unavailable));
}

#[tokio::test]
async fn justfile_present_invokes_just_with_working_directory() {
    // 有 justfile 时优先调用 `just --working-directory <src_dir> build`。
    // 用注入的替身 just 脚本验证命令与参数（本机未预装 just 时也能测这条分支）。
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("src");
    copy_dir(&fixture_dir(), &src);
    std::fs::write(
        src.join("justfile"),
        "build:\n    cargo build --release --locked\n",
    )
    .unwrap();
    std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&src)
        .status()
        .unwrap();

    // 替身 just：把收到的 argv 写进 marker 文件，并真正执行 cargo build --release --locked --frozen。
    let fake_just = work.path().join("just-stub");
    let marker = work.path().join("just-args.txt");
    std::fs::write(
        &fake_just,
        format!(
            "#!/bin/sh\necho \"$@\" > {}\nexec cargo build --release --locked --frozen\n",
            marker.display()
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_just, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let sandbox = LocalProcessSandbox::new();
    let builder = Builder::new(&sandbox).with_programs("cargo", fake_just.to_str().unwrap());
    let (cancel, _h) = cancel_pair();
    let mut spec = SandboxSpec::build_default(&src);
    spec.timeout = Duration::from_secs(180);
    let out = builder.build(&src, None, spec, None, &cancel).await.unwrap();
    assert_eq!(out.strategy, aisle_publish::builder::BuildStrategy::Just);
    let recorded = std::fs::read_to_string(&marker).unwrap();
    assert_eq!(
        recorded.trim(),
        format!("--working-directory {} build", src.display())
    );
    assert_eq!(out.binary.name, "rust-service");
    assert!(out.binary.path.exists());
}

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        if ty.is_dir() {
            copy_dir(&entry.path(), &dst.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
        }
    }
}
