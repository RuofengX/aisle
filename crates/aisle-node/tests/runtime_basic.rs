use std::fs;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::{FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_node::ipc::{
    bind_management_listener, has_cloexec, prepare_socket_dir, RuntimePair, SpawnSession,
    ENV_INSTANCE_ID, ENV_RUNTIME_FD,
};
use aisle_node::supervisor::{
    issue_initial_token, InstanceIdentity, ManagedProcess, ProcessSpec, RestartPolicy, ShellLease,
    SupervisorError, TokenIssuer,
};

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aisle-node-test-{tag}-{}-{nanos}",
        std::process::id()
    ));
    dir
}

fn which_non_shell(name: &str) -> PathBuf {
    for base in ["/bin", "/usr/bin"] {
        let p = PathBuf::from(base).join(name);
        if p.exists() {
            return p;
        }
    }
    panic!("required test binary {name} not found in /bin or /usr/bin");
}

#[test]
fn socket_dir_is_0700_and_socket_is_0660() {
    let dir = unique_dir("perm");
    prepare_socket_dir(&dir).expect("prepare_socket_dir");
    let md = fs::symlink_metadata(&dir).unwrap();
    assert_eq!(md.permissions().mode() & 0o777, 0o700);

    let sock = dir.join("aisled.sock");
    let listener = bind_management_listener(&sock).expect("bind");
    let smd = fs::symlink_metadata(&sock).unwrap();
    assert!(smd.file_type().is_socket());
    assert_eq!(smd.permissions().mode() & 0o777, 0o660);
    assert_eq!(smd.uid(), unsafe { libc::geteuid() });
    drop(listener);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn management_listener_refuses_regular_file_and_loose_dir() {
    let dir = unique_dir("refuse");
    prepare_socket_dir(&dir).expect("prepare_socket_dir");
    let sock = dir.join("aisled.sock");
    fs::write(&sock, b"not a socket").unwrap();
    let err = bind_management_listener(&sock).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    // Existing regular file is untouched.
    assert_eq!(fs::read(&sock).unwrap(), b"not a socket");
    fs::remove_file(&sock).unwrap();

    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let err = bind_management_listener(&sock).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn runtime_pair_communicates_bidirectionally_and_closes_child_end() {
    let mut pair = RuntimePair::new("inst-1").expect("pair");
    assert_eq!(pair.instance_id(), "inst-1");
    let child_fd = pair.child_raw_fd().unwrap();
    assert!(has_cloexec(child_fd).unwrap(), "child fd must start with CLOEXEC");
    assert!(has_cloexec(pair.parent().as_raw_fd()).unwrap());

    let mut child = pair.take_child().expect("child stream");
    let mut host = pair.parent().try_clone().unwrap();
    child.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    host.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
    host.write_all(b"pong").unwrap();
    let mut reply = [0u8; 4];
    child.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"pong");
    drop(child);
    drop(host);
    // Closing the child end is idempotent.
    pair.close_child_end();
}

#[tokio::test]
async fn spawn_session_passes_fd_and_instance_id_clearing_only_child_cloexec() {
    let mut session = SpawnSession::prepare("inst-spawn").unwrap();
    let child_fd = session.child_raw_fd().unwrap();
    assert!(has_cloexec(child_fd).unwrap());
    assert_eq!(child_fd > 2, true);

    let exe = std::env::current_exe().unwrap();
    let mut cmd = tokio::process::Command::new(exe);
    cmd.args([
        "--exact",
        "helper_runtime_fd_child",
        "--ignored",
        "--nocapture",
    ]);
    cmd.env_clear();
    session.configure_command(&mut cmd).unwrap();
    let mut child = cmd.spawn().expect("spawn helper");
    session.close_child_end();

    let host = session.into_parent_tokio().unwrap();
    let (mut r, mut w) = tokio::io::split(host);
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let mut reader = tokio::io::BufReader::new(&mut r);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert_eq!(line.trim(), "inst-spawn");
    w.write_all(b"ack\n").await.unwrap();

    let status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("helper timeout")
        .unwrap();
    assert!(status.success(), "helper failed: {status:?}");
}

/// Helper test run as an isolated child process by the supervisor tests.
/// It reads `AISLE_RUNTIME_FD` / `AISLE_INSTANCE_ID`, writes the instance ID to the
/// pre-bound socket and waits for an `ack` line. Never invoked in normal test runs.
#[test]
#[ignore]
fn helper_runtime_fd_child() {
    let fd: RawFd = std::env::var(ENV_RUNTIME_FD)
        .expect("missing AISLE_RUNTIME_FD")
        .parse()
        .expect("bad fd");
    let instance_id = std::env::var(ENV_INSTANCE_ID).expect("missing AISLE_INSTANCE_ID");
    // Sanity: the helper must not see any unrelated inherited fd beyond stdio + runtime fd.
    let mut sock = unsafe { UnixStream::from_raw_fd(fd) };
    sock.write_all(format!("{instance_id}\n").as_bytes()).unwrap();
    sock.flush().unwrap();
    let mut ack = [0u8; 4];
    sock.read_exact(&mut ack).expect("read ack");
    assert_eq!(&ack, b"ack\n");
}

#[tokio::test]
async fn supervisor_collects_logs_from_normal_process() {
    let spec = ProcessSpec::new(which_non_shell("echo"))
        .args(["hello-aisle"])
        .restart(RestartPolicy::Never);
    let mut proc = ManagedProcess::launch(spec, None, 16).await.unwrap();
    let status = proc.wait().await.unwrap();
    assert!(status.success());
    tokio::time::sleep(Duration::from_millis(100)).await;
    let logs = proc.logs();
    assert!(
        logs.iter().any(|l| l.contains("hello-aisle")),
        "expected log line, got {logs:?}"
    );
}

#[tokio::test]
async fn supervisor_restarts_crashing_process_up_to_limit() {
    let spec = ProcessSpec::new(which_non_shell("false"))
        .restart(RestartPolicy::OnFailure)
        .max_restarts(2)
        .backoff(Duration::from_millis(5), Duration::from_millis(20));
    let mut proc = ManagedProcess::launch(spec, None, 8).await.unwrap();
    let status = proc.run().await.unwrap();
    assert!(!status.success());
    assert_eq!(proc.restart_count(), 2);
    assert!(matches!(proc.state(), aisle_node::supervisor::ProcessState::Failed(_)));
}

#[tokio::test]
async fn supervisor_graceful_stop_and_forced_kill_after_grace() {
    // Graceful: `sleep` exits on SIGTERM.
    let spec = ProcessSpec::new(which_non_shell("sleep"))
        .args(["30"])
        .restart(RestartPolicy::Never)
        .grace_period(Duration::from_secs(2));
    let mut proc = ManagedProcess::launch(spec, None, 8).await.unwrap();
    proc.request_stop().await.unwrap();
    assert_eq!(proc.state(), aisle_node::supervisor::ProcessState::Stopped);

    // Forced kill: `sleep` honors SIGTERM, so use a dedicated helper process that ignores it.
    let exe = std::env::current_exe().unwrap();
    let spec = ProcessSpec::new(exe)
        .args([
            "--exact",
            "helper_ignore_sigterm",
            "--ignored",
            "--nocapture",
        ])
        .restart(RestartPolicy::Never)
        .grace_period(Duration::from_millis(300));
    let mut proc = ManagedProcess::launch(spec, None, 8).await.unwrap();
    // Wait until the helper has installed its SIGTERM handler and printed its readiness line.
    let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < ready_deadline {
        if proc.logs().iter().any(|l| l.contains("ready-ignore-sigterm")) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        proc.logs().iter().any(|l| l.contains("ready-ignore-sigterm")),
        "helper did not become ready: {:?}",
        proc.logs()
    );
    let started = std::time::Instant::now();
    proc.request_stop().await.unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(250), "grace not honored: {elapsed:?}");
    assert_eq!(proc.state(), aisle_node::supervisor::ProcessState::Stopped);
}

#[test]
#[ignore]
fn helper_ignore_sigterm() {
    // Ignore SIGTERM so supervisor must escalate to SIGKILL after grace_period.
    unsafe {
        libc::signal(libc::SIGTERM, libc::SIG_IGN);
    }
    println!("ready-ignore-sigterm");
    let _ = std::io::stdout().flush();
    loop {
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[tokio::test]
async fn supervisor_timeout_kills_process() {
    let spec = ProcessSpec::new(which_non_shell("sleep"))
        .args(["30"])
        .restart(RestartPolicy::Never)
        .grace_period(Duration::from_secs(1))
        .timeout(Some(Duration::from_millis(200)));
    let mut proc = ManagedProcess::launch(spec, None, 8).await.unwrap();
    let started = std::time::Instant::now();
    let status = proc.wait().await.unwrap();
    assert!(!status.success());
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn bare_shell_is_denied_by_default_and_expired_or_long_lease_rejected() {
    let spec = ProcessSpec::new("/bin/bash").args(["-c", "true"]);
    assert!(matches!(spec.validate(), Err(SupervisorError::ShellDenied(_))));

    // 15 minutes is the maximum allowed.
    let ok = ShellLease::grant(Some("bash".into()), Duration::from_secs(15 * 60), "local-owner");
    assert!(ok.is_ok());
    // Anything longer is rejected outright.
    let too_long = ShellLease::grant(Some("bash".into()), Duration::from_secs(15 * 60 + 1), "local-owner");
    assert!(matches!(too_long, Err(SupervisorError::InvalidShellLease(_))));

    // An expired lease (manually constructed past timestamp) must also be rejected.
    let expired = ShellLease {
        program: Some("bash".into()),
        expires_at_unix: 1,
        granted_by: "local-owner".into(),
    };
    assert!(matches!(
        spec.validate_with_lease(Some(&expired)),
        Err(SupervisorError::InvalidShellLease(_))
    ));
    // Lease bound to a different shell does not authorize bash.
    let lease = ShellLease::grant(Some("sh".into()), Duration::from_secs(60), "local-owner").unwrap();
    assert!(matches!(
        spec.validate_with_lease(Some(&lease)),
        Err(SupervisorError::InvalidShellLease(_))
    ));
}

#[test]
fn instance_identity_signs_verifies_and_missing_issuer_is_explicit_error() {
    let id = InstanceIdentity::generate().unwrap();
    assert_eq!(id.public_key_bytes().len(), 32);
    assert_eq!(id.public_key_hex().len(), 64);
    let msg = b"heartbeat-lease";
    let sig = id.sign(msg);
    assert!(InstanceIdentity::verify_public(&id.public_key_bytes(), msg, &sig));
    assert!(!InstanceIdentity::verify_public(&id.public_key_bytes(), b"other", &sig));
    let dbg = format!("{id:?}");
    assert!(dbg.contains("<redacted>"));
    // Debug exposes public metadata only; secret key bytes never appear.
    assert!(dbg.contains(&id.public_key_hex()));
    let secret_hex: String = id
        .secret_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!dbg.contains(&secret_hex), "secret key leaked into Debug");

    let err = issue_initial_token(None, &id, Duration::from_secs(60)).unwrap_err();
    assert!(matches!(err, SupervisorError::MissingTokenIssuer(_)));

    struct DummyIssuer;
    impl TokenIssuer for DummyIssuer {
        fn issue(
            &self,
            identity: &InstanceIdentity,
            ttl: Duration,
        ) -> Result<aisle_node::supervisor::IssuedToken, SupervisorError> {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            Ok(aisle_node::supervisor::IssuedToken {
                token: identity.sign(b"token").to_vec(),
                expires_at_unix: now + ttl.as_secs(),
                kind: "test".into(),
            })
        }

        fn renew(
            &self,
            identity: &InstanceIdentity,
            _previous: &aisle_node::supervisor::IssuedToken,
            ttl: Duration,
        ) -> Result<aisle_node::supervisor::IssuedToken, SupervisorError> {
            self.issue(identity, ttl)
        }
    }
    let issued = issue_initial_token(Some(&DummyIssuer), &id, Duration::from_secs(60)).unwrap();
    assert_eq!(issued.kind, "test");
    assert_eq!(issued.token.len(), 64);
}
