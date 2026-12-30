#![allow(dead_code, unused_imports)]
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use async_trait::async_trait;
use aisle_publish::blob::{BlobStore, LocalBlobStore};
use aisle_publish::compose::ComposeFile;
pub use aisle_publish::descriptor::ReleaseHistory;
use aisle_publish::publisher::{publish, PublishRequest, Receiver};
use aisle_publish::sandbox::{cancel_pair, LocalProcessSandbox, SandboxSpec};
use aisle_publish::signing::{
    CapabilityDecision, MinisignKeyPairSigner, PublisherPolicy, ReleaseKey, ReleaseSigner,
};

pub const COMPOSE: &str = r#"
services:
  api:
    command: ["./rust-service"]
    environment:
      AISLE_FIXTURE_BODY: "e2e"
    ports:
      - "8080:8080"
    deploy:
      placement:
        constraints:
          - node.labels.role == worker
    x-aisle:
      source: "local://fixture"
      capabilities:
        kv: ["cache:*"]
      scale:
        min-scale: 0
        max-scale: 2
"#;

pub struct TrustList(pub Vec<ReleaseKey>);

#[async_trait]
impl PublisherPolicy for TrustList {
    async fn is_release_key_trusted(&self, key: &ReleaseKey) -> aisle_publish::Result<bool> {
        Ok(self.0.contains(key))
    }
    async fn allows_local_build(&self, _k: &ReleaseKey, _app: &str) -> aisle_publish::Result<bool> {
        Ok(true)
    }
    async fn approves_capabilities(
        &self,
        _k: &ReleaseKey,
        _app: &str,
        caps: &[String],
    ) -> aisle_publish::Result<CapabilityDecision> {
        let allowed = ["kv:cache:*".to_string()];
        let missing: Vec<String> = caps.iter().filter(|c| !allowed.contains(c)).cloned().collect();
        if missing.is_empty() {
            Ok(CapabilityDecision::Approved)
        } else {
            Ok(CapabilityDecision::Pending { missing })
        }
    }
}

pub fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

pub fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dst.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
        }
    }
}

/// 建一个临时 Git 仓库，包含 fixture 源码，返回 (目录, 仓库路径, c1, c2)。
pub fn git_repo_with_fixture() -> (tempfile::TempDir, PathBuf, String, String) {
    let work = tempfile::tempdir().unwrap();
    let repo = work.path().join("repo");
    copy_dir(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust-service"),
        &repo,
    );
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.email", "dev@aisle.local"]);
    git(&repo, &["config", "user.name", "dev"]);
    let st = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(st.success());
    std::fs::write(repo.join(".gitignore"), "target/\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "c1"]);
    let c1 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    std::fs::write(repo.join("README.txt"), "second commit\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "c2"]);
    let c2 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    (work, repo, c1, c2)
}

pub fn request(work: &Path, repo: &Path, version: &str, seq: u64, base: Option<String>) -> PublishRequest {
    PublishRequest {
        app_id: "team.fixture".into(),
        version: version.into(),
        revision_seq: seq,
        repo_dir: repo.to_path_buf(),
        revspec: "HEAD".into(),
        base_commit: base,
        vendor: false,
        work_dir: work.to_path_buf(),
        compose: ComposeFile::parse(COMPOSE).unwrap(),
        service: "api".into(),
    }
}

pub fn sandbox_spec(workdir: &Path) -> SandboxSpec {
    let mut spec = SandboxSpec::build_default(workdir);
    spec.timeout = std::time::Duration::from_secs(240);
    spec
}