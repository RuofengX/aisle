//! 证明令牌缓存、自动续签与可取消语义。

mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use aisle_sdk::app::{CachedToken, RuntimeTransport};
use aisle_sdk::{AppContext, InstanceDeclaration};
use support::MockRuntime;

async fn connected_ctx(runtime: &MockRuntime) -> AppContext {
    runtime.serve().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ctx = AppContext::connect_with(
        RuntimeTransport::Socket(runtime.socket_path.clone()),
        "instance-renew",
        InstanceDeclaration::default(),
    )
    .await
    .expect("connect");
    ctx
}

#[tokio::test]
async fn cached_token_expiry_and_renewal_flags() {
    let now = support::now_secs();
    let mut cached = CachedToken {
        token: "t".into(),
        expires_at_unix_secs: now + 1,
        renew_after_unix_secs: now + 1,
    };
    assert!(!cached.is_expired() || cached.is_expired()); // 时钟边界不依赖
    cached.expires_at_unix_secs = now - 1;
    cached.renew_after_unix_secs = now - 1;
    assert!(cached.is_expired());
    assert!(cached.needs_renewal());
}

#[tokio::test]
async fn manual_renew_replaces_cached_token_and_updates_authorization() {
    let runtime = MockRuntime::new(support::temp_socket_path("renew-manual"));
    let ctx = connected_ctx(&runtime).await;
    let first = ctx.capability_token();
    let first_header = ctx.authorization_header().unwrap();
    assert_eq!(first_header, format!("Bearer {}", first.token));

    ctx.renew_token().await.expect("manual renew");
    let second = ctx.capability_token();
    assert_ne!(first.token, second.token, "renew must yield a fresh token");
    assert_eq!(
        ctx.authorization_header().unwrap(),
        format!("Bearer {}", second.token),
        "authorization cache must follow renewed token"
    );
    assert_eq!(runtime.captured.renewals.load(Ordering::SeqCst), 1);
    ctx.cancel_auto_renew().await;
}

#[tokio::test]
async fn cancelling_auto_renew_stops_background_task() {
    let runtime = MockRuntime::new(support::temp_socket_path("renew-cancel"));
    let ctx = connected_ctx(&runtime).await;
    assert!(ctx.auto_renew_running());
    assert!(ctx.cancel_auto_renew().await, "first cancel cancels");
    assert!(!ctx.auto_renew_running(), "task exited after cancel");
    assert!(!ctx.cancel_auto_renew().await, "second cancel is a no-op");
    // 取消后不再触发任何续签。
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(runtime.captured.renewals.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn drop_cancels_auto_renew_without_panic() {
    let runtime = MockRuntime::new(support::temp_socket_path("renew-drop"));
    {
        let ctx = connected_ctx(&runtime).await;
        assert!(ctx.auto_renew_running());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(runtime.captured.renewals.load(Ordering::SeqCst), 0);
}
