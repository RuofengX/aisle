//! 双节点端到端：握手、互认身份、控制消息往返。

use aisle::carrier::tcp;
use aisle::identity::{CredError, Membership, MembershipBody, NodeKeys, Trust};
use aisle::session::{Session, SessionError};
use aisle::wire::Message;

fn member(issuer: &NodeKeys, keys: &NodeKeys, name: &str) -> Membership {
    Membership::issue(
        MembershipBody {
            network: "test".to_string(),
            node: keys.id(),
            dh: keys.dh_public(),
            name: name.to_string(),
            not_after: 0,
        },
        issuer,
    )
}

#[tokio::test]
async fn 两节点握手并互换_ping() {
    let issuer = NodeKeys::generate();
    let trust = Trust::new("test", issuer.id());

    let alice = NodeKeys::generate();
    let bob = NodeKeys::generate();
    let alice_membership = member(&issuer, &alice, "alice");
    let bob_membership = member(&issuer, &bob, "bob");

    let listener = tcp::bind("127.0.0.1:0".parse().expect("地址")).await.expect("监听");
    let addr = listener.local_addr().expect("本机地址");
    let bob_id = bob.id();
    let server_keys = bob.clone();
    let server_trust = trust.clone();

    let server = tokio::spawn(async move {
        let (remote, stream) = tcp::accept(&listener).await.expect("接受连接");
        let mut session = Session::accept(
            stream,
            remote,
            &server_keys,
            Some(&bob_membership),
            Some(&server_trust),
            1000,
        )
        .await
        .expect("被动握手");
        match session.recv().await.expect("收到请求") {
            Message::Ping { nonce } => {
                session.send(&Message::Pong { nonce }).await.expect("回 pong");
            }
            other => panic!("期望 Ping，收到 {other:?}"),
        }
        session
    });

    let stream = tcp::dial(addr).await.expect("连接");
    let mut client = Session::dial(
        stream,
        addr,
        &alice,
        Some(&alice_membership),
        Some(&trust),
        1000,
    )
    .await
    .expect("主动握手");

    assert_eq!(client.peer().expect("对端身份").node, bob_id);

    client.send(&Message::Ping { nonce: 7 }).await.expect("发 ping");
    match client.recv().await.expect("收到 pong") {
        Message::Pong { nonce } => assert_eq!(nonce, 7),
        other => panic!("期望 Pong，收到 {other:?}"),
    }

    let server_session = server.await.expect("服务端完成");
    assert_eq!(server_session.peer().expect("对端身份").node, alice.id());
}

#[tokio::test]
async fn 网络名不符时握手失败() {
    let issuer = NodeKeys::generate();
    let trust = Trust::new("test", issuer.id());
    let other_trust = Trust::new("work", issuer.id());

    let alice = NodeKeys::generate();
    let bob = NodeKeys::generate();
    let alice_membership = member(&issuer, &alice, "alice");
    let bob_membership = member(&issuer, &bob, "bob");

    let listener = tcp::bind("127.0.0.1:0".parse().expect("地址")).await.expect("监听");
    let addr = listener.local_addr().expect("本机地址");
    let server_keys = bob.clone();
    let server_trust = trust.clone();

    let server = tokio::spawn(async move {
        let (remote, stream) = tcp::accept(&listener).await.expect("接受连接");
        Session::accept(
            stream,
            remote,
            &server_keys,
            Some(&bob_membership),
            Some(&server_trust),
            1000,
        )
        .await
    });

    let stream = tcp::dial(addr).await.expect("连接");
    let outcome = Session::dial(
        stream,
        addr,
        &alice,
        Some(&alice_membership),
        Some(&other_trust),
        1000,
    )
    .await;

    let error = match outcome {
        Ok(_) => panic!("网络名不符应当握手失败"),
        Err(error) => error,
    };
    assert!(
        matches!(error, SessionError::Cred(CredError::Network)),
        "期望网络名不符，收到 {error:?}"
    );
    // 服务端验的是本端凭证，本端凭证合法，所以服务端握手本身会成功。
    let _ = server.await.expect("服务端任务完成");
}
