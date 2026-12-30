//! 证明 DbClient 的参数化 `DbValue`、默认 LINEARIZABLE、事务 begin/commit/rollback。

mod support;

use std::sync::atomic::Ordering;

use aisle_sdk::app::RuntimeTransport;
use aisle_sdk::db::QueryConsistency;
use aisle_sdk::proto::aisle::db::v1::db_value;
use aisle_sdk::{AppContext, DbClient, DbValue, InstanceDeclaration};
use support::MockRuntime;

async fn connected_db(label: &str) -> (MockRuntime, DbClient) {
    let runtime = MockRuntime::new(support::temp_socket_path(label));
    runtime.serve().await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let ctx = AppContext::connect_with(
        RuntimeTransport::Socket(runtime.socket_path.clone()),
        "instance-db",
        InstanceDeclaration::default(),
    )
    .await
    .expect("connect");
    ctx.cancel_auto_renew().await;
    let db = ctx.db("orders").await.expect("db connect");
    assert_eq!(db.database(), "orders");
    (runtime, db)
}

#[tokio::test]
async fn query_uses_linearizable_by_default_and_passes_typed_params() {
    let (runtime, db) = connected_db("db-query").await;
    let params = vec![
        DbValue::Int(42),
        DbValue::Real(1.5),
        DbValue::Text("book".into()),
        DbValue::Blob(vec![9, 8, 7]),
        DbValue::Null,
    ];
    let result = db
        .query("SELECT * FROM orders WHERE id = ?1", params.clone())
        .await
        .expect("query");
    assert_eq!(result.columns, vec!["col".to_string()]);
    assert_eq!(result.rows.len(), 1);
    // 前 5 格回显强类型参数，最后一格回显 SQL 文本（证明参数未拼接进 SQL）。
    assert_eq!(result.rows[0][0], DbValue::Int(42));
    assert_eq!(result.rows[0][1], DbValue::Real(1.5));
    assert_eq!(result.rows[0][2], DbValue::Text("book".into()));
    assert_eq!(result.rows[0][3], DbValue::Blob(vec![9, 8, 7]));
    assert_eq!(result.rows[0][4], DbValue::Null);
    assert_eq!(
        result.rows[0][5],
        DbValue::Text("sql=SELECT * FROM orders WHERE id = ?1".into())
    );

    // 默认 LINEARIZABLE（枚举值 1）。
    let consistencies = runtime.captured.query_consistencies.lock().unwrap().clone();
    assert_eq!(consistencies, vec![1i32]);

    // 线上传输的是 protobuf DbValue oneof，参数不会被字符串拼接。
    let wire = runtime.captured.query_params.lock().unwrap().clone();
    assert_eq!(wire.len(), 1);
    assert!(matches!(
        wire[0][0].value,
        Some(db_value::Value::IntValue(42))
    ));
    assert!(matches!(
        wire[0][3].value,
        Some(db_value::Value::BlobValue(ref b)) if b == &vec![9, 8, 7]
    ));
}

#[tokio::test]
async fn explicit_local_snapshot_consistency_is_honored() {
    let (runtime, db) = connected_db("db-consistency").await;
    db.query_with_consistency("SELECT 1", vec![], QueryConsistency::LocalSnapshot)
        .await
        .expect("weak read");
    let consistencies = runtime.captured.query_consistencies.lock().unwrap().clone();
    assert_eq!(consistencies, vec![2i32], "LOCAL_SNAPSHOT = 2");
}

#[tokio::test]
async fn execute_is_idempotent_retry_on_unavailable() {
    let (runtime, db) = connected_db("db-retry").await;
    runtime
        .captured
        .fail_first_execute
        .store(1, Ordering::SeqCst);
    let result = db
        .execute(
            "INSERT INTO orders (id) VALUES (?1)",
            vec![DbValue::Text("o-1".into())],
        )
        .await
        .expect("execute retries through unavailable");
    assert_eq!(result.rows_affected, 1);
    // 重试后仍只成功执行一次；请求带非空 UUIDv7 request_id。
    assert_eq!(runtime.captured.execute_tx_ids.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn transaction_begin_commit_and_rollback_flow() {
    let (runtime, db) = connected_db("db-tx").await;
    let tx = db.begin().await.expect("begin");
    assert!(tx.id().starts_with("tx-"));
    tx.execute("INSERT INTO t VALUES (?1)", vec![DbValue::Int(1)])
        .await
        .expect("tx execute");
    let in_tx = runtime.captured.execute_tx_ids.lock().unwrap().clone();
    assert_eq!(in_tx.last().cloned().unwrap_or_default(), tx.id());
    tx.commit().await.expect("commit");
    assert_eq!(runtime.captured.begin_count.load(Ordering::SeqCst), 1);
    assert_eq!(runtime.captured.commit_count.load(Ordering::SeqCst), 1);
    assert_eq!(runtime.captured.rollback_count.load(Ordering::SeqCst), 0);

    let tx2 = db.begin().await.expect("begin 2");
    tx2.rollback().await.expect("rollback");
    assert_eq!(runtime.captured.rollback_count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dropping_unfinished_transaction_rolls_back_in_background() {
    let (runtime, db) = connected_db("db-tx-drop").await;
    {
        let _tx = db.begin().await.expect("begin");
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(runtime.captured.rollback_count.load(Ordering::SeqCst), 1);
}
