//! 普通原生 Rust 微服务示例：静态链接 `aisle-sdk`，通过 `AppContext` 访问 `kv` 与 `db`，
//! 并遵守 OpenFaaS Workloads HTTP 托管契约（`PORT`、`/_/health`、`/_/ready`）。

use std::net::SocketAddr;
use std::sync::Arc;

use aisle_sdk::{AppContext, DbClient, DbValue, Kv};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;

struct AppState {
    kv: Kv,
    db: DbClient,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 由 aisled 拉起时通过 AISLE_RUNTIME_FD 私有 socket 注册实例并获得短时能力令牌；
    // 手工本地调试时回退本机授权用户的管理 socket。
    let ctx = AppContext::connect().await?;
    let kv = ctx.kv("demo").await?;
    let db = ctx.db("orders").await?;
    db.execute(
        "CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, item TEXT NOT NULL)",
        vec![],
    )
    .await?;

    let state = Arc::new(AppState { kv, db });
    let app = Router::new()
        .route("/_/health", get(|| async { "ok" }))
        .route("/_/ready", get(ready))
        .route("/", get(|| async { "aisle sdk-app is running" }))
        .route("/kv/{key}", get(get_kv).put(put_kv))
        .route("/orders", post(create_order))
        .with_state(state);

    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8080);
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

async fn ready(State(state): State<Arc<AppState>>) -> Response {
    // 背压/依赖不可用时返回 503，让平台继续保留旧 Revision。
    match state.db.query("SELECT 1", vec![]).await {
        Ok(_) => (StatusCode::OK, "ready").into_response(),
        Err(err) => (StatusCode::SERVICE_UNAVAILABLE, format!("db not ready: {err}")).into_response(),
    }
}

async fn put_kv(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
    body: Bytes,
) -> Response {
    match state.kv.set_ex(&key, &body, 60).await {
        Ok(()) => (StatusCode::OK, "stored").into_response(),
        Err(err) => (StatusCode::FORBIDDEN, err.to_string()).into_response(),
    }
}

async fn get_kv(
    State(state): State<Arc<AppState>>,
    Path(key): Path<String>,
) -> Response {
    match state.kv.get(&key).await {
        Ok(Some(v)) => (StatusCode::OK, v).into_response(),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => (StatusCode::BAD_GATEWAY, err.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
struct NewOrder {
    id: String,
    item: String,
}

async fn create_order(
    State(state): State<Arc<AppState>>,
    Json(order): Json<NewOrder>,
) -> Response {
    // 强类型参数绑定，不拼接 SQL 字符串；request_id 由 SDK 生成 UUIDv7。
    let params = vec![DbValue::Text(order.id), DbValue::Text(order.item)];
    match state
        .db
        .execute("INSERT INTO orders (id, item) VALUES (?1, ?2)", params)
        .await
    {
        Ok(result) => (StatusCode::CREATED, Json(serde_json::json!({ "ok": true, "result": format!("{result:?}") }))).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
    }
}