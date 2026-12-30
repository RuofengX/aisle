//! db 模块：参数化 SQL 客户端（强类型 [`DbValue`]、默认 `LINEARIZABLE` 读与事务）。
//!
//! 对应 `db.md` 的 `DbService`：`query` / `execute` / `begin` / `commit` / `rollback`。
//! 所有参数走 protobuf `DbValue`，绝不拼接 SQL 字符串；默认读一致性显式设为
//! `QUERY_CONSISTENCY_LINEARIZABLE`，弱一致读必须由调用方显式声明 `LocalSnapshot`。

use std::sync::Arc;
use std::time::Duration;

use tonic::transport::Channel;

use crate::app::AppContext;
use crate::error::{Result, SdkError};
use crate::proto::aisle::db::v1::db_service_client::DbServiceClient;
use crate::proto::aisle::db::v1::{
    BeginRequest, CommitRequest, DbValue as ProtoDbValue, ExecuteRequest, NullValue,
    QueryConsistency as ProtoConsistency, QueryRequest, QueryRow, RollbackRequest, db_value,
};
use crate::svc::{AuthInterceptor, AuthedService, RetryExecutor};

/// 强类型 SQL 参数值，对应 protobuf `Value` oneof：Null / Int / Real / Text / Blob。
#[derive(Debug, Clone, PartialEq)]
pub enum DbValue {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl DbValue {
    /// 转成线格式。
    pub fn to_proto(&self) -> ProtoDbValue {
        let value = match self {
            DbValue::Null => db_value::Value::NullValue(NullValue {}),
            DbValue::Int(v) => db_value::Value::IntValue(*v),
            DbValue::Real(v) => db_value::Value::RealValue(*v),
            DbValue::Text(v) => db_value::Value::TextValue(v.clone()),
            DbValue::Blob(v) => db_value::Value::BlobValue(v.clone()),
        };
        ProtoDbValue { value: Some(value) }
    }

    /// 从线格式恢复。
    pub fn from_proto(value: ProtoDbValue) -> Result<Self> {
        match value.value {
            Some(db_value::Value::NullValue(_)) | None => Ok(DbValue::Null),
            Some(db_value::Value::IntValue(v)) => Ok(DbValue::Int(v)),
            Some(db_value::Value::RealValue(v)) => Ok(DbValue::Real(v)),
            Some(db_value::Value::TextValue(v)) => Ok(DbValue::Text(v)),
            Some(db_value::Value::BlobValue(v)) => Ok(DbValue::Blob(v)),
        }
    }
}

impl From<i64> for DbValue {
    fn from(v: i64) -> Self {
        DbValue::Int(v)
    }
}

impl From<&str> for DbValue {
    fn from(v: &str) -> Self {
        DbValue::Text(v.to_string())
    }
}

impl From<String> for DbValue {
    fn from(v: String) -> Self {
        DbValue::Text(v)
    }
}

impl From<f64> for DbValue {
    fn from(v: f64) -> Self {
        DbValue::Real(v)
    }
}

impl From<Vec<u8>> for DbValue {
    fn from(v: Vec<u8>) -> Self {
        DbValue::Blob(v)
    }
}

/// 读一致性级别。默认强一致（`LINEARIZABLE`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryConsistency {
    /// 线性一致读：leader 经 ReadIndex 确认后读取。
    Linearizable,
    /// 允许读本地旧快照（显式声明的弱一致只读）。
    LocalSnapshot,
}

impl Default for QueryConsistency {
    fn default() -> Self {
        QueryConsistency::Linearizable
    }
}

impl QueryConsistency {
    fn to_proto(self) -> ProtoConsistency {
        match self {
            QueryConsistency::Linearizable => ProtoConsistency::Linearizable,
            QueryConsistency::LocalSnapshot => ProtoConsistency::LocalSnapshot,
        }
    }
}

/// 查询结果：列名 + 行（每格强类型 [`DbValue`]）。
#[derive(Debug, Clone, PartialEq)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<DbValue>>,
}

/// 写/DDL 执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecuteResult {
    pub rows_affected: u64,
}

/// 一致性数据库客户端。
///
/// 克隆开销低，可在多个任务间共享；事务句柄 [`Transaction`] 绑定到具体 `tx_id`。
#[derive(Clone)]
pub struct DbClient {
    inner: DbServiceClient<AuthedService>,
    database: String,
    retry: Arc<RetryExecutor>,
}

impl std::fmt::Debug for DbClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbClient")
            .field("database", &self.database)
            .finish_non_exhaustive()
    }
}

impl DbClient {
    /// 通过 `AppContext` 的运行时通道连接数据库服务。
    pub async fn connect(ctx: &AppContext, database: &str) -> Result<Self> {
        let address = ctx.service_address();
        let channel = ctx.single_endpoint_channel(address);
        Ok(Self::from_channel(
            channel,
            database,
            AuthInterceptor::for_context(ctx),
        ))
    }

    /// 用显式通道构造客户端（由 `aisled` 直连分片 leader 或测试使用）。
    pub fn from_channel(channel: Channel, database: &str, interceptor: AuthInterceptor) -> Self {
        Self {
            inner: DbServiceClient::with_interceptor(channel, interceptor),
            database: database.to_string(),
            retry: Arc::new(RetryExecutor::new()),
        }
    }

    /// 数据库名。
    pub fn database(&self) -> &str {
        &self.database
    }

    /// 参数化写与 DDL。请求携带幂等 request_id（UUIDv7）。
    pub async fn execute(&self, sql: &str, params: Vec<DbValue>) -> Result<ExecuteResult> {
        self.execute_with_options(sql, params, None).await
    }

    /// 使用调用方显式提供的 UUIDv7 `request_id` 执行写操作，便于业务层在跨进程重试时复用同一幂等键。
    pub async fn execute_with_request_id(
        &self,
        sql: &str,
        params: Vec<DbValue>,
        request_id: &str,
    ) -> Result<ExecuteResult> {
        let uuid = uuid::Uuid::parse_str(request_id)
            .map_err(|e| crate::error::SdkError::InvalidArgument(format!("request_id must be UUIDv7: {e}")))?;
        if uuid.get_version_num() != 7 {
            return Err(crate::error::SdkError::InvalidArgument("request_id must be UUIDv7".into()));
        }
        self.execute_with_request_id_and_tx(sql, params, None, request_id.to_string()).await
    }

    /// 在事务内执行写/DDL。
    pub async fn execute_in_tx(
        &self,
        tx: &Transaction,
        sql: &str,
        params: Vec<DbValue>,
    ) -> Result<ExecuteResult> {
        self.execute_with_options(sql, params, Some(tx.id.clone()))
            .await
    }

    async fn execute_with_options(
        &self,
        sql: &str,
        params: Vec<DbValue>,
        tx_id: Option<String>,
    ) -> Result<ExecuteResult> {
        self.execute_with_request_id_and_tx(sql, params, tx_id, next_request_id()).await
    }

    async fn execute_with_request_id_and_tx(
        &self,
        sql: &str,
        params: Vec<DbValue>,
        tx_id: Option<String>,
        request_id: String,
    ) -> Result<ExecuteResult> {
        let database = self.database.clone();
        let sql = sql.to_string();
        let params: Vec<ProtoDbValue> = params.iter().map(DbValue::to_proto).collect();
        let retry = self.retry.clone();
        let inner = self.inner.clone();
        let response = retry
            .unary(true, Duration::from_secs(10), move || {
                let mut client = inner.clone();
                let request = ExecuteRequest {
                    database: database.clone(),
                    sql: sql.clone(),
                    params: params.clone(),
                    request_id: request_id.clone(),
                    tx_id: tx_id.clone().unwrap_or_default(),
                };
                async move { client.execute(request).await }
            })
            .await?;
        Ok(ExecuteResult {
            rows_affected: response.into_inner().rows_affected,
        })
    }

    /// 参数化读；`consistency` 默认 `Linearizable`，弱一致必须显式选择。
    pub async fn query(&self, sql: &str, params: Vec<DbValue>) -> Result<QueryResult> {
        self.query_with(sql, params, QueryConsistency::Linearizable, None)
            .await
    }

    /// 显式指定一致性级别的参数化读。
    pub async fn query_with_consistency(
        &self,
        sql: &str,
        params: Vec<DbValue>,
        consistency: QueryConsistency,
    ) -> Result<QueryResult> {
        self.query_with(sql, params, consistency, None).await
    }

    /// 在事务内读（一致性级别默认 `Linearizable`）。
    pub async fn query_in_tx(
        &self,
        tx: &Transaction,
        sql: &str,
        params: Vec<DbValue>,
    ) -> Result<QueryResult> {
        self.query_with(
            sql,
            params,
            QueryConsistency::Linearizable,
            Some(tx.id.clone()),
        )
        .await
    }

    async fn query_with(
        &self,
        sql: &str,
        params: Vec<DbValue>,
        consistency: QueryConsistency,
        tx_id: Option<String>,
    ) -> Result<QueryResult> {
        let database = self.database.clone();
        let sql = sql.to_string();
        let params: Vec<ProtoDbValue> = params.iter().map(DbValue::to_proto).collect();
        let retry = self.retry.clone();
        let inner = self.inner.clone();
        let response = retry
            .unary(true, Duration::from_secs(10), move || {
                let mut client = inner.clone();
                let request = QueryRequest {
                    database: database.clone(),
                    sql: sql.clone(),
                    params: params.clone(),
                    consistency: consistency.to_proto() as i32,
                    tx_id: tx_id.clone().unwrap_or_default(),
                };
                async move { client.query(request).await }
            })
            .await?;
        decode_query_result(response.into_inner())
    }

    /// 开启事务（强一致策略）。返回句柄必须 `commit` 或 `rollback`，drop 时自动尽力回滚。
    pub async fn begin(&self) -> Result<Transaction> {
        let database = self.database.clone();
        let mut inner = self.inner.clone();
        let response = inner
            .begin(BeginRequest {
                database,
                consistency: ProtoConsistency::Linearizable as i32,
            })
            .await
            .map_err(map_db_status)?
            .into_inner();
        if response.tx_id.is_empty() {
            return Err(SdkError::Db(tonic::Status::internal(
                "db returned empty transaction id",
            )));
        }
        Ok(Transaction {
            id: response.tx_id,
            client: self.clone(),
            finished: false,
            cleanup_guard: None,
        })
    }

    /// 提交指定事务 ID（通常通过 [`Transaction::commit`] 调用）。
    pub async fn commit_tx(&self, tx_id: &str) -> Result<()> {
        let mut inner = self.inner.clone();
        inner
            .commit(CommitRequest {
                database: self.database.clone(),
                tx_id: tx_id.to_string(),
            })
            .await
            .map_err(map_db_status)?;
        Ok(())
    }

    /// 回滚指定事务 ID（通常通过 [`Transaction::rollback`] 调用）。
    pub async fn rollback_tx(&self, tx_id: &str) -> Result<()> {
        let mut inner = self.inner.clone();
        inner
            .rollback(RollbackRequest {
                database: self.database.clone(),
                tx_id: tx_id.to_string(),
            })
            .await
            .map_err(map_db_status)?;
        Ok(())
    }

    /// 提交事务句柄。
    pub async fn commit(&self, tx: &mut Transaction) -> Result<()> {
        self.commit_tx(&tx.id).await?;
        tx.finished = true;
        Ok(())
    }

    /// 回滚事务句柄。
    pub async fn rollback(&self, tx: &mut Transaction) -> Result<()> {
        self.rollback_tx(&tx.id).await?;
        tx.finished = true;
        Ok(())
    }
}

/// 数据库事务句柄：绑定到 leader 上的 `tx_id`。
///
/// `commit` / `rollback` 二者只能成功执行其一；若句柄被 drop 且未终结，会在后台
/// 尽力向服务端发送 `Rollback`，避免悬挂事务占用 leader。
pub struct Transaction {
    id: String,
    client: DbClient,
    finished: bool,
    cleanup_guard: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("id", &self.id)
            .field("finished", &self.finished)
            .finish()
    }
}

impl Transaction {
    /// 事务 ID。
    pub fn id(&self) -> &str {
        &self.id
    }

    /// 事务内执行写/DDL。
    pub async fn execute(&self, sql: &str, params: Vec<DbValue>) -> Result<ExecuteResult> {
        if self.finished {
            return Err(SdkError::InvalidArgument(
                "transaction already finished".to_string(),
            ));
        }
        self.client.execute_in_tx(self, sql, params).await
    }

    /// 事务内执行读（默认 `Linearizable`）。
    pub async fn query(&self, sql: &str, params: Vec<DbValue>) -> Result<QueryResult> {
        if self.finished {
            return Err(SdkError::InvalidArgument(
                "transaction already finished".to_string(),
            ));
        }
        self.client.query_in_tx(self, sql, params).await
    }

    /// 提交事务。
    pub async fn commit(mut self) -> Result<()> {
        if self.finished {
            return Err(SdkError::InvalidArgument(
                "transaction already finished".to_string(),
            ));
        }
        let result = self.client.commit_tx(&self.id).await;
        if result.is_ok() {
            self.finished = true;
        }
        result
    }

    /// 回滚事务。
    pub async fn rollback(mut self) -> Result<()> {
        if self.finished {
            return Err(SdkError::InvalidArgument(
                "transaction already finished".to_string(),
            ));
        }
        let result = self.client.rollback_tx(&self.id).await;
        if result.is_ok() {
            self.finished = true;
        }
        result
    }
}

impl Drop for Transaction {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let id = self.id.clone();
        let database = self.client.database.clone();
        let mut inner = self.client.inner.clone();
        self.cleanup_guard = Some(tokio::spawn(async move {
            let _ = inner
                .rollback(RollbackRequest {
                    database,
                    tx_id: id,
                })
                .await;
        }));
    }
}

fn next_request_id() -> String {
    // 标准 UUIDv7 自带 74 位随机数，无需拼接会破坏 UUIDv7 格式的额外后缀。
    uuid::Uuid::now_v7().to_string()
}

fn decode_query_result(resp: crate::proto::aisle::db::v1::QueryResponse) -> Result<QueryResult> {
    let mut rows = Vec::with_capacity(resp.rows.len());
    for QueryRow { values } in resp.rows {
        let mut row = Vec::with_capacity(values.len());
        for value in values {
            row.push(DbValue::from_proto(value)?);
        }
        rows.push(row);
    }
    Ok(QueryResult {
        columns: resp.columns,
        rows,
    })
}

fn map_db_status(status: tonic::Status) -> SdkError {
    match status.code() {
        tonic::Code::PermissionDenied => SdkError::PermissionDenied(status.message().to_string()),
        tonic::Code::Unauthenticated => SdkError::Unauthenticated(status.message().to_string()),
        _ => SdkError::Db(status),
    }
}

#[cfg(test)]
mod request_id_tests {
    #[test]
    fn generated_request_ids_are_canonical_uuidv7() {
        let a = super::next_request_id();
        let b = super::next_request_id();
        assert_ne!(a, b);
        for id in [a, b] {
            let u = uuid::Uuid::parse_str(&id).unwrap();
            assert_eq!(u.get_version_num(), 7);
            assert_eq!(u.to_string(), id);
        }
    }
}
