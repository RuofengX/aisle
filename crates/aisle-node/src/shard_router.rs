//! 控制 Raft 组（`group_id = 0`）持久化的 `ShardMap` 与多物理分片组数据库路由。
//!
//! - 控制组 SQL 表 `_aisle_shardmap_control` 持久化单例行（`revision` + `map_json`），
//!   重启后直接从控制组 SQL 表恢复 `ShardMap`，支持 `revision` 条件 CAS 更新。
//! - 数据分片组为 `group_id = 1..=K`（默认 K=8），逻辑库名按 `ShardMap::slot_of` 映射槽位再到组。
//! - [`RoutedDbService`] 实现 `aisle.db.v1.DbService`：把请求路由到对应数据组的缓存
//!   `DbGrpcService`（每组共享同一个实例，保留 `DbGrpcService` 自己的会话 owner 与超时语义），
//!   并在会话层绑定 `tx_id -> (group_id, database)` 拒绝跨分片事务。
//! - 实例 `service.sock` 的 `db:<database>` Biscuit 权限校验仍在
//!   [`crate::data_plane::InstanceDbService`] 中完成后再委托给 [`RoutedDbService`]。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::{Duration, Instant};

use aisle_proto::db::v1 as db_pb;
use aisle_proto::db::v1::db_service_server::DbService;
use aisle_raft::api::{Consistency, ExecuteRequest as HostExecuteRequest, QueryRequest as HostQueryRequest};
use aisle_raft::db::DbNode;
use aisle_raft::error::RaftHostError;
use aisle_raft::grpc::DbGrpcService;
use aisle_raft::shard::{GroupPlacement, LOGICAL_SLOTS, ShardMap};
use aisle_raft::types::{DbResponse, SqlValue};
use tonic::{Code, Request, Response, Status};

/// 元数据控制 Raft 组 ID（固定 0，不与数据组重叠）。
pub const CONTROL_GROUP_ID: u32 = 0;

/// 默认物理数据分片组数（group_id 1..=8）。
pub const DEFAULT_DATA_GROUP_COUNT: u32 = 8;

/// 控制组内持久化 `ShardMap` 的表名。
pub const SHARDMAP_CONTROL_TABLE: &str = "_aisle_shardmap_control";

const CREATE_TABLE_SQL: &str =
    "CREATE TABLE IF NOT EXISTS _aisle_shardmap_control (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), revision INTEGER NOT NULL, map_json TEXT NOT NULL, updated_at_ms INTEGER NOT NULL)";
const SELECT_SQL: &str =
    "SELECT revision, map_json FROM _aisle_shardmap_control WHERE singleton = 1";

/// 纯函数形式的数据库名 -> `ShardMap` 数据组 ID 映射（`ShardDbRouter` 内部也走这一规则）。
pub fn group_id_in_map(map: &ShardMap, database: &str) -> u32 {
    let slot = ShardMap::slot_of(database.as_bytes()) as usize;
    map.slot_to_group
        .get(slot)
        .copied()
        .or_else(|| map.groups.keys().next().copied())
        .unwrap_or(1)
}

/// 从可选配置解析数据分片组数：`None` 或 0 默认 8。
pub fn resolve_data_group_count(raft_groups: Option<u32>) -> u32 {
    match raft_groups {
        None | Some(0) => DEFAULT_DATA_GROUP_COUNT,
        Some(k) => k,
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ShardRouterError {
    #[error("shard map revision conflict")]
    RevisionConflict,
    #[error("shard map invalid: {0}")]
    InvalidShardMap(String),
    #[error("control group SQL failed: {0}")]
    ControlSql(String),
    #[error("shard map JSON invalid: {0}")]
    Json(String),
    #[error("invalid shard router config: {0}")]
    InvalidConfig(String),
}

/// 构造默认连续槽位分片映射：数据组 `1..=K`，`256/K` 向下取整，前 `256%K` 组各多 1 槽，
/// 所有组 voter 集合一致（`voter_ids`，必须 >=3），槽位合起来无缝覆盖 `0..256`。
pub fn default_shard_map(
    group_count: u32,
    voter_ids: &BTreeSet<u64>,
) -> Result<ShardMap, ShardRouterError> {
    let k = if group_count == 0 { DEFAULT_DATA_GROUP_COUNT } else { group_count };
    if k == 0 || (k as usize) > LOGICAL_SLOTS {
        return Err(ShardRouterError::InvalidConfig(format!(
            "data group count {k} out of supported range 1..={LOGICAL_SLOTS}"
        )));
    }
    let total = LOGICAL_SLOTS as u32;
    let base = total / k;
    let rem = total % k;
    let mut groups = Vec::with_capacity(k as usize);
    let mut ranges = Vec::with_capacity(k as usize);
    let mut cursor = 0u32;
    for g in 1..=k {
        let size = base + if g <= rem { 1 } else { 0 };
        let next = cursor + size;
        groups.push(GroupPlacement::new(g, voter_ids.clone(), BTreeSet::new()));
        ranges.push((g, cursor..next));
        cursor = next;
    }
    ShardMap::from_group_ranges(groups, ranges)
        .map_err(|e| ShardRouterError::InvalidShardMap(e.to_string()))
}

#[derive(Debug, Clone)]
struct SessionRoute {
    group_id: u32,
    #[allow(dead_code)]
    database: String,
}

struct ShardDbRouterInner {
    control_db: DbNode,
    data_dbs: BTreeMap<u32, DbNode>,
    grpc_services: BTreeMap<u32, Arc<DbGrpcService>>,
    shard_map: StdRwLock<ShardMap>,
    revision: AtomicI64,
    sessions: StdMutex<HashMap<String, SessionRoute>>,
}

/// 多组数据库路由器：持有控制组 `DbNode`、数据组 `DbNode` 映射与当前 `ShardMap`。
#[derive(Clone)]
pub struct ShardDbRouter {
    inner: Arc<ShardDbRouterInner>,
}

impl std::fmt::Debug for ShardDbRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardDbRouter")
            .field("group_ids", &self.group_ids())
            .field("revision", &self.current_revision())
            .finish()
    }
}

impl ShardDbRouter {
    /// 用已知 `ShardMap` 直接构造（会校验映射与 `data_dbs` 组号匹配）。
    pub fn new(
        control_db: DbNode,
        data_dbs: BTreeMap<u32, DbNode>,
        shard_map: ShardMap,
    ) -> Result<Self, ShardRouterError> {
        Self::new_with_revision(control_db, data_dbs, shard_map, 1)
    }

    fn new_with_revision(
        control_db: DbNode,
        data_dbs: BTreeMap<u32, DbNode>,
        shard_map: ShardMap,
        revision: i64,
    ) -> Result<Self, ShardRouterError> {
        shard_map
            .validate()
            .map_err(|e| ShardRouterError::InvalidShardMap(e.to_string()))?;
        if data_dbs.is_empty() {
            return Err(ShardRouterError::InvalidConfig("data_dbs must not be empty".to_string()));
        }
        for group in shard_map.groups.keys() {
            if !data_dbs.contains_key(group) {
                return Err(ShardRouterError::InvalidShardMap(format!(
                    "shard map declares group {group} which is not in local data_dbs"
                )));
            }
        }
        for slot_group in &shard_map.slot_to_group {
            if !data_dbs.contains_key(slot_group) {
                return Err(ShardRouterError::InvalidShardMap(format!(
                    "slot maps to group {slot_group} which is not in local data_dbs"
                )));
            }
        }
        let grpc_services = data_dbs
            .iter()
            .map(|(gid, db)| (*gid, Arc::new(DbGrpcService::new(db.clone()))))
            .collect();
        Ok(Self {
            inner: Arc::new(ShardDbRouterInner {
                control_db,
                data_dbs,
                grpc_services,
                shard_map: StdRwLock::new(shard_map),
                revision: AtomicI64::new(revision),
                sessions: StdMutex::new(HashMap::new()),
            }),
        })
    }

    /// 等控制组 leader 可用后，从控制组 SQL 表加载 `ShardMap`；若表/行不存在则写入默认
    /// `group_count`（None/0 已在上游解析，这里 0 同样按默认 8 处理）组初始映射。
    /// 加载后把权威 `ShardMap` 安装到本地所有数据组的 `ShardMapRegistry`。
    pub async fn load_or_init(
        control_db: DbNode,
        data_dbs: BTreeMap<u32, DbNode>,
        group_count: u32,
        voter_ids: BTreeSet<u64>,
    ) -> Result<Self, ShardRouterError> {
        exec_control_with_retry(&control_db, CREATE_TABLE_SQL, Vec::new()).await?;

        if read_persisted_row(&control_db).await?.is_none() {
            let initial = default_shard_map(group_count, &voter_ids)?;
            let json = serde_json::to_string(&initial)
                .map_err(|e| ShardRouterError::Json(e.to_string()))?;
            // 多节点并发启动时 `INSERT OR IGNORE` 保证只有一个初始行落库，其余节点随后读回权威行。
            let _ = exec_control_with_retry(
                &control_db,
                "INSERT OR IGNORE INTO _aisle_shardmap_control (singleton, revision, map_json, updated_at_ms) VALUES (1, ?1, ?2, ?3)",
                vec![
                    SqlValue::Integer(1),
                    SqlValue::Text(json),
                    SqlValue::Integer(crate::state::now_unix_ms()),
                ],
            )
            .await?;
        }

        let (revision, map) = read_persisted_row(&control_db)
            .await?
            .ok_or_else(|| ShardRouterError::ControlSql("shard map row missing after init".to_string()))?;
        let router = Self::new_with_revision(control_db, data_dbs, map.clone(), revision)?;
        router.install_map_on_data_groups(&map).await?;
        Ok(router)
    }

    /// 直接从控制组 SQL 表读取已持久化的 `(revision, ShardMap)`（不读内存缓存）。
    pub async fn load_persisted_shard_map(&self) -> Result<Option<(i64, ShardMap)>, ShardRouterError> {
        read_persisted_row(&self.inner.control_db).await
    }

    /// 从控制组 SQL 表重新加载 `ShardMap` 并更新内存视图与各数据组 `ShardMapRegistry`。
    pub async fn reload_from_control(&self) -> Result<ShardMap, ShardRouterError> {
        let (rev, map) = self
            .load_persisted_shard_map()
            .await?
            .ok_or_else(|| ShardRouterError::ControlSql("shard map row not found".to_string()))?;
        map.validate()
            .map_err(|e| ShardRouterError::InvalidShardMap(e.to_string()))?;
        self.install_map_on_data_groups(&map).await?;
        *self.lock_map_write() = map.clone();
        self.inner.revision.store(rev, Ordering::Relaxed);
        Ok(map)
    }

    /// 基于 `expected_revision` 的 CAS 更新（`None` 表示插入初始行 revision=1）。
    /// 版本冲突返回 [`ShardRouterError::RevisionConflict`]。成功后同步更新内存与数据组注册表。
    pub async fn save_shard_map_cas(
        &self,
        expected_revision: Option<i64>,
        next_map: &ShardMap,
    ) -> Result<i64, ShardRouterError> {
        next_map
            .validate()
            .map_err(|e| ShardRouterError::InvalidShardMap(e.to_string()))?;
        let json = serde_json::to_string(next_map)
            .map_err(|e| ShardRouterError::Json(e.to_string()))?;
        let now_ms = crate::state::now_unix_ms();
        match expected_revision {
            None => {
                let resp = self
                    .inner
                    .control_db
                    .execute(HostExecuteRequest::new(
                        "INSERT INTO _aisle_shardmap_control (singleton, revision, map_json, updated_at_ms) VALUES (1, ?1, ?2, ?3)",
                        vec![SqlValue::Integer(1), SqlValue::Text(json), SqlValue::Integer(now_ms)],
                        uuid::Uuid::now_v7().to_string(),
                    ))
                    .await
                    .map_err(|e| map_control_err(&self.inner.control_db, e))?;
                match resp {
                    DbResponse::Executed { affected: 1 } => {
                        *self.lock_map_write() = next_map.clone();
                        self.inner.revision.store(1, Ordering::Relaxed);
                        self.install_map_on_data_groups(next_map).await?;
                        Ok(1)
                    }
                    DbResponse::Executed { .. } | DbResponse::Rejected { .. } => {
                        Err(ShardRouterError::RevisionConflict)
                    }
                    other => Err(ShardRouterError::ControlSql(format!("unexpected INSERT response: {other}"))),
                }
            }
            Some(expected) => {
                let next_rev = expected + 1;
                let resp = self
                    .inner
                    .control_db
                    .execute(HostExecuteRequest::new(
                        "UPDATE _aisle_shardmap_control SET revision = ?1, map_json = ?2, updated_at_ms = ?3 WHERE singleton = 1 AND revision = ?4",
                        vec![
                            SqlValue::Integer(next_rev),
                            SqlValue::Text(json),
                            SqlValue::Integer(now_ms),
                            SqlValue::Integer(expected),
                        ],
                        uuid::Uuid::now_v7().to_string(),
                    ))
                    .await
                    .map_err(|e| map_control_err(&self.inner.control_db, e))?;
                match resp {
                    DbResponse::Executed { affected: 1 } => {
                        *self.lock_map_write() = next_map.clone();
                        self.inner.revision.store(next_rev, Ordering::Relaxed);
                        self.install_map_on_data_groups(next_map).await?;
                        Ok(next_rev)
                    }
                    DbResponse::Executed { .. } => Err(ShardRouterError::RevisionConflict),
                    DbResponse::Rejected { message } => Err(ShardRouterError::ControlSql(message)),
                    DbResponse::Rows(_) | DbResponse::Empty => Err(ShardRouterError::ControlSql(
                        "unexpected UPDATE response".to_string(),
                    )),
                }
            }
        }
    }

    /// 把给定 `ShardMap` 安装到本地所有数据组 `DbNode` 的 `ShardMapRegistry`。
    pub async fn install_map_on_data_groups(&self, map: &ShardMap) -> Result<(), ShardRouterError> {
        for (gid, db) in &self.inner.data_dbs {
            db.install_shard_map(map.clone()).await.map_err(|e| {
                ShardRouterError::InvalidShardMap(format!("install on group {gid} failed: {e}"))
            })?;
        }
        Ok(())
    }

    /// 数据库名 -> 槽位 -> 物理数据组 ID。
    pub fn route_group_for_database(&self, database: &str) -> u32 {
        let map = self.lock_map_read();
        let gid = group_id_in_map(&map, database);
        if self.inner.data_dbs.contains_key(&gid) {
            gid
        } else {
            self.inner.data_dbs.keys().next().copied().unwrap_or(1)
        }
    }

    /// [`Self::route_group_for_database`] 的公开别名（测试与调用方断言用）。
    pub fn group_id_for_database(&self, database: &str) -> u32 {
        self.route_group_for_database(database)
    }

    /// 当前本地持有句柄的数据分片组 ID 列表（升序，如 `1..=8`）。
    pub fn group_ids(&self) -> Vec<u32> {
        self.inner.data_dbs.keys().copied().collect()
    }

    pub fn shard_map_snapshot(&self) -> ShardMap {
        self.lock_map_read().clone()
    }

    pub fn current_revision(&self) -> i64 {
        self.inner.revision.load(Ordering::Relaxed)
    }

    pub fn control_db(&self) -> DbNode {
        self.inner.control_db.clone()
    }

    pub fn data_db(&self, group_id: u32) -> Option<DbNode> {
        self.inner.data_dbs.get(&group_id).cloned()
    }

    pub fn group_grpc_service(&self, group_id: u32) -> Option<Arc<DbGrpcService>> {
        self.inner.grpc_services.get(&group_id).cloned()
    }

    pub fn record_session(&self, tx_id: &str, group_id: u32, database: &str) {
        self.lock_sessions().insert(
            tx_id.to_string(),
            SessionRoute { group_id, database: database.to_string() },
        );
    }

    pub fn session_group(&self, tx_id: &str) -> Option<u32> {
        self.lock_sessions().get(tx_id).map(|r| r.group_id)
    }

    pub fn remove_session(&self, tx_id: &str) {
        self.lock_sessions().remove(tx_id);
    }

    /// 校验带 `tx_id` 的后续 `Execute`/`Query`：会话必须存在，且非空 `database` 映射组
    /// 必须与 Begin 会话所在组一致，否则返回 `InvalidArgument`。
    pub fn session_route_for_request(&self, tx_id: &str, database: &str) -> Result<u32, Status> {
        let route = self
            .lock_sessions()
            .get(tx_id)
            .cloned()
            .ok_or_else(|| Status::not_found("transaction session not found or expired"))?;
        if !database.trim().is_empty() {
            let req_group = self.group_id_for_database(database);
            if req_group != route.group_id {
                return Err(Status::invalid_argument("cross-group transaction rejected"));
            }
        }
        Ok(route.group_id)
    }

    fn lock_map_read(&self) -> std::sync::RwLockReadGuard<'_, ShardMap> {
        self.inner.shard_map.read().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_map_write(&self) -> std::sync::RwLockWriteGuard<'_, ShardMap> {
        self.inner.shard_map.write().unwrap_or_else(|e| e.into_inner())
    }

    fn lock_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<String, SessionRoute>> {
        self.inner.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn map_control_err(db: &DbNode, e: RaftHostError) -> ShardRouterError {
    match &e {
        RaftHostError::SqlRejected(m) | RaftHostError::SqlExecution(m) | RaftHostError::Invalid(m) => {
            ShardRouterError::ControlSql(format!("{m} (leader_hint={:?})", db.current_leader_hint()))
        }
        _ => ShardRouterError::ControlSql(e.to_string()),
    }
}

fn is_transient_raft_err(e: &RaftHostError) -> bool {
    !matches!(e, RaftHostError::SqlRejected(_) | RaftHostError::Invalid(_))
}

async fn exec_control_with_retry(
    db: &DbNode,
    sql: &str,
    params: Vec<SqlValue>,
) -> Result<DbResponse, ShardRouterError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let rid = uuid::Uuid::now_v7().to_string();
        match db.execute(HostExecuteRequest::new(sql, params.clone(), rid)).await {
            Ok(resp @ DbResponse::Executed { .. }) => return Ok(resp),
            Ok(DbResponse::Rejected { message }) => return Err(ShardRouterError::ControlSql(message)),
            Ok(other) => return Err(ShardRouterError::ControlSql(format!("unexpected execute response: {other}"))),
            Err(e) => {
                if !is_transient_raft_err(&e) || Instant::now() >= deadline {
                    return Err(map_control_err(db, e));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn read_persisted_row(db: &DbNode) -> Result<Option<(i64, ShardMap)>, ShardRouterError> {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        match db
            .query(HostQueryRequest { sql: SELECT_SQL.to_string(), params: Vec::new(), consistency: Consistency::Linearizable })
            .await
        {
            Ok(rows) => {
                let Some(first) = rows.rows.first() else { return Ok(None) };
                if first.len() < 2 {
                    return Err(ShardRouterError::ControlSql("shard map row has too few columns".to_string()));
                }
                let rev = match &first[0] {
                    SqlValue::Integer(v) => *v,
                    other => return Err(ShardRouterError::ControlSql(format!("revision not integer: {other:?}"))),
                };
                let text = match &first[1] {
                    SqlValue::Text(s) => s.as_str(),
                    other => return Err(ShardRouterError::ControlSql(format!("map_json not text: {other:?}"))),
                };
                let map: ShardMap = serde_json::from_str(text)
                    .map_err(|e| ShardRouterError::Json(e.to_string()))?;
                return Ok(Some((rev, map)));
            }
            Err(e) => {
                if !is_transient_raft_err(&e) || Instant::now() >= deadline {
                    return Err(map_control_err(db, e));
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// 业务 DB 路由服务：按数据库名/事务会话路由到对应数据组的 `DbGrpcService`。
/// 不做 Biscuit 权限校验（权限校验在 `InstanceDbService` 外层完成）。
#[derive(Debug, Clone)]
pub struct RoutedDbService {
    router: ShardDbRouter,
}

impl RoutedDbService {
    pub fn new(router: ShardDbRouter) -> Self {
        Self { router }
    }

    pub fn router(&self) -> &ShardDbRouter {
        &self.router
    }

    fn group_service(&self, group_id: u32) -> Result<Arc<DbGrpcService>, Status> {
        self.router.group_grpc_service(group_id).ok_or_else(|| {
            Status::failed_precondition(format!("data raft group {group_id} is not hosted on this node"))
        })
    }
}

#[tonic::async_trait]
impl DbService for RoutedDbService {
    async fn execute(
        &self,
        request: Request<db_pb::ExecuteRequest>,
    ) -> Result<Response<db_pb::ExecuteResponse>, Status> {
        let (database, tx_id) = {
            let r = request.get_ref();
            (r.database.clone(), r.tx_id.clone())
        };
        let group_id = if !tx_id.is_empty() {
            let gid = self.router.session_route_for_request(&tx_id, &database)?;
            Some((gid, true))
        } else {
            Some((self.router.group_id_for_database(&database), false))
        };
        let (gid, in_tx) = group_id.expect("group id computed");
        let svc = self.group_service(gid)?;
        let res = svc.execute(request).await;
        if in_tx && res.as_ref().is_err_and(|st| st.code() == Code::NotFound) {
            self.router.remove_session(&tx_id);
        }
        res
    }

    async fn query(
        &self,
        request: Request<db_pb::QueryRequest>,
    ) -> Result<Response<db_pb::QueryResponse>, Status> {
        let (database, tx_id) = {
            let r = request.get_ref();
            (r.database.clone(), r.tx_id.clone())
        };
        let (gid, in_tx) = if !tx_id.is_empty() {
            (self.router.session_route_for_request(&tx_id, &database)?, true)
        } else {
            (self.router.group_id_for_database(&database), false)
        };
        let svc = self.group_service(gid)?;
        let res = svc.query(request).await;
        if in_tx && res.as_ref().is_err_and(|st| st.code() == Code::NotFound) {
            self.router.remove_session(&tx_id);
        }
        res
    }

    async fn begin(
        &self,
        request: Request<db_pb::BeginRequest>,
    ) -> Result<Response<db_pb::BeginResponse>, Status> {
        let database = request.get_ref().database.clone();
        if database.trim().is_empty() {
            return Err(Status::invalid_argument("database must not be empty"));
        }
        let gid = self.router.group_id_for_database(&database);
        let svc = self.group_service(gid)?;
        let resp = svc.begin(request).await?;
        self.router.record_session(&resp.get_ref().tx_id, gid, &database);
        Ok(resp)
    }

    async fn commit(
        &self,
        request: Request<db_pb::CommitRequest>,
    ) -> Result<Response<db_pb::CommitResponse>, Status> {
        let tx_id = request.get_ref().tx_id.clone();
        if tx_id.is_empty() {
            return Err(Status::invalid_argument("tx_id must not be empty"));
        }
        let gid = self
            .router
            .session_group(&tx_id)
            .ok_or_else(|| Status::not_found("transaction session not found or expired"))?;
        let svc = self.group_service(gid)?;
        let res = svc.commit(request).await;
        self.router.remove_session(&tx_id);
        res
    }

    async fn rollback(
        &self,
        request: Request<db_pb::RollbackRequest>,
    ) -> Result<Response<db_pb::RollbackResponse>, Status> {
        let tx_id = request.get_ref().tx_id.clone();
        if tx_id.is_empty() {
            return Err(Status::invalid_argument("tx_id must not be empty"));
        }
        let gid = self
            .router
            .session_group(&tx_id)
            .ok_or_else(|| Status::not_found("transaction session not found or expired"))?;
        let svc = self.group_service(gid)?;
        let res = svc.rollback(request).await;
        self.router.remove_session(&tx_id);
        res
    }
}
