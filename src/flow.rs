//! Flow 流控层：端到端路径探测、实测评分、迟滞换路与多路径冗余。
//!
//! 这里的“流控”只指路径级调度，不是中心流量工程、带宽配额或应用限流。
//! 直连与中继路径在同一候选池按端到端实测竞争；单跳邻居指标不代表端到端质量。

use std::time::{Duration, SystemTime};

use crate::fabric::{NeighborInfo, PacketMetadata};
use crate::types::{BoxFuture, NodeId, Path};

/// 指数滑动平均新样本权重（1/4）。
pub const EWMA_ALPHA: f64 = 0.25;
/// 切换路径所需的新路径评分优势（15%）。
pub const HYSTERESIS_ADVANTAGE: f64 = 0.15;
/// 当前最优路径的默认探测间隔（10 秒）。
pub const BEST_PATH_PROBE_INTERVAL: Duration = Duration::from_secs(10);
/// 候选路径的默认轮询探测间隔（30 秒）。
pub const CANDIDATE_PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// v1 多路径冗余的路径数上限。
pub const MAX_REDUNDANT_PATHS: usize = 2;

/// 流量类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrafficClass {
    Control,
    Data,
}

/// 一次端到端流：源节点到目的节点的一次通信。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Flow {
    pub source: NodeId,
    pub destination: NodeId,
    pub traffic: TrafficClass,
}

/// 冗余模式；最多同时使用两条最优路径。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redundancy {
    SinglePath,
    TwoBestPaths,
}

/// 本地流控配置。
///
/// 默认控制流量为 `TwoBestPaths`、数据流量为 `SinglePath`；`stale_after` 为 stale 窗口。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowConfig {
    pub control_redundancy: Redundancy,
    pub data_redundancy: Redundancy,
    pub stale_after: Duration,
}

/// 端到端探测结果：只有经 Fabric 端到端认证且非重放的响应才算 `Success`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeResult {
    Success { rtt: Duration },
    Lost,
}

/// 一次端到端路径实测样本。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeSample {
    pub path: Path,
    pub timestamp: SystemTime,
    pub result: ProbeResult,
}

/// 路径滑动统计与综合评分。
///
/// 分数单位为毫秒（或与评分器约定一致的统一时延单位）：
/// `score = latency * (1 + 4 * loss)`，分数越低越优；`loss_ewma` 取值范围 `[0, 1]`。
#[derive(Debug, Clone, PartialEq)]
pub struct PathMetrics {
    pub rtt_ewma: Duration,
    pub loss_ewma: f64,
    pub score_ms: f64,
    pub last_success: SystemTime,
}

/// 候选路径及其端到端实测指标。
#[derive(Debug, Clone, PartialEq)]
pub struct CandidatePath {
    pub path: Path,
    pub metrics: PathMetrics,
}

/// 选定的发送路径集合；枚举本身保证最多两条路径。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSelection {
    Single(Path),
    Dual(Path, Path),
}

/// 一次路径选择策略的输入快照。
#[derive(Debug, Clone, PartialEq)]
pub struct SelectionRequest {
    pub flow: Flow,
    /// 直连与中继混合的候选池，指标必须来自本端实测而非成员自报。
    pub candidates: Vec<CandidatePath>,
    pub current: Option<PathSelection>,
    pub redundancy: Redundancy,
    pub now: SystemTime,
    pub stale_after: Duration,
}

/// Flow 层错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowError {
    NoUsablePath { destination: NodeId },
    ProbeTransport(String),
    UnauthenticatedProbe,
    ReplayedProbe,
    InvalidSample,
    StalePath,
    InvalidMetrics,
    Deduplication(String),
}

/// 端到端路径探测器：沿指定路径发送经 Fabric 端到端加密认证的探测包。
///
/// 发起节点不限于业务流的源或目的；路径与探测帧携带已见节点集合防环，
/// 伪造或重放响应不得产生 `ProbeResult::Success`。
pub trait Probe: Send + Sync {
    fn probe<'a>(&'a self, path: &'a Path) -> BoxFuture<'a, Result<ProbeSample, FlowError>>;
}

/// 候选路径枚举器：由邻居表枚举直连与经邻居转发的候选端到端路径。
pub trait CandidateEnumerator: Send + Sync {
    fn enumerate(&self, destination: &NodeId, neighbors: &[NeighborInfo]) -> Vec<Path>;
}

/// 路径评分器：维护 EWMA 指标并计算综合分数。
///
/// 实现使用新样本权重 1/4 更新 RTT 与丢包滑动比例（失败样本增加丢包估计），
/// 评分公式固定为 `latency * (1 + 4 * loss)`。
pub trait PathScorer: Send + Sync {
    fn score_ms(&self, latency: Duration, loss_ratio: f64) -> f64;

    fn update_metrics(
        &self,
        previous: Option<&PathMetrics>,
        sample: &ProbeSample,
    ) -> Result<PathMetrics, FlowError>;
}

/// 路径选择策略：stale 过滤、15% 迟滞换路与双路径选择。
///
/// 实现规则：
/// - 超过 `stale_after` 未成功探测的路径不可用，恢复实测成功后再进入候选池；
/// - 新路径评分需优于当前路径 15% 以上才切换；当前路径失效/stale 时立即选最优可用路径；
/// - 直连与中继不预设优先级；双路径时返回两条最优路径（不足两条可用路径时可退化单路径）。
pub trait PathSelector: Send + Sync {
    fn select(&self, request: &SelectionRequest) -> Result<PathSelection, FlowError>;
}

/// 目的端去重器：在解密正文与交付插件/本机应用之前去重。
pub trait Deduplicator: Send + Sync {
    /// 返回 `true` 表示首次见到（应继续处理），`false` 表示重复包（直接丢弃）。
    fn check_and_record(&self, packet: &PacketMetadata) -> Result<bool, FlowError>;
}

/// Flow 层核心抽象：维护实测路径状态，向 Fabric 提供当前选定的端到端路径。
pub trait FlowController: Send + Sync {
    /// 返回指定流当前应使用的路径；内部按实测变化执行 stale 判断与迟滞换路。
    fn paths_for(&self, flow: &Flow, redundancy: Redundancy) -> Result<PathSelection, FlowError>;

    /// 录入一条已经验证过端到端来源与新鲜性的实测样本；成员自报质量不得传入。
    fn record_probe(&self, sample: ProbeSample) -> Result<(), FlowError>;

    /// 主动上报路径不可用（如传输中断），触发无需等待 15% 优势的选择。
    fn mark_unavailable(&self, path: &Path) -> Result<(), FlowError>;
}
