//! Revision 状态机、失败保旧版与 `traffic` 权重灰度 + 5xx 自动回切。
//!
//! 状态：`Building` → `Pending`（已构建，拉起中）→ `Ready`（健康检查与 `/_/ready`
//! 通过）或 `Failed`。
//!
//! 失败保护：构建失败、签名不符、`/_/ready` 超时或启动即崩溃 → 新 `Revision` 标
//! `Failed`，**旧 `Revision` 继续提供服务**，不中断线上流量。
//!
//! 流量调度：按 `traffic` 百分比权重分配（总和必须 100）；金丝雀监控新版本 HTTP 5xx
//! 比例与超时率，超过阈值持续观察窗口自动把权重切回稳定旧 `Revision`。

use std::collections::BTreeMap;

use crate::compose::TrafficTarget;
use crate::{Error, Result};

/// Revision 不可变标识：`<commit_oid>-<build_digest>`。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RevisionName(pub String);

impl RevisionName {
    pub fn new(commit_oid: &str, build_digest: &str) -> Self {
        Self(format!("{commit_oid}-{build_digest}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for RevisionName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Revision 生命周期状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevisionState {
    /// 正在拉取/校验/沙箱构建。
    Building,
    /// 已构建，正在拉起实例并等待健康。
    Pending,
    /// 健康检查与 `/_/ready` 通过，可接流量。
    Ready,
    /// 失败，不会接流量。
    Failed { reason: String },
}

impl RevisionState {
    pub fn is_terminal(&self) -> bool {
        matches!(self, RevisionState::Ready | RevisionState::Failed { .. })
    }
    pub fn is_ready(&self) -> bool {
        matches!(self, RevisionState::Ready)
    }
}

/// 一个不可变 Revision 记录。
#[derive(Debug, Clone)]
pub struct Revision {
    pub name: RevisionName,
    pub commit_oid: String,
    pub build_digest: String,
    pub revision_seq: u64,
    pub version: String,
    pub state: RevisionState,
    /// 实例数（当前运行的副本）。
    pub replicas: u32,
}

/// 状态机转换错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionError(pub String);

/// 只允许的转换：Building → Pending | Failed；Pending → Ready | Failed。
/// 终态不可再转。
pub fn transition(state: &RevisionState, next: RevisionState) -> std::result::Result<RevisionState, TransitionError> {
    let ok = match (state, &next) {
        (RevisionState::Building, RevisionState::Pending) => true,
        (RevisionState::Building, RevisionState::Failed { .. }) => true,
        (RevisionState::Pending, RevisionState::Ready) => true,
        (RevisionState::Pending, RevisionState::Failed { .. }) => true,
        _ => false,
    };
    if ok {
        Ok(next)
    } else {
        Err(TransitionError(format!(
            "不允许的状态转换: {state:?} -> {next:?}"
        )))
    }
}

/// 流量条目（已解析为具体 `RevisionName`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficWeight {
    pub revision: RevisionName,
    pub percent: u8,
    pub tag: Option<String>,
}

/// 灰度流量计划。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficPlan {
    pub weights: Vec<TrafficWeight>,
}

impl TrafficPlan {
    /// 从 `compose.yaml` 的 `traffic` 声明与当前最新 Ready revision 解析出具体计划。
    ///
    /// `latest_ready` 为 `None` 且存在 `latestRevision: true` 时（首次发布、新版本尚未
    /// Ready），该条目暂不计入，剩余权重按比例重归一化到 100；若全为待发布则返回空计划。
    pub fn resolve(
        targets: &[TrafficTarget],
        latest_ready: Option<&RevisionName>,
    ) -> Result<Self> {
        if targets.is_empty() {
            if let Some(latest) = latest_ready {
                return Ok(Self {
                    weights: vec![TrafficWeight {
                        revision: latest.clone(),
                        percent: 100,
                        tag: None,
                    }],
                });
            }
            return Ok(Self { weights: Vec::new() });
        }
        let mut weights = Vec::new();
        for t in targets {
            if t.latest_revision {
                if let Some(latest) = latest_ready {
                    weights.push(TrafficWeight {
                        revision: latest.clone(),
                        percent: t.percent,
                        tag: t.tag.clone(),
                    });
                }
            } else if let Some(name) = &t.revision_name {
                weights.push(TrafficWeight {
                    revision: RevisionName(name.clone()),
                    percent: t.percent,
                    tag: t.tag.clone(),
                });
            }
        }
        // 重归一化到 100。
        let sum: u32 = weights.iter().map(|w| w.percent as u32).sum();
        if sum == 0 {
            return Ok(Self { weights: Vec::new() });
        }
        if sum != 100 {
            // 按最大余数法分配剩余权重，至少保留原权重非零的条目。
            let mut assigned = 0u32;
            let n = weights.len() as u32;
            let mut remainders: Vec<(usize, u32)> = Vec::new();
            for (i, w) in weights.iter_mut().enumerate() {
                let scaled = (w.percent as u32 * 100) / sum;
                let rem = (w.percent as u32 * 100) % sum;
                w.percent = scaled as u8;
                assigned += scaled;
                remainders.push((i, rem));
            }
            remainders.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
            let mut left = 100u32.saturating_sub(assigned);
            for (i, _) in remainders {
                if left == 0 {
                    break;
                }
                weights[i].percent += 1;
                left -= 1;
            }
            let _ = n;
        }
        Ok(Self { weights })
    }

    /// 验证权重合法（非空时总和 == 100，每项 <= 100）。
    pub fn validate(&self) -> Result<()> {
        if self.weights.is_empty() {
            return Ok(());
        }
        let sum: u32 = self.weights.iter().map(|w| w.percent as u32).sum();
        if sum != 100 {
            return Err(Error::Runtime(format!(
                "traffic 权重总和为 {sum}，必须为 100"
            )));
        }
        Ok(())
    }
}

/// 按权重选择一个 revision（确定性哈希分桶，保证同一 key 稳定命中）。
///
/// `key` 通常是请求的稳定特征（如客户端地址+路径）；返回权重区间命中的条目。
/// `weights` 必须已 validate()。
pub fn pick_by_weight<'a>(plan: &'a TrafficPlan, key: &[u8]) -> Option<&'a TrafficWeight> {
    if plan.weights.is_empty() {
        return None;
    }
    if plan.weights.len() == 1 {
        return Some(&plan.weights[0]);
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(key);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let bucket = u16::from_le_bytes([bytes[0], bytes[1]]) % 100;
    let mut upto = 0u16;
    for w in &plan.weights {
        upto += w.percent as u16;
        if bucket < upto {
            return Some(w);
        }
    }
    plan.weights.last()
}

/// 金丝雀监控阈值。
#[derive(Debug, Clone)]
pub struct CanaryPolicy {
    /// 5xx 比例阈值（0.0..=1.0）。
    pub max_5xx_ratio: f64,
    /// 超时率阈值。
    pub max_timeout_ratio: f64,
    /// 需要持续的时间窗口。
    pub window: std::time::Duration,
    /// 最小样本数（样本不足不触发回切）。
    pub min_samples: u64,
}

impl Default for CanaryPolicy {
    fn default() -> Self {
        Self {
            max_5xx_ratio: 0.05,
            max_timeout_ratio: 0.05,
            window: std::time::Duration::from_secs(60),
            min_samples: 20,
        }
    }
}

/// 一个被监控 revision 的滑窗统计。
#[derive(Debug)]
pub struct CanaryMonitor {
    policy: CanaryPolicy,
    /// 每个 revision 的窗口样本：(时间点, 是否 5xx, 是否超时)。
    windows: BTreeMap<RevisionName, std::collections::VecDeque<(std::time::Instant, bool, bool)>>,
}

/// 监控判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryVerdict {
    Healthy,
    /// 样本不足，暂不判定。
    InsufficientData,
    /// 超阈值，应回切。
    Unhealthy { reason: String },
}

impl CanaryMonitor {
    pub fn new(policy: CanaryPolicy) -> Self {
        Self {
            policy,
            windows: BTreeMap::new(),
        }
    }

    /// 记录一次请求结果（`now` 单调时间）。
    pub fn record(
        &mut self,
        revision: &RevisionName,
        now: std::time::Instant,
        is_5xx: bool,
        is_timeout: bool,
    ) {
        let w = self.windows.entry(revision.clone()).or_default();
        w.push_back((now, is_5xx, is_timeout));
        // 剔除窗口外样本。
        let cutoff = now.checked_sub(self.policy.window).unwrap_or(now);
        while let Some(&(t, _, _)) = w.front() {
            if t < cutoff {
                w.pop_front();
            } else {
                break;
            }
        }
    }

    /// 判定某 revision 是否超阀。
    pub fn evaluate(&self, revision: &RevisionName) -> CanaryVerdict {
        let Some(w) = self.windows.get(revision) else {
            return CanaryVerdict::InsufficientData;
        };
        let total = w.len() as u64;
        if total < self.policy.min_samples {
            return CanaryVerdict::InsufficientData;
        }
        let errs = w.iter().filter(|(_, e, _)| *e).count() as f64;
        let timeouts = w.iter().filter(|(_, _, t)| *t).count() as f64;
        let r5 = errs / total as f64;
        let rt = timeouts / total as f64;
        if r5 > self.policy.max_5xx_ratio {
            return CanaryVerdict::Unhealthy {
                reason: format!(
                    "5xx 比例 {:.1}% 超过阈值 {:.1}%",
                    r5 * 100.0,
                    self.policy.max_5xx_ratio * 100.0
                ),
            };
        }
        if rt > self.policy.max_timeout_ratio {
            return CanaryVerdict::Unhealthy {
                reason: format!(
                    "超时率 {:.1}% 超过阈值 {:.1}%",
                    rt * 100.0,
                    self.policy.max_timeout_ratio * 100.0
                ),
            };
        }
        CanaryVerdict::Healthy
    }
}

/// 一个应用的全部 revision 与流量状态。
#[derive(Debug, Default)]
pub struct AppRevisionSet {
    revisions: BTreeMap<RevisionName, Revision>,
    /// 当前稳定对外服务的 revision（自动回切目标）。
    stable: Option<RevisionName>,
    /// 当前流量计划。
    plan: Option<TrafficPlan>,
}

impl AppRevisionSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, rev: Revision) {
        self.revisions.insert(rev.name.clone(), rev);
    }

    pub fn get(&self, name: &RevisionName) -> Option<&Revision> {
        self.revisions.get(name)
    }

    pub fn get_mut(&mut self, name: &RevisionName) -> Option<&mut Revision> {
        self.revisions.get_mut(name)
    }

    pub fn stable(&self) -> Option<&RevisionName> {
        self.stable.as_ref()
    }

    pub fn set_stable(&mut self, name: RevisionName) {
        self.stable = Some(name);
    }

    /// 应用状态机转换；成功后更新 stable（新 Ready 且原稳定存在则保持旧稳定，等流量切换）。
    pub fn apply_transition(
        &mut self,
        name: &RevisionName,
        next: RevisionState,
    ) -> Result<()> {
        let rev = self
            .revisions
            .get_mut(name)
            .ok_or_else(|| Error::Revision(format!("未知 Revision `{name}`")))?;
        let new_state = transition(&rev.state, next.clone())
            .map_err(|e| Error::Revision(e.0))?;
        rev.state = new_state;
        if matches!(rev.state, RevisionState::Failed { .. }) {
            // 失败不影响旧稳定版本。
        }
        Ok(())
    }

    /// 最新 Ready 的 revision（按 `(revision_seq, version)` 最大）。
    pub fn latest_ready(&self) -> Option<&Revision> {
        self.revisions
            .values()
            .filter(|r| r.state.is_ready())
            .max_by(|a, b| {
                (a.revision_seq, &a.version).cmp(&(b.revision_seq, &b.version))
            })
    }

    /// 根据 `traffic` 声明与最新 Ready 重建流量计划；
    /// 若最新 Ready 的权重 >0 而旧稳定版本已在服务，则旧稳定设为 stable 供回切。
    pub fn rebuild_plan(&mut self, targets: &[TrafficTarget]) -> Result<()> {
        let latest_ready = self.latest_ready().map(|r| r.name.clone());
        let plan = TrafficPlan::resolve(targets, latest_ready.as_ref())?;
        plan.validate()?;
        // 若计划里包含旧稳定版本，则 stable 指向旧的那个。
        if let Some(current_stable) = self.stable.clone() {
            let _ = current_stable;
        } else if plan.weights.len() >= 2 {
            // 首次建立灰度时，稳定版应是“非 latest 的旧版本”（显式 revisionName 指出的旧版本），
            // 而不是 latestRevision 指向的新版本。否则 50/50 平分时会把稳定版误判成新版本，
            // 导致后续 5xx 自动回切失效。
            let explicit_stable = targets.iter().find_map(|t| {
                if t.latest_revision {
                    return None;
                }
                let name = t.revision_name.as_ref()?;
                let rev_name = RevisionName(name.clone());
                self.get(&rev_name)
                    .filter(|r| r.state.is_ready())
                    .map(|_| rev_name)
            });
            if let Some(name) = explicit_stable {
                self.stable = Some(name);
            } else if let Some(latest) = &latest_ready {
                // 没有显式旧版本条目时，若 stable 尚未设置，取非 latest 的 Ready 版本。
                if let Some(w) = plan
                    .weights
                    .iter()
                    .find(|w| &w.revision != latest && self.get(&w.revision).map(|r| r.state.is_ready()).unwrap_or(false))
                {
                    self.stable = Some(w.revision.clone());
                } else if let Some(w) = plan
                    .weights
                    .iter()
                    .filter(|w| self.get(&w.revision).map(|r| r.state.is_ready()).unwrap_or(false))
                    .max_by_key(|w| w.percent)
                {
                    self.stable = Some(w.revision.clone());
                }
            }
        } else if self.stable.is_none() {
            // 单一权重且不是空计划：若全量指向某 Ready 版本，更新 stable 为该版本。
            if let Some(w) = plan.weights.first() {
                if w.percent == 100 && self.get(&w.revision).map(|r| r.state.is_ready()).unwrap_or(false) {
                    self.stable = Some(w.revision.clone());
                }
            }
        }
        self.plan = Some(plan);
        Ok(())
    }

    pub fn plan(&self) -> Option<&TrafficPlan> {
        self.plan.as_ref()
    }

    /// 直接设置全量流量到某一个 revision（手动切流/回滚）。
    pub fn set_plan_all(&mut self, target: RevisionName) {
        self.plan = Some(TrafficPlan {
            weights: vec![TrafficWeight {
                revision: target.clone(),
                percent: 100,
                tag: None,
            }],
        });
        self.stable = Some(target);
    }

    /// 自动回切：将 100% 流量切回指定稳定 revision，并标记异常 revision。
    ///
    /// 若未指定 `fallback`，使用当前 `stable`。返回被回切的新版本名。
    pub fn rollback_traffic(
        &mut self,
        abnormal: &RevisionName,
        fallback: Option<&RevisionName>,
        reason: &str,
    ) -> Result<RevisionName> {
        let fallback = fallback
            .cloned()
            .or_else(|| self.stable.clone())
            .ok_or_else(|| Error::Revision("没有可回切的旧稳定 Revision".into()))?;
        if &fallback == abnormal {
            return Err(Error::Revision("回切目标不能是异常版本本身".into()));
        }
        let target = self
            .revisions
            .get(&fallback)
            .ok_or_else(|| Error::Revision(format!("回切目标 `{fallback}` 不存在")))?;
        if !target.state.is_ready() {
            return Err(Error::Revision(format!(
                "回切目标 `{fallback}` 不是 Ready 状态"
            )));
        }
        // 标记异常版本为 Failed（保留已建产物，不可变目录不删）。
        if let Some(ab) = self.revisions.get_mut(abnormal) {
            ab.state = RevisionState::Failed {
                reason: format!("流量自动回切: {reason}"),
            };
        }
        self.plan = Some(TrafficPlan {
            weights: vec![TrafficWeight {
                revision: fallback.clone(),
                percent: 100,
                tag: None,
            }],
        });
        self.stable = Some(fallback.clone());
        Ok(fallback)
    }
}
