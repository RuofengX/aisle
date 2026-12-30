//! Biscuit 反序列化与 Datalog 执行限额的安全红线。
//!
//! 依据：
//! * docs/prd/authz.md §3 — 最大字节数（如 64 KiB）、最大块数（如 8）、
//!   `allowed_internal_signing_algorithms` 仅允许 `Algorithm::Ed25519`。
//! * `AuthorizerLimits` 限制 `max_steps`（如 10_000），不用受机器负载波动的
//!   毫秒超时为主。
//!
//! 全部基于 `biscuit-auth` 官方 `DeserializationLimits` / `RunLimits` 结构，
//! 不自造限额检查。

use std::collections::HashSet;
use std::time::Duration;

use biscuit_auth::{Algorithm, AuthorizerLimits, BlockLimits, DeserializationLimits};

/// 成员/能力令牌允许的最大序列化字节数（64 KiB）。
pub const MAX_TOKEN_BYTES: usize = 64 * 1024;
/// 默认最大块数（authority 块 + 7 次衰减）。
pub const DEFAULT_MAX_BLOCKS: usize = 8;
/// 默认 `max_steps`。
pub const DEFAULT_MAX_STEPS: u64 = 10_000;
/// 默认最大 Datalog 事实数。
pub const DEFAULT_MAX_FACTS: u64 = 1_000;
/// 默认最大迭代次数。
pub const DEFAULT_MAX_ITERATIONS: u64 = 100;

/// aisle 统一使用的安全限额集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzLimits {
    /// 反序列化限额（字节数/块数/算法白名单/每块限额）。
    pub deserialization: DeserializationLimits,
    /// Datalog 执行限额（`max_steps` 为主，时间为安全兑底）。
    pub run: AuthorizerLimits,
}

impl Default for AuthzLimits {
    fn default() -> Self {
        Self::strict()
    }
}

impl AuthzLimits {
    /// 严格默认：仅 Ed25519、64 KiB、8 块、10_000 步。
    pub fn strict() -> Self {
        Self {
            deserialization: strict_deserialization_limits(),
            run: strict_run_limits(),
        }
    }

    /// 在严格默认上调整最大步数（用于测试超限与极端复杂查询）。
    #[must_use]
    pub fn with_max_steps(mut self, max_steps: u64) -> Self {
        self.run.max_steps = max_steps;
        self
    }

    /// 在严格默认上调整最大块数。
    #[must_use]
    pub fn with_max_blocks(mut self, max_blocks: usize) -> Self {
        self.deserialization.max_blocks = max_blocks;
        self
    }

    /// 在严格默认上调整最大令牌字节数。
    #[must_use]
    pub fn with_max_token_size(mut self, max_token_size: usize) -> Self {
        self.deserialization.max_token_size = max_token_size;
        self
    }
}

/// 严格 `DeserializationLimits`：仅 Ed25519、限字节/块数，并限制每块事实/规则/
/// 检查/字符串等，避免单块膨胀引发解析或内存风险。
#[must_use]
pub fn strict_deserialization_limits() -> DeserializationLimits {
    let mut limits = DeserializationLimits::allow_everything();
    limits.max_token_size = MAX_TOKEN_BYTES;
    limits.max_blocks = DEFAULT_MAX_BLOCKS;
    limits.allowed_internal_signing_algorithms = Some(HashSet::from([Algorithm::Ed25519]));
    // 第三方块不是 aisle 的必需功能；默认不允许外部签名块。
    limits.allow_attenuations_with_external_signatures = false;
    limits.allowed_external_signing_algorithms = Some(HashSet::new());
    // 衰减链不靠封口/解封作为权限边界，但允许标准 seal() 后验证。
    limits.allow_sealed_tokens = true;
    limits.allow_unsealed_tokens = true;
    limits.authority = strict_block_limits();
    limits.attenuations = strict_block_limits();
    limits
}

/// 单块限额。
#[must_use]
pub fn strict_block_limits() -> BlockLimits {
    let mut block = BlockLimits::allow_everything();
    block.allow_closures = false;
    block.max_block_size = MAX_TOKEN_BYTES;
    block.max_facts = 128;
    block.max_rules = 64;
    block.max_checks = 64;
    block.max_symbols_per_block = 256;
    block.max_public_keys_per_block = 8;
    block.max_context_length = 1024;
    block.max_queries_per_check = 8;
    block.max_predicates_per_body = 16;
    block.max_expressions_per_body = 16;
    block.max_ops_per_expression = 128;
    block
}

/// 严格 `AuthorizerLimits`：以 `max_steps` 为主，同时给一个宽松的毫秒兑底
/// （防止恶意规则在极慢机器上的 DoS ），不把毫秒超时作为授权判定依据。
#[must_use]
pub fn strict_run_limits() -> AuthorizerLimits {
    AuthorizerLimits {
        max_facts: DEFAULT_MAX_FACTS,
        max_iterations: DEFAULT_MAX_ITERATIONS,
        max_time: Duration::from_secs(5),
        max_steps: DEFAULT_MAX_STEPS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_limits_allow_only_ed25519() {
        let limits = AuthzLimits::strict();
        let algos = limits
            .deserialization
            .allowed_internal_signing_algorithms
            .expect("algorithm allowlist must be explicit");
        assert_eq!(algos.len(), 1);
        assert!(algos.contains(&Algorithm::Ed25519));
        assert!(!algos.contains(&Algorithm::Secp256r1));
        assert!(!algos.contains(&Algorithm::Secp384r1));
        assert!(
            !limits
                .deserialization
                .allow_attenuations_with_external_signatures
        );
    }

    #[test]
    fn strict_limits_bound_sizes_and_steps() {
        let limits = AuthzLimits::strict();
        assert_eq!(limits.deserialization.max_token_size, MAX_TOKEN_BYTES);
        assert_eq!(limits.deserialization.max_blocks, 8);
        assert_eq!(limits.run.max_steps, DEFAULT_MAX_STEPS);
        assert!(!limits.deserialization.authority.allow_closures);
    }

    #[test]
    fn overrides_apply() {
        let l = AuthzLimits::strict()
            .with_max_steps(5)
            .with_max_blocks(2)
            .with_max_token_size(100);
        assert_eq!(l.run.max_steps, 5);
        assert_eq!(l.deserialization.max_blocks, 2);
        assert_eq!(l.deserialization.max_token_size, 100);
    }
}
