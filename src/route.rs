//! 路径评分与探测节奏。
//!
//! 一个「对端 + 地址」是一条候选路径。探测用 Ping/Pong 测往返时延，
//! 分数取指数滑动平均时延乘丢包惩罚。长时间没成的路径不再可用。
//! 换路带迟滞：新路径要比旧路径好过一截才切，避免抖动。

use std::collections::HashMap;
use std::net::SocketAddr;

use crate::identity::PublicId;

/// 时延平滑系数。新样本占四分之一。
const ALPHA: f64 = 0.25;
/// 丢包惩罚倍数。
const LOSS_WEIGHT: f64 = 4.0;
/// 换路迟滞比例。
const HYSTERESIS: f64 = 0.15;

/// 一条路径的观测。
#[derive(Clone, Debug)]
pub struct PathScore {
    pub rtt_ms: f64,
    pub loss: f64,
    pub last_probe: u64,
    pub last_ok: u64,
}

impl PathScore {
    pub fn new(now: u64) -> Self {
        Self {
            rtt_ms: 0.0,
            loss: 0.0,
            last_probe: now,
            last_ok: now,
        }
    }

    pub fn observe_ok(&mut self, rtt_ms: f64, now: u64) {
        self.rtt_ms = if self.rtt_ms <= 0.0 {
            rtt_ms
        } else {
            self.rtt_ms * (1.0 - ALPHA) + rtt_ms * ALPHA
        };
        self.loss *= 1.0 - ALPHA;
        self.last_ok = now;
        self.last_probe = now;
    }

    pub fn observe_lost(&mut self, now: u64) {
        self.loss = (self.loss * (1.0 - ALPHA) + ALPHA).min(1.0);
        self.last_probe = now;
    }

    /// 分数越低越好。
    pub fn score(&self) -> f64 {
        self.rtt_ms * (1.0 + self.loss * LOSS_WEIGHT)
    }

    /// 最近一次成功距今不超过 stale_ms 就算可用。
    pub fn usable(&self, now: u64, stale_ms: u64) -> bool {
        self.last_ok.saturating_add(stale_ms) >= now
    }
}

/// 全部路径的观测表。
#[derive(Default)]
pub struct PathTable {
    paths: HashMap<(PublicId, SocketAddr), PathScore>,
}

impl PathTable {
    pub fn observe_ok(&mut self, node: PublicId, addr: SocketAddr, rtt_ms: f64, now: u64) {
        self.paths
            .entry((node, addr))
            .or_insert_with(|| PathScore::new(now))
            .observe_ok(rtt_ms, now);
    }

    pub fn observe_lost(&mut self, node: PublicId, addr: SocketAddr, now: u64) {
        self.paths
            .entry((node, addr))
            .or_insert_with(|| PathScore::new(now))
            .observe_lost(now);
    }

    /// 某个对端的最优路径。current 给了就用迟滞保护。
    pub fn best(
        &self,
        node: &PublicId,
        now: u64,
        stale_ms: u64,
        current: Option<SocketAddr>,
    ) -> Option<(SocketAddr, f64)> {
        let mut best: Option<(SocketAddr, f64)> = None;
        for ((peer, addr), path) in &self.paths {
            if peer != node || !path.usable(now, stale_ms) {
                continue;
            }
            let score = path.score();
            match best {
                Some((_, best_score)) if score >= best_score => {}
                _ => best = Some((*addr, score)),
            }
        }
        if let (Some(current_addr), Some((best_addr, best_score))) = (current, best) {
            if current_addr != best_addr {
                let current_score = self
                    .paths
                    .get(&(*node, current_addr))
                    .map(|path| path.score())
                    .unwrap_or(f64::MAX);
                if best_score > current_score * (1.0 - HYSTERESIS) {
                    return Some((current_addr, current_score));
                }
            }
        }
        best
    }

    /// 到点该探的路径。间隔由 tick_ms 给。
    pub fn due(&self, now: u64, tick_ms: u64) -> Vec<(PublicId, SocketAddr)> {
        self.paths
            .iter()
            .filter(|(_, path)| path.last_probe.saturating_add(tick_ms) <= now)
            .map(|(key, _)| *key)
            .collect()
    }

    pub fn paths_of(&self, node: &PublicId) -> Vec<(SocketAddr, f64)> {
        self.paths
            .iter()
            .filter(|((peer, _), _)| peer == node)
            .map(|((_, addr), path)| (*addr, path.score()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> PublicId {
        PublicId([7u8; 32])
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, 1], port))
    }

    #[test]
    fn 时延按滑动平均收敛() {
        let mut path = PathScore::new(0);
        path.observe_ok(100.0, 1);
        assert!((path.rtt_ms - 100.0).abs() < 1e-9);
        path.observe_ok(200.0, 2);
        assert!((path.rtt_ms - 125.0).abs() < 1e-9);
    }

    #[test]
    fn 丢包拉高分数() {
        let mut path = PathScore::new(0);
        path.observe_ok(100.0, 1);
        let healthy = path.score();
        for tick in 0..4 {
            path.observe_lost(10 + tick);
        }
        assert!(path.score() > healthy);
    }

    #[test]
    fn 挑分数最低的路径() {
        let mut table = PathTable::default();
        table.observe_ok(node(), addr(1), 80.0, 10);
        table.observe_ok(node(), addr(2), 20.0, 10);
        table.observe_ok(node(), addr(3), 60.0, 10);
        let (best, _) = table.best(&node(), 10, 10_000, None).expect("应当有最优路径");
        assert_eq!(best, addr(2));
    }

    #[test]
    fn 迟滞挡住小幅波动() {
        let mut table = PathTable::default();
        table.observe_ok(node(), addr(1), 100.0, 10);
        table.observe_ok(node(), addr(2), 95.0, 10);
        let (best, _) = table
            .best(&node(), 10, 10_000, Some(addr(1)))
            .expect("应当保持旧路径");
        assert_eq!(best, addr(1));
    }

    #[test]
    fn 太久没成的路径不可用() {
        let mut table = PathTable::default();
        table.observe_ok(node(), addr(1), 10.0, 10);
        assert!(table.best(&node(), 10_000, 1_000, None).is_none());
    }
}
