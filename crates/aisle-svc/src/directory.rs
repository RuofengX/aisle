//! 逻辑服务目录：把租约目录与健康状态门组合成可路由表管理。
//!
//! 只有 `SERVING` 的实例进入可路由表；优雅下线先从可路由表摘除并停止续租。

use std::time::Duration;

use crate::health::{HealthController, ServiceHealth};
use crate::lease::{LeaseDirectory, LeaseRenewer, LeaseTiming, VerifiedLease};

/// 一个本地实例的登记句柄：租约续租 + 健康门 + 可路由控制。
#[derive(Clone)]
pub struct LocalInstance {
    pub service_name: String,
    pub instance_id: String,
    renewer: LeaseRenewer,
    health: HealthController,
    directory: LeaseDirectory,
}

impl std::fmt::Debug for LocalInstance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalInstance")
            .field("service_name", &self.service_name)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}

impl LocalInstance {
    /// 创建本地实例登记。初始状态为不可路由（未 SERVING）。
    pub fn new(
        renewer: LeaseRenewer,
        health: HealthController,
        directory: LeaseDirectory,
    ) -> Self {
        let service_name = renewer.service_name().to_string();
        let instance_id = renewer.instance_id().to_string();
        Self {
            service_name,
            instance_id,
            renewer,
            health,
            directory,
        }
    }

    pub fn renewer(&self) -> &LeaseRenewer {
        &self.renewer
    }

    pub fn health(&self) -> &HealthController {
        &self.health
    }

    /// 启动完成：先报 `SERVING`，再允许租约可路由并立即续租一次。
    pub async fn mark_serving(&self) -> Result<VerifiedLease, crate::lease::LeaseError> {
        self.health.set_serving().await;
        self.renewer.set_serving(true);
        let lease = self.renewer.renew_once()?;
        Ok(lease)
    }

    /// 优雅下线：先报 `NOT_SERVING` 并从可路由表摘除，再停止续租。
    /// 返回后调用方再等待在途请求排空（[`crate::health::GracefulConfig`]）。
    pub async fn begin_drain(&self) {
        self.health.set_not_serving().await;
        self.renewer.set_serving(false);
        self.directory.remove(&self.service_name, &self.instance_id);
    }

    /// 彻底退出：停止续租并摘除目录记录。
    pub fn shutdown(&self) {
        self.renewer.stop();
    }

    /// 返回当前健康状态快照。
    pub fn health_state(&self) -> ServiceHealth {
        self.health.state()
    }

    /// 后台续租 + 本地过期清理循环。
    pub fn spawn_renewer(&self) -> tokio::task::JoinHandle<()> {
        self.renewer.clone().spawn()
    }
}

/// 服务目录查询面：客户端用逻辑服务名解析副本集合。
#[derive(Clone, Debug)]
pub struct ServiceDirectory {
    leases: LeaseDirectory,
}

impl ServiceDirectory {
    pub fn new(leases: LeaseDirectory) -> Self {
        Self { leases }
    }

    /// 将目录中的健康实例解析为可路由副本集合。
    pub fn resolve(&self, service_name: &str) -> Vec<VerifiedLease> {
        self.leases.healthy_instances(service_name)
    }

    /// 本地清过期。
    pub fn purge_expired(&self) -> Vec<(String, String)> {
        self.leases.purge_expired()
    }

    /// 启动后台过期清理任务（按 `interval`）。
    pub fn spawn_cleanup(&self, interval: Duration) -> tokio::task::JoinHandle<()> {
        crate::lease::spawn_expiry_cleanup(self.leases.clone(), interval)
    }

    /// 租约目录底层引用（供同步接缝与测试）。
    pub fn leases(&self) -> &LeaseDirectory {
        &self.leases
    }
}

/// 默认续租/过期节奏快捷构造。
pub fn default_timing() -> LeaseTiming {
    LeaseTiming::default()
}
