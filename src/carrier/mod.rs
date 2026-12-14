//! 载体：把不同的底层网络归一成双向字节流。
//!
//! v0 只有 TCP。计划中的载体都收敛到同一种能力：
//! - QUIC：UDP 上的可靠双向流。
//! - Unix socket：本机进程间。
//! - I2C 与串口：面向字节的总线，按帧读写。
//! 因此只定义字节流这一种能力，不引入第二套抽象。数据报面（裸 UDP 探测、
//! 广播发现）另开一个小模块，不硬塞进这里。

pub mod tcp;

use tokio::io::{AsyncRead, AsyncWrite};

/// 双向字节流。载体只要求这一条。
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send + Sync {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> Duplex for T {}

/// 装箱后的字节流。上层只用这个类型，加载体不改上层。
pub type Stream = Box<dyn Duplex>;
