//! 线上控制消息。
//!
//! 一条消息先序列化，再交给会话加密，最后按 2 字节长度前缀写出。
//! 会话负责加密与分帧，本模块只管语义。

use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::identity::{Membership, PublicId, Trust, KEY_LEN};
use crate::invite::Claim;

/// 单帧上限。长度前缀是 u16，因此上限不能超过 65535。
pub const MAX_FRAME: usize = 65535;

/// 控制消息。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Message {
    /// 探测请求。nonce 由发起方递增。
    Ping { nonce: u64 },
    /// 探测回应。
    Pong { nonce: u64 },
    /// 邻居表广播。
    Advert(PeerList),
    /// 用入网码请求入网。
    Claim(Claim),
    /// 入网成功，带凭证与信任集。
    Grant(Box<GrantBundle>),
    /// 入网被拒。
    Deny(String),
    /// 主动告别。
    Bye,
}

/// 入网成功后交给新节点的东西。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantBundle {
    pub membership: Membership,
    pub trust: Trust,
}

/// 邻居表。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PeerList {
    pub peers: Vec<PeerInfo>,
}

/// 邻居条目。带凭证，接收方自己验，不信发方。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerInfo {
    pub node: PublicId,
    pub dh: [u8; KEY_LEN],
    pub name: String,
    pub addrs: Vec<SocketAddr>,
    pub membership: Membership,
}

/// 序列化。
pub fn encode(message: &Message) -> Vec<u8> {
    postcard::to_allocvec(message).expect("序列化不会失败")
}

/// 反序列化。
pub fn decode(bytes: &[u8]) -> Result<Message, postcard::Error> {
    postcard::from_bytes(bytes)
}
