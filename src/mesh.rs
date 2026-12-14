//! 邻居表：认识谁、他在哪。
//!
//! 表里只放凭证已验过的节点。条目来源两类：自己握手成功的一跳对端，
//! 以及邻居广播来的二手条目。二手条目同样要过凭证验签，不信发方。

use std::collections::HashMap;
use std::net::SocketAddr;

use crate::identity::{Membership, PublicId, Trust, KEY_LEN};
use crate::wire::{PeerInfo, PeerList};

/// 一个已知邻居。
#[derive(Clone, Debug)]
pub struct Peer {
    pub node: PublicId,
    pub dh: [u8; KEY_LEN],
    pub name: String,
    pub addrs: Vec<SocketAddr>,
    pub membership: Membership,
    pub last_seen: u64,
}

/// 邻居表。
#[derive(Default)]
pub struct PeerTable {
    peers: HashMap<PublicId, Peer>,
}

impl PeerTable {
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    pub fn get(&self, node: &PublicId) -> Option<&Peer> {
        self.peers.get(node)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Peer> {
        self.peers.values()
    }

    /// 记一个已验证的邻居。返回是否是新增。
    pub fn upsert(&mut self, membership: Membership, addrs: Vec<SocketAddr>, now: u64) -> bool {
        let node = membership.body.node;
        let entry = Peer {
            node,
            dh: membership.body.dh,
            name: membership.body.name.clone(),
            addrs,
            membership,
            last_seen: now,
        };
        self.peers.insert(node, entry).is_none()
    }

    /// 组织一条广播。按最近活跃优先，最多 max 条。
    pub fn advert(&self, max: usize) -> PeerList {
        let mut peers: Vec<&Peer> = self.peers.values().collect();
        peers.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        PeerList {
            peers: peers
                .into_iter()
                .take(max)
                .map(|peer| PeerInfo {
                    node: peer.node,
                    dh: peer.dh,
                    name: peer.name.clone(),
                    addrs: peer.addrs.clone(),
                    membership: peer.membership.clone(),
                })
                .collect(),
        }
    }

    /// 合并邻居广播。逐条验凭证，不合格的直接丢。返回新增条数。
    pub fn merge(&mut self, list: &PeerList, trust: &Trust, now: u64) -> usize {
        let mut added = 0;
        for info in &list.peers {
            if info.membership.verify(trust, now).is_err() || !info.membership.binds(&info.dh) {
                continue;
            }
            if self.upsert(info.membership.clone(), info.addrs.clone(), now) {
                added += 1;
            }
        }
        added
    }

    /// 除某个节点外的所有已知地址，用于拨号与探测。
    pub fn candidates(&self, skip: Option<&PublicId>) -> Vec<(PublicId, SocketAddr)> {
        let mut out = Vec::new();
        for peer in self.peers.values() {
            if Some(&peer.node) == skip {
                continue;
            }
            for addr in &peer.addrs {
                out.push((peer.node, *addr));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{MembershipBody, NodeKeys};

    fn fixture() -> (NodeKeys, Trust) {
        let issuer = NodeKeys::generate();
        let trust = Trust::new("home", issuer.id());
        (issuer, trust)
    }

    fn membership(issuer: &NodeKeys, keys: &NodeKeys, name: &str) -> Membership {
        Membership::issue(
            MembershipBody {
                network: "home".to_string(),
                node: keys.id(),
                dh: keys.dh_public(),
                name: name.to_string(),
                not_after: 0,
            },
            issuer,
        )
    }

    #[test]
    fn 合并广播只收合法条目() {
        let (issuer, trust) = fixture();
        let good = NodeKeys::generate();
        let bad = NodeKeys::generate();
        let addr: SocketAddr = "10.0.0.1:7777".parse().expect("常量地址");

        let mut table = PeerTable::default();
        let mut list = PeerList::default();
        list.peers.push(PeerInfo {
            node: good.id(),
            dh: good.dh_public(),
            name: "good".to_string(),
            addrs: vec![addr],
            membership: membership(&issuer, &good, "good"),
        });
        let mut forged = membership(&issuer, &bad, "bad");
        forged.body.name = "冒名".to_string();
        list.peers.push(PeerInfo {
            node: bad.id(),
            dh: bad.dh_public(),
            name: "冒名".to_string(),
            addrs: vec![addr],
            membership: forged,
        });

        assert_eq!(table.merge(&list, &trust, 10), 1);
        assert_eq!(table.len(), 1);
        assert!(table.get(&good.id()).is_some());
    }

    #[test]
    fn 广播不含_skip() {
        let (issuer, trust) = fixture();
        let a = NodeKeys::generate();
        let b = NodeKeys::generate();
        let addr: SocketAddr = "10.0.0.1:7777".parse().expect("常量地址");
        let mut table = PeerTable::default();
        table.upsert(membership(&issuer, &a, "a"), vec![addr], 1);
        table.upsert(membership(&issuer, &b, "b"), vec![addr], 2);
        let list = table.advert(8);
        assert_eq!(list.peers.len(), 2);
        assert_eq!(table.candidates(Some(&a.id())).len(), 1);
        assert!(trust.is_issuer(&issuer.id()));
    }
}
