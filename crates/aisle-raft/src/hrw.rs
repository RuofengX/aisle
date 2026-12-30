//! Rendezvous (HRW) hashing for initial shard placement.
//!
//! The score input is exactly `(physical Raft group id, candidate node EndpointId public key
//! bytes, candidate node id)`. IP addresses and ports are never part of the seed, so a node
//! changing network address does not perturb placement. The result is only an _initial
//! suggestion_: once a shard exists its voter set comes from the metadata Raft group and is
//! never recomputed locally.

use sha2::{Digest, Sha256};

/// A candidate node for placement: its Raft u64 id and its stable EndpointId public key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub node_id: u64,
    /// Ed25519 public key bytes of the iroh EndpointId. Must not be an IP:port string.
    pub endpoint_pubkey: [u8; 32],
}

/// Score of one candidate for one physical group. Higher wins.
///
/// Uses SHA-256 over a length-prefixed encoding:
/// `b"aisle-hrw-v1" || group_id.to_be_bytes() || endpoint_pubkey || node_id.to_be_bytes()`
/// taking the first 8 bytes as a big-endian `u64`.
pub fn score(group_id: u64, candidate: &Candidate) -> u64 {
    let mut h = Sha256::new();
    h.update(b"aisle-hrw-v1");
    h.update(group_id.to_be_bytes());
    h.update(candidate.endpoint_pubkey);
    h.update(candidate.node_id.to_be_bytes());
    let digest = h.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(bytes)
}

/// Order candidates by descending HRW score for `group_id`, with the node id as a total
/// tie-breaker (identical score is cryptographically unlikely, but a deterministic total order
/// keeps placement reproducible).
pub fn rank(group_id: u64, candidates: &[Candidate]) -> Vec<Candidate> {
    let mut scored: Vec<(u64, u64, &Candidate)> = candidates
        .iter()
        .map(|c| (score(group_id, c), c.node_id, c))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, c)| c.clone()).collect()
}

/// Top `n` candidates for the given group. Deterministic for a fixed candidate set.
pub fn top_n(group_id: u64, candidates: &[Candidate], n: usize) -> Vec<Candidate> {
    let mut ranked = rank(group_id, candidates);
    ranked.truncate(n);
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(id: u64, byte: u8) -> Candidate {
        Candidate { node_id: id, endpoint_pubkey: [byte; 32] }
    }

    #[test]
    fn deterministic_and_independent_of_order() {
        let a = cand(1, 0xaa);
        let b = cand(2, 0xbb);
        let c = cand(3, 0xcc);
        let r1 = top_n(7, &[a.clone(), b.clone(), c.clone()], 2);
        let r2 = top_n(7, &[c, a, b], 2);
        assert_eq!(r1, r2);
        assert_eq!(r1.len(), 2);
    }

    #[test]
    fn group_id_changes_ranking() {
        let cands: Vec<Candidate> = (1..=8).map(|i| cand(i, i as u8 * 17)).collect();
        let rankings: std::collections::HashSet<Vec<u64>> = (0..16)
            .map(|g| top_n(g, &cands, 3).into_iter().map(|c| c.node_id).collect())
            .collect();
        // Not every group id produces the same winner.
        assert!(rankings.len() > 1);
    }
}
