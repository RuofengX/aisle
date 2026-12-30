//! Voters >= 3 hard validation, HRW initial placement and learner-first member migration steps.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::crc32;
use crate::error::TooFewVoters;
use crate::hrw::{self, Candidate};
use crate::shard::GroupPlacement;

/// Hard rule: every strong-consistency Raft group needs at least three voters.
/// Learners are never counted.
pub fn ensure_min_voters(voters: &BTreeSet<u64>) -> Result<(), TooFewVoters> {
    if voters.len() < TooFewVoters::REQUIRED {
        return Err(TooFewVoters::new(voters.len()));
    }
    Ok(())
}

/// Hard check before `Raft::initialize`.
pub fn validate_initialize(voters: &BTreeSet<u64>) -> Result<(), TooFewVoters> {
    ensure_min_voters(voters)
}

/// Hard check before `change_membership`. Only `new_voters` count toward the >=3 threshold;
/// `added_learners` may be non-empty but never contribute votes.
pub fn validate_change_membership(
    new_voters: &BTreeSet<u64>,
    added_learners: &BTreeSet<u64>,
) -> Result<(), TooFewVoters> {
    let _ = added_learners;
    ensure_min_voters(new_voters)
}

/// A candidate node for initial placement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateNode {
    pub node_id: u64,
    /// Ed25519 public key bytes of the node's iroh EndpointId. Stable identity for HRW.
    pub endpoint_pubkey: [u8; 32],
    /// Optional placement labels (e.g. `storage=ssd`). Required labels filter candidates.
    pub labels: BTreeMap<String, String>,
}

impl CandidateNode {
    pub fn new(node_id: u64, endpoint_pubkey: [u8; 32]) -> Self {
        Self { node_id, endpoint_pubkey, labels: BTreeMap::new() }
    }

    pub fn with_label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.insert(key.into(), value.into());
        self
    }
}

/// Placement errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PlacementError {
    #[error(transparent)]
    TooFewVoters(#[from] TooFewVoters),
    #[error("not enough placement candidates: requested {requested}, available {available}")]
    NotEnoughCandidates { requested: usize, available: usize },
    #[error("node {node_id} is not a voter of group {group_id}")]
    UnknownVoter { group_id: u32, node_id: u64 },
    #[error("node {node_id} is not a learner of group {group_id}")]
    NotALearner { group_id: u32, node_id: u64 },
    #[error("node {node_id} is a voter of group {group_id} and cannot be removed as a learner")]
    CannotRemoveVoterAsLearner { group_id: u32, node_id: u64 },
    #[error("cannot promote and remove the same node {node_id} in one migration")]
    PromoteAndRemoveSameNode { node_id: u64 },
}

/// Initial voter suggestion using Rendezvous (HRW) over
/// `(physical group id bytes || EndpointId public key bytes || node id)`.
///
/// This is called only when a physical group is first created. Once the group exists, its voter
/// set lives in the metadata Raft group and is never recomputed locally.
///
/// `required_labels` filters candidates: every key/value pair must match.
pub fn initial_placement(
    group_id: u32,
    candidates: &[CandidateNode],
    n: usize,
    required_labels: &BTreeMap<String, String>,
) -> Result<Vec<CandidateNode>, PlacementError> {
    let eligible: Vec<&CandidateNode> = candidates
        .iter()
        .filter(|c| {
            required_labels
                .iter()
                .all(|(k, v)| c.labels.get(k) == Some(v))
        })
        .collect();
    if eligible.len() < n {
        return Err(PlacementError::NotEnoughCandidates {
            requested: n,
            available: eligible.len(),
        });
    }
    let hrw_candidates: Vec<Candidate> = eligible
        .iter()
        .map(|c| Candidate {
            node_id: c.node_id,
            endpoint_pubkey: c.endpoint_pubkey,
        })
        .collect();
    let ranked = hrw::rank(group_id as u64, &hrw_candidates);
    let chosen: Vec<u64> = ranked.into_iter().take(n).map(|c| c.node_id).collect();
    let by_id: BTreeMap<u64, &CandidateNode> = eligible.iter().map(|c| (c.node_id, *c)).collect();
    Ok(chosen.iter().filter_map(|id| by_id.get(id).map(|c| (*c).clone())).collect())
}

/// One step of a learner-first membership migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrationStep {
    /// Add new nodes as learners (no vote).
    AddLearner { node_id: u64 },
    /// Wait until the learner's log catches up before promotion.
    WaitLearnerCatchUp { node_id: u64 },
    /// Promote learners to voters with `change_membership`; target voter set shown.
    PromoteLearners { new_voters: BTreeSet<u64> },
    /// Remove old voters with `change_membership`; target voter set shown.
    RemoveOldVoters { new_voters: BTreeSet<u64> },
}

/// Build the ordered migration plan from the current placement.
///
/// Order is fixed: add learners -> wait catch-up -> promote (joint-safe change_membership) ->
/// remove old voters. Every target voter set is validated against the >=3 voter rule before it
/// is added to the plan, so a migration can never produce a 2-voter intermediate state.
///
/// `promote` nodes must be learners already in `current.learners` or included in `add_learners`.
/// `remove` nodes must be current voters and cannot be in `promote`.
/// `add_learners` may include nodes that already exist as learners (no-op).
pub fn plan_migration(
    current: &GroupPlacement,
    add_learners: &BTreeSet<u64>,
    promote: &BTreeSet<u64>,
    remove: &BTreeSet<u64>,
) -> Result<Vec<MigrationStep>, PlacementError> {
    for node in add_learners {
        if current.voter_node_ids.contains(node) {
            return Err(PlacementError::UnknownVoter { group_id: current.group_id, node_id: *node });
        }
    }
    for node in promote {
        let is_known_learner = current.learners.contains(node) || add_learners.contains(node);
        if !is_known_learner {
            return Err(PlacementError::NotALearner { group_id: current.group_id, node_id: *node });
        }
        if current.voter_node_ids.contains(node) {
            return Err(PlacementError::NotALearner { group_id: current.group_id, node_id: *node });
        }
    }
    for node in remove {
        if promote.contains(node) {
            return Err(PlacementError::PromoteAndRemoveSameNode { node_id: *node });
        }
        if current.learners.contains(node) || add_learners.contains(node) {
            return Err(PlacementError::CannotRemoveVoterAsLearner {
                group_id: current.group_id,
                node_id: *node,
            });
        }
        if !current.voter_node_ids.contains(node) {
            return Err(PlacementError::UnknownVoter { group_id: current.group_id, node_id: *node });
        }
    }

    let mut steps = Vec::new();
    let mut learners = current.learners.clone();
    for node in add_learners {
        if !learners.contains(node) {
            learners.insert(*node);
            steps.push(MigrationStep::AddLearner { node_id: *node });
        }
    }
    for node in promote {
        steps.push(MigrationStep::WaitLearnerCatchUp { node_id: *node });
    }

    if !promote.is_empty() {
        let mut new_voters = current.voter_node_ids.clone();
        new_voters.extend(promote.iter().copied());
        validate_change_membership(&new_voters, &learners)?;
        steps.push(MigrationStep::PromoteLearners { new_voters: new_voters.clone() });
        learners.retain(|n| !promote.contains(n));

        if !remove.is_empty() {
            let mut final_voters = new_voters;
            for node in remove {
                final_voters.remove(node);
            }
            validate_change_membership(&final_voters, &learners)?;
            steps.push(MigrationStep::RemoveOldVoters { new_voters: final_voters });
        }
    } else if !remove.is_empty() {
        let mut final_voters = current.voter_node_ids.clone();
        for node in remove {
            final_voters.remove(node);
        }
        validate_change_membership(&final_voters, &learners)?;
        steps.push(MigrationStep::RemoveOldVoters { new_voters: final_voters });
    }

    Ok(steps)
}

/// Small helper used by tests and callers to derive a deterministic EndpointId-like public key
/// bytes from a short node label. Production code receives real Ed25519 public keys.
pub fn deterministic_pubkey(label: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let c = crc32::crc32(label.as_bytes()).to_be_bytes();
    for (i, b) in out.iter_mut().enumerate() {
        *b = c[i % 4] ^ (i as u8).wrapping_mul(31);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(ids: &[u64]) -> BTreeSet<u64> {
        ids.iter().copied().collect()
    }

    #[test]
    fn three_voters_ok_two_rejected() {
        assert!(ensure_min_voters(&set(&[1, 2, 3])).is_ok());
        assert!(ensure_min_voters(&set(&[1, 2, 3, 4, 5])).is_ok());
        assert_eq!(ensure_min_voters(&set(&[1, 2])).unwrap_err().got, 2);
        assert_eq!(ensure_min_voters(&set(&[1])).unwrap_err().got, 1);
        assert_eq!(ensure_min_voters(&set(&[])).unwrap_err().got, 0);
    }

    #[test]
    fn two_voters_plus_learner_is_still_rejected() {
        let voters = set(&[1, 2]);
        let learners = set(&[3]);
        let err = validate_change_membership(&voters, &learners).unwrap_err();
        assert_eq!(err.got, 2);
        assert_eq!(err.required, 3);
        assert!(validate_initialize(&voters).is_err());
    }

    #[test]
    fn hrw_initial_placement_is_order_independent_and_key_based() {
        let cands: Vec<CandidateNode> = (1..=6)
            .map(|i| CandidateNode::new(i, deterministic_pubkey(&format!("node-{i}"))))
            .collect();
        let empty = BTreeMap::new();
        let a = initial_placement(7, &cands, 3, &empty).unwrap();
        let mut reordered = cands.clone();
        reordered.reverse();
        let b = initial_placement(7, &reordered, 3, &empty).unwrap();
        assert_eq!(
            a.iter().map(|c| c.node_id).collect::<Vec<_>>(),
            b.iter().map(|c| c.node_id).collect::<Vec<_>>()
        );
        // Different group ids pick different candidate sets across a handful of groups.
        let sets: BTreeSet<Vec<u64>> = (0..12)
            .map(|g| initial_placement(g, &cands, 3, &empty).unwrap().into_iter().map(|c| c.node_id).collect())
            .collect();
        assert!(sets.len() > 1);
    }

    #[test]
    fn hrw_uses_pubkey_not_address_labels() {
        let empty = BTreeMap::new();
        let a = initial_placement(
            3,
            &[
                CandidateNode::new(1, deterministic_pubkey("a")),
                CandidateNode::new(2, deterministic_pubkey("b")),
                CandidateNode::new(3, deterministic_pubkey("c")),
            ],
            2,
            &empty,
        )
        .unwrap();
        let changed = initial_placement(
            3,
            &[
                CandidateNode::new(1, deterministic_pubkey("a")),
                CandidateNode::new(2, deterministic_pubkey("b")),
                CandidateNode::new(3, deterministic_pubkey("z-different-key")),
            ],
            2,
            &empty,
        )
        .unwrap();
        assert_ne!(
            a.iter().map(|c| c.node_id).collect::<Vec<_>>(),
            changed.iter().map(|c| c.node_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn hrw_respects_required_labels_and_shortfall() {
        let empty = BTreeMap::new();
        let cands = vec![
            CandidateNode::new(1, deterministic_pubkey("1")).with_label("storage", "ssd"),
            CandidateNode::new(2, deterministic_pubkey("2")).with_label("storage", "hdd"),
            CandidateNode::new(3, deterministic_pubkey("3")).with_label("storage", "ssd"),
        ];
        let mut req = BTreeMap::new();
        req.insert("storage".to_string(), "ssd".to_string());
        let chosen = initial_placement(1, &cands, 2, &req).unwrap();
        assert_eq!(chosen.len(), 2);
        assert!(chosen.iter().all(|c| c.labels.get("storage").map(String::as_str) == Some("ssd")));
        let err = initial_placement(1, &cands, 3, &req).unwrap_err();
        assert!(matches!(err, PlacementError::NotEnoughCandidates { requested: 3, available: 2 }));
        let err = initial_placement(1, &cands, 4, &empty).unwrap_err();
        assert!(matches!(err, PlacementError::NotEnoughCandidates { available: 3, .. }));
    }

    #[test]
    fn migration_adds_learner_waits_promotes_then_removes() {
        // 3 voters {1,2,3}; add learner 4, promote 4, remove 1 -> final {2,3,4}, every step >=3.
        let current = GroupPlacement::new(1, set(&[1, 2, 3]), set(&[]));
        let steps = plan_migration(&current, &set(&[4]), &set(&[4]), &set(&[1])).unwrap();
        assert_eq!(
            steps,
            vec![
                MigrationStep::AddLearner { node_id: 4 },
                MigrationStep::WaitLearnerCatchUp { node_id: 4 },
                MigrationStep::PromoteLearners { new_voters: set(&[1, 2, 3, 4]) },
                MigrationStep::RemoveOldVoters { new_voters: set(&[2, 3, 4]) },
            ]
        );
        // Every target voter set in the plan has >= 3 voters.
        for step in &steps {
            match step {
                MigrationStep::PromoteLearners { new_voters }
                | MigrationStep::RemoveOldVoters { new_voters } => {
                    assert!(new_voters.len() >= 3);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn migration_rejects_final_below_three() {
        // {1,2,3}, promote 4, remove 1 and 2 -> final {3,4} -> rejected
        let current = GroupPlacement::new(1, set(&[1, 2, 3]), set(&[]));
        let err = plan_migration(&current, &set(&[4]), &set(&[4]), &set(&[1, 2])).unwrap_err();
        assert!(matches!(err, PlacementError::TooFewVoters(ref e) if e.got == 2));
        // Removing from {1,2,3} down to {2,3} without promotion is rejected too
        let err = plan_migration(&current, &set(&[]), &set(&[]), &set(&[1])).unwrap_err();
        assert!(matches!(err, PlacementError::TooFewVoters(ref e) if e.got == 2));
    }

    #[test]
    fn migration_rejects_unknown_learner_or_voter() {
        let current = GroupPlacement::new(1, set(&[1, 2, 3]), set(&[4]));
        // promote a node that is not a learner
        let err = plan_migration(&current, &set(&[]), &set(&[9]), &set(&[])).unwrap_err();
        assert!(matches!(err, PlacementError::NotALearner { node_id: 9, .. }));
        // remove a learner as if it were a voter
        let err = plan_migration(&current, &set(&[]), &set(&[]), &set(&[4])).unwrap_err();
        assert!(matches!(err, PlacementError::CannotRemoveVoterAsLearner { node_id: 4, .. }));
        // promote and remove same node
        let err = plan_migration(&current, &set(&[]), &set(&[4]), &set(&[4])).unwrap_err();
        assert!(matches!(err, PlacementError::PromoteAndRemoveSameNode { node_id: 4 }));
    }
}
