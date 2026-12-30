//! Logical shard slots (256 fixed Jump-Hash slots) mapped onto physical Raft groups.
//!
//! Keys are hashed with `jumphash` into one of [`LOGICAL_SLOTS`] fixed slots. Slots are then
//! mapped to a physical Raft group through [`ShardMap`]. The slot count never changes, so a
//! logical slot number is stable across membership and placement changes; only the
//! `slot -> physical group` mapping lives in metadata.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::error::TooFewVoters;

/// Fixed number of logical shard slots. Not configurable by design: changing it would change
/// every key's logic slot number.
pub const LOGICAL_SLOTS: usize = 256;

/// Default number of physical Raft groups: 8 groups, 32 logical slots each.
pub const DEFAULT_PHYSICAL_GROUPS: usize = 8;

/// Deterministic keys for the Jump-Hash SipHasher instance (never seeded randomly).
const JUMPHASH_K1: u64 = 0x6169_736c_652d_7266;
const JUMPHASH_K2: u64 = 0x6169_736c_655f_6462;

/// A physical Raft group id in the metadata control group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PhysicalGroupId(pub u32);

/// Placement record for one physical Raft group, stored in the metadata Raft group.
///
/// `leader_hint` is a cache only: it may be refreshed from Raft metrics or leader reports but
/// never changes the voter set. Voters change only through the Raft membership protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupPlacement {
    pub group_id: u32,
    pub voter_node_ids: BTreeSet<u64>,
    pub learners: BTreeSet<u64>,
    #[serde(default)]
    pub leader_hint: Option<u64>,
}

impl GroupPlacement {
    pub fn new(group_id: u32, voters: BTreeSet<u64>, learners: BTreeSet<u64>) -> Self {
        Self { group_id, voter_node_ids: voters, learners, leader_hint: None }
    }

    /// Update only the cached leader hint from a Raft metrics/leader report.
    /// Never modifies voters or learners.
    pub fn apply_leader_report(&mut self, leader: u64) -> Result<(), ShardMapError> {
        if !self.voter_node_ids.contains(&leader) {
            return Err(ShardMapError::UnknownGroup { group: self.group_id });
        }
        self.leader_hint = Some(leader);
        Ok(())
    }
}

/// Errors from shard map construction, validation and lookup.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ShardMapError {
    #[error("shard map needs a non-empty set of physical groups")]
    EmptyShardMap,
    #[error("slot map must have exactly {LOGICAL_SLOTS} entries, got {got}")]
    InvalidSlotCount { got: usize },
    #[error("group {group} placement claims group_id {claimed}")]
    GroupIdMismatch { group: u32, claimed: u32 },
    #[error("slot maps to undeclared group {group}")]
    UnknownGroup { group: u32 },
    #[error("group {group} owns no logical slots")]
    EmptyGroup { group: u32 },
    #[error("group {group} violates voters>=3: {source}")]
    TooFewVoters {
        group: u32,
        #[source]
        source: TooFewVoters,
    },
    #[error("group {group} lists node {node} as both voter and learner")]
    LearnerOverlapsVoter { group: u32, node: u64 },
    #[error("slot {slot} is out of range (0..{LOGICAL_SLOTS})")]
    SlotOutOfRange { slot: u32 },
    #[error("key maps to different physical groups ({first} and {second}); split the transaction or use one shard")]
    CrossGroupTransaction { first: u32, second: u32 },
    #[error("group ranges are not contiguous or overlap near slot {slot}")]
    InvalidRanges { slot: u32 },
}

/// Slot to physical group mapping plus the placement metadata of every physical group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardMap {
    pub groups: BTreeMap<u32, GroupPlacement>,
    /// `slot_to_group[slot] == group_id`. Always `LOGICAL_SLOTS` entries after validation.
    pub slot_to_group: Vec<u32>,
}

fn jump_slot(key: &[u8]) -> u32 {
    let hasher = jumphash::JumpHasher::new_with_keys(JUMPHASH_K1, JUMPHASH_K2);
    hasher.slot(&key, LOGICAL_SLOTS as u32)
}

impl ShardMap {
    /// Slot for an arbitrary key (raw bytes, e.g. table name + primary key encoded).
    pub fn slot_of(key: &[u8]) -> u32 {
        jump_slot(key)
    }

    /// Build the default contiguous mapping: `groups` in ascending group-id order, each owning a
    /// contiguous run of slots. `groups.len()` must divide [`LOGICAL_SLOTS`] evenly for the default
    /// layout, which 8 (32 slots each), 4 (64) and 1 (256) all do.
    pub fn from_contiguous_groups(groups: Vec<GroupPlacement>) -> Result<Self, ShardMapError> {
        if groups.is_empty() {
            return Err(ShardMapError::EmptyShardMap);
        }
        let n = groups.len();
        let mut sorted = groups;
        sorted.sort_by_key(|g| g.group_id);
        let mut ranges = Vec::with_capacity(n);
        for (i, g) in sorted.iter().enumerate() {
            let start = (LOGICAL_SLOTS * i / n) as u32;
            let end = (LOGICAL_SLOTS * (i + 1) / n) as u32;
            ranges.push((g.group_id, start..end));
        }
        Self::from_group_ranges(sorted, ranges)
    }

    /// Build a mapping from explicit `group -> slot range` pairs. Ranges must cover exactly
    /// `0..LOGICAL_SLOTS` with no gap and no overlap.
    pub fn from_group_ranges(
        groups: Vec<GroupPlacement>,
        ranges: Vec<(u32, Range<u32>)>,
    ) -> Result<Self, ShardMapError> {
        if groups.is_empty() {
            return Err(ShardMapError::EmptyShardMap);
        }
        let groups: BTreeMap<u32, GroupPlacement> =
            groups.into_iter().map(|g| (g.group_id, g)).collect();
        let mut slot_to_group = vec![u32::MAX; LOGICAL_SLOTS];
        for (group, range) in ranges {
            if !groups.contains_key(&group) {
                return Err(ShardMapError::UnknownGroup { group });
            }
            for slot in range {
                if slot as usize >= LOGICAL_SLOTS {
                    return Err(ShardMapError::SlotOutOfRange { slot });
                }
                if slot_to_group[slot as usize] != u32::MAX {
                    return Err(ShardMapError::InvalidRanges { slot });
                }
                slot_to_group[slot as usize] = group;
            }
        }
        if let Some(slot) = slot_to_group.iter().position(|g| *g == u32::MAX) {
            return Err(ShardMapError::InvalidRanges { slot: slot as u32 });
        }
        let map = Self { groups, slot_to_group };
        map.validate()?;
        Ok(map)
    }

    /// Validate the invariant set: declared group ids match, every group has >=3 voters,
    /// learners are disjoint from voters, and every logical slot maps to exactly one declared
    /// group with every declared group owning at least one slot.
    pub fn validate(&self) -> Result<(), ShardMapError> {
        if self.groups.is_empty() {
            return Err(ShardMapError::EmptyShardMap);
        }
        if self.slot_to_group.len() != LOGICAL_SLOTS {
            return Err(ShardMapError::InvalidSlotCount { got: self.slot_to_group.len() });
        }
        for (group_id, placement) in &self.groups {
            if placement.group_id != *group_id {
                return Err(ShardMapError::GroupIdMismatch {
                    group: *group_id,
                    claimed: placement.group_id,
                });
            }
            if let Err(source) = crate::place::ensure_min_voters(&placement.voter_node_ids) {
                return Err(ShardMapError::TooFewVoters { group: *group_id, source });
            }
            if let Some(node) = placement
                .voter_node_ids
                .intersection(&placement.learners)
                .next()
            {
                return Err(ShardMapError::LearnerOverlapsVoter { group: *group_id, node: *node });
            }
        }
        let mut owned: BTreeSet<u32> = BTreeSet::new();
        for (slot, group) in self.slot_to_group.iter().enumerate() {
            if !self.groups.contains_key(group) {
                return Err(ShardMapError::UnknownGroup { group: *group });
            }
            let _ = slot;
            owned.insert(*group);
        }
        for group in self.groups.keys() {
            if !owned.contains(group) {
                return Err(ShardMapError::EmptyGroup { group: *group });
            }
        }
        Ok(())
    }

    /// Physical group owning `slot`.
    pub fn group_for_slot(&self, slot: u32) -> Result<&GroupPlacement, ShardMapError> {
        let idx = slot as usize;
        let group = self
            .slot_to_group
            .get(idx)
            .ok_or(ShardMapError::SlotOutOfRange { slot })?;
        self.groups
            .get(group)
            .ok_or(ShardMapError::UnknownGroup { group: *group })
    }

    /// Physical group owning the logical slot of `key`.
    pub fn group_for_key(&self, key: &[u8]) -> Result<&GroupPlacement, ShardMapError> {
        self.group_for_slot(Self::slot_of(key))
    }

    /// A transaction may only touch keys in one physical group. Returns the common group or
    /// [`ShardMapError::CrossGroupTransaction`].
    pub fn ensure_single_group(&self, keys: &[&[u8]]) -> Result<&GroupPlacement, ShardMapError> {
        let mut first: Option<(&GroupPlacement, u32)> = None;
        for key in keys {
            let group = self.group_for_key(key)?;
            match first {
                None => first = Some((group, group.group_id)),
                Some((_, first_id)) if first_id != group.group_id => {
                    return Err(ShardMapError::CrossGroupTransaction {
                        first: first_id,
                        second: group.group_id,
                    });
                }
                Some(_) => {}
            }
        }
        first
            .map(|(g, _)| g)
            .ok_or(ShardMapError::EmptyShardMap)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(id: u32, voters: &[u64]) -> GroupPlacement {
        GroupPlacement::new(id, voters.iter().copied().collect(), BTreeSet::new())
    }

    fn map_8() -> ShardMap {
        let groups = (1..=8u32).map(|g| group(g, &[1, 2, 3])).collect();
        ShardMap::from_contiguous_groups(groups).unwrap()
    }

    #[test]
    fn slot_of_is_in_range_and_deterministic() {
        for i in 0..10_000u32 {
            let key = format!("table:{i}");
            let s = ShardMap::slot_of(key.as_bytes());
            assert!((s as usize) < LOGICAL_SLOTS);
            assert_eq!(s, ShardMap::slot_of(key.as_bytes()));
        }
    }

    #[test]
    fn keys_spread_over_many_slots() {
        let slots: BTreeSet<u32> = (0..1000u32)
            .map(|i| ShardMap::slot_of(format!("k{i}").as_bytes()))
            .collect();
        assert!(slots.len() > 150, "only {} distinct slots", slots.len());
    }

    #[test]
    fn default_8_groups_own_32_slots_each() {
        let map = map_8();
        let mut counts = BTreeMap::new();
        for g in &map.slot_to_group {
            *counts.entry(*g).or_insert(0usize) += 1;
        }
        assert_eq!(counts.len(), 8);
        assert!(counts.values().all(|c| *c == 32));
        assert!(map.validate().is_ok());
    }

    #[test]
    fn rejects_too_few_voters_in_group() {
        let groups = vec![
            group(1, &[1, 2, 3]),
            group(2, &[4, 5]),
        ];
        let err = ShardMap::from_contiguous_groups(groups).unwrap_err();
        assert!(matches!(err, ShardMapError::TooFewVoters { group: 2, .. }));
    }

    #[test]
    fn rejects_learner_overlap() {
        let mut g = group(1, &[1, 2, 3]);
        g.learners.insert(3);
        let err = ShardMap::from_contiguous_groups(vec![g]).unwrap_err();
        assert!(matches!(err, ShardMapError::LearnerOverlapsVoter { node: 3, .. }));
    }

    #[test]
    fn rejects_gap_and_overlap_in_ranges() {
        let groups = vec![group(1, &[1, 2, 3]), group(2, &[4, 5, 6])];
        // gap at slot 128
        let err = ShardMap::from_group_ranges(
            groups.clone(),
            vec![(1, 0..128), (2, 129..256)],
        )
        .unwrap_err();
        assert!(matches!(err, ShardMapError::InvalidRanges { .. }));
        // overlap at slot 128
        let err = ShardMap::from_group_ranges(
            groups,
            vec![(1, 0..129), (2, 128..256)],
        )
        .unwrap_err();
        assert!(matches!(err, ShardMapError::InvalidRanges { .. }));
    }

    #[test]
    fn custom_ranges_are_supported() {
        let groups = vec![group(10, &[1, 2, 3]), group(20, &[4, 5, 6]), group(30, &[7, 8, 9])];
        let map = ShardMap::from_group_ranges(
            groups,
            vec![(10, 0..100), (20, 100..200), (30, 200..256)],
        )
        .unwrap();
        assert_eq!(map.group_for_slot(0).unwrap().group_id, 10);
        assert_eq!(map.group_for_slot(100).unwrap().group_id, 20);
        assert_eq!(map.group_for_slot(255).unwrap().group_id, 30);
        assert!(map.group_for_slot(256).is_err());
    }

    #[test]
    fn cross_group_transaction_rejected() {
        let map = map_8();
        // find two keys landing in different groups
        let mut a = None;
        let mut b = None;
        for i in 0..1000u32 {
            let k = format!("key-{i}");
            let g = map.group_for_key(k.as_bytes()).unwrap().group_id;
            match a {
                None => a = Some((k, g)),
                Some((_, ga)) if ga != g => {
                    b = Some((k, g));
                    break;
                }
                _ => {}
            }
        }
        let (ka, _) = a.unwrap();
        let (kb, _) = b.unwrap();
        let err = map
            .ensure_single_group(&[ka.as_bytes(), kb.as_bytes()])
            .unwrap_err();
        assert!(matches!(err, ShardMapError::CrossGroupTransaction { .. }));
        assert!(map.ensure_single_group(&[ka.as_bytes(), ka.as_bytes()]).is_ok());
    }

    #[test]
    fn leader_report_never_changes_voters() {
        let mut g = group(1, &[1, 2, 3]);
        let before = g.voter_node_ids.clone();
        g.apply_leader_report(2).unwrap();
        assert_eq!(g.voter_node_ids, before);
        assert_eq!(g.leader_hint, Some(2));
        assert!(g.apply_leader_report(99).is_err());
        assert_eq!(g.voter_node_ids, before);
    }
}
