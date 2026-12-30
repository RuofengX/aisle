//! Integration tests for the logical slot map, HRW placement, voters>=3 hard rule and the
//! deterministic SQL precheck.

use std::collections::{BTreeMap, BTreeSet};

use aisle_raft::place::{
    deterministic_pubkey, ensure_min_voters, initial_placement, plan_migration,
    validate_change_membership, validate_initialize, CandidateNode, MigrationStep,
    PlacementError,
};
use aisle_raft::shard::{
    GroupPlacement, PhysicalGroupId, ShardMap, ShardMapError, LOGICAL_SLOTS,
};
use aisle_raft::sqlcheck::{check_deterministic_sql, check_single_statement};

fn group(id: u32, voters: &[u64], learners: &[u64]) -> GroupPlacement {
    GroupPlacement::new(
        id,
        voters.iter().copied().collect(),
        learners.iter().copied().collect(),
    )
}

#[test]
fn logical_slots_are_fixed_256_and_stable() {
    assert_eq!(LOGICAL_SLOTS, 256);
    let map = ShardMap::from_contiguous_groups((1..=8).map(|g| group(g, &[1, 2, 3], &[])).collect())
        .unwrap();
    // slot count is fixed 256 regardless of physical group count
    assert_eq!(map.slot_to_group.len(), 256);
    // The slot of a key never depends on the number of groups or the mapping.
    let k = b"orders:0190f3b2-7e1a-7c40-a2c0-3a3f6b8a1d2e";
    let slot = ShardMap::slot_of(k);
    assert_eq!(slot, ShardMap::slot_of(k));
    assert_eq!(map.group_for_key(k).unwrap().group_id, map.group_for_slot(slot).unwrap().group_id);
    for i in 0..5000u32 {
        let s = ShardMap::slot_of(format!("k{i}").as_bytes());
        assert!((s as usize) < LOGICAL_SLOTS);
    }
}

#[test]
fn default_8_physical_groups_cover_all_256_slots_exactly_once() {
    let map = ShardMap::from_contiguous_groups((1..=8).map(|g| group(g, &[1, 2, 3], &[])).collect())
        .unwrap();
    let mut counts : BTreeMap<u32, usize> = BTreeMap::new();
    for g in &map.slot_to_group {
        *counts.entry(*g).or_default() += 1;
    }
    assert_eq!(counts.len(), 8);
    assert!(counts.values().all(|c| *c == 32));
    assert!(map.validate().is_ok());
}

#[test]
fn key_distribution_spreads_across_physical_groups() {
    let map = ShardMap::from_contiguous_groups((1..=8).map(|g| group(g, &[1, 2, 3], &[])).collect())
        .unwrap();
    let mut per_group: BTreeMap<u32, usize> = BTreeMap::new();
    for i in 0..4000u32 {
        let g = map.group_for_key(format!("row-{i}").as_bytes()).unwrap().group_id;
        *per_group.entry(g).or_default() += 1;
    }
    assert_eq!(per_group.len(), 8, "every physical group must receive keys");
    for (g, n) in &per_group {
        assert!(*n > 200, "group {g} got only {n} keys out of 4000");
    }
}

#[test]
fn three_voters_allowed_two_rejected_including_learner_rules() {
    let ok: BTreeSet<u64> = [1, 2, 3].into_iter().collect();
    assert!(ensure_min_voters(&ok).is_ok());
    assert!(validate_initialize(&ok).is_ok());

    let two: BTreeSet<u64> = [1, 2].into_iter().collect();
    let err = validate_initialize(&two).unwrap_err();
    assert_eq!(err.got, 2);
    assert_eq!(err.required, 3);

    // 2 voters + 1 learner is still rejected for change_membership
    let learners: BTreeSet<u64> = [3].into_iter().collect();
    let err = validate_change_membership(&two, &learners).unwrap_err();
    assert_eq!(err.got, 2);

    // shrinking a 3-voter set to 2 is rejected
    let shrunk: BTreeSet<u64> = [1, 2].into_iter().collect();
    assert!(validate_change_membership(&shrunk, &BTreeSet::new()).is_err());
    // 3 voters + learners is accepted
    assert!(validate_change_membership(&ok, &learners).is_ok());
}

#[test]
fn shard_map_rejects_group_with_less_than_three_voters_and_learner_overlap() {
    let err = ShardMap::from_contiguous_groups(vec![
        group(1, &[1, 2, 3], &[]),
        group(2, &[4, 5], &[]),
    ])
    .unwrap_err();
    assert!(matches!(err, ShardMapError::TooFewVoters { group: 2, .. }));

    let err = ShardMap::from_contiguous_groups(vec![group(1, &[1, 2, 3], &[2])]).unwrap_err();
    assert!(matches!(err, ShardMapError::LearnerOverlapsVoter { node: 2, .. }));

    let err = ShardMap::from_contiguous_groups(vec![]).unwrap_err();
    assert!(matches!(err, ShardMapError::EmptyShardMap));
}

#[test]
fn cross_group_transaction_is_rejected() {
    let map = ShardMap::from_contiguous_groups((1..=8).map(|g| group(g, &[1, 2, 3], &[])).collect())
        .unwrap();
    let mut picked = None;
    for i in 0..1000u32 {
        let a = format!("a{i}");
        let ga = map.group_for_key(a.as_bytes()).unwrap().group_id;
        for j in 0..1000u32 {
            let b = format!("b{j}");
            let gb = map.group_for_key(b.as_bytes()).unwrap().group_id;
            if ga != gb {
                picked = Some((a, b));
                break;
            }
        }
        if picked.is_some() {
            break;
        }
    }
    let (a, b) = picked.unwrap();
    let err = map.ensure_single_group(&[a.as_bytes(), b.as_bytes()]).unwrap_err();
    assert!(matches!(err, ShardMapError::CrossGroupTransaction { .. }));
    let ok = map.ensure_single_group(&[a.as_bytes(), a.as_bytes()]).unwrap();
    assert!(ok.voter_node_ids.len() >= 3);
}

#[test]
fn custom_slot_ranges_validate_and_physical_group_id_is_distinct_from_key() {
    let map = ShardMap::from_group_ranges(
        vec![group(101, &[1, 2, 3], &[99]), group(202, &[4, 5, 6], &[])],
        vec![(101, 0..64), (202, 64..256)],
    )
    .unwrap();
    assert_eq!(map.group_for_slot(63).unwrap().group_id, 101);
    assert_eq!(map.group_for_slot(64).unwrap().group_id, 202);
    assert_eq!(PhysicalGroupId(101).0, 101);
    // learner 99 does not count toward the 3-voter rule, but group 202 has 3 voters and is ok
    assert_eq!(map.groups[&101].learners.len(), 1);

    // A range that leaves a gap is rejected.
    let err = ShardMap::from_group_ranges(
        vec![group(101, &[1, 2, 3], &[]), group(202, &[4, 5, 6], &[])],
        vec![(101, 0..64), (202, 65..256)],
    )
    .unwrap_err();
    assert!(matches!(err, ShardMapError::InvalidRanges { slot: 64 }));
}

#[test]
fn hrw_placement_ignores_candidate_order_and_uses_endpoint_pubkey() {
    let empty = BTreeMap::new();
    let candidates: Vec<CandidateNode> = (1..=7)
        .map(|id| CandidateNode::new(id, deterministic_pubkey(&format!("endpoint-{id}"))))
        .collect();
    let chosen = initial_placement(42, &candidates, 3, &empty).unwrap();
    assert_eq!(chosen.len(), 3);

    let mut shuffled = candidates.clone();
    shuffled.rotate_left(4);
    let chosen2 = initial_placement(42, &shuffled, 3, &empty).unwrap();
    assert_eq!(
        chosen.iter().map(|c| c.node_id).collect::<Vec<_>>(),
        chosen2.iter().map(|c| c.node_id).collect::<Vec<_>>()
    );

    // Changing only the EndpointId pubkey bytes of a candidate can change placement.
    let mut changed = candidates.clone();
    let mut different = 0usize;
    for c in &mut changed {
        c.endpoint_pubkey = deterministic_pubkey(&format!("rotated-{}", c.node_id));
    }
    for gid in 0..16u32 {
        let a: BTreeSet<u64> = initial_placement(gid, &candidates, 3, &empty)
            .unwrap()
            .into_iter()
            .map(|c| c.node_id)
            .collect();
        let b: BTreeSet<u64> = initial_placement(gid, &changed, 3, &empty)
            .unwrap()
            .into_iter()
            .map(|c| c.node_id)
            .collect();
        if a != b {
            different += 1;
        }
    }
    assert!(different > 0, "pubkey bytes must influence placement");
}

#[test]
fn hrw_placement_requires_enough_candidates_and_respects_labels() {
    let empty = BTreeMap::new();
    let candidates = vec![
        CandidateNode::new(1, deterministic_pubkey("1")).with_label("disk", "nvme"),
        CandidateNode::new(2, deterministic_pubkey("2")).with_label("disk", "sata"),
        CandidateNode::new(3, deterministic_pubkey("3")).with_label("disk", "nvme"),
    ];
    let err = initial_placement(1, &candidates, 4, &empty).unwrap_err();
    assert!(matches!(
        err,
        PlacementError::NotEnoughCandidates { requested: 4, available: 3 }
    ));
    let mut required = BTreeMap::new();
    required.insert("disk".to_string(), "nvme".to_string());
    let chosen = initial_placement(1, &candidates, 2, &required).unwrap();
    assert_eq!(chosen.len(), 2);
    assert!(chosen.iter().all(|c| c.labels["disk"] == "nvme"));
    let err = initial_placement(1, &candidates, 3, &required).unwrap_err();
    assert!(matches!(
        err,
        PlacementError::NotEnoughCandidates { requested: 3, available: 2 }
    ));
}

#[test]
fn membership_migration_is_learner_first_and_keeps_at_least_three_voters() {
    let current = group(1, &[1, 2, 3], &[]);
    let add: BTreeSet<u64> = [4].into_iter().collect();
    let promote: BTreeSet<u64> = [4].into_iter().collect();
    let remove: BTreeSet<u64> = [1].into_iter().collect();
    let plan = plan_migration(&current, &add, &promote, &remove).unwrap();
    assert_eq!(
        plan,
        vec![
            MigrationStep::AddLearner { node_id: 4 },
            MigrationStep::WaitLearnerCatchUp { node_id: 4 },
            MigrationStep::PromoteLearners {
                new_voters: [1, 2, 3, 4].into_iter().collect()
            },
            MigrationStep::RemoveOldVoters {
                new_voters: [2, 3, 4].into_iter().collect()
            },
        ]
    );

    // Trying to drop two voters at once drops below three and is rejected.
    let remove_two: BTreeSet<u64> = [1, 2].into_iter().collect();
    let err = plan_migration(&current, &add, &promote, &remove_two).unwrap_err();
    assert!(matches!(err, PlacementError::TooFewVoters(e) if e.got == 2));

    // Removing a voter without a replacement would leave 2 voters.
    let err = plan_migration(&current, &BTreeSet::new(), &BTreeSet::new(), &[1].into_iter().collect())
        .unwrap_err();
    assert!(matches!(err, PlacementError::TooFewVoters(e) if e.got == 2));
}

#[test]
fn leader_hint_report_never_rewrites_voters() {
    let mut g = group(1, &[1, 2, 3], &[4]);
    let voters = g.voter_node_ids.clone();
    g.apply_leader_report(2).unwrap();
    assert_eq!(g.leader_hint, Some(2));
    assert_eq!(g.voter_node_ids, voters);
    assert!(g.apply_leader_report(4).is_err(), "learners are not leaders of a voter set");
}

#[test]
fn sql_precheck_rejects_nondeterminism_and_escapes_but_allows_columns() {
    for bad in [
        "INSERT INTO t VALUES (random(), 1)",
        "INSERT INTO t VALUES (randomblob(8), 1)",
        "INSERT INTO t (ts) VALUES (CURRENT_TIMESTAMP)",
        "INSERT INTO t (d) VALUES (CURRENT_DATE)",
        "INSERT INTO t (d) VALUES (datetime('now'))",
        "INSERT INTO t (d) VALUES (datetime('now','localtime'))",
        "INSERT INTO t (d) VALUES (date('now'))",
        "INSERT INTO t (d) VALUES (strftime('%Y','now'))",
        "INSERT INTO t (id) VALUES (last_insert_rowid())",
        "ATTACH DATABASE 'x.db' AS x",
        "SELECT load_extension('evil.so')",
        "PRAGMA foreign_keys=OFF",
    ] {
        assert!(check_deterministic_sql(bad).is_err(), "must reject: {bad}");
    }

    for ok in [
        "INSERT INTO t (id, date, now_value, random) VALUES (?1, ?2, ?3, ?4)",
        "SELECT * FROM t WHERE date = '2026-01-01' AND now_value > 3",
        "UPDATE t SET random = ?1 WHERE id = ?2",
        "CREATE TABLE t (id TEXT PRIMARY KEY, created_at TEXT NOT NULL)",
        "INSERT INTO t (id, created_at) VALUES (?1, ?2)",
        "SELECT * FROM t WHERE note = 'datetime(now)'",
    ] {
        assert!(check_deterministic_sql(ok).is_ok(), "must allow: {ok}");
    }
}

#[test]
fn single_statement_check_is_not_fooled_by_strings_or_comments() {
    assert!(check_single_statement("INSERT INTO t VALUES (1); DELETE FROM t").is_err());
    assert!(check_single_statement("INSERT INTO t VALUES (1) -- ; DELETE FROM t").is_ok());
    assert!(check_single_statement("INSERT INTO t VALUES (1) /* ; DELETE FROM t */").is_ok());
    assert!(check_single_statement("INSERT INTO t VALUES ('a;b')").is_ok());
    assert!(check_single_statement("SELECT \"col;name\" FROM t").is_ok());
    assert!(check_single_statement("SELECT `col;name` FROM t").is_ok());
    assert!(check_single_statement("SELECT [a;b] FROM t").is_ok());
    assert!(check_single_statement("   ").is_err());
}
