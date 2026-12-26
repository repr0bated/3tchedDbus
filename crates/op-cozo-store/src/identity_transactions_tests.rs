use super::*;
use std::{
    cell::RefCell,
    sync::{Arc, Barrier},
    time::Duration,
};
thread_local! { static FAILURE: RefCell<Option<&'static str>> = const { RefCell::new(None) }; }
pub(super) fn fault(point: &str) -> std::result::Result<(), CozoError> {
    if FAILURE.with(|f| {
        let mut f = f.borrow_mut();
        if *f == Some(point) {
            *f = None;
            true
        } else {
            false
        }
    }) {
        return Err(err("injected identity transaction failure"));
    }
    Ok(())
}
fn inject(point: &'static str) {
    FAILURE.with(|f| *f.borrow_mut() = Some(point));
}
fn row(sid: &str) -> IdentitySledRecord {
    IdentitySledRecord {
        session_id: sid.into(),
        wireguard_pubkey: format!("key-{sid}"),
        interface: String::new(),
        peer_ip: String::new(),
        mutation_index: 0,
        session_genesis: String::new(),
        trace_id: String::new(),
        schema_version: 3,
        vector_id: String::new(),
        sealed_id: String::new(),
        principal_kind: None,
        org_relation_json: String::new(),
        btrfs_device_json: String::new(),
        instance_json: format!("{{\"name\":\"{sid}\"}}"),
        session_started_at: 1,
        last_seen_at: 1,
        active: false,
        expires_at: 0,
    }
}
fn genesis(sid: &str) -> GenesisInputsRecord {
    GenesisInputsRecord {
        session_id: sid.into(),
        arrival_timestamp: 10,
        chain_head_at_arrival: "head".into(),
        catalog_hash_at_arrival: "catalog".into(),
        head_timestamp_at_arrival: 9,
        schema_content_hash: "record-format".into(),
    }
}

const HUMAN_KEY: &str = "QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=";

fn legacy_credential_fixture() -> (IdentitySledRecord, GenesisInputsRecord, String) {
    credential_fixture_for(HUMAN_KEY)
}

fn credential_fixture_for(key: &str) -> (IdentitySledRecord, GenesisInputsRecord, String) {
    let wireguard_pubkey = key.to_owned();
    let session_id = op_identity::session::derive_session_id(&wireguard_pubkey);
    let genesis = GenesisInputsRecord {
        session_id: session_id.clone(),
        arrival_timestamp: 10,
        chain_head_at_arrival: "head".into(),
        catalog_hash_at_arrival: "catalog".into(),
        head_timestamp_at_arrival: 9,
        schema_content_hash: "record-format".into(),
    };
    let session_genesis = "ab".repeat(32);
    let trace_id = "cd".repeat(16);
    let legacy = op_identity::sealed_id::SealedId {
        principal_id: op_identity::session::derive_principal_id(&wireguard_pubkey),
        principal_kind: "wireguard-principal".into(),
        session_id: session_id.clone(),
        wireguard_pubkey: wireguard_pubkey.clone(),
        session_genesis: session_genesis.clone(),
        trace_id: trace_id.clone(),
        schema_version: 3,
        issued_at: genesis.arrival_timestamp,
        expires_at: 0,
        arrival_timestamp: genesis.arrival_timestamp,
        chain_head_at_arrival: genesis.chain_head_at_arrival.clone(),
        catalog_hash_at_arrival: genesis.catalog_hash_at_arrival.clone(),
        head_timestamp_at_arrival: genesis.head_timestamp_at_arrival,
        transport_scope: "dbus,grpc,mcp".into(),
        nextdns: None,
    }
    .to_inline_ref()
    .unwrap();
    let current = op_identity::sealed_id::SealedId {
        transport_scope: "dbus,grpc,mcp,mqtt".into(),
        ..op_identity::sealed_id::SealedId::from_inline_ref(&legacy).unwrap()
    }
    .to_inline_ref()
    .unwrap();
    let row = IdentitySledRecord {
        session_id,
        wireguard_pubkey: wireguard_pubkey.clone(),
        interface: "wg0".into(),
        peer_ip: "10.0.0.7".into(),
        mutation_index: 7,
        session_genesis,
        trace_id,
        schema_version: 3,
        vector_id: "vec".into(),
        sealed_id: legacy,
        principal_kind: Some("human".into()),
        org_relation_json: String::new(),
        btrfs_device_json: "{\"device\":\"x\"}".into(),
        instance_json: "{\"name\":\"container\"}".into(),
        session_started_at: 1,
        last_seen_at: 8,
        active: true,
        expires_at: 0,
    };
    (row, genesis, current)
}

fn credential_with_nextdns(
    sealed_id: &str,
    nextdns: Option<op_identity::sealed_id::NextDnsContext>,
) -> String {
    op_identity::sealed_id::SealedId {
        nextdns,
        ..op_identity::sealed_id::SealedId::from_inline_ref(sealed_id).unwrap()
    }
    .to_inline_ref()
    .unwrap()
}

fn nextdns_context(profile_id: &str, device_name: &str) -> op_identity::sealed_id::NextDnsContext {
    op_identity::sealed_id::NextDnsContext {
        profile_id: profile_id.into(),
        device_name: device_name.into(),
    }
}
fn put(
    store: &CozoGraphShuttle,
    sid: &str,
    op: &str,
    record: IdentitySledRecord,
    genesis: Option<GenesisInputsRecord>,
) -> IdentityRevision {
    let expected = store.read_identity_revision(sid).unwrap();
    store
        .apply_identity_intent(
            sid,
            op,
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected,
                record: Some(record),
                genesis,
            })),
        )
        .unwrap()
        .current
}

#[test]
fn native_commit_errors_are_not_mistaken_for_transport_success() {
    assert!(unwrap_commit_reply::<(), _, &str>(Ok(Err("native commit conflict"))).is_err());
    assert!(unwrap_commit_reply::<(), &str, _>(Err("closed channel")).is_err());
    assert!(unwrap_commit_reply::<(), &str, &str>(Ok(Ok(()))).is_ok());
}

#[test]
fn transport_refresh_preserves_anchored_data_and_replays_exactly() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (row, genesis, current_sealed_id) = legacy_credential_fixture();
    let sid = row.session_id.clone();
    let first = put(
        &store,
        &sid,
        "seed-refresh",
        row.clone(),
        Some(genesis.clone()),
    );
    let committed = store
        .apply_identity_intent(
            &sid,
            "refresh-1",
            IdentityIntent::RefreshTransportCredential {
                expected: Box::new(first.clone()),
                sealed_id: current_sealed_id.clone(),
            },
        )
        .unwrap();
    assert!(!committed.replayed);
    assert_eq!(committed.current.revision, first.revision + 1);
    let refreshed = committed.current.record.clone().unwrap();
    assert_eq!(refreshed.sealed_id, current_sealed_id);
    assert_eq!(refreshed.mutation_index, row.mutation_index + 1);
    let mut expected_row = row.clone();
    expected_row.sealed_id = current_sealed_id.clone();
    expected_row.mutation_index += 1;
    assert_eq!(refreshed, expected_row);
    assert_eq!(committed.current.genesis, Some(genesis));

    let replay = store
        .apply_identity_intent(
            &sid,
            "refresh-1",
            IdentityIntent::RefreshTransportCredential {
                expected: Box::new(first),
                sealed_id: current_sealed_id,
            },
        )
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.current, committed.current);
}

#[test]
fn transport_refresh_rejects_stale_reuse_claim_and_scope_changes() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (row, genesis, current_sealed_id) = legacy_credential_fixture();
    let sid = row.session_id.clone();
    let first = put(&store, &sid, "seed-refresh", row.clone(), Some(genesis));
    let refreshed = store
        .apply_identity_intent(
            &sid,
            "refresh-1",
            IdentityIntent::RefreshTransportCredential {
                expected: Box::new(first.clone()),
                sealed_id: current_sealed_id.clone(),
            },
        )
        .unwrap();
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "refresh-stale",
                IdentityIntent::RefreshTransportCredential {
                    expected: Box::new(first.clone()),
                    sealed_id: current_sealed_id.clone(),
                },
            )
            .is_err()
    );

    let altered_claim = op_identity::sealed_id::SealedId {
        transport_scope: "dbus,grpc,mcp,mqtt".into(),
        wireguard_pubkey: "Q0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0M=".into(),
        ..op_identity::sealed_id::SealedId::from_inline_ref(&row.sealed_id).unwrap()
    }
    .to_inline_ref()
    .unwrap();
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "refresh-claim-change",
                IdentityIntent::RefreshTransportCredential {
                    expected: Box::new(first.clone()),
                    sealed_id: altered_claim.clone(),
                },
            )
            .is_err()
    );

    let disallowed_scope = op_identity::sealed_id::SealedId {
        transport_scope: "dbus,mqtt".into(),
        ..op_identity::sealed_id::SealedId::from_inline_ref(&row.sealed_id).unwrap()
    }
    .to_inline_ref()
    .unwrap();
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "refresh-scope-change",
                IdentityIntent::RefreshTransportCredential {
                    expected: Box::new(first.clone()),
                    sealed_id: disallowed_scope,
                },
            )
            .is_err()
    );

    let mut different_intent = first;
    different_intent.revision += 1;
    let reused = match store.apply_identity_intent(
        &sid,
        "refresh-1",
        IdentityIntent::RefreshTransportCredential {
            expected: Box::new(different_intent),
            sealed_id: current_sealed_id,
        },
    ) {
        Ok(_) => panic!("operation reuse with a different credential must fail"),
        Err(error) => error,
    };
    assert!(reused.to_string().contains("operation id reused"));
    assert_eq!(
        store.read_identity_revision(&sid).unwrap(),
        refreshed.current
    );
}

#[test]
fn transport_refresh_assigns_and_changes_nextdns_without_dropping_it() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (row, genesis, current_sealed_id) = legacy_credential_fixture();
    let sid = row.session_id.clone();
    let first = put(&store, &sid, "seed-nextdns-refresh", row, Some(genesis));

    let assigned_context = nextdns_context("689ec7", "Ghostbridge-Incus");
    let assigned_credential =
        credential_with_nextdns(&current_sealed_id, Some(assigned_context.clone()));
    let assigned = store
        .apply_identity_intent(
            &sid,
            "assign-nextdns",
            IdentityIntent::RefreshTransportCredential {
                expected: Box::new(first),
                sealed_id: assigned_credential,
            },
        )
        .unwrap();
    assert!(!assigned.replayed);
    assert_eq!(
        op_identity::sealed_id::SealedId::from_inline_ref(
            &assigned.current.record.as_ref().unwrap().sealed_id
        )
        .unwrap()
        .nextdns,
        Some(assigned_context)
    );

    let changed_context = nextdns_context("abcdef", "Laptop-2");
    let changed_credential = credential_with_nextdns(
        &assigned.current.record.as_ref().unwrap().sealed_id,
        Some(changed_context.clone()),
    );
    let changed = store
        .apply_identity_intent(
            &sid,
            "change-nextdns",
            IdentityIntent::RefreshTransportCredential {
                expected: Box::new(assigned.current.clone()),
                sealed_id: changed_credential,
            },
        )
        .unwrap();
    assert!(!changed.replayed);
    assert_eq!(
        op_identity::sealed_id::SealedId::from_inline_ref(
            &changed.current.record.as_ref().unwrap().sealed_id
        )
        .unwrap()
        .nextdns,
        Some(changed_context)
    );

    let dropped =
        credential_with_nextdns(&changed.current.record.as_ref().unwrap().sealed_id, None);
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "drop-nextdns",
                IdentityIntent::RefreshTransportCredential {
                    expected: Box::new(changed.current.clone()),
                    sealed_id: dropped,
                },
            )
            .is_err()
    );

    let unchanged = changed.current.record.as_ref().unwrap().sealed_id.clone();
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "unchanged-refresh",
                IdentityIntent::RefreshTransportCredential {
                    expected: Box::new(changed.current),
                    sealed_id: unchanged,
                },
            )
            .is_err()
    );
}

#[test]
fn row_genesis_revision_commit_together_and_anchored_fields_are_immutable() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let mut anchored = row("sid-a");
    anchored.sealed_id = "fixture-authored-SID1-bytes".into();
    anchored.session_genesis = "fixture-anchor".into();
    anchored.trace_id = "fixture-trace".into();
    let first = put(
        &store,
        "sid-a",
        "first",
        anchored.clone(),
        Some(genesis("sid-a")),
    );
    assert_eq!(first.revision, 1);
    assert_eq!(first.record, Some(anchored.clone()));
    assert_eq!(first.genesis, Some(genesis("sid-a")));
    let mut conflicting = anchored;
    conflicting.sealed_id = "substitute".into();
    assert!(
        store
            .apply_identity_intent(
                "sid-a",
                "invalid-binding",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: first.clone(),
                    record: Some(conflicting),
                    genesis: first.genesis.clone()
                }))
            )
            .is_err()
    );
    assert_eq!(store.read_identity_revision("sid-a").unwrap(), first);
    let all = store.read_identity_recovery_snapshot().unwrap();
    assert_eq!(all, [first]);
}

#[test]
fn mid_transaction_errors_do_not_commit_partial_row_genesis_or_revision() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    for point in ["after_row", "before_revision", "before_commit"] {
        let expected = store.read_identity_revision("new").unwrap();
        inject(point);
        assert!(
            store
                .apply_identity_intent(
                    "new",
                    point,
                    IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                        expected: expected.clone(),
                        record: Some(row("new")),
                        genesis: None
                    }))
                )
                .is_err()
        );
        assert_eq!(store.read_identity_revision("new").unwrap(), expected);
    }
    assert!(store.read_identity_recovery_snapshot().unwrap().is_empty());
}

#[test]
fn barrier_failure_leaves_committed_revision_recoverable_and_retry_idempotent() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let expected = store.read_identity_revision("one").unwrap();
    inject("barrier");
    assert!(
        store
            .apply_identity_intent(
                "one",
                "barrier-op",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: expected.clone(),
                    record: Some(row("one")),
                    genesis: None
                }))
            )
            .is_err()
    );
    let recovered = store.read_identity_recovery_snapshot().unwrap();
    assert_eq!(recovered[0].revision, 1);
    assert_eq!(recovered[0].operation_id, "barrier-op");
    let retried = store
        .apply_identity_intent(
            "one",
            "barrier-op",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected,
                record: Some(row("one")),
                genesis: None,
            })),
        )
        .unwrap();
    assert!(retried.replayed);
    assert_eq!(retried.current.revision, 1);
}

#[test]
fn compare_exchange_conflicts_and_delete_tombstone_prevent_stale_resurrection() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let absent = store.read_identity_revision("one").unwrap();
    let first = put(&store, "one", "create", row("one"), None);
    assert!(
        store
            .apply_identity_intent(
                "one",
                "stale",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: absent.clone(),
                    record: Some(row("one")),
                    genesis: None
                }))
            )
            .is_err()
    );
    let deletion = store
        .apply_identity_intent(
            "one",
            "delete",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: first.clone(),
                record: None,
                genesis: None,
            })),
        )
        .unwrap();
    assert_eq!(deletion.current.revision, 2);
    assert!(deletion.current.record.is_none());
    assert!(
        store
            .apply_identity_intent(
                "one",
                "resurrect",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: absent,
                    record: Some(row("one")),
                    genesis: None
                }))
            )
            .is_err()
    );
    let repeated = store
        .apply_identity_intent(
            "one",
            "delete",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: first,
                record: None,
                genesis: None,
            })),
        )
        .unwrap();
    assert!(repeated.replayed);
    assert_eq!(
        store.read_identity_recovery_snapshot().unwrap(),
        [deletion.current]
    );
}

#[test]
fn concurrent_intents_preserve_sibling_rows_and_advance_only_index() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    put(&store, "one", "create-one", row("one"), None);
    let sibling = put(&store, "two", "create-two", row("two"), None);
    let barrier = Arc::new(Barrier::new(3));
    let workers: Vec<_> = [500, 10]
        .into_iter()
        .map(|index| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store
                    .apply_identity_intent(
                        "one",
                        &format!("advance-{index}"),
                        IdentityIntent::AdvanceMutationIndex { event_id: index },
                    )
                    .unwrap();
            })
        })
        .collect();
    barrier.wait();
    for worker in workers {
        worker.join().unwrap();
    }
    let current = store.read_identity_revision("one").unwrap();
    assert_eq!(current.record.unwrap().mutation_index, 500);
    assert_eq!(current.revision, 3);
    assert_eq!(store.read_identity_revision("two").unwrap(), sibling);
    assert!(
        store
            .apply_identity_intent(
                "one",
                "overflow",
                IdentityIntent::AdvanceMutationIndex { event_id: u64::MAX }
            )
            .is_err()
    );
}

#[test]
fn recovery_rejects_corrupt_rows_instead_of_dropping_them() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let mut broken = row("bad");
    broken.instance_json = "{broken".into();
    store.put_identity_sled(&broken).unwrap(); // emulate legacy on-disk corruption
    assert!(store.read_identity_revision("bad").is_err());
    assert!(store.read_identity_recovery_snapshot().is_err());
    broken.instance_json = "[]".into();
    store.put_identity_sled(&broken).unwrap();
    assert!(store.read_identity_recovery_snapshot().is_err());
}

fn reopen(path: &Path) -> CozoGraphShuttle {
    for _ in 0..100 {
        if let Ok(store) = CozoGraphShuttle::new_persistent(path.to_path_buf()) {
            return store;
        }
        // Cozo's transaction worker may still own the RocksDB process lock.
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("persistent fixture did not release its RocksDB lock")
}

#[test]
fn synced_identity_rows_genesis_and_deletion_revision_survive_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    let committed;
    {
        let store = CozoGraphShuttle::new_persistent(path.clone()).unwrap();
        let mut anchored = row("retained");
        anchored.sealed_id = "fixture-only-SID1".into();
        anchored.session_genesis = "anchor".into();
        anchored.trace_id = "trace".into();
        anchored.principal_kind = Some("service".into());
        committed = put(
            &store,
            "retained",
            "persist",
            anchored,
            Some(genesis("retained")),
        );
        let first = put(&store, "removed", "create-removed", row("removed"), None);
        store
            .apply_identity_intent(
                "removed",
                "remove",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: first,
                    record: None,
                    genesis: None,
                })),
            )
            .unwrap();
    }
    let store = reopen(&path);
    assert_eq!(store.read_identity_revision("retained").unwrap(), committed);
    let deleted = store.read_identity_revision("removed").unwrap();
    assert_eq!(deleted.revision, 2);
    assert_eq!(deleted.operation_id, "remove");
    assert!(deleted.record.is_none());
    assert_eq!(store.read_identity_recovery_snapshot().unwrap().len(), 2);
}

#[test]
fn persistent_barrier_refuses_symlink_or_nonowned_writable_directory() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("actual");
    std::fs::create_dir(&target).unwrap();
    let link = dir.path().join("link");
    symlink(&target, &link).unwrap();
    assert!(open_persistent_directory(&link).is_err());
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(open_persistent_directory(&target).is_err());
}

#[test]
fn versioned_sessions_and_tombstones_reject_every_legacy_credential_writer() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let legacy = row("legacy");
    store.put_identity_sled(&legacy).unwrap();
    store.put_identity_genesis(&genesis("legacy")).unwrap();
    store.touch_identity_sled("legacy", 2, false).unwrap();
    let current = store.read_identity_revision("legacy").unwrap();
    assert_eq!(current.revision, 0);
    let versioned = store
        .apply_identity_intent(
            "legacy",
            "adopt",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: current.clone(),
                record: current.record,
                genesis: current.genesis,
            })),
        )
        .unwrap()
        .current;
    for deleted in [false, true] {
        let expected = if deleted {
            store
                .apply_identity_intent(
                    "legacy",
                    "delete",
                    IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                        expected: versioned.clone(),
                        record: None,
                        genesis: None,
                    })),
                )
                .unwrap()
                .current
        } else {
            versioned.clone()
        };
        assert!(store.put_identity_sled(&legacy).is_err());
        assert!(store.put_identity_genesis(&genesis("legacy")).is_err());
        assert!(store.touch_identity_sled("legacy", 3, true).is_err());
        assert!(store.delete_identity_sled("legacy").is_err());
        assert_eq!(store.read_identity_revision("legacy").unwrap(), expected);
    }
}

#[test]
fn durability_boundary_pins_actual_data_directory_and_refuses_options_override() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cozo");
    let boundary = PersistentIdentityBoundary::open(&path).unwrap();
    boundary.require_default_layout().unwrap();
    assert_eq!(
        boundary.data.metadata().unwrap().ino(),
        std::fs::metadata(path.join("data")).unwrap().ino()
    );
    std::fs::rename(path.join("data"), path.join("old-data")).unwrap();
    std::fs::create_dir(path.join("data")).unwrap();
    assert!(boundary.verify().is_err());
    std::fs::remove_dir(path.join("data")).unwrap();
    symlink(path.join("old-data"), path.join("data")).unwrap();
    assert!(PersistentIdentityBoundary::open(&path).is_err());

    let custom = dir.path().join("custom");
    std::fs::create_dir(&custom).unwrap();
    std::fs::write(
        custom.join("options"),
        b"fixture: no native database is opened",
    )
    .unwrap();
    let boundary = PersistentIdentityBoundary::open(&custom).unwrap();
    boundary.verify().unwrap();
    assert!(boundary.require_default_layout().is_err());
    // Even a newly introduced options file invalidates an otherwise pinned root.
    let ordinary = PersistentIdentityBoundary::open(&dir.path().join("ordinary")).unwrap();
    std::fs::write(ordinary.path.join("options"), b"new override").unwrap();
    assert!(ordinary.verify().is_err());
}

#[test]
fn non_utf8_database_path_is_rejected_before_any_directory_is_created() {
    use std::os::unix::ffi::OsStringExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir
        .path()
        .join(std::ffi::OsString::from_vec(vec![b'x', 0xff]));
    assert!(CozoGraphShuttle::new_persistent(path.clone()).is_err());
    assert!(!path.exists());
}

#[test]
fn bounded_recovery_events_are_strict_ordered_and_retained_after_identity_deletion() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let one = put(&store, "one", "create", row("one"), None);
    store
        .append_session_event("one", "arrival", "", "first", 10)
        .unwrap();
    store
        .append_session_event("one", "mutation", "", "second", 20)
        .unwrap();
    store
        .append_session_event("two", "arrival", "", "tie", 20)
        .unwrap();
    store
        .apply_identity_intent(
            "one",
            "delete",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: one,
                record: None,
                genesis: None,
            })),
        )
        .unwrap();
    let state = store.read_identity_recovery_state(2).unwrap();
    assert!(state.identities[0].record.is_none());
    assert_eq!(
        state
            .events
            .iter()
            .map(|event| (event.session_id.as_str(), event.seq, event.content.as_str()))
            .collect::<Vec<_>>(),
        [("one", 1, "second"), ("two", 0, "tie")]
    );
    assert_eq!(
        store.read_identity_recovery_state(3).unwrap().events.len(),
        3
    );
    assert!(
        store
            .read_identity_recovery_state(0)
            .unwrap()
            .events
            .is_empty()
    );
    assert!(store.read_identity_recovery_state(4097).is_err());
    cozo_run(&store.db,"?[session_id,seq,kind,subid,content,created_at] <- [['bad',-1,'mutation','','bad',30]] :put session_events {session_id,seq => kind,subid,content,created_at}",BTreeMap::new()).unwrap();
    assert!(store.read_identity_recovery_state(1).is_err());
}

#[test]
fn append_failure_and_overflow_do_not_claim_success_or_repeat_uncertain_event() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    inject("before_commit");
    assert!(
        store
            .append_session_event("one", "arrival", "", "aborted", 1)
            .is_err()
    );
    assert!(
        store
            .read_identity_recovery_state(10)
            .unwrap()
            .events
            .is_empty()
    );
    inject("barrier");
    assert!(
        store
            .append_session_event("one", "arrival", "", "uncertain", 2)
            .is_err()
    );
    let recovery = store.read_identity_recovery_state(10).unwrap();
    assert_eq!(recovery.events.len(), 1);
    assert_eq!(recovery.events[0].seq, 0);
    assert_eq!(recovery.events[0].content, "uncertain");
    // Explicit recovery reads committed history; it does not retry the append.
    assert_eq!(
        store.read_identity_recovery_state(10).unwrap().events.len(),
        1
    );
    cozo_run(&store.db,"?[session_id,seq,kind,subid,content,created_at] <- [[$sid,$seq,'mutation','','max',1]] :put session_events {session_id,seq => kind,subid,content,created_at}", BTreeMap::from([("sid".into(),DataValue::Str("full".into())),("seq".into(),dv_int(i64::MAX))])).unwrap();
    assert!(
        store
            .append_session_event("full", "mutation", "", "overflow", 3)
            .is_err()
    );
    assert_eq!(store.list_session_events("full", 0).unwrap().len(), 1);
}

#[test]
fn concurrent_event_appends_allocate_distinct_sequences() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let barrier = Arc::new(Barrier::new(3));
    let workers: Vec<_> = (0..2)
        .map(|i| {
            let store = store.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                store
                    .append_session_event("one", "mutation", "", &format!("event-{i}"), i + 1)
                    .unwrap()
            })
        })
        .collect();
    barrier.wait();
    let mut sequences: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    sequences.sort_unstable();
    assert_eq!(sequences, [0, 1]);
    assert_eq!(
        store.read_identity_recovery_state(10).unwrap().events.len(),
        2
    );
}

#[test]
fn actor_class_is_atomic_immutable_and_joined_without_rewriting_legacy_columns() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let legacy = row("legacy-class");
    store.put_identity_sled(&legacy).unwrap();
    let columns = cozo_run(&store.db, "::columns identity_sessions", BTreeMap::new()).unwrap();
    assert_eq!(columns.rows.len(), 16);
    let before = cozo_run(
        &store.db,
        &select(ROW_FIELDS, "identity_sessions", false),
        BTreeMap::new(),
    )
    .unwrap();
    let expected = store.read_identity_revision("legacy-class").unwrap();
    assert!(expected.record.as_ref().unwrap().principal_kind.is_none());
    let mut classified = legacy.clone();
    classified.principal_kind = Some("human".into());
    assert!(
        store.put_identity_sled(&classified).is_err(),
        "legacy API must never silently discard class"
    );
    inject("before_commit");
    assert!(
        store
            .apply_identity_intent(
                "legacy-class",
                "failed-class",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: expected.clone(),
                    record: Some(classified.clone()),
                    genesis: None,
                }))
            )
            .is_err()
    );
    assert_eq!(
        store.read_identity_revision("legacy-class").unwrap(),
        expected
    );
    let committed = store
        .apply_identity_intent(
            "legacy-class",
            "classify",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected,
                record: Some(classified.clone()),
                genesis: None,
            })),
        )
        .unwrap()
        .current;
    assert_eq!(
        store
            .get_identity_sled("legacy-class")
            .unwrap()
            .unwrap()
            .principal_kind,
        Some("human".into())
    );
    assert_eq!(
        store.list_identity_sessions().unwrap()[0].principal_kind,
        Some("human".into())
    );
    assert_eq!(
        store.read_identity_recovery_snapshot().unwrap().as_slice(),
        std::slice::from_ref(&committed)
    );
    let after = cozo_run(
        &store.db,
        &select(ROW_FIELDS, "identity_sessions", false),
        BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(before.rows, after.rows);
    assert_eq!(
        columns.rows,
        cozo_run(&store.db, "::columns identity_sessions", BTreeMap::new())
            .unwrap()
            .rows
    );
    for new_class in [
        None,
        Some("service".into()),
        Some("wireguard-principal".into()),
    ] {
        let mut changed = classified.clone();
        changed.principal_kind = new_class;
        assert!(
            store
                .apply_identity_intent(
                    "legacy-class",
                    "reclassify",
                    IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                        expected: committed.clone(),
                        record: Some(changed),
                        genesis: None,
                    }))
                )
                .is_err()
        );
        assert_eq!(
            store.read_identity_revision("legacy-class").unwrap(),
            committed
        );
    }
}

#[test]
fn private_constructor_closes_directory_traversal_before_opening_native_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity-private");
    std::fs::create_dir(&path).unwrap();
    std::fs::create_dir(path.join("data")).unwrap();
    for directory in [&path, &path.join("data")] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let store = CozoGraphShuttle::new_persistent_private(path.clone()).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(
        std::fs::metadata(path.join("data")).unwrap().mode() & 0o7777,
        0o700
    );
    let committed = put(&store, "private", "create-private", row("private"), None);
    assert_eq!(store.read_identity_revision("private").unwrap(), committed);
    // Future files may follow the process umask, but cannot be reached through
    // either private directory by group/other users. Do not mutate global umask.
    let boundary = store.identity_directory.as_ref().unwrap();
    assert!(boundary.private);
    boundary.verify().unwrap();
}

#[test]
fn generic_constructor_preserves_existing_directory_modes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("generic");
    std::fs::create_dir(&path).unwrap();
    std::fs::create_dir(path.join("data")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(path.join("data"), std::fs::Permissions::from_mode(0o750)).unwrap();
    let store = CozoGraphShuttle::new_persistent(path.clone()).unwrap();
    assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o755);
    assert_eq!(
        std::fs::metadata(path.join("data")).unwrap().mode() & 0o777,
        0o750
    );
    assert!(!store.identity_directory.as_ref().unwrap().private);
}

#[test]
fn private_constructor_refuses_symlink_and_options_before_native_open() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    let link = dir.path().join("link");
    symlink(&target, &link).unwrap();
    assert!(CozoGraphShuttle::new_persistent_private(link).is_err());
    assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o777, 0o755);
    assert!(!target.join("manifest").exists());
    let options = dir.path().join("options-root");
    std::fs::create_dir(&options).unwrap();
    std::fs::set_permissions(&options, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(options.join("options"), b"unverified WAL/data redirection").unwrap();
    let error = match CozoGraphShuttle::new_persistent_private(options.clone()) {
        Ok(_) => panic!("private store must refuse unknown storage paths"),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("private identity store refuses custom Cozo options")
    );
    assert_eq!(std::fs::metadata(&options).unwrap().mode() & 0o777, 0o700);
    assert!(
        !options.join("manifest").exists(),
        "native database open must not occur"
    );
}

#[test]
fn private_boundary_rejects_permission_drift_before_later_identity_effects() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private-drift");
    let store = CozoGraphShuttle::new_persistent_private(path.clone()).unwrap();
    let expected = store.read_identity_revision("new").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        store
            .apply_identity_intent(
                "new",
                "drift",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: expected.clone(),
                    record: Some(row("new")),
                    genesis: None,
                }))
            )
            .is_err()
    );
    assert_eq!(store.read_identity_revision("new").unwrap(), expected);
}

#[test]
fn root_repair_journal_fences_plan_operation_and_uncertain_phase() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let plan = "a".repeat(64);
    let absent = store.read_identity_revision("session").unwrap();
    store
        .apply_identity_intent(
            "session",
            "original-identity",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: absent,
                record: Some(row("session")),
                genesis: None,
            })),
        )
        .unwrap();
    let identity = store.read_identity_revision("session").unwrap();
    // Caller-authored events with a journal-like kind/content have no access
    // to the private repair fence, including after public event retention.
    store
        .append_session_event(
            "session",
            "root-repair-phase-v1",
            "mut.service.identity-sled.root.repair@v1",
            "{\"phase\":\"identity-committed\"}",
            1,
        )
        .unwrap();
    assert!(store.read_root_repair_journal("session").unwrap().is_none());
    let prepared = store
        .append_root_repair_phase("session", &plan, "original-op", "prepared", &identity, 1)
        .unwrap();
    assert_eq!(prepared.phase, "prepared");
    assert_eq!(
        store.read_root_repair_journal("session").unwrap(),
        Some(prepared)
    );
    assert!(
        store
            .append_root_repair_phase("session", &plan, "new-op", "mount-intent", &identity, 2)
            .is_err()
    );
    assert!(
        store
            .append_root_repair_phase(
                "session",
                &"b".repeat(64),
                "original-op",
                "mount-intent",
                &identity,
                2
            )
            .is_err()
    );
    let intent = store
        .append_root_repair_phase(
            "session",
            &plan,
            "original-op",
            "mount-intent",
            &identity,
            2,
        )
        .unwrap();
    assert_eq!(intent.phase, "mount-intent");
    assert!(
        store
            .append_root_repair_phase(
                "session",
                &plan,
                "original-op",
                "mount-intent",
                &identity,
                3
            )
            .is_err()
    );
    assert!(
        store
            .append_root_repair_phase(
                "session",
                &plan,
                "original-op",
                "pool-import-intent",
                &identity,
                3
            )
            .is_err()
    );
    assert_eq!(
        store.read_root_repair_journal("session").unwrap(),
        Some(intent.clone())
    );

    assert!(
        store
            .apply_identity_intent(
                "session",
                "unrelated-write",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: identity.clone(),
                    record: Some(row("session")),
                    genesis: None,
                })),
            )
            .is_err()
    );
    assert_eq!(store.read_identity_revision("session").unwrap(), identity);
    assert_eq!(
        store.read_root_repair_journal("session").unwrap(),
        Some(intent)
    );
    store
        .append_root_repair_phase("session", &plan, "original-op", "mounted", &identity, 4)
        .unwrap();
    // Revocation remains available even during a repair. Its revision change
    // prevents the old native intent from publishing a restored SID1 row.
    store
        .apply_identity_intent(
            "session",
            "revocation",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: identity.clone(),
                record: None,
                genesis: None,
            })),
        )
        .unwrap();
    assert!(
        store
            .append_root_repair_phase(
                "session",
                &plan,
                "original-op",
                "pool-import-intent",
                &identity,
                5,
            )
            .is_err()
    );
}

#[test]
fn root_repair_fence_allows_only_its_verified_final_identity_cas() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let absent = store.read_identity_revision("session").unwrap();
    store
        .apply_identity_intent(
            "session",
            "initial",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: absent,
                record: Some(row("session")),
                genesis: None,
            })),
        )
        .unwrap();
    let before = store.read_identity_revision("session").unwrap();
    let plan = "a".repeat(64);
    let stub_receipt = serde_json::json!({
        "status":"already_absent", "session_id":"session",
        "plan_sha256":plan, "operation_id":"repair-op"
    })
    .to_string();
    for (index, phase) in [
        "prepared",
        "mount-intent",
        "mounted",
        "pool-import-intent",
        "pool-ready",
        "stub-quarantine-intent",
        "stub-absent",
        "rebuild-intent",
        "rebuilt",
        "persist-intent",
        "persist-ready",
        "move-intent",
        "moved",
        "verified",
    ]
    .iter()
    .enumerate()
    {
        let row = if *phase == "stub-absent" {
            assert!(
                store
                    .append_root_repair_phase(
                        "session",
                        &plan,
                        "repair-op",
                        phase,
                        &before,
                        index as i64
                    )
                    .is_err()
            );
            let foreign_receipt = stub_receipt.replace("repair-op", "foreign-op");
            assert!(
                store
                    .append_root_repair_stub_absent(
                        "session",
                        &plan,
                        "repair-op",
                        &before,
                        index as i64,
                        &foreign_receipt,
                    )
                    .is_err()
            );
            store
                .append_root_repair_stub_absent(
                    "session",
                    &plan,
                    "repair-op",
                    &before,
                    index as i64,
                    &stub_receipt,
                )
                .unwrap()
        } else {
            store
                .append_root_repair_phase(
                    "session",
                    &plan,
                    "repair-op",
                    phase,
                    &before,
                    index as i64,
                )
                .unwrap()
        };
        assert_eq!(
            row.stub_receipt_json,
            if index >= 6 { &stub_receipt } else { "" }
        );
    }
    assert!(
        store
            .apply_identity_intent(
                "session",
                "other-op",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: before.clone(),
                    record: Some(row("session")),
                    genesis: None,
                })),
            )
            .is_err()
    );
    store
        .apply_identity_intent(
            "session",
            "repair-op-identity",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: before.clone(),
                record: Some(row("session")),
                genesis: None,
            })),
        )
        .unwrap();
    let committed = store.read_identity_revision("session").unwrap();
    let committed_repair = store
        .append_root_repair_phase(
            "session",
            &plan,
            "repair-op",
            "identity-committed",
            &committed,
            14,
        )
        .unwrap();
    assert_eq!(committed_repair.stub_receipt_json, stub_receipt);
    assert_eq!(
        store
            .read_root_repair_journal("session")
            .unwrap()
            .unwrap()
            .stub_receipt_json,
        committed_repair.stub_receipt_json
    );
}

#[test]
fn absent_seed_provision_journal_fences_native_intent_and_unrelated_identity_cas() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let sid = "new-session";
    let plan = "a".repeat(64);
    let absent = store.read_identity_revision(sid).unwrap();
    store
        .append_session_event(
            sid,
            "seed-provision-phase-v1",
            "caller",
            "{\"phase\":\"identity-committed\"}",
            1,
        )
        .unwrap();
    assert!(store.read_seed_provision_journal(sid).unwrap().is_none());
    store
        .append_seed_provision_phase(sid, &plan, "seed-op", "prepared", &absent, 1)
        .unwrap();
    assert!(
        store
            .append_seed_provision_phase(sid, &plan, "other-op", "leaf-intent", &absent, 2)
            .is_err()
    );
    assert!(
        store
            .append_seed_provision_phase(sid, &"b".repeat(64), "seed-op", "leaf-intent", &absent, 2)
            .is_err()
    );
    store
        .append_seed_provision_phase(sid, &plan, "seed-op", "leaf-intent", &absent, 2)
        .unwrap();
    assert!(
        store
            .apply_identity_intent(
                sid,
                "interloper",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: absent.clone(),
                    record: Some(row(sid)),
                    genesis: None,
                }))
            )
            .is_err()
    );
    for (index, phase) in [
        "leaf-ready",
        "persist-intent",
        "persist-ready",
        "pool-import-intent",
        "pool-ready",
        "instance-create-intent",
        "instance-ready",
        "verified",
    ]
    .iter()
    .enumerate()
    {
        store
            .append_seed_provision_phase(sid, &plan, "seed-op", phase, &absent, index as i64 + 3)
            .unwrap();
    }
    let mut committed_row = row(sid);
    committed_row.session_genesis = "genesis-anchor".into();
    store
        .apply_identity_intent(
            sid,
            "seed-op-identity",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: absent,
                record: Some(committed_row),
                genesis: Some(genesis(sid)),
            })),
        )
        .unwrap();
    let committed = store.read_identity_revision(sid).unwrap();
    let row = store
        .append_seed_provision_phase(sid, &plan, "seed-op", "identity-committed", &committed, 11)
        .unwrap();
    assert_eq!(row.committed_genesis, "genesis-anchor");
    assert_eq!(store.read_seed_provision_journal(sid).unwrap(), Some(row));
    let mut replaced = committed.record.clone().unwrap();
    replaced.btrfs_device_json = "{\"device_path\":\"/different-leaf\"}".into();
    assert!(
        store
            .apply_identity_intent(
                sid,
                "replace-leaf",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: committed,
                    record: Some(replaced),
                    genesis: Some(genesis(sid)),
                }))
            )
            .is_err()
    );
}

fn physical_fixture(store: &CozoGraphShuttle) -> IdentityPhysicalRootMigration {
    let (mut record, genesis, _) = legacy_credential_fixture();
    let sid = record.session_id.clone();
    record.btrfs_device_json = serde_json::json!({"device_path":"/old/leaf", "mount_point":"/old/persist", "btrfs_uuid":"old-fsid", "cozo_id":"retained-owner", "attached":true}).to_string();
    let absent = store.read_identity_revision(&sid).unwrap();
    for (at, phase) in [
        "prepared",
        "leaf-intent",
        "leaf-ready",
        "persist-intent",
        "persist-ready",
        "pool-import-intent",
        "pool-ready",
        "instance-create-intent",
        "instance-ready",
        "verified",
    ]
    .iter()
    .enumerate()
    {
        store
            .append_seed_provision_phase(
                &sid,
                &"a".repeat(64),
                "seed-fixture",
                phase,
                &absent,
                at as i64 + 1,
            )
            .unwrap();
    }
    store
        .apply_identity_intent(
            &sid,
            "seed-fixture-identity",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: absent,
                record: Some(record),
                genesis: Some(genesis),
            })),
        )
        .unwrap();
    let expected = store.read_identity_revision(&sid).unwrap();
    let seed = store
        .append_seed_provision_phase(
            &sid,
            &"a".repeat(64),
            "seed-fixture",
            "identity-committed",
            &expected,
            11,
        )
        .unwrap();
    let mut record = expected.record.clone().unwrap();
    record.btrfs_device_json = serde_json::json!({"device_path":"/new/leaf", "mount_point":"/new/persist", "btrfs_uuid":"new-fsid", "cozo_id":"retained-owner", "attached":true}).to_string();
    record.instance_json =
        serde_json::json!({"name":sid, "status":"Stopped", "native_uuid":"new-native"}).to_string();
    record.mutation_index += 1;
    IdentityPhysicalRootMigration {
        expected,
        record,
        expected_root_repair: None,
        expected_seed_provision: Some(seed),
        plan_sha256: "b".repeat(64),
        provenance_json: "{\"receipt\":\"kernel-proof\"}".into(),
    }
}

fn physical_submit(
    store: &CozoGraphShuttle,
    migration: IdentityPhysicalRootMigration,
) -> std::result::Result<IdentityCommit, CozoError> {
    let sid = migration.expected.session_id.clone();
    let operation = format!("physical-migrate-{}", migration.plan_sha256);
    store.apply_identity_intent(
        &sid,
        &operation,
        IdentityIntent::MigratePhysicalRoot(Box::new(migration)),
    )
}

#[test]
fn physical_migration_preserves_authority_history_and_replays() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let migration = physical_fixture(&store);
    let sid = migration.expected.session_id.clone();
    let old = migration.expected.clone();
    let committed = physical_submit(&store, migration).unwrap();
    let receipt = store.read_physical_root_migration(&sid).unwrap().unwrap();
    assert_eq!(receipt.committed_revision, old.revision + 1);
    assert_eq!(committed.current.genesis, old.genesis);
    let mut preserved = committed.current.record.clone().unwrap();
    preserved
        .btrfs_device_json
        .clone_from(&old.record.as_ref().unwrap().btrfs_device_json);
    preserved
        .instance_json
        .clone_from(&old.record.as_ref().unwrap().instance_json);
    preserved.mutation_index -= 1;
    assert_eq!(Some(preserved), old.record);
    let old_seed = store.read_seed_provision_journal(&sid).unwrap();
    let replay = IdentityPhysicalRootMigration {
        expected: old.clone(),
        record: committed.current.record.clone().unwrap(),
        expected_root_repair: None,
        expected_seed_provision: old_seed.clone(),
        plan_sha256: receipt.plan_sha256.clone(),
        provenance_json: receipt.provenance_json.clone(),
    };
    assert!(physical_submit(&store, replay).unwrap().replayed);
    assert_eq!(store.read_seed_provision_journal(&sid).unwrap(), old_seed);
    let history = cozo_run(&store.db, "?[old_btrfs_device_json,old_instance_json,old_journals_json] := *identity_physical_root_history{session_id,old_btrfs_device_json,old_instance_json,old_journals_json}", BTreeMap::new()).unwrap();
    assert_eq!(history.rows.len(), 1);
    assert_eq!(
        string(&history.rows[0], 0).unwrap(),
        old.record.as_ref().unwrap().btrfs_device_json
    );
    assert_eq!(
        string(&history.rows[0], 1).unwrap(),
        old.record.as_ref().unwrap().instance_json
    );
    assert!(
        string(&history.rows[0], 2)
            .unwrap()
            .contains("identity-committed")
    );
    let inventory = store
        .inspect_identity_inventory(crate::IdentityInventoryQuery {
            after_session_id: None,
            limit: 50,
        })
        .unwrap();
    assert_eq!(
        inventory.entries[0].physical_root_migration_revision,
        Some(committed.current.revision)
    );
    let public = serde_json::to_string(&inventory).unwrap();
    assert!(
        !public.contains("kernel-proof")
            && !public.contains("retained-owner")
            && !public.contains("SID1")
    );
    for changed in ["device", "instance"] {
        let mut row = committed.current.record.clone().unwrap();
        if changed == "device" {
            row.btrfs_device_json = "{}".into();
        } else {
            row.instance_json = "{}".into();
        }
        assert!(
            store
                .apply_identity_intent(
                    &sid,
                    "ordinary-overwrite",
                    IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                        expected: committed.current.clone(),
                        record: Some(row),
                        genesis: committed.current.genesis.clone()
                    }))
                )
                .is_err()
        );
    }
}

#[test]
fn physical_migration_rejects_changed_authority_journal_and_overflow() {
    for change in [
        "key",
        "sid1",
        "principal",
        "active",
        "last-seen",
        "cozo",
        "journal",
        "oversize",
        "index",
    ] {
        let store = CozoGraphShuttle::new_in_memory().unwrap();
        let mut migration = physical_fixture(&store);
        let old = migration.expected.clone();
        match change {
            "key" => migration.record.wireguard_pubkey = "other".into(),
            "sid1" => migration.record.sealed_id = "other".into(),
            "principal" => migration.record.principal_kind = Some("service".into()),
            "active" => migration.record.active = !migration.record.active,
            "last-seen" => migration.record.last_seen_at += 1,
            "cozo" => {
                migration.record.btrfs_device_json = migration
                    .record
                    .btrfs_device_json
                    .replace("retained-owner", "new-owner")
            }
            "journal" => {
                migration
                    .expected_seed_provision
                    .as_mut()
                    .unwrap()
                    .plan_sha256 = "c".repeat(64)
            }
            "oversize" => migration.provenance_json = "x".repeat(65537),
            "index" => migration.record.mutation_index = i64::MAX,
            _ => unreachable!(),
        }
        assert!(physical_submit(&store, migration).is_err(), "{change}");
        assert_eq!(store.read_identity_revision(&old.session_id).unwrap(), old);
        assert!(
            store
                .read_physical_root_migration(&old.session_id)
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn physical_migration_rolls_back_receipt_and_identity_together() {
    for point in ["after_row", "before_revision", "before_commit"] {
        let store = CozoGraphShuttle::new_in_memory().unwrap();
        let migration = physical_fixture(&store);
        let old = migration.expected.clone();
        inject(point);
        assert!(physical_submit(&store, migration).is_err());
        assert_eq!(store.read_identity_revision(&old.session_id).unwrap(), old);
        assert!(
            store
                .read_physical_root_migration(&old.session_id)
                .unwrap()
                .is_none()
        );
        assert!(
            cozo_run(
                &store.db,
                "?[session_id] := *identity_physical_root_history{session_id}",
                BTreeMap::new()
            )
            .unwrap()
            .rows
            .is_empty()
        );
    }
}

#[test]
fn physical_migration_refuses_conflict_incomplete_history_and_repeat() {
    for failure in ["revision", "incomplete", "absent"] {
        let store = CozoGraphShuttle::new_in_memory().unwrap();
        let mut migration = physical_fixture(&store);
        let sid = migration.expected.session_id.clone();
        match failure {
            "revision" => {
                store
                    .apply_identity_intent(
                        &sid,
                        "advance",
                        IdentityIntent::AdvanceMutationIndex { event_id: 99 },
                    )
                    .unwrap();
            }
            "incomplete" => {
                cozo_run(&store.db, "?[session_id,phase] <- [[$sid,'verified']] :update identity_seed_provisions {session_id => phase}", sid_params(&sid)).unwrap();
                migration.expected_seed_provision.as_mut().unwrap().phase = "verified".into();
            }
            "absent" => {
                migration.expected_seed_provision = None;
            }
            _ => unreachable!(),
        }
        let before = store.read_identity_revision(&sid).unwrap();
        assert!(physical_submit(&store, migration).is_err(), "{failure}");
        assert_eq!(store.read_identity_revision(&sid).unwrap(), before);
        assert!(store.read_physical_root_migration(&sid).unwrap().is_none());
    }
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let migration = physical_fixture(&store);
    let old = migration.expected.clone();
    let seed = migration.expected_seed_provision.clone();
    let commit = physical_submit(&store, migration).unwrap();
    let mut replay = IdentityPhysicalRootMigration {
        expected: old,
        record: commit.current.record.clone().unwrap(),
        expected_root_repair: None,
        expected_seed_provision: seed.clone(),
        plan_sha256: "b".repeat(64),
        provenance_json: "{\"receipt\":\"kernel-proof\"}".into(),
    };
    replay.expected.operation_id = "fabricated-old-op".into();
    assert!(physical_submit(&store, replay).is_err());
    let mut second = commit.current.record.clone().unwrap();
    second.btrfs_device_json = second.btrfs_device_json.replace("new-fsid", "another-fsid");
    second.mutation_index += 1;
    assert!(
        physical_submit(
            &store,
            IdentityPhysicalRootMigration {
                expected: commit.current,
                record: second,
                expected_root_repair: None,
                expected_seed_provision: seed,
                plan_sha256: "c".repeat(64),
                provenance_json: "{}".into()
            }
        )
        .is_err()
    );
}

#[test]
fn v2_shared_human_receipt_reads_and_permits_later_cas() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let migration = physical_fixture(&store);
    let sid = migration.expected.session_id.clone();
    let committed = physical_submit(&store, migration).unwrap();
    // Reshape the committed receipt into the version-2 shared-human shape the
    // own-human migration release commits: the provenance is the closed v2
    // plan and the per-human instance binding is retired (empty column).
    let v2_provenance = serde_json::json!({
        "version": 2,
        "session_id": sid,
        "shared_runtime_session_id": "00000000-0000-4000-8000-00000000000c",
        "binding": {"device_path": "/dev/fixture-leaf", "mount_point": "/mnt/fixture/@identity/x", "btrfs_uuid": "00000000-0000-4000-8000-00000000000a", "cozo_id": "retained-owner", "attached": true},
    })
    .to_string();
    rewrite_receipt_row(&store, &sid, committed.current.revision, "", &v2_provenance);
    let receipt = store.read_physical_root_migration(&sid).unwrap().unwrap();
    assert_eq!(receipt.instance_json, "");
    // The startup schema-hash refresh is the first later CAS on the session;
    // an instance-less v2 human must not have it blocked by the receipt.
    let expected = store.read_identity_revision(&sid).unwrap();
    let mut genesis = expected.genesis.clone().unwrap();
    genesis.schema_content_hash = "f".repeat(64);
    let operation_id = format!("refresh-schema-hash-v2-{}", "9".repeat(16));
    store
        .apply_identity_intent(
            &sid,
            &operation_id,
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: expected.clone(),
                record: expected.record.clone(),
                genesis: Some(genesis.clone()),
            })),
        )
        .unwrap();
    assert_eq!(
        store.read_identity_revision(&sid).unwrap().genesis,
        Some(genesis)
    );
}

#[test]
fn non_v2_receipt_with_empty_instance_still_fails_closed() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let migration = physical_fixture(&store);
    let sid = migration.expected.session_id.clone();
    let committed = physical_submit(&store, migration).unwrap();
    for (label, provenance) in [
        (
            "v1",
            serde_json::json!({"receipt": "kernel-proof"}).to_string(),
        ),
        (
            "v2-foreign-session",
            serde_json::json!({"version": 2, "session_id": "00000000-0000-4000-8000-00000000000b"})
                .to_string(),
        ),
    ] {
        rewrite_receipt_row(&store, &sid, committed.current.revision, "", &provenance);
        let error = store.read_physical_root_migration(&sid).unwrap_err();
        assert!(
            format!("{error:#}").contains("invalid physical migration document"),
            "{label}: {error:#}"
        );
    }
}

fn rewrite_receipt_row(
    store: &CozoGraphShuttle,
    sid: &str,
    committed_revision: u64,
    instance_json: &str,
    provenance_json: &str,
) {
    cozo_run(
        &store.db,
        "?[session_id,plan_sha256,operation_id,expected_revision,committed_revision,btrfs_device_json,instance_json,provenance_json] <- [[$sid,$plan,$op,$expected,$committed,$device,$instance,$provenance]] :put identity_physical_root_migrations {session_id => plan_sha256,operation_id,expected_revision,committed_revision,btrfs_device_json,instance_json,provenance_json}",
        BTreeMap::from([
            ("sid".into(), DataValue::Str(sid.into())),
            ("plan".into(), DataValue::Str("b".repeat(64).into())),
            (
                "op".into(),
                DataValue::Str(format!("physical-migrate-{}", "b".repeat(64)).into()),
            ),
            (
                "expected".into(),
                dv_int((committed_revision - 1) as i64),
            ),
            ("committed".into(), dv_int(committed_revision as i64)),
            (
                "device".into(),
                DataValue::Str(
                    serde_json::json!({"device_path": "/dev/fixture-leaf", "mount_point": "/mnt/fixture", "btrfs_uuid": "00000000-0000-4000-8000-00000000000a", "cozo_id": "retained-owner", "attached": true})
                        .to_string()
                        .into(),
                ),
            ),
            ("instance".into(), DataValue::Str(instance_json.into())),
            ("provenance".into(), DataValue::Str(provenance_json.into())),
        ]),
    )
    .unwrap();
}

#[test]
fn physical_migration_survives_private_persistent_reopen_and_power_updates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("private");
    let (sid, receipt) = {
        let store = CozoGraphShuttle::new_persistent_private(path.clone()).unwrap();
        let migration = physical_fixture(&store);
        let sid = migration.expected.session_id.clone();
        let current = physical_submit(&store, migration).unwrap().current;
        let mut record = current.record.clone().unwrap();
        let mut instance: Value = serde_json::from_str(&record.instance_json).unwrap();
        instance["status"] = Value::String("Running".into());
        record.instance_json = instance.to_string();
        store
            .apply_identity_intent(
                &sid,
                "power-observation",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: current.clone(),
                    record: Some(record),
                    genesis: current.genesis,
                })),
            )
            .unwrap();
        let receipt = store.read_physical_root_migration(&sid).unwrap().unwrap();
        (sid, receipt)
    };
    let store = reopen(&path);
    assert_eq!(
        store.read_physical_root_migration(&sid).unwrap(),
        Some(receipt.clone())
    );
    let row = store.read_identity_revision(&sid).unwrap().record.unwrap();
    assert!(physical_root_instance_binding_matches(
        &receipt.instance_json,
        &row.instance_json
    ));
    assert_eq!(
        store
            .read_seed_provision_journal(&sid)
            .unwrap()
            .unwrap()
            .phase,
        "identity-committed"
    );
}

#[test]
fn physical_migration_power_readback_cannot_relax_native_security() {
    let pinned = serde_json::json!({"name":"identity", "status":"Stopped", "status_code":102,
        "config":{"volatile.last_state.power":"STOPPED", "security.privileged":"false", "volatile.last_state.idmap":"pinned"},
        "expanded_config":{"volatile.last_state.power":"STOPPED", "security.nesting":"false"}});
    let mut running = pinned.clone();
    running["status"] = Value::String("Running".into());
    running["status_code"] = Value::from(103);
    for field in ["config", "expanded_config"] {
        running[field]["volatile.last_state.power"] = Value::String("RUNNING".into());
    }
    assert!(physical_root_instance_binding_matches(
        &pinned.to_string(),
        &running.to_string()
    ));
    for (field, key, replacement) in [
        ("config", "volatile.last_state.power", "STOPPED"),
        ("config", "volatile.last_state.idmap", "changed"),
        ("config", "security.privileged", "true"),
        ("expanded_config", "security.nesting", "true"),
    ] {
        let mut changed = running.clone();
        changed[field][key] = Value::String(replacement.into());
        assert!(
            !physical_root_instance_binding_matches(&pinned.to_string(), &changed.to_string()),
            "{key}"
        );
    }
}

#[test]
fn anchored_genesis_may_refresh_schema_content_hash_only() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (mut row, mut genesis, sealed) = legacy_credential_fixture();
    row.sealed_id = sealed;
    let sid = row.session_id.clone();
    let first = put(
        &store,
        &sid,
        "seed-hash",
        row.clone(),
        Some(genesis.clone()),
    );
    genesis.schema_content_hash = "compiled-schema-hash-v4.3".into();
    let refreshed = store
        .apply_identity_intent(
            &sid,
            "refresh-schema-hash",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected: first.clone(),
                record: Some(row.clone()),
                genesis: Some(genesis.clone()),
            })),
        )
        .unwrap();
    assert_eq!(
        refreshed
            .current
            .genesis
            .as_ref()
            .unwrap()
            .schema_content_hash,
        "compiled-schema-hash-v4.3"
    );
    // Non-hash genesis drift is still rejected.
    genesis.catalog_hash_at_arrival = "tampered".into();
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "tamper-catalog-hash",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: refreshed.current,
                    record: Some(row),
                    genesis: Some(genesis),
                })),
            )
            .is_err()
    );
}

fn clean_provision_fixture(expected: IdentityRevision) -> IdentityCleanProvision {
    let old = expected.record.as_ref().unwrap();
    let mut genesis = expected.genesis.clone().unwrap();
    genesis.arrival_timestamp += 100;
    genesis.chain_head_at_arrival = "fresh-chain".into();
    genesis.catalog_hash_at_arrival = "fresh-catalog".into();
    genesis.schema_content_hash = "current-shape".into();
    let mut claims = op_identity::sealed_id::SealedId::from_inline_ref(&old.sealed_id).unwrap();
    claims.session_genesis = "ef".repeat(32);
    claims.trace_id = "01".repeat(16);
    claims.arrival_timestamp = genesis.arrival_timestamp;
    claims.issued_at = genesis.arrival_timestamp;
    claims.chain_head_at_arrival = genesis.chain_head_at_arrival.clone();
    claims.catalog_hash_at_arrival = genesis.catalog_hash_at_arrival.clone();
    claims.head_timestamp_at_arrival = genesis.head_timestamp_at_arrival;
    let record = IdentitySledRecord {
        session_id: old.session_id.clone(), wireguard_pubkey: old.wireguard_pubkey.clone(),
        interface: String::new(), peer_ip: String::new(), mutation_index: 0,
        session_genesis: claims.session_genesis.clone(), trace_id: claims.trace_id.clone(),
        schema_version: 3, vector_id: String::new(), sealed_id: claims.to_inline_ref().unwrap(),
        principal_kind: Some("service".into()),
        org_relation_json: String::new(),
        btrfs_device_json: serde_json::json!({"cozo_id":old.session_id,"attached":true,"device_path":"/fresh/leaf","mount_point":"/fresh/volume","btrfs_uuid":"00000000-0000-4000-8000-000000000009"}).to_string(),
        instance_json: serde_json::json!({"name":CONTROL_PLANE_NATIVE_NAME,"type":"container","status":"Stopped","status_code":102,"config":{"volatile.uuid":"00000000-0000-4000-8000-000000000008"},"expanded_config":{},"devices":[],"expanded_devices":[]}).to_string(),
        session_started_at: 110, last_seen_at: 110, active: false, expires_at: 0,
    };
    let provenance_json = serde_json::json!({"version":2,"session_id":old.session_id,"wireguard_pubkey":old.wireguard_pubkey}).to_string();
    IdentityCleanProvision {
        expected,
        record,
        genesis,
        plan_sha256: "e".repeat(64),
        provenance_json,
    }
}

#[test]
fn clean_provision_fresh_same_key_atomic_history_and_replay() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (old, genesis, _) = legacy_credential_fixture();
    let sid = old.session_id.clone();
    let expected = put(&store, &sid, "old-generation", old.clone(), Some(genesis));
    let unrelated = put(
        &store,
        "unrelated",
        "unrelated-create",
        row("unrelated"),
        None,
    );
    let intent = clean_provision_fixture(expected.clone());
    let record = intent.record.clone();
    let new_genesis = intent.genesis.clone();
    let operation = format!("clean-provision-{}", intent.plan_sha256);
    let committed = store
        .apply_identity_intent(
            &sid,
            &operation,
            IdentityIntent::CleanProvision(Box::new(intent)),
        )
        .unwrap();
    assert!(!committed.replayed);
    assert_eq!(committed.current.record.as_ref(), Some(&record));
    assert_eq!(committed.current.genesis.as_ref(), Some(&new_genesis));
    assert_eq!(committed.current.revision, expected.revision + 1);
    assert_eq!(
        store.read_identity_revision("unrelated").unwrap(),
        unrelated
    );
    let receipt = store.read_clean_provision(&sid).unwrap().unwrap();
    assert_eq!(receipt.committed_revision, committed.current.revision);
    let history = cozo_run(&store.db, "?[old_revision_json] := *identity_clean_provisions{session_id,old_revision_json}, session_id = $sid", sid_params(&sid)).unwrap();
    let retained: IdentityRevision =
        serde_json::from_str(&string(&history.rows[0], 0).unwrap()).unwrap();
    assert_eq!(retained, expected);
    let replay = store
        .apply_identity_intent(
            &sid,
            &operation,
            IdentityIntent::CleanProvision(Box::new(clean_provision_fixture(expected))),
        )
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.current, committed.current);
    let mut changed = record;
    changed.instance_json = changed.instance_json.replace(CONTROL_PLANE_NATIVE_NAME, "foreign");
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "unsafe-rebind",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: committed.current,
                    record: Some(changed),
                    genesis: Some(new_genesis),
                }))
            )
            .is_err()
    );
}

#[test]
fn clean_provision_failure_rolls_back_receipt_and_record() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (old, genesis, _) = legacy_credential_fixture();
    let sid = old.session_id.clone();
    let expected = put(&store, &sid, "old-generation", old, Some(genesis));
    let intent = clean_provision_fixture(expected.clone());
    let operation = format!("clean-provision-{}", intent.plan_sha256);
    inject("before_commit");
    assert!(
        store
            .apply_identity_intent(
                &sid,
                &operation,
                IdentityIntent::CleanProvision(Box::new(intent))
            )
            .is_err()
    );
    assert_eq!(store.read_identity_revision(&sid).unwrap(), expected);
    assert!(store.read_clean_provision(&sid).unwrap().is_none());
    let mut foreign = clean_provision_fixture(expected.clone());
    foreign.record.wireguard_pubkey = "foreign".into();
    assert!(
        store
            .apply_identity_intent(
                &sid,
                &operation,
                IdentityIntent::CleanProvision(Box::new(foreign))
            )
            .is_err()
    );
    let mut stale = clean_provision_fixture(expected.clone());
    stale.expected.revision += 1;
    assert!(
        store
            .apply_identity_intent(
                &sid,
                &operation,
                IdentityIntent::CleanProvision(Box::new(stale))
            )
            .is_err()
    );
    assert_eq!(store.read_identity_revision(&sid).unwrap(), expected);
}

#[test]
fn clean_provision_accepts_only_explicit_deletion_tombstone() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (old, genesis, _) = legacy_credential_fixture();
    let sid = old.session_id.clone();
    let expected = put(&store, &sid, "before-explicit-delete", old, Some(genesis));
    let mut intent = clean_provision_fixture(expected.clone());
    let deleted = store
        .apply_identity_intent(
            &sid,
            &format!("delete-provision-{sid}-{}", expected.revision),
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected,
                record: None,
                genesis: None,
            })),
        )
        .unwrap()
        .current;
    assert!(deleted.record.is_none());
    assert!(deleted.genesis.is_none());
    intent.expected = deleted.clone();
    let mut provenance: Value = serde_json::from_str(&intent.provenance_json).unwrap();
    provenance["version"] = serde_json::json!(3);
    intent.provenance_json = provenance.to_string();
    let operation = format!("clean-provision-{}", intent.plan_sha256);
    let committed = store
        .apply_identity_intent(
            &sid,
            &operation,
            IdentityIntent::CleanProvision(Box::new(intent)),
        )
        .unwrap();
    assert_eq!(committed.current.revision, deleted.revision + 1);
    assert_eq!(committed.current.record.as_ref().unwrap().mutation_index, 0);
    assert!(!committed.current.record.as_ref().unwrap().active);

    let expected = committed.current;
    let mut rejected = clean_provision_fixture(expected.clone());
    let tombstone = store
        .apply_identity_intent(
            &sid,
            "ordinary-delete",
            IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                expected,
                record: None,
                genesis: None,
            })),
        )
        .unwrap()
        .current;
    rejected.expected = tombstone.clone();
    rejected.plan_sha256 = "f".repeat(64);
    assert!(
        store
            .apply_identity_intent(
                &sid,
                &format!("clean-provision-{}", rejected.plan_sha256),
                IdentityIntent::CleanProvision(Box::new(rejected))
            )
            .is_err()
    );
    assert_eq!(store.read_identity_revision(&sid).unwrap(), tombstone);
}

fn container_rename_fixture(
    store: &CozoGraphShuttle,
) -> (IdentityRevision, ContainerRenameRequest, String, String) {
    let (mut record, genesis, _) = legacy_credential_fixture();
    record.principal_kind = Some("service".into());
    let native_uuid = "00000000-0000-4000-8000-000000000077";
    let config = serde_json::json!({
        "volatile.uuid": native_uuid,
        "user.opdbus.session_id": record.session_id,
        "user.opdbus.wireguard_public_key": record.wireguard_pubkey,
        "security.privileged": "true"
    });
    let native = serde_json::json!({
        "name":"3tchedChatbot", "type":"container", "status":"Stopped", "status_code":102,
        "config":config, "expanded_config":config, "devices":[{"name":"persist","device":{"source":"/retained/old-name.img"}}]
    });
    record.instance_json = native.to_string();
    record.btrfs_device_json =
        serde_json::json!({"device_path":"/retained/old-name.img","btrfs_uuid":"retained-fsid"})
            .to_string();
    let request = ContainerRenameRequest {
        operation_id: "00000000-0000-4000-8000-000000000078".into(),
        session_id: record.session_id.clone(),
        native_uuid: native_uuid.into(),
        old_name: "3tchedChatbot".into(),
        new_name: CONTROL_PLANE_NATIVE_NAME.into(),
        actor_id: "existing-owner".into(),
        caller_session: "owner-session".into(),
        caller_genesis: "owner-genesis".into(),
        schema_hash: "a".repeat(64),
    };
    let expected = put(
        store,
        &request.session_id,
        "before-rename",
        record,
        Some(genesis),
    );
    let mut after = native.clone();
    after["name"] = request.new_name.clone().into();
    for field in ["config", "expanded_config"] {
        after[field]["volatile.apply_template"] = "rename".into();
        after[field]["volatile.cloud-init.instance-id"] =
            "00000000-0000-4000-8000-000000000079".into();
    }
    (expected, request, native.to_string(), after.to_string())
}

#[test]
fn container_rename_persists_one_post_permission_and_preserves_identity() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    let (original, request, before, after, completed) = {
        let store = CozoGraphShuttle::new_persistent_private(path.clone()).unwrap();
        let (expected, request, before, after) = container_rename_fixture(&store);
        let names = vec![request.old_name.clone()];
        for target in ["3tchedCockpitBot", "other"] {
            let mut denied = request.clone();
            denied.new_name = target.into();
            assert!(
                store
                    .begin_container_rename(denied, &expected, before.clone(), &names)
                    .is_err()
            );
        }
        let (intent, fresh) = store
            .begin_container_rename(request.clone(), &expected, before.clone(), &names)
            .unwrap();
        assert!(fresh);
        assert!(
            store
                .container_rename_name_reserved(&request.old_name)
                .unwrap()
        );
        assert!(
            store
                .container_rename_name_reserved(&request.new_name)
                .unwrap()
        );
        assert_eq!(
            store
                .begin_container_rename(request.clone(), &expected, before.clone(), &names)
                .unwrap(),
            (intent.clone(), false)
        );
        assert!(
            store
                .apply_identity_intent(
                    &request.session_id,
                    "unrelated",
                    IdentityIntent::AdvanceMutationIndex { event_id: 100 }
                )
                .is_err()
        );
        let mut other_owner = request.clone();
        other_owner.caller_genesis = "other".into();
        assert!(
            store
                .begin_container_rename(other_owner, &expected, before.clone(), &names)
                .is_err()
        );
        let mut wrong: Value = serde_json::from_str(&after).unwrap();
        wrong["config"]["volatile.uuid"] = "00000000-0000-4000-8000-000000000080".into();
        let operation = format!("rename-{}", request.operation_id);
        assert!(
            store
                .apply_identity_intent(
                    &request.session_id,
                    &operation,
                    IdentityIntent::RenameContainer {
                        journal: Box::new(intent.clone()),
                        native_after_json: wrong.to_string()
                    }
                )
                .is_err()
        );
        assert_eq!(
            store.read_container_rename(&request.session_id).unwrap(),
            Some(intent.clone())
        );
        inject("before_commit");
        assert!(
            store
                .apply_identity_intent(
                    &request.session_id,
                    &operation,
                    IdentityIntent::RenameContainer {
                        journal: Box::new(intent.clone()),
                        native_after_json: after.clone()
                    }
                )
                .is_err()
        );
        assert_eq!(
            store.read_identity_revision(&request.session_id).unwrap(),
            expected
        );
        assert_eq!(
            store.read_container_rename(&request.session_id).unwrap(),
            Some(intent.clone())
        );
        let committed = store
            .apply_identity_intent(
                &request.session_id,
                &operation,
                IdentityIntent::RenameContainer {
                    journal: Box::new(intent),
                    native_after_json: after.clone(),
                },
            )
            .unwrap()
            .current;
        let mut unchanged = expected.record.clone().unwrap();
        unchanged.instance_json = after.clone();
        unchanged.mutation_index += 1;
        assert_eq!(committed.record.as_ref(), Some(&unchanged));
        assert_eq!(committed.genesis, expected.genesis);
        assert_eq!(
            store
                .identity_instance_with_current_name(&request.session_id, &before)
                .unwrap(),
            after
        );
        let mut rollback = unchanged;
        rollback.instance_json = before.clone();
        assert!(
            store
                .apply_identity_intent(
                    &request.session_id,
                    "unowned-name-edit",
                    IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                        expected: committed.clone(),
                        record: Some(rollback),
                        genesis: committed.genesis.clone()
                    }))
                )
                .is_err()
        );
        (expected, request, before, after, committed)
    };
    let store = reopen(&path);
    let intent = store
        .read_container_rename(&request.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(intent.native_before_json, before);
    assert_eq!(intent.native_after_json, after);
    assert_eq!(intent.committed_revision, completed.revision);
    assert_eq!(
        store.read_identity_revision(&request.session_id).unwrap(),
        completed
    );
    let (_, fresh) = store
        .begin_container_rename(request, &original, before, &[])
        .unwrap();
    assert!(!fresh, "reopen cannot authorize another native POST");
}

#[test]
fn container_rename_native_proof_pins_identity_and_storage() {
    let dir = tempfile::tempdir().unwrap();
    let store = CozoGraphShuttle::new_persistent_private(dir.path().join("identity")).unwrap();
    let (_, request, before, after) = container_rename_fixture(&store);
    assert!(container_rename_native_matches(
        &before,
        &after,
        &request.new_name
    ));
    for (field, key) in [
        ("config", "volatile.uuid"),
        ("config", "user.opdbus.session_id"),
        ("config", "user.opdbus.wireguard_public_key"),
        ("expanded_config", "security.privileged"),
    ] {
        let mut wrong: Value = serde_json::from_str(&after).unwrap();
        wrong[field][key] = "changed".into();
        assert!(!container_rename_native_matches(
            &before,
            &wrong.to_string(),
            &request.new_name
        ));
    }
    let mut wrong: Value = serde_json::from_str(&after).unwrap();
    wrong["devices"][0]["device"]["source"] = "/replacement.img".into();
    assert!(!container_rename_native_matches(
        &before,
        &wrong.to_string(),
        &request.new_name
    ));
    let mut wrong: Value = serde_json::from_str(&after).unwrap();
    wrong["config"]["volatile.apply_template"] = "copy".into();
    assert!(!container_rename_native_matches(
        &before,
        &wrong.to_string(),
        &request.new_name
    ));
}

struct HumanAttachment {
    binding: DesktopBinding,
    expected: IdentityRevision,
    record: IdentitySledRecord,
    plan: Value,
}

impl HumanAttachment {
    fn new(store: &CozoGraphShuttle, key: &str) -> Self {
        let (mut record, genesis, _) = credential_fixture_for(key);
        record.instance_json.clear();
        record.btrfs_device_json.clear();
        let binding = DesktopBinding {
            session_id: record.session_id.clone(),
            session_genesis: record.session_genesis.clone(),
            principal_id: op_identity::session::derive_principal_id(key),
            native_uuid: "cc84a2d6-acc8-4327-b80b-9c243d6eda6e".into(),
        };
        let sid = &binding.session_id;
        let expected = put(store, sid, "issued-human", record.clone(), Some(genesis));
        let config = serde_json::json!({
            "volatile.uuid":binding.native_uuid, "user.opdbus.session_id":sid,
            "user.opdbus.wireguard_public_key":key, "security.privileged":"false",
            "security.nesting":"false", "security.idmap.isolated":"true"
        });
        let instance = serde_json::json!({
            "name":"Jeremy","type":"container","status":"Running",
            "config":config, "expanded_config":config,
            "devices":[{"name":"root","device":{"type":"disk","pool":"3tched-pool"}},
                {"name":"sled","device":{"type":"disk","pool":"3tched-pool","source":format!("identity-{sid}"),"path":"/agent/user","readonly":"true"}}]
        });
        record.instance_json = instance.to_string();
        let plan = serde_json::json!({
            "version":5,"creation_mode":"attach_existing_human","session_id":sid,
            "wireguard_pubkey":key,"caller_session_id":sid,"caller_principal_id":binding.principal_id,
            "caller_genesis":binding.session_genesis,"parent_principal_id":null,"creation_operation_id":null,
            "expected_revision":expected.revision,"expected_revision_operation_id":expected.operation_id,
            "instance":instance
        });
        Self {
            binding,
            expected,
            record,
            plan,
        }
    }

    fn attach(&self, store: &CozoGraphShuttle) -> Result<IdentityCommit, CozoError> {
        self.attach_plan(store, "d".repeat(64))
    }

    fn attach_plan(
        &self,
        store: &CozoGraphShuttle,
        plan_sha256: String,
    ) -> Result<IdentityCommit, CozoError> {
        store.apply_identity_intent(
            &self.binding.session_id,
            &format!("native-attachment-{plan_sha256}"),
            IdentityIntent::AttachNativeContainer(Box::new(IdentityCleanProvision {
                expected: self.expected.clone(),
                record: self.record.clone(),
                genesis: self.expected.genesis.clone().unwrap(),
                plan_sha256,
                provenance_json: self.plan.to_string(),
            })),
        )
    }
}

#[test]
fn native_human_attachment_is_atomic_credential_preserving_and_replayable() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let mut human = HumanAttachment::new(&store, HUMAN_KEY);
    let binding = &human.binding;
    let sid = &binding.session_id;
    let credential = std::mem::replace(&mut human.record.sealed_id, "replacement".into());
    assert!(human.attach(&store).is_err());
    human.record.sealed_id = credential;
    human.plan["desktop_mode"] = "on_demand".into();
    inject("before_commit");
    assert!(human.attach(&store).is_err());
    assert_eq!(store.read_identity_revision(sid).unwrap(), human.expected);
    assert!(store.read_clean_provision(sid).unwrap().is_none());

    // A failed opt-in cannot survive independently of the adoption. Omitted
    // mode on a newly committed V5 plan is Off, without rewriting the plan.
    human.plan.as_object_mut().unwrap().remove("desktop_mode");
    let committed = human.attach(&store).unwrap();
    assert_eq!(committed.current.record.as_ref(), Some(&human.record));
    assert_eq!(committed.current.genesis, human.expected.genesis);
    assert_eq!(
        committed.current.record.as_ref().unwrap().sealed_id,
        human.expected.record.as_ref().unwrap().sealed_id
    );
    let receipt = store.read_clean_provision(sid).unwrap().unwrap();
    assert_eq!(receipt.provenance_json, human.plan.to_string());
    let initial = store.read_desktop_policy(binding).unwrap().unwrap();
    assert_eq!(initial.mode, DesktopMode::Off);
    assert!(!initial.stop_pending);
    let changed = store
        .set_desktop_mode(binding, &human.record.sealed_id, initial.revision, DesktopMode::OnDemand, None, false)
        .unwrap();
    assert!(human.attach(&store).unwrap().replayed);
    human.plan["desktop_mode"] = "on_demand".into();
    assert!(human.attach(&store).is_err());
    assert_eq!(store.read_identity_revision(sid).unwrap(), committed.current);
    assert_eq!(store.read_desktop_policy(binding).unwrap(), Some(changed));
    assert_eq!(store.read_clean_provision(sid).unwrap(), Some(receipt));

    // Even after the last operation ID advances, the original digest cannot
    // be reused with a new choice. A distinct authorized reattachment can
    // refresh the native receipt, but must not overwrite the pending stop.
    let session = DesktopGeneration::Running("session-1".into());
    store
        .reconcile_desktop_generation(binding, 2, None, Some(session.clone()))
        .unwrap();
    let pending = store
        .set_desktop_mode(binding, &human.record.sealed_id, 2, DesktopMode::Off, Some(session), true)
        .unwrap();
    human.expected = store
        .apply_identity_intent(
            sid,
            "ledger",
            IdentityIntent::AdvanceMutationIndex { event_id: 8 },
        )
        .unwrap()
        .current;
    human.record = human.expected.record.clone().unwrap();
    human.plan["expected_revision"] = human.expected.revision.into();
    human.plan["expected_revision_operation_id"] = human.expected.operation_id.clone().into();
    assert!(human.attach(&store).is_err());
    human.attach_plan(&store, "e".repeat(64)).unwrap();
    assert_eq!(store.read_desktop_policy(binding).unwrap(), Some(pending));
}

#[test]
fn desktop_adoption_rejects_bad_choices_foreign_owners_and_uuid_substitution() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let mut human = HumanAttachment::new(&store, HUMAN_KEY);
    human.plan["desktop_mode"] = "always".into();
    assert!(human.attach(&store).is_err());
    human.plan["desktop_mode"] = "on_demand".into();
    human.plan["instance"]["config"]["volatile.uuid"] =
        "00000000-0000-4000-8000-000000000033".into();
    assert!(human.attach(&store).is_err());
    human.plan["instance"]["config"]["volatile.uuid"] = human.binding.native_uuid.clone().into();
    human.record.org_relation_json = r#"{"kind":"subsidiary","name":"child"}"#.into();
    assert!(human.attach(&store).is_err());
    human.record.org_relation_json.clear();
    human.attach(&store).unwrap();

    let mut other = HumanAttachment::new(&store, "lnF9hBrcX5rpHoX87VGwlIbkOspN8cWER+vtohkW0lg=");
    other.plan["desktop_mode"] = "on_demand".into();
    assert!(other.attach(&store).is_err());
    assert_eq!(
        store.read_identity_revision(&other.binding.session_id).unwrap(),
        other.expected
    );
    let mut service = clean_provision_fixture(other.expected);
    let mut plan: Value = serde_json::from_str(&service.provenance_json).unwrap();
    plan["desktop_mode"] = "on_demand".into();
    service.provenance_json = plan.to_string();
    assert!(
        store
            .apply_identity_intent(
                &other.binding.session_id,
                &format!("clean-provision-{}", service.plan_sha256),
                IdentityIntent::CleanProvision(Box::new(service))
            )
            .is_err()
    );
    assert_eq!(
        store.read_desktop_policy(&human.binding).unwrap().unwrap().mode,
        DesktopMode::OnDemand
    );
}

#[test]
fn desktop_unconfigured_native_guest_is_not_available_for_foreign_adoption() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let human = HumanAttachment::new(&store, HUMAN_KEY);
    put(
        &store,
        &human.binding.session_id,
        "legacy",
        human.record,
        human.expected.genesis,
    );
    let other = HumanAttachment::new(&store, "lnF9hBrcX5rpHoX87VGwlIbkOspN8cWER+vtohkW0lg=");
    assert!(other.attach(&store).is_err());
    assert!(
        store
            .read_clean_provision(&other.binding.session_id)
            .unwrap()
            .is_none()
    );
    assert!(store.read_desktop_policy(&human.binding).unwrap().is_none());
}

#[test]
fn desktop_missing_policy_is_unconfigured_and_only_one_revision_wins() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let human = HumanAttachment::new(&store, HUMAN_KEY);
    let binding = &human.binding;
    let legacy = put(
        &store,
        &binding.session_id,
        "legacy",
        human.record,
        human.expected.genesis,
    );
    assert!(store.read_desktop_policy(binding).unwrap().is_none());
    assert!(store.read_desktop_recovery().unwrap().is_empty());
    let credential = legacy.record.as_ref().unwrap().sealed_id.clone();
    let mut stale = binding.clone();
    stale.session_genesis = "older-genesis".into();
    assert!(
        store
            .set_desktop_mode(&stale, &credential, 0, DesktopMode::OnDemand, None, false)
            .is_err()
    );
    let start = Barrier::new(2);
    let update = |mode| {
        start.wait();
        store.set_desktop_mode(binding, &credential, 0, mode, None, false)
    };
    let winner = std::thread::scope(|scope| {
        let one = scope.spawn(|| update(DesktopMode::Off));
        let two = scope.spawn(|| update(DesktopMode::OnDemand));
        match (one.join().unwrap(), two.join().unwrap()) {
            (Ok(policy), Err(_)) | (Err(_), Ok(policy)) => policy,
            _ => panic!("a stale settings request overwrote the winner"),
        }
    });
    assert_eq!(winner.revision, 1);
    let refreshed = store
        .apply_identity_intent(
            &binding.session_id,
            "refresh",
            IdentityIntent::RefreshTransportCredential {
                expected: Box::new(legacy),
                sealed_id: legacy_credential_fixture().2,
            },
        )
        .unwrap()
        .current;
    let mut record = refreshed.record.unwrap();
    let mut instance: Value = serde_json::from_str(&record.instance_json).unwrap();
    instance["name"] = "Renamed".into();
    record.instance_json = instance.to_string();
    record.last_seen_at += 1;
    put(
        &store,
        &binding.session_id,
        "login",
        record.clone(),
        refreshed.genesis.clone(),
    );
    assert_eq!(store.read_desktop_policy(binding).unwrap(), Some(winner));

    let mut replacement = binding.clone();
    replacement.native_uuid = "00000000-0000-4000-8000-000000000034".into();
    for field in ["config", "expanded_config"] {
        instance[field]["volatile.uuid"] = replacement.native_uuid.clone().into();
    }
    record.instance_json = instance.to_string();
    put(
        &store,
        &binding.session_id,
        "replace-legacy",
        record,
        refreshed.genesis,
    );
    assert!(store.read_desktop_policy(binding).is_err());
    assert!(store.read_desktop_policy(&replacement).unwrap().is_none());
    assert!(store.read_desktop_recovery().unwrap().is_empty());
}

#[test]
fn settings_compare_the_current_credential_and_generation_inside_the_policy_cas() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let mut human = HumanAttachment::new(&store, HUMAN_KEY);
    human.plan["desktop_mode"] = "on_demand".into();
    human.attach(&store).unwrap();
    let binding = &human.binding;
    let job = DesktopGeneration::Starting("old".into());
    let session = DesktopGeneration::Running("ready".into());
    store.reconcile_desktop_generation(binding, 1, None, Some(job.clone())).unwrap();
    let ready = store.reconcile_desktop_generation(binding, 1, Some(&job), Some(session.clone())).unwrap();
    assert!(store.set_desktop_mode(binding, &human.record.sealed_id, 1,
        DesktopMode::Off, Some(job), true).is_err());
    assert!(store.set_desktop_mode(binding, "expired", 1, DesktopMode::Off,
        Some(session.clone()), true).is_err());
    assert_eq!(store.read_desktop_policy(binding).unwrap(), Some(ready));
    let pending = store.set_desktop_mode(binding, &human.record.sealed_id, 1, DesktopMode::Off,
        Some(session.clone()), true).unwrap();
    assert!(pending.stop_pending);
    assert_eq!(pending.generation, Some(session));
}

#[test]
fn desktop_pending_stop_recovers_exact_job_and_never_targets_a_successor() {
    use DesktopGeneration::{Running, Starting};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    let job = Starting("job-1".into());
    let session = Running("invocation-1".into());
    let successor = Running("invocation-2".into());
    let (binding, credential) = {
        let store = CozoGraphShuttle::new_persistent(path.clone()).unwrap();
        let mut human = HumanAttachment::new(&store, HUMAN_KEY);
        human.plan["desktop_mode"] = "on_demand".into();
        human.attach(&store).unwrap();
        let b = &human.binding;
        store
            .reconcile_desktop_generation(b, 1, None, Some(job.clone()))
            .unwrap();
        assert!(
            store
                .set_desktop_mode(b, &human.record.sealed_id, 1, DesktopMode::Off, None, false)
                .is_err()
        );
        assert!(
            store
                .set_desktop_mode(b, &human.record.sealed_id, 1, DesktopMode::Off, Some(successor.clone()), true)
                .is_err()
        );
        // The WAL commit succeeded but the caller lost the durability reply.
        inject("barrier");
        assert!(
            store
                .set_desktop_mode(b, &human.record.sealed_id, 1, DesktopMode::Off, Some(job.clone()), true)
                .is_err()
        );
        (human.binding, human.record.sealed_id)
    };
    let store = reopen(&path);
    let b = &binding;
    let pending = DesktopPolicy {
        host_init: None,
        mode: DesktopMode::Off,
        revision: 2,
        generation: Some(job.clone()),
        stop_pending: true,
    };
    assert_eq!(
        store.read_desktop_recovery().unwrap(),
        vec![(b.clone(), pending)]
    );
    assert!(
        store
            .set_desktop_mode(b, &credential, 2, DesktopMode::OnDemand, Some(job.clone()), false)
            .is_err()
    );
    let reconcile = |revision, expected, next| {
        store.reconcile_desktop_generation(b, revision, expected, next)
    };
    assert!(reconcile(1, Some(&job), None).is_err());
    let running = reconcile(2, Some(&job), Some(session.clone())).unwrap();
    assert!(running.stop_pending);
    assert_eq!(running.revision, 3);
    assert!(reconcile(3, Some(&job), None).is_err());
    assert!(reconcile(3, Some(&session), Some(successor.clone())).is_err());
    assert!(reconcile(3, Some(&successor), None).is_err());
    let stopped = reconcile(3, Some(&session), None).unwrap();
    assert_eq!(stopped.mode, DesktopMode::Off);
    assert!(!stopped.stop_pending);
    assert!(stopped.generation.is_none());
    assert!(
        store
            .set_desktop_mode(b, &credential, 3, DesktopMode::OnDemand, None, false)
            .is_err()
    );
    assert!(reconcile(4, None, Some(successor.clone())).is_err());

    let unknown = store
        .set_desktop_mode(b, &credential, 4, DesktopMode::Off, None, true)
        .unwrap();
    assert!(unknown.stop_pending);
    assert!(reconcile(5, None, Some(job.clone())).is_err());
    let proven = reconcile(5, None, None).unwrap();
    assert!(!proven.stop_pending);
    assert!(reconcile(5, None, None).is_err());
    let enabled = store
        .set_desktop_mode(b, &credential, proven.revision, DesktopMode::OnDemand, None, false)
        .unwrap();
    assert_eq!(enabled.mode, DesktopMode::OnDemand);
}

#[test]
fn desktop_recovery_does_not_free_an_unresolved_charge_on_retirement() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let mut human = HumanAttachment::new(&store, HUMAN_KEY);
    human.plan["desktop_mode"] = "on_demand".into();
    let expected = human.attach(&store).unwrap().current;
    let sid = &human.binding.session_id;
    let job = DesktopGeneration::Starting("job-1".into());
    store
        .reconcile_desktop_generation(&human.binding, 1, None, Some(job.clone()))
        .unwrap();
    store
        .apply_identity_intent(
            sid,
            &format!("retire-native-{sid}-{}", expected.revision),
            IdentityIntent::RetireOwnNativeContainer {
                expected: Box::new(expected),
            },
        )
        .unwrap();
    assert!(store.read_desktop_recovery().is_err());
    assert!(
        store
            .reconcile_desktop_generation(&human.binding, 1, Some(&job), None)
            .is_err()
    );
}

#[test]
fn native_root_upgrade_fences_mutation_and_preserves_identity_on_commit() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let mut human = HumanAttachment::new(&store, HUMAN_KEY);
    human.plan["desktop_mode"] = "on_demand".into();
    let expected = human.attach(&store).unwrap().current;
    let policy = store.read_desktop_policy(&human.binding).unwrap().unwrap();
    let old = human.record;
    let genesis = expected.genesis.clone().unwrap();
    let sid = old.session_id.clone();
    let native_uuid = &human.binding.native_uuid;
    let digest = "c".repeat(64);
    let plan_json = serde_json::json!({"version":1,"session_id":sid,"caller_session_id":sid,
        "caller_genesis":old.session_genesis,
        "caller_principal_id":op_identity::session::derive_principal_id(&old.wireguard_pubkey),
        "native_uuid":native_uuid,"current":human.plan}).to_string();
    let journal = NativeRootUpgradeJournal {
        operation_id: format!("native-upgrade-{digest}"),
        plan_sha256: digest,
        plan_json,
        expected: expected.clone(),
        phase: "prepared".into(),
        native_before_json: old.instance_json.clone(),
        native_after_json: String::new(),
        old_root_uuid: "20a3b610-7e0a-3940-ab4d-beb9e83cc128".into(),
        stopped_native_raw_json: String::new(),
        stopped_native_etag: String::new(),
        hardened_native_raw_json: String::new(),
        new_root_uuid: String::new(),
        new_root_id: 0,
        rollback_name: String::new(),
        committed_revision: 0,
    };
    let mut journal = store.begin_native_root_upgrade(journal).unwrap();
    let operation = journal.operation_id.clone();
    let mut changed = old.clone();
    changed.last_seen_at += 1;
    assert!(
        store
            .apply_identity_intent(
                &sid,
                "unrelated-update",
                IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
                    expected: expected.clone(),
                    record: Some(changed),
                    genesis: Some(genesis.clone())
                }))
            )
            .is_err()
    );
    assert!(
        store
            .advance_native_root_upgrade(&journal, "running", "", "", 0, "")
            .is_err()
    );
    for phase in ["stop-intent", "stopped"] {
        journal = store
            .advance_native_root_upgrade(&journal, phase, &old.instance_json, "", 0, "")
            .unwrap();
    }
    assert!(
        store
            .advance_native_root_upgrade(&journal, "exchange-intent", "", "", 0, "")
            .is_err()
    );
    let mut stopped: Value = serde_json::from_str(&old.instance_json).unwrap();
    stopped["status"] = "Stopped".into();
    let original = journal.clone();
    journal = store
        .record_native_root_hardening(&journal, "harden-intent", &stopped.to_string(), "etag-one")
        .unwrap();
    assert_eq!(
        store
            .record_native_root_hardening(
                &original,
                "harden-intent",
                &stopped.to_string(),
                "etag-one"
            )
            .unwrap(),
        journal
    );
    let mut drift = stopped.clone();
    drift["config"]["security.privileged"] = "true".into();
    assert!(
        store
            .record_native_root_hardening(&journal, "hardened", &drift.to_string(), "")
            .is_err()
    );
    for field in ["config", "expanded_config"] {
        stopped[field]["security.syscalls.deny_default"] = "true".into();
        stopped[field]["security.syscalls.deny"] = IDENTITY_STORAGE_SYSCALL_DENY.into();
    }
    journal = store
        .record_native_root_hardening(&journal, "hardened", &stopped.to_string(), "")
        .unwrap();
    let mut upgraded = old.clone();
    stopped["status"] = "Running".into();
    upgraded.instance_json = stopped.to_string();
    for phase in ["exchange-intent", "exchanged", "start-intent", "running"] {
        journal = store
            .advance_native_root_upgrade(
                &journal,
                phase,
                &upgraded.instance_json,
                "e53c0d50-0000-4000-8000-000000000001",
                280,
                ".Jeremy.upgrade-original",
            )
            .unwrap();
    }
    let mut forged = old.clone();
    forged.sealed_id = "different-credential".into();
    assert!(
        store
            .apply_identity_intent(
                &sid,
                &operation,
                IdentityIntent::UpgradeNativeRoot {
                    journal: Box::new(journal.clone()),
                    record: forged
                }
            )
            .is_err()
    );
    assert_eq!(store.read_identity_revision(&sid).unwrap(), expected);
    let result = store
        .apply_identity_intent(
            &sid,
            &operation,
            IdentityIntent::UpgradeNativeRoot {
                journal: Box::new(journal),
                record: upgraded.clone(),
            },
        )
        .unwrap();
    assert_eq!(result.current.record.as_ref(), Some(&upgraded));
    assert_eq!(result.current.genesis.as_ref(), Some(&genesis));
    assert_eq!(store.read_identity_revision(&sid).unwrap(), result.current);
    let durable = store.read_native_root_upgrade(&sid).unwrap().unwrap();
    assert_eq!(durable.phase, "identity-committed");
    assert_eq!(durable.committed_revision, expected.revision + 1);
    assert_eq!(store.read_desktop_policy(&human.binding).unwrap(), Some(policy));
}

fn guest_exec_fixture() -> (CozoGraphShuttle, ContainerExecRequest) {
    use sha2::{Digest as _, Sha256};
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let (mut actor, genesis, _) = legacy_credential_fixture();
    let sid = actor.session_id.clone();
    let native_uuid = "cc84a2d6-acc8-4327-b80b-9c243d6eda6e";
    actor.instance_json = serde_json::json!({"name":"Jeremy","type":"container","status":"Running",
        "config":{"volatile.uuid":native_uuid},"expanded_config":{},"devices":[],"expanded_devices":[]}).to_string();
    put(
        &store,
        &sid,
        "issued-exec-owner",
        actor.clone(),
        Some(genesis),
    );
    let command =
        serde_json::json!({"command":["/bin/echo","literal;$(not-a-host-command)"]}).to_string();
    let request = ContainerExecRequest {
        operation_id: "00000000-0000-4000-8000-000000000009".into(),
        actor_id: op_identity::session::derive_principal_id(&actor.wireguard_pubkey),
        caller_session: sid.clone(),
        caller_genesis: actor.session_genesis.clone(),
        target_session: sid,
        native_uuid: native_uuid.into(),
        schema_hash: "a".repeat(64),
        arguments_sha256: format!("{:x}", Sha256::digest(command.as_bytes())),
        arguments_json: command.clone(),
        target_instance_json: actor.instance_json.clone(),
        target_root_receipt: "original-root-receipt".into(),
    };
    (store, request)
}

#[test]
fn guest_exec_reservation_survives_completion_and_changed_tracker_or_approval() {
    use sha2::{Digest as _, Sha256};
    let (store, mut request) = guest_exec_fixture();
    // Distinct caller tracker operations do not create a second permission
    // under the fixed maintenance key, even when the approval is rotated.
    let attempt = |tracker: &str, digest: &str| {
        let mut next = request.clone();
        next.arguments_json = serde_json::json!({
            "command": ["runner", digest], "tracker": tracker,
        }).to_string();
        next.arguments_sha256 = format!("{:x}", Sha256::digest(next.arguments_json.as_bytes()));
        next
    };
    let first = attempt("first", "a");
    let other = attempt("second", "b");
    let (intent, fresh) = store.reserve_container_exec(first.clone()).unwrap();
    assert!(fresh);
    assert!(store.reserve_container_exec(other.clone()).is_err());
    let done = store.finish_container_exec(&intent, r#"{"package_removed":true}"#, false).unwrap();
    let (replay, fresh) = store.reserve_container_exec(first).unwrap();
    assert!(!fresh);
    assert_eq!(replay, done);
    assert!(store.reserve_container_exec(other).is_err());
    request.actor_id = "another-caller".into();
    assert!(store.reserve_container_exec(request).is_err());
}

#[test]
fn native_guest_exec_intent_never_reissues_unknown_command_or_changes_target() {
    use sha2::{Digest as _, Sha256};
    let (store, request) = guest_exec_fixture();
    let (journal, permission) = store.reserve_container_exec(request.clone()).unwrap();
    assert!(permission);
    assert_eq!(journal.request.arguments_json, request.arguments_json);
    let (replay, permission) = store.reserve_container_exec(request.clone()).unwrap();
    assert!(!permission);
    assert_eq!(replay.phase, "intent");
    assert_eq!(replay, journal);
    let mut wrong = request.clone();
    wrong.native_uuid = "00000000-0000-4000-8000-000000000001".into();
    assert!(store.reserve_container_exec(wrong).is_err());
    let unknown = store
        .finish_container_exec(
            &journal,
            r#"{"phase":"unknown","error":"native reply lost"}"#,
            true,
        )
        .unwrap();
    let (replay, permission) = store.reserve_container_exec(request.clone()).unwrap();
    assert!(!permission);
    assert_eq!(replay, unknown);
    assert!(
        store
            .finish_container_exec(&unknown, r#"{"exit_code":0}"#, false)
            .is_err()
    );
    let mut changed_command = request;
    changed_command.arguments_json = r#"{"command":["/bin/other"]}"#.into();
    changed_command.arguments_sha256 = format!(
        "{:x}",
        Sha256::digest(changed_command.arguments_json.as_bytes())
    );
    assert!(store.reserve_container_exec(changed_command).is_err());
}

fn desktop_owner(human: &HumanAttachment) -> DesktopResourceOwner {
    DesktopResourceOwner {
        session_id: human.binding.session_id.clone(),
        principal_id: human.binding.principal_id.clone(),
        session_genesis: human.binding.session_genesis.clone(),
    }
}

const DESKTOP_INSTALLATION: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const DESKTOP_REPLACEMENT: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

fn desktop_role(installation: &str, role: DesktopRole) -> DesktopResourceChange {
    DesktopResourceChange::BindRole {
        installation_id: installation.into(),
        role,
        verifier: format!("ed25519:{role:?}"),
    }
}

#[test]
fn desktop_resources_race_restart_and_replacement_fence_older_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("identity");
    let (owner, credential, executor_before);
    {
        let store = Arc::new(CozoGraphShuttle::new_persistent(path.clone()).unwrap());
        let human = HumanAttachment::new(&store, HUMAN_KEY);
        owner = desktop_owner(&human);
        credential = human.record.sealed_id.clone();
        assert_eq!(store.read_desktop_resources(&owner).unwrap(), DesktopResources::default());
        let install = DesktopResourceChange::BindInstallation {
            installation_id: DESKTOP_INSTALLATION.into(),
            policy_revision: 1,
        };
        store.change_desktop_resources(&owner, &credential, 0, &install).unwrap();
        // Two concurrent replacements at the same expected revision: exactly one commits.
        let barrier = Arc::new(Barrier::new(2));
        let racers: Vec<_> = [DesktopRole::Connector, DesktopRole::Executor]
            .into_iter()
            .map(|role| {
                let (store, barrier, owner, credential) =
                    (store.clone(), barrier.clone(), owner.clone(), credential.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    store
                        .change_desktop_resources(
                            &owner,
                            &credential,
                            1,
                            &desktop_role(DESKTOP_INSTALLATION, role),
                        )
                        .is_ok()
                })
            })
            .collect();
        let wins = racers.into_iter().map(|racer| racer.join().unwrap()).filter(|won| *won).count();
        assert_eq!(wins, 1);
        let current = store.read_desktop_resources(&owner).unwrap();
        assert_eq!(current.revision, 2);
        for role in [DesktopRole::Connector, DesktopRole::Executor] {
            if current.role(role).is_none() {
                store
                    .change_desktop_resources(&owner, &credential, 2, &desktop_role(DESKTOP_INSTALLATION, role))
                    .unwrap();
            }
        }
        executor_before = store.read_desktop_resources(&owner).unwrap();
    }
    // Restart: the committed record, revisions and fencing allocator survive.
    let store = reopen(&path);
    let resources = store.read_desktop_resources(&owner).unwrap();
    assert_eq!(resources, executor_before);
    assert_eq!(resources.revision, 3);
    let (_, executor) = resources.role(DesktopRole::Executor).unwrap().clone();
    let executor = executor.clone();
    // Removing the connector cannot change the executor's binding.
    let revoked = store
        .change_desktop_resources(
            &owner,
            &credential,
            3,
            &DesktopResourceChange::RevokeRole {
                installation_id: DESKTOP_INSTALLATION.into(),
                role: DesktopRole::Connector,
            },
        )
        .unwrap();
    assert!(revoked.role(DesktopRole::Connector).is_none());
    assert_eq!(revoked.role(DesktopRole::Executor).unwrap().1, &executor);
    // A stale expected revision commits nothing.
    assert!(
        store
            .change_desktop_resources(&owner, &credential, 3, &desktop_role(DESKTOP_INSTALLATION, DesktopRole::Connector))
            .is_err()
    );
    assert_eq!(store.read_desktop_resources(&owner).unwrap(), revoked);
    // Replacing the installation invalidates both roles; nothing is inherited.
    let replaced = store
        .change_desktop_resources(
            &owner,
            &credential,
            4,
            &DesktopResourceChange::BindInstallation {
                installation_id: DESKTOP_REPLACEMENT.into(),
                policy_revision: 1,
            },
        )
        .unwrap();
    assert!(replaced.role(DesktopRole::Executor).is_none());
    assert!(replaced.role(DesktopRole::Connector).is_none());
    assert!(replaced.installation.as_ref().unwrap().binding_revision > executor.binding_revision);
    // The old installation's roles cannot be rebound.
    assert!(
        store
            .change_desktop_resources(&owner, &credential, 5, &desktop_role(DESKTOP_INSTALLATION, DesktopRole::Executor))
            .is_err()
    );
}

#[test]
fn desktop_resources_need_the_exact_human_owner_and_its_current_credential() {
    let store = CozoGraphShuttle::new_in_memory().unwrap();
    let human = HumanAttachment::new(&store, HUMAN_KEY);
    let owner = desktop_owner(&human);
    let credential = human.record.sealed_id.clone();
    let install = DesktopResourceChange::BindInstallation {
        installation_id: DESKTOP_INSTALLATION.into(),
        policy_revision: 1,
    };
    // A foreign or stale credential cannot provision.
    assert!(store.change_desktop_resources(&owner, "not-the-sid1", 0, &install).is_err());
    // Another genesis, session or principal for the same key is not the owner.
    for mutate in [
        (|owner: &mut DesktopResourceOwner| owner.session_genesis = "older".into())
            as fn(&mut DesktopResourceOwner),
        |owner| owner.principal_id = "11111111-1111-4111-8111-111111111111".into(),
        |owner| owner.session_id = "unknown-session".into(),
    ] {
        let mut other = owner.clone();
        mutate(&mut other);
        assert!(store.read_desktop_resources(&other).is_err());
        assert!(store.change_desktop_resources(&other, &credential, 0, &install).is_err());
    }
    // A subsidiary or service identity owns no desktop resources.
    let mut subsidiary = human.record.clone();
    subsidiary.org_relation_json = "{\"parent\":\"x\"}".into();
    put(&store, &owner.session_id, "subsidiary", subsidiary, None);
    assert!(store.change_desktop_resources(&owner, &credential, 0, &install).is_err());
    let mut service = human.record.clone();
    service.principal_kind = Some("service".into());
    put(&store, &owner.session_id, "service", service, None);
    assert!(store.change_desktop_resources(&owner, &credential, 0, &install).is_err());
    // Nothing was committed by any refused attempt.
    let mut restored = human.record.clone();
    restored.active = true;
    put(&store, &owner.session_id, "restored", restored, None);
    assert_eq!(store.read_desktop_resources(&owner).unwrap(), DesktopResources::default());
}
