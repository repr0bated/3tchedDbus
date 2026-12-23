//! Offline legacy-to-native-cell migration. The caller must exclusively own
//! the source copy and unpublished destination. Preserve native catalog
//! bytes (including empty relations, descriptions, defaults, triggers and
//! index manifests) and derived index records; transcode every authoritative
//! primary row losslessly before its first destination write.
use std::collections::BTreeMap;
use miette::{ensure, IntoDiagnostic, Result};
use crate::data::tuple::TupleT;
use crate::data::value::{DataValue, LARGEST_UTF_CHAR};
use crate::runtime::db::Db;
use crate::runtime::relation::{RelationHandle, RelationId};
use crate::runtime::transact::SessionTx;
use crate::{try_decode_tuple_from_kv, Storage};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CellMigrationStats {
    pub relations: usize,
    pub rows: usize,
    pub cells: usize,
    pub derived_records: usize,
    pub catalog_records: usize,
}

fn marker_key() -> Vec<u8> {
    vec![DataValue::Null, DataValue::from("STORAGE_VERSION")].encode_as_key(RelationId::SYSTEM)
}

fn catalog(tx: &SessionTx<'_>) -> Result<BTreeMap<RelationId, RelationHandle>> {
    let lower = vec![DataValue::from("")].encode_as_key(RelationId::SYSTEM);
    let upper = vec![DataValue::from(String::from(LARGEST_UTF_CHAR))].encode_as_key(RelationId::SYSTEM);
    let mut handles = BTreeMap::new();
    for kv in tx.store_tx.range_scan(&lower, &upper) {
        let (_, value) = kv?;
        let handle = RelationHandle::decode(&value)?;
        ensure!(!handle.is_temp && handle.id != RelationId::SYSTEM, "invalid permanent relation catalog");
        ensure!(handles.insert(handle.id, handle).is_none(), "duplicate catalog relation id");
    }
    Ok(handles)
}

fn convert(
    handles: &BTreeMap<RelationId, RelationHandle>,
    key: &[u8],
    value: &[u8],
    stats: &mut CellMigrationStats,
) -> Result<Vec<u8>> {
    ensure!(key.len() >= 8, "truncated legacy storage key");
    let id = RelationId::raw_decode(key);
    if id == RelationId::SYSTEM {
        stats.catalog_records += 1;
        if key == marker_key() {
            ensure!(value == [0], "not a legacy storage marker");
            return Ok(vec![1]);
        }
        return Ok(value.to_vec());
    }
    let handle = handles.get(&id).ok_or_else(|| miette::miette!("unmapped stored relation ID"))?;
    // Derived indexes are native query projections. Their complete catalog
    // and exact records are preserved; no authoritative cells are skipped.
    if handle.name.contains(':') {
        stats.derived_records += 1;
        return Ok(value.to_vec());
    }
    let arity = handle.metadata.keys.len() + handle.metadata.non_keys.len();
    let row = try_decode_tuple_from_kv(key, value, Some(arity))?;
    ensure!(row.len() == arity, "legacy column count mismatch");
    ensure!(handle.encode_key_for_store(&row, Default::default())? == key, "legacy row key mismatch");
    let encoded = handle.encode_val_for_store(&row, Default::default(), true)?;
    let decoded = try_decode_tuple_from_kv(key, &encoded, Some(arity))?;
    ensure!(rmp_serde::to_vec(&row).into_diagnostic()? == rmp_serde::to_vec(&decoded).into_diagnostic()?,
        "typed cell reconstruction mismatch");
    stats.rows += 1;
    stats.cells += arity;
    Ok(encoded)
}

impl<'s, S: Storage<'s>> Db<S> {
    /// Transcode a legacy catalog into a new, empty native-cell database.
    /// The source must be an offline copy and the destination unpublished.
    /// Reopen both stores for a separate verification before publication.
    pub fn migrate_legacy_cells(&'s self, target: &'s Self) -> Result<CellMigrationStats> {
        ensure!(!self.cell_blob_mode && target.cell_blob_mode, "legacy source and native destination required");
        let source_tx = self.transact()?;
        let handles = catalog(&source_tx)?;
        let mut target_tx = target.transact_write()?;
        let pairs = target_tx.store_tx.total_scan().collect::<Result<Vec<_>>>()?;
        let counter_key = vec![DataValue::Null].encode_as_key(RelationId::SYSTEM);
        ensure!(pairs.len() == 2
            && pairs.iter().any(|(key, val)| *key == marker_key() && val.as_slice() == [1])
            && pairs.iter().any(|(key, val)| *key == counter_key && val.as_slice() == [0; 8]),
            "destination is not an empty native cell store");
        let mut stats = CellMigrationStats {
            relations: handles.values().filter(|h| !h.name.contains(':')).count(),
            ..Default::default()
        };
        for pair in source_tx.store_tx.total_scan() {
            let (key, old) = pair?;
            let new = convert(&handles, &key, &old, &mut stats)?;
            target_tx.store_tx.put(&key, &new)?;
        }
        target_tx.commit_tx()?;
        Ok(stats)
    }

    /// Independent scan after close and reopen: no missing/extra key,
    /// preserved catalog/index bytes, and exact lossless schema-cell frames.
    pub fn verify_legacy_cells(&'s self, target: &'s Self) -> Result<CellMigrationStats> {
        ensure!(!self.cell_blob_mode && target.cell_blob_mode, "legacy source and native destination required");
        let source_tx = self.transact()?;
        let target_tx = target.transact()?;
        let handles = catalog(&source_tx)?;
        let mut stats = CellMigrationStats {
            relations: handles.values().filter(|h| !h.name.contains(':')).count(),
            ..Default::default()
        };
        let mut new_pairs = target_tx.store_tx.total_scan();
        for pair in source_tx.store_tx.total_scan() {
            let (key, old) = pair?;
            let (new_key, new_value) = new_pairs.next().ok_or_else(|| miette::miette!("destination missing storage key"))??;
            ensure!(key == new_key, "destination storage key mismatch");
            let expected = convert(&handles, &key, &old, &mut stats)?;
            ensure!(expected == new_value, "destination cell, catalog or index mismatch");
        }
        ensure!(new_pairs.next().is_none(), "destination contains extra storage keys");
        Ok(stats)
    }
}
