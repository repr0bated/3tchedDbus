//! Operator repair: re-adopt an identity volume whose provision record was
//! retired (deletion tombstone) by committing a fresh sled record bound to
//! the volume's current native instance, preserving genesis.
//! Usage: repair-adopt COZO_DB_PATH SESSION_ID VOLUME_DIR INSTANCE_JSON
use op_cozo_store::{
    CozoGraphShuttle, IdentityCompareExchange, IdentityIntent, IdentitySledRecord,
};
use op_plugins::state_plugins::{identity_sled::ContainerIdentitySled, incus::IncusPlugin};

fn sled_to_record(sled: &ContainerIdentitySled) -> anyhow::Result<IdentitySledRecord> {
    Ok(IdentitySledRecord {
        session_id: sled.session_id.clone(),
        wireguard_pubkey: sled.wireguard_pubkey.clone(),
        interface: sled.interface.clone(),
        peer_ip: sled.peer_ip.clone().unwrap_or_default(),
        mutation_index: i64::try_from(sled.mutation_index)?,
        session_genesis: sled.genesis.clone().unwrap_or_default(),
        trace_id: sled.trace_id.clone(),
        schema_version: i64::from(sled.schema_version),
        vector_id: sled.vector_id.clone(),
        sealed_id: sled.sealed_id.clone().unwrap_or_default(),
        principal_kind: sled.principal_kind.clone(),
        org_relation_json: sled
            .org_relation
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default(),
        btrfs_device_json: sled
            .btrfs_device
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default(),
        instance_json: sled
            .instance
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?
            .unwrap_or_default(),
        session_started_at: sled.session_started_at,
        last_seen_at: sled.last_seen_at,
        active: sled.active,
        expires_at: sled.expires_at.unwrap_or(0),
    })
}

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args.next().ok_or_else(|| anyhow::anyhow!("usage: repair-adopt DB SESSION_ID VOLUME_DIR INSTANCE_JSON"))?;
    let sid = args.next().ok_or_else(|| anyhow::anyhow!("usage: repair-adopt DB SESSION_ID VOLUME_DIR INSTANCE_JSON"))?;
    let volume = std::path::PathBuf::from(args.next().ok_or_else(|| anyhow::anyhow!("usage: repair-adopt DB SESSION_ID VOLUME_DIR INSTANCE_JSON"))?);
    let instance_path = args.next().ok_or_else(|| anyhow::anyhow!("usage: repair-adopt DB SESSION_ID VOLUME_DIR INSTANCE_JSON [KIND]"))?;
    let kind = args.next().unwrap_or_else(|| "service".to_string());

    let key = std::fs::read_to_string(volume.join("wireguard_pubkey"))?.trim().to_owned();
    let inline = std::fs::read_to_string(volume.join("sealed_id"))?.trim().to_owned();
    let claims = op_identity::sealed_id::SealedId::from_inline_ref(&inline)?;
    anyhow::ensure!(claims.session_id == sid && claims.wireguard_pubkey == key, "volume identity mismatch");
    let instance_raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(instance_path)?)?;
    let metadata = instance_raw.get("metadata").cloned().unwrap_or(instance_raw);
    let instance = IncusPlugin::instance_from_native_metadata(metadata)?;

    let store = CozoGraphShuttle::new_persistent(std::path::PathBuf::from(db))?;
    let expected = store.read_identity_revision(&sid)?;
    anyhow::ensure!(expected.record.is_none(), "record already present; not a tombstone repair");
    let genesis = expected.genesis.clone().or_else(|| {
        Some(op_cozo_store::GenesisInputsRecord {
            session_id: sid.clone(),
            arrival_timestamp: claims.arrival_timestamp,
            chain_head_at_arrival: claims.chain_head_at_arrival.clone(),
            catalog_hash_at_arrival: claims.catalog_hash_at_arrival.clone(),
            head_timestamp_at_arrival: claims.head_timestamp_at_arrival,
            schema_content_hash: op_plugins::state_plugins::identity_sled::SCHEMA_CONTENT_HASH
                .trim()
                .to_string(),
        })
    });

    let sled: ContainerIdentitySled = serde_json::from_value(serde_json::json!({
        "session_id": sid, "wireguard_pubkey": key, "principal_kind": kind,
        "active": instance.status == "Running", "expires_at": 0, "instance": instance,
        "session_started_at": claims.arrival_timestamp, "last_seen_at": claims.arrival_timestamp,
        "schema_version": claims.schema_version, "genesis": claims.session_genesis,
        "trace_id": claims.trace_id, "sealed_id": inline,
        "arrival_timestamp": claims.arrival_timestamp,
        "chain_head_at_arrival": claims.chain_head_at_arrival,
        "catalog_hash_at_arrival": claims.catalog_hash_at_arrival,
        "head_timestamp_at_arrival": claims.head_timestamp_at_arrival
    }))?;
    let record = sled_to_record(&sled)?;
    let operation = format!("sled-repair-{}", uuid::Uuid::new_v4().simple());
    let _commit = store.apply_identity_intent(
        &sid,
        &operation,
        IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
            expected,
            record: Some(record),
            genesis,
        })),
    )?;
    println!("committed operation={operation}");
    Ok(())
}
