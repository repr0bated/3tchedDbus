//! Read-only: print identity revision metadata and native-upgrade journal
//! state for one session. Usage: rev-row COZO_DB_PATH SESSION_ID
fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: rev-row DB SESSION_ID"))?;
    let sid = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: rev-row DB SESSION_ID"))?;
    let store = op_cozo_store::CozoGraphShuttle::new_persistent(std::path::PathBuf::from(db))?;
    let revision = store.read_identity_revision(&sid)?;
    let journal = store.read_native_root_upgrade(&sid)?;
    let out = serde_json::json!({
        "session_id": sid,
        "revision": revision.revision,
        "operation_id": revision.operation_id,
        "genesis": revision.genesis,
        "record_present": revision.record.is_some(),
        "journal": journal.map(|j| serde_json::json!({
            "operation_id": j.operation_id,
            "phase": j.phase,
            "committed_revision": j.committed_revision,
            "old_root_uuid": j.old_root_uuid,
            "new_root_uuid": j.new_root_uuid,
            "rollback_name": j.rollback_name,
        })),
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
