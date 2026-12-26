//! Operator tool: read or set one human workspace's desktop mode through
//! the store's CAS transaction (the same write the Settings path commits).
//! Usage: desktop-policy DB SESSION_ID [off|on_demand]
use op_cozo_store::{CozoGraphShuttle, DesktopBinding, DesktopMode};

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: desktop-policy DB SESSION_ID [off|on_demand]"))?;
    let sid = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: desktop-policy DB SESSION_ID [off|on_demand]"))?;
    let mode_arg = args.next();
    let store = CozoGraphShuttle::new_persistent(std::path::PathBuf::from(db))?;
    let revision = store.read_identity_revision(&sid)?;
    let record = revision
        .record
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("identity record absent"))?;
    let instance: serde_json::Value = serde_json::from_str(&record.instance_json)?;
    let native_uuid = instance["config"]["volatile.uuid"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("native uuid absent"))?
        .to_owned();
    let binding = DesktopBinding {
        session_id: sid.clone(),
        principal_id: op_identity::session::derive_principal_id(&record.wireguard_pubkey),
        session_genesis: record.session_genesis.clone(),
        native_uuid,
    };
    let current = store.read_desktop_policy(&binding)?;
    println!("current: {}", serde_json::to_string(&current)?);
    if let Some(mode_str) = mode_arg {
        let mode: DesktopMode = serde_json::from_value(serde_json::json!(mode_str))?;
        if current.as_ref().is_some_and(|policy| policy.mode == mode) {
            return Ok(());
        }
        let expected = current.as_ref().map_or(0, |p| p.revision);
        let generation = current.as_ref().and_then(|p| p.generation.clone());
        let stop_pending = mode == DesktopMode::Off;
        let updated = store.set_desktop_mode(
            &binding,
            &record.sealed_id,
            expected,
            mode,
            generation,
            stop_pending,
        )?;
        println!("updated: {}", serde_json::to_string(&updated)?);
    }
    Ok(())
}
