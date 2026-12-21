//! Operator repair: retire one identity record (record + genesis) via CAS,
//! leaving the revision tombstone. Usage: tombstone-row DB SESSION_ID
use op_cozo_store::{CozoGraphShuttle, IdentityCompareExchange, IdentityIntent};

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let db = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: tombstone-row DB SESSION_ID"))?;
    let sid = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("usage: tombstone-row DB SESSION_ID"))?;
    let store = CozoGraphShuttle::new_persistent(std::path::PathBuf::from(db))?;
    let expected = store.read_identity_revision(&sid)?;
    anyhow::ensure!(expected.record.is_some(), "record already absent");
    let operation = format!("sled-repair-tombstone-{}", uuid::Uuid::new_v4().simple());
    let _commit = store.apply_identity_intent(
        &sid,
        &operation,
        IdentityIntent::CompareExchange(Box::new(IdentityCompareExchange {
            expected,
            record: None,
            genesis: None,
        })),
    )?;
    println!("tombstoned operation={operation}");
    Ok(())
}
