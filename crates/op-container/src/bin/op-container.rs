//! Host storage operations. Incus lifecycle, session binding and release
//! approval belong to the caller, not to this filesystem tool.
use anyhow::{Result, bail, ensure};
use op_container::{SeedLocation, runtime};
use serde::Serialize;
use std::os::fd::AsFd;

fn json(value: impl Serialize) -> Result<()> {
    serde_json::to_writer(std::io::stdout().lock(), &value)?;
    println!();
    Ok(())
}

fn location() -> Result<SeedLocation> {
    Ok(SeedLocation {
        expected_pool_fsid: Some(runtime::POOL_FSID.parse()?),
        ..Default::default()
    })
}

fn image(seed: &str, uuid: &str, id: &str, metadata: &str) -> Result<SeedLocation> {
    let mut sha = [0; 32];
    hex::decode_to_slice(metadata, &mut sha)?;
    Ok(SeedLocation {
        seed_name: seed.into(),
        expected_seed_uuid: Some(uuid.parse()?),
        expected_seed_treeid: Some(id.parse()?),
        expected_metadata_sha256: Some(sha),
        ..location()?
    })
}

fn run(args: &[String]) -> Result<()> {
    match args {
        [cmd] if cmd == "current-runtime" => json(op_container::current_guest_runtime(&location()?)?)?,
        [cmd, root] if cmd == "runtime-tree" => println!("{}", runtime::runtime_tree(root)?),
        [cmd, version, manifest] if cmd == "inspect-runtime" => {
            json(runtime::inspect_runtime(version, manifest)?)?;
        }
        [cmd, stage, uuid, parent, uid, manifest, role] if cmd == "install-runtime" => {
            json(runtime::install_runtime(stage, uuid.parse()?, parent.parse()?, uid.parse()?, manifest, role)?)?;
        }
        [cmd, seed, uuid, id, metadata, manifest] if cmd == "check-runtime" => {
            let input = std::io::stdin().as_fd().try_clone_to_owned()?;
            json(runtime::check_runtime(&image(seed, uuid, id, metadata)?, manifest, input.into())?)?;
        }
        [cmd, name, seed, uuid, id, metadata, manifest, session] if cmd == "from-distro" => {
            let location = image(seed, uuid, id, metadata)?;
            let guest_runtime = op_container::current_guest_runtime(&location)?;
            ensure!(guest_runtime.manifest_sha256 == *manifest, "runtime approval changed");
            let done = op_container::create_from_distro(&location, name, &guest_runtime, session)?;
            let mut receipt = serde_json::to_value(done)?;
            receipt["guest_runtime"] = serde_json::to_value(guest_runtime)?;
            json(receipt)?;
        }
        [cmd, name, seed, uuid, id, metadata, manifest, session, digest, old_uuid, rest @ ..]
            if cmd == "upgrade-from-distro" && rest.len() <= 1 =>
        {
            let mut location = image(seed, uuid, id, metadata)?;
            if let [uid] = rest {
                location.expected_container_uid = Some(uid.parse()?);
            }
            let guest_runtime = op_container::current_guest_runtime(&location)?;
            ensure!(guest_runtime.manifest_sha256 == *manifest, "runtime approval changed");
            let done = op_container::upgrade_from_distro(
                &location,
                name,
                &guest_runtime,
                session,
                digest,
                old_uuid.parse()?,
            )?;
            let mut receipt = serde_json::to_value(done)?;
            receipt["guest_runtime"] = serde_json::to_value(guest_runtime)?;
            json(receipt)?;
        }
        _ => bail!("usage: op-container current-runtime | runtime-tree PAYLOAD_ROOTFS | \
            inspect-runtime VERSION MANIFEST_SHA256 | install-runtime @STAGE UUID PARENT_UUID 0 MANIFEST_SHA256 distro|human|control-plane | \
            check-runtime @SEED UUID ID METADATA_SHA256 MANIFEST_SHA256 < candidate.json | \
            from-distro NAME @SEED UUID ID METADATA_SHA256 MANIFEST_SHA256 SESSION | \
            upgrade-from-distro NAME @SEED UUID ID METADATA_SHA256 MANIFEST_SHA256 SESSION DIGEST OLD_UUID [CONTAINER_UID]"),
    }
    Ok(())
}

fn main() {
    if let Err(err) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("op-container: {err:#}");
        std::process::exit(1);
    }
}
