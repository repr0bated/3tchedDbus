//! Restricted preparation in the existing Decoy issuer. It initializes the
//! encrypted server root and typed public bindings; the ordinary WireGuard
//! login/config delivery is completed by the authorized registration path.

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use op_identity::registration::private::PrivateRegistration;
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Serialize)]
struct SigningBinding {
    generation: u64,
    ed25519_public: String,
    ml_dsa_65_public: String,
}

#[derive(Serialize)]
struct PreparedOutput {
    status: &'static str,
    request_id: Uuid,
    wireguard_public: String,
    revision: u64,
    login_wireguard_public: String,
    login_generation: u64,
    signing: SigningBinding,
}

#[derive(Serialize)]
struct Receipt {
    status: &'static str,
    request_id: Uuid,
    wireguard_public: String,
    login_wireguard_public: String,
    revision: u64,
    output_dir: PathBuf,
}

fn read_kek(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path).context("open restricted issuer key file")?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file() && metadata.uid() == 0 && metadata.mode() & 0o077 == 0 && metadata.len() == 32,
        "issuer KEK must be root-owned, private and exactly 32 bytes");
    let mut bytes = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut bytes[..])?;
    let mut extra = [0u8; 1];
    ensure!(file.read(&mut extra)? == 0, "issuer key file changed");
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn prepare(request_id: Uuid, store: &Path, kek_file: &Path) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "registration preparation requires the privileged issuer");
    let meta = fs::symlink_metadata(store)?;
    ensure!(meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o077 == 0,
        "registration store must be a root-owned private directory");
    let store = store.canonicalize()?;
    ensure!(!kek_file.canonicalize()?.starts_with(&store), "KEK must be outside registration storage");
    let kek = read_kek(kek_file)?;
    let pending_dir = store.join(request_id.to_string());
    // An incomplete reservation remains pending, never gets a second root,
    // and cannot be mistaken for a minted/eligible identity.
    fs::DirBuilder::new().mode(0o700).create(&pending_dir)
        .context("enrollment request already exists or cannot be reserved")?;
    File::open(&store)?.sync_all()?;
    let root = PrivateRegistration::generate()?;
    let login = root.login_credentials()?;
    let signing = root.signing_binding()?;
    let public_key = root.public_key();
    let login_public = login.public_key();
    let revision = root.revision().revision;
    let output = PreparedOutput {
        status: "pending_issuer_admission",
        request_id,
        wireguard_public: public_key.clone(),
        revision,
        login_wireguard_public: login_public.clone(),
        login_generation: login.generation(),
        signing: SigningBinding {
            generation: signing.generation,
            ed25519_public: STANDARD.encode(signing.ed25519_public),
            ml_dsa_65_public: STANDARD.encode(signing.ml_dsa_65_public),
        },
    };
    write_new(&pending_dir.join("root.wgr1"), &root.seal(&kek)?)?;
    write_new(&pending_dir.join("enrollment.json"), &serde_json::to_vec(&output)?)?;
    File::open(&pending_dir)?.sync_all()?;
    write_new(&pending_dir.join("prepared"), b"pending_issuer_admission\n")?;
    File::open(&pending_dir)?.sync_all()?;
    println!("{}", serde_json::to_string(&Receipt {
        status: "pending_issuer_admission",
        request_id,
        wireguard_public: public_key,
        login_wireguard_public: login_public,
        revision,
        output_dir: pending_dir,
    })?);
    Ok(())
}
