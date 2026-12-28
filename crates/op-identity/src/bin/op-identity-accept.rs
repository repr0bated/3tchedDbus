//! op-identity-accept — install a decoy-issued identity as `sealed_id`.
//!
//! ```text
//! op-identity-accept --issued <file> --pubkey <K> --trust-store <json> --out <sealed_id>
//! op-identity-accept derive --pubkey <K>
//! ```
//!
//! Verifies the IID1 envelope (standard base64 in `<file>`) against the decoy
//! trust store, requires it to belong to K, rechecks the derived ids and the
//! genesis, then writes the SID1 inline reference (`sid1:<base64url>`) to
//! `<out>`. An existing `<out>` is kept: the identity is minted once, and a
//! different SID1 for the same path is refused instead of replacing it.
//! Prints `session_id nextdns_profile nextdns_device`.
//!
//! `derive` prints `session_id principal_id` for K without any envelope.
//!
//! `perspective --pubkey <K> --dir <dir> --trust-store <json>` verifies the
//! `perspective.key` / `perspective.binding` pair in `<dir>` for K (Decoy
//! signature, key matches binding) and prints the perspective public key.
//!
//! `perspective-binding --pubkey <K> --dir <dir> --trust-store <json>` verifies
//! a user identity's `perspective.binding` alone in `<dir>` for K (Decoy
//! signature, root-owned 0600) and prints the perspective public key.
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use op_identity::issued_identity::{IssuedIdentity, parse_trust_store};

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = std::env::args().collect();
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() -> Result<()> {
    let pubkey = arg("--pubkey").context("--pubkey is required")?;
    if std::env::args().nth(1).as_deref() == Some("derive") {
        println!(
            "{} {}",
            op_identity::session::derive_session_id(&pubkey),
            op_identity::session::derive_principal_id(&pubkey)
        );
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("perspective") {
        // Verify a Decoy-issued perspective key pair for K before it is
        // installed into K's identity volume. Prints the perspective pubkey.
        let dir = PathBuf::from(arg("--dir").context("--dir is required")?);
        let trust_path = PathBuf::from(arg("--trust-store").context("--trust-store is required")?);
        let trusted = parse_trust_store(
            &std::fs::read(&trust_path)
                .with_context(|| format!("reading {}", trust_path.display()))?,
        )?;
        let perspective = op_identity::perspective::load(&dir, &trusted, &pubkey)?
            .with_context(|| format!("{} holds no perspective key", dir.display()))?;
        println!("{}", perspective.binding.perspective_pubkey_base64());
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("perspective-binding") {
        // Verify a Decoy-issued perspective.binding alone for a user identity K
        // (whose perspective.key remains on the user's own device).
        let dir = PathBuf::from(arg("--dir").context("--dir is required")?);
        let trust_path = PathBuf::from(arg("--trust-store").context("--trust-store is required")?);
        let trusted = parse_trust_store(
            &std::fs::read(&trust_path)
                .with_context(|| format!("reading {}", trust_path.display()))?,
        )?;
        let binding = op_identity::perspective::load_binding(&dir, &trusted, &pubkey)?
            .with_context(|| format!("{} holds no perspective binding", dir.display()))?;
        println!("{}", binding.perspective_pubkey_base64());
        return Ok(());
    }
    let issued_path = PathBuf::from(arg("--issued").context("--issued is required")?);
    let trust_path = PathBuf::from(arg("--trust-store").context("--trust-store is required")?);
    let out = PathBuf::from(arg("--out").context("--out is required")?);

    let encoded = std::fs::read_to_string(&issued_path)
        .with_context(|| format!("reading {}", issued_path.display()))?;
    let wire = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .context("issued identity is not standard base64")?;
    let trusted = parse_trust_store(
        &std::fs::read(&trust_path).with_context(|| format!("reading {}", trust_path.display()))?,
    )?;
    let issued = IssuedIdentity::verify(&wire, &trusted, &pubkey)?;
    let inline = issued.sealed.to_inline_ref()?;

    match std::fs::read_to_string(&out) {
        Ok(existing) if existing.trim() == inline => {}
        Ok(_) => bail!(
            "{} already holds a different identity; it is not replaced",
            out.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let tmp = out.with_extension("accept-tmp");
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o640)
                .open(&tmp)
                .with_context(|| format!("creating {}", tmp.display()))?;
            file.write_all(inline.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            std::fs::rename(&tmp, &out).with_context(|| format!("installing {}", out.display()))?;
        }
        Err(error) => return Err(error).with_context(|| format!("reading {}", out.display())),
    }
    // session_id nextdns_profile nextdns_device (verify guarantees NextDNS).
    let nextdns = issued.sealed.nextdns.as_ref().context("NextDNS absent")?;
    println!(
        "{} {} {}",
        issued.sealed.session_id, nextdns.profile_id, nextdns.device_name
    );
    Ok(())
}
