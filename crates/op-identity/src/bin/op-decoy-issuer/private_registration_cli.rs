//! Restricted preparation in the existing Decoy issuer. It initializes the
//! encrypted server root and typed public bindings; the ordinary WireGuard
//! login/config delivery is completed by the authorized registration path.

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use op_identity::registration::{
    private::{PrivateRegistration, KeyRevision},
    peers::{LoginPeerBinding, PeerState, STORE_ENV},
    download::{self, DownloadBinding},
};
use serde::Deserialize;
use std::{net::IpAddr, process::{Command, Stdio}};
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
struct SigningBinding {
    generation: u64,
    ed25519_public: String,
    ml_dsa_65_public: String,
}

#[derive(Serialize, Deserialize)]
struct PreparedOutput {
    status: String,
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
    LoginPeerBinding::reserve(&store, public_key.clone(), login_public.clone(), login.generation(), revision)?;
    let output = PreparedOutput {
        status: "pending_issuer_admission".into(),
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

// The mounted client performs schema, capability, tracking and effect checks.
// Secrets travel through its supported stdin input, not argv/env/receipts.
// No fallback to direct wg mutation or to the host-session mount.
fn call<T: Serialize>(mount: &Path, operation: &str, args: &T, mutate: bool) -> Result<serde_json::Value> {
    let binary = Path::new("/usr/local/libexec/op-dbus/bin/3tched-fs").canonicalize()?;
    let meta = binary.metadata()?;
    ensure!(meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0, "untrusted mounted client");
    let mut command = Command::new(binary);
    command.args(["invoke", "--mount"]).arg(mount)
        .args(["--container-bound", "--args", "-"]);
    if mutate { command.arg("--confirm-side-effects"); }
    command.arg(operation).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let payload = Zeroizing::new(serde_json::to_vec(args)?);
    let mut child = command.spawn().context("start existing mounted client")?;
    let Some(mut stdin) = child.stdin.take() else { anyhow::bail!("mounted client input unavailable"); };
    if let Err(e) = stdin.write_all(&payload) {
        let _ = child.kill(); let _ = child.wait();
        return Err(e).context("mounted operation input failed");
    }
    drop(stdin);
    let output = child.wait_with_output().context("mounted operation result unavailable")?;
    ensure!(output.status.success() && output.stdout.len() <= 2 * 1024 * 1024, "mounted operation failed or result too large");
    let raw = Zeroizing::new(output.stdout);
    let receipt: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| anyhow::anyhow!("invalid mounted operation receipt"))?;
    ensure!(receipt["result"]["success"].as_bool() == Some(true), "mounted operation was not committed");
    Ok(receipt["result"]["result"].clone())
}

fn read_prepared(path: &Path, expected_id: Uuid) -> Result<PreparedOutput> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.uid() == 0 && meta.mode() & 0o077 == 0 && meta.len() <= 8192, "invalid enrollment record");
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 8192, "invalid enrollment record length");
    let parsed: PreparedOutput = serde_json::from_slice(&bytes)?;
    ensure!(parsed.status == "pending_issuer_admission" && parsed.request_id == expected_id && parsed.revision == 1
        && parsed.login_generation == 0 && parsed.signing.generation == 0, "enrollment does not match initial generation");
    Ok(parsed)
}

fn raw_public(value: &str) -> Result<[u8; 32]> {
    let raw: [u8; 32] = STANDARD.decode(value)?.try_into().map_err(|_| anyhow::anyhow!("invalid public key"))?;
    ensure!(STANDARD.encode(raw) == value, "noncanonical public key");
    Ok(raw)
}

#[derive(Serialize)]
struct ResolvePrincipal<'a> { human_pubkey: &'a str }
#[derive(Serialize)]
struct RegisterPrincipal<'a> { human_pubkey: &'a str, display_alias: &'static str }
#[derive(Serialize)]
struct GetDevice<'a> { interface: &'a str }
#[derive(Serialize)]
struct AddPeer<'a> { interface: &'a str, public_key: &'a str, allowed_ips: [String; 1], preshared_key: &'a str }
#[derive(Serialize)]
struct CompleteReceipt {
    status: &'static str, request_id: Uuid, wireguard_public: String,
    login_wireguard_public: String, principal_id: String, config_link_path: PathBuf,
}

fn check_principal(value: &serde_json::Value, root: &str) -> Result<()> {
    let expected = op_identity::session::derive_principal_id(root);
    ensure!(value["human_pubkey"].as_str() == Some(root)
        && value["principal_id"].as_str() == Some(expected.as_str())
        && value.get("revoked_at").is_some_and(|x| x.is_null())
        && value["display_alias"].as_str().unwrap_or("").is_empty(),
        "canonical root principal absent, revoked, mismatched, or linked to alias");
    Ok(())
}

/// Operator-authorized completion. Use the real existing principal and
/// WireGuard typed operations. Never retry an uncertain mutation or treat a
/// pending binding as eligible. Resume/reconciliation is explicit.
pub(super) fn complete(
    request_id: Uuid, store: &Path, kek_file: &Path, mount: &Path, interface: &str,
    address: IpAddr, endpoint: &str, allowed_ips: &str, downloads: &Path,
    origin: &str,
) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "registration requires the privileged Decoy issuer");
    let store = store.canonicalize()?;
    let configured = std::env::var_os(STORE_ENV).ok_or_else(|| anyhow::anyhow!("private registration store not configured on issuer and carrier"))?;
    ensure!(PathBuf::from(configured).canonicalize()? == store, "registration store configuration mismatch");
    ensure!(!kek_file.canonicalize()?.starts_with(&store), "KEK must be outside the identity store");
    ensure!(interface == "wg-opdbus", "registration must use existing identity WireGuard interface");
    // Only an HTTPS origin; the actual route must be forwarded by the existing
    // front door. No redirect target or user-provided arbitrary path.
    let uri = origin.strip_prefix("https://").ok_or_else(|| anyhow::anyhow!("download origin must be HTTPS"))?;
    ensure!(!uri.is_empty() && !uri.contains(['/', '?', '#', '@']) && uri.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c)),
        "invalid download origin");
    let dir = store.join(request_id.to_string());
    let prepared = read_prepared(&dir.join("enrollment.json"), request_id)?;
    let peer = LoginPeerBinding::read(&store, &prepared.login_wireguard_public)?
        .ok_or_else(|| anyhow::anyhow!("missing pending peer reservation"))?;
    ensure!(peer.state == PeerState::Pending && peer.root_public == prepared.wireguard_public && peer.revision == prepared.revision && peer.generation == 0,
        "registration is not in initial pending state");
    let kek = read_kek(kek_file)?;
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(dir.join("root.wgr1"))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file() && meta.uid() == 0 && meta.mode() & 0o077 == 0 && meta.len() <= 4096, "unsafe encrypted root record");
    let mut bytes = Vec::new(); file.take(4097).read_to_end(&mut bytes)?;
    let root = PrivateRegistration::open(&bytes, &kek, &raw_public(&prepared.wireguard_public)?, KeyRevision::INITIAL)?;
    let login = root.login_credentials()?;
    ensure!(login.public_key() == prepared.login_wireguard_public, "derived peer mismatch");
    let own = call(mount, "plugins/identity_sled/operations/get_own_identity/call", &serde_json::json!({}), false)?;
    ensure!(own["identity"]["principal_kind"].as_str() == Some("service"), "registration requires the control-plane service mount");

    let resolved = call(mount, "plugins/human_principal/operations/resolve_key/call", &ResolvePrincipal { human_pubkey: &prepared.wireguard_public }, false)?;
    if resolved["principal"].is_null() {
        let registered = call(mount, "plugins/human_principal/operations/register_key/call",
            &RegisterPrincipal { human_pubkey: &prepared.wireguard_public, display_alias: "" }, true)?;
        check_principal(&registered["principal"], &prepared.wireguard_public)?;
    } else {
        check_principal(&resolved["principal"], &prepared.wireguard_public)?;
    }

    let cidr = format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 });
    let device = call(mount, "plugins/wireguard/operations/get_device/call", &GetDevice { interface }, false)?;
    let interface_state = device["interface"].as_object().ok_or_else(|| anyhow::anyhow!("identity WireGuard device unavailable"))?;
    let server_public = interface_state.get("public_key").and_then(|x| x.as_str())
        .ok_or_else(|| anyhow::anyhow!("identity WireGuard device public key unavailable"))?;
    // Do not permit a new login to overwrite an existing peer's address.
    let peers = interface_state.get("peers").and_then(|x| x.as_array())
        .ok_or_else(|| anyhow::anyhow!("WireGuard peer inventory unavailable"))?;
    for existing in peers {
        if existing["public_key"].as_str() != Some(prepared.login_wireguard_public.as_str()) {
            let ips = existing["allowed_ips"].as_array().ok_or_else(|| anyhow::anyhow!("peer address inventory unavailable"))?;
            for ip in ips {
                let text = ip.as_str().ok_or_else(|| anyhow::anyhow!("unknown peer address metadata"))?;
                // Walk CIDR containment, not only literal host-route equality.
                let (base, prefix) = text.split_once('/').ok_or_else(|| anyhow::anyhow!("invalid kernel peer CIDR"))?;
                let base: IpAddr = base.parse()?; let prefix: u32 = prefix.parse()?;
                let contains = match (base, address) {
                    (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => prefix == 0 || (u32::from(a) >> (32-prefix)) == (u32::from(b) >> (32-prefix)),
                    (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => prefix == 0 || (u128::from(a) >> (128-prefix)) == (u128::from(b) >> (128-prefix)),
                    (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => anyhow::bail!("invalid kernel peer CIDR"),
                    _ => false,
                };
                ensure!(!contains, "login address overlaps an existing peer");
            }
        }
    }
    // Validate all client material before performing the kernel operation.
    let config = login.client_config(&cidr, endpoint, &raw_public(server_public)?, allowed_ips)?;
    let psk = login.peer_preshared_key();
    // Require the sealed schema's explicit secret marker before transmitting
    // the PSK through the existing typed mutation/receipt path.
    let schema_path = mount.join("plugins/wireguard/operations/add_peer/input.schema.json");
    let schema: serde_json::Value = serde_json::from_slice(&fs::read(&schema_path)?)?;
    ensure!(schema["properties"]["preshared_key"]["x-secret"].as_bool() == Some(true),
        "sealed add_peer schema does not explicitly protect the PSK");
    let added = call(mount, "plugins/wireguard/operations/add_peer/call", &AddPeer {
        interface, public_key: &prepared.login_wireguard_public, allowed_ips: [cidr.clone()], preshared_key: psk.as_str(),
    }, true)?;
    ensure!(added["peer"]["public_key"].as_str() == Some(prepared.login_wireguard_public.as_str())
        && added["peer"]["allowed_ips"].as_array().is_some_and(|ips| ips.len() == 1 && ips[0].as_str() == Some(cidr.as_str())),
        "WireGuard owner did not verify the exact login peer");
    let current = LoginPeerBinding::read(&store, &prepared.login_wireguard_public)?
        .ok_or_else(|| anyhow::anyhow!("pending peer binding missing"))?;
    ensure!(current == peer, "peer binding changed while enrolling");
    // Separate one-use download capability; filesystem contains ciphertext,
    // not the plaintext config. Nothing is emailed.
    let token = download::issue(downloads, DownloadBinding {
        root_public: raw_public(&prepared.wireguard_public)?,
        login_public: raw_public(&prepared.login_wireguard_public)?,
        login_generation: current.generation,
    }, chrono::Utc::now().timestamp(), 300, config.as_str())?;
    let mut link = Zeroizing::new(String::new());
    use std::fmt::Write as _;
    write!(&mut *link, "{origin}/registration/wg-download#{}", token.fragment().as_str())?;
    let link_path = downloads.join(format!("{request_id}.link"));
    // Root-only volatile output; the registration record never contains the token.
    // Complete activation before publicly delivering the link.
    current.transition(&store, PeerState::Active, Some(address), None)?;
    write_new(&link_path, link.as_bytes())?;
    File::open(downloads)?.sync_all()?;
    // Do not emit the secret URL in logs or the ledger.
    println!("{}", serde_json::to_string(&CompleteReceipt {
        status: "peer_activated_download_prepared",
        request_id, wireguard_public: prepared.wireguard_public.clone(),
        login_wireguard_public: prepared.login_wireguard_public,
        principal_id: op_identity::session::derive_principal_id(&prepared.wireguard_public),
        config_link_path: link_path,
    })?);
    Ok(())
}
