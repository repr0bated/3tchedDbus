//! Principal-bound capability-grant materializer.
//!
//! The durable document lives under `/etc`; consumers read a root-only atomic
//! projection in tmpfs. Validation happens before every projection so wildcard
//! and legacy footprint authority can never be published accidentally.
//!
//! `generate` changes no grant. It compares `$ROOT` with every capability the
//! sealed catalog requires, for methods and for duplex streams, and writes a
//! root-only shell script that adds the missing ones. The script runs only with
//! signatures over that exact script from people in the approvers file: one
//! while the file lists one person, two different people once it lists more.
//! Other groups and principals are never part of it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use sha2::{Digest as _, Sha256};
// The materializer uses the shared policy parsers, not the mutation API.
#[allow(dead_code)]
#[path = "../mcp_policy.rs"]
mod mcp_policy;
#[allow(dead_code)]
#[path = "../sealed_schema_reader.rs"]
mod sealed_schema_reader;

use mcp_policy::{parse_audience_policy, parse_toolset_manifest};

use op_grpc_bridge::grant_document;
#[allow(dead_code)]
#[path = "../grant_store.rs"]
mod grant_store;
use grant_store::*;

const DEFAULT_CATALOG: &str = "/dev/shm/opdbus/plugin-blobs";
const PERSISTED_CATALOG: &str = "/var/lib/opdbus/plugin-blobs";
const ROOT_GROUP: &str = "$ROOT";
/// The approvers' public keys, in the `ssh-keygen` allowed-signers format.
const APPROVERS: &str = "/etc/opdbus/grant-approvers";
const SCRIPT_DIR: &str = "/var/lib/opdbus/grant-scripts";

fn check(source: &Path, target: &Path) -> Result<bool> {
    let source_bytes = read_valid_source(source)?;
    let target_bytes = fs::read(target)
        .with_context(|| format!("grant projection unreadable: {}", target.display()))?;
    validate_document(&target_bytes).context("grant projection is invalid")?;
    let mode = fs::metadata(target)?.permissions().mode() & 0o777;
    Ok(source_bytes == target_bytes && mode == 0o600)
}

/// What each capability is needed for, as `plugin.method` or `plugin.stream`.
type Required = BTreeMap<String, BTreeSet<String>>;

fn resolve_catalog(explicit: Option<PathBuf>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        if path.is_dir() {
            return Ok(path);
        }
        bail!("catalog directory missing: {}", path.display());
    }
    if let Some(path) = std::env::var_os("OP_CATALOG_DIR").map(PathBuf::from) {
        if path.is_dir() {
            return Ok(path);
        }
        bail!("OP_CATALOG_DIR is not a directory: {}", path.display());
    }
    for candidate in [DEFAULT_CATALOG, PERSISTED_CATALOG] {
        let path = PathBuf::from(candidate);
        if path.join(".manifest.json").is_file() || path.is_dir() {
            // Prefer a directory that actually contains blobs.
            if path
                .read_dir()
                .ok()
                .map(|entries| {
                    entries.filter_map(Result::ok).any(|entry| {
                        entry.path().extension().and_then(|ext| ext.to_str()) == Some("blob")
                    })
                })
                .unwrap_or(false)
            {
                return Ok(path);
            }
        }
    }
    bail!(
        "no sealed catalog found (tried {DEFAULT_CATALOG} and {PERSISTED_CATALOG}; pass --catalog or OP_CATALOG_DIR)"
    )
}

fn catalog_capabilities(dir: &Path) -> Result<Required> {
    anyhow::ensure!(dir.is_dir(), "catalog directory missing: {}", dir.display());
    let mut required = Required::new();
    let mut blobs = 0u32;
    for entry in fs::read_dir(dir).with_context(|| format!("read catalog {}", dir.display()))? {
        let path = entry
            .with_context(|| format!("read catalog entry in {}", dir.display()))?
            .path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("blob") {
            continue;
        }
        let bytes =
            fs::read(&path).with_context(|| format!("read plugin blob {}", path.display()))?;
        let blob = op_blob::blob::BlobRef::new(&bytes)
            .map_err(|error| anyhow::anyhow!("invalid blob {}: {error}", path.display()))?;
        let manifest = blob
            .manifest()
            .map_err(|error| anyhow::anyhow!("blob manifest {}: {error}", path.display()))?;
        let schema: op_state_store::PluginSchema = serde_json::from_str(blob.schema_json())
            .with_context(|| format!("blob schema {}", path.display()))?;
        blobs += 1;
        let plugin = &manifest.plugin_id;
        let methods = manifest
            .methods
            .iter()
            .filter_map(|method| Some((method.required_capability.clone()?, &method.schema_name)));
        let streams = schema
            .duplex_streams
            .iter()
            .map(|(name, stream)| (stream.required_capability.clone(), name));
        for (capability, name) in methods.chain(streams) {
            if !capability.trim().is_empty() {
                required
                    .entry(capability)
                    .or_default()
                    .insert(format!("{plugin}.{name}"));
            }
        }
    }
    if blobs == 0 {
        bail!("no plugin blobs in {}", dir.display());
    }
    if required.is_empty() {
        bail!(
            "catalog at {} has no required_capability values",
            dir.display()
        );
    }
    Ok(required)
}

fn root_capabilities(document: &[u8]) -> Result<BTreeSet<String>> {
    validate_document(document)?;
    let value: serde_json::Value =
        serde_json::from_slice(document).context("grant document is not JSON")?;
    Ok(value[ROOT_GROUP]["capabilities"]
        .as_array()
        .with_context(|| format!("{ROOT_GROUP} must own a capabilities array"))?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(str::to_string)
        .collect())
}

/// Names go into a script that root runs, so only plain names are accepted.
fn plain(name: &str) -> Result<&str> {
    anyhow::ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._@:-/".contains(&byte)),
        "name cannot be written to a script: {name:?}"
    );
    Ok(name)
}

fn quoted(path: &Path) -> Result<String> {
    let path = path.to_str().context("path is not UTF-8")?;
    anyhow::ensure!(
        !path.contains(['\'', '\n', '\r']),
        "path cannot be written to a script: {path:?}"
    );
    Ok(format!("'{path}'"))
}

/// The script, or `None` when `$ROOT` already holds everything required.
fn grant_script(
    document: &[u8],
    required: &Required,
    source: &Path,
    materializer: &Path,
) -> Result<Option<String>> {
    let held = root_capabilities(document)?;
    let mut additions = String::new();
    let mut count = 0usize;
    for (capability, users) in required.iter().filter(|(name, _)| !held.contains(*name)) {
        let users = users
            .iter()
            .map(|user| plain(user))
            .collect::<Result<Vec<_>>>()?
            .join(", ");
        additions.push_str(&format!("  '{}'  # {users}\n", plain(capability)?));
        count += 1;
    }
    if count == 0 {
        return Ok(None);
    }
    let unused = held
        .iter()
        .filter(|name| !required.contains_key(*name))
        .map(|name| Ok(format!("#   {}\n", plain(name)?)))
        .collect::<Result<String>>()?;
    Ok(Some(
        SCRIPT
            .replace("@COUNT@", &count.to_string())
            .replace("@SOURCE@", &quoted(source)?)
            .replace("@DIGEST@", &format!("{:x}", Sha256::digest(document)))
            .replace("@MATERIALIZER@", &quoted(materializer)?)
            .replace("@APPROVERS@", &quoted(Path::new(APPROVERS))?)
            .replace("@UNUSED@", if unused.is_empty() { "#   none\n" } else { &unused })
            .replace("@ADDITIONS@", &additions),
    ))
}

const SCRIPT: &str = r##"#!/usr/bin/env bash
# Adds @COUNT@ missing capabilities to $ROOT, which gives them to every member of
# $ROOT. Generated by op-grants-materializer, which changed no grant itself.
#
# People must approve it: one while the approvers file lists one person, two
# once it lists more. Each one reads the list below and signs this exact file
# with their own key, on their own computer:
#   ssh-keygen -Y sign -n opdbus-grants -f THEIR_KEY FILE
# Put each signature beside this file as FILE.NAME.sig, where NAME is that
# person's name in /etc/opdbus/grant-approvers. Then root runs this file. It
# asks before it changes anything, keeps a backup, and changes no other group
# or identity. Editing this file cancels the signatures.
set -euo pipefail

grants=@SOURCE@
expected=@DIGEST@
materializer=@MATERIALIZER@
approvers=@APPROVERS@
self=$(readlink -f -- "$0")

# Capability, and what needs it. To leave one out, delete its line before signing.
add=(
@ADDITIONS@)

# Held by $ROOT but not required by the current catalog. Left as they are:
@UNUSED@
stop() { echo "nothing changed: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || stop 'run this as root'
[ "${#add[@]}" -gt 0 ] || stop 'the list is empty'
root_only() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u -- "$1")" = 0 ] &&
    [ $((0$(stat -c %a -- "$1") & 022)) = 0 ]
}
root_only "$self" || stop 'this script must be a file that only root can change'
root_only "$approvers" || stop "$approvers must exist and be a file that only root can change"

# Different names with different keys, each over this exact file.
declare -A signed=()
for signature in "$self".*.sig; do
  [ -f "$signature" ] || continue
  name=${signature#"$self".}
  name=${name%.sig}
  key=$(ssh-keygen -Y verify -f "$approvers" -I "$name" -n opdbus-grants \
    -s "$signature" <"$self" 2>/dev/null | grep -o 'SHA256:[A-Za-z0-9+/=]*') || continue
  [ -n "$key" ] && signed[$key]=$name
done
people=$(printf '%s\n' "${signed[@]}" | sort -u | grep -c .) || people=0
listed=$(grep -vE '^[[:space:]]*(#|$)' "$approvers" | awk '{print $1}' | sort -u | grep -c .) || listed=0
need=$((listed > 1 ? 2 : 1))
[ "$people" -ge "$need" ] || stop "signatures needed: $need; valid signatures: $people"
echo "Approved by: $(printf '%s\n' "${signed[@]}" | sort -u | paste -sd ' ')"

exec 9<"$(dirname -- "$grants")"
unchanged() {
  [ "$(sha256sum <"$grants" | cut -d' ' -f1)" = "$expected" ] ||
    stop 'the permission list changed after this script was made; generate a new one'
}
unchanged

echo "Members of \$ROOT:"
jq -r 'to_entries[] | select((.value.groups // []) | index("$ROOT"))
  | "  \(.value.display_alias // "unnamed")  \(.key)"' "$grants"
echo "Capabilities to add to \$ROOT: ${#add[@]}"
printf '  %s\n' "${add[@]}"
read -r -p 'Type yes to add them: ' answer || stop 'no answer'
[ "$answer" = yes ] || stop 'not confirmed'

# The same lock the materializer and the permission editor take.
flock 9
unchanged
new=$(mktemp "$grants.new.XXXXXX")
trap 'rm -f -- "$new"' EXIT
jq '.["$ROOT"].capabilities += ($ARGS.positional - .["$ROOT"].capabilities)' \
  "$grants" --args "${add[@]}" >"$new"
jq -e --slurpfile old "$grants" \
  'del(.["$ROOT"].capabilities) == ($old[0] | del(.["$ROOT"].capabilities))' "$new" >/dev/null ||
  stop 'the new list differs outside $ROOT'
"$materializer" validate "$new" >/dev/null || stop 'the new list is not valid'
backup=$(mktemp "$grants.bak-$(date +%Y%m%d-%H%M%S).XXXX")
cp -p -- "$grants" "$backup"
chown --reference="$grants" "$new"
chmod --reference="$grants" "$new"
sync -f "$new"
mv -T -- "$new" "$grants"
sync -f "$grants"
flock -u 9
echo "Added. Backup: $backup"

for _ in $(seq 1 30); do
  if OP_GRANTS_SOURCE="$grants" "$materializer" check >/dev/null 2>&1; then
    echo 'Live.'
    exit 0
  fi
  sleep 1
done
echo 'Saved, but not live yet: check the opdbus-grants service.' >&2
exit 1
"##;

/// Write the script where only its owner, root, can read, change or run it.
fn write_script(dir: &Path, script: &str) -> Result<PathBuf> {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("create {}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("set permissions on {}", dir.display()))?;
    let digest = format!("{:x}", Sha256::digest(script.as_bytes()));
    let path = dir.join(format!("add-root-capabilities-{}.sh", &digest[..16]));
    if fs::read(&path).is_ok_and(|bytes| bytes == script.as_bytes()) {
        return Ok(path);
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(script.as_bytes())?;
    file.sync_all()?;
    Ok(path)
}

fn generate(source: &Path, catalog: Option<PathBuf>, script_dir: &Path) -> Result<()> {
    let catalog_dir = resolve_catalog(catalog)?;
    let required = catalog_capabilities(&catalog_dir)?;
    let document = fs::read(source)
        .with_context(|| format!("durable grant source unreadable: {}", source.display()))?;
    let held = root_capabilities(&document)?;
    let missing = required.keys().filter(|name| !held.contains(*name)).count();
    println!(
        "{missing} of {} catalog capabilities missing from {ROOT_GROUP}; no grant was changed",
        required.len()
    );
    println!("catalog: {}", catalog_dir.display());
    let materializer = std::env::current_exe().context("locate this program")?;
    if let Some(script) = grant_script(&document, &required, source, &materializer)? {
        let path = write_script(script_dir, &script)?;
        println!("script: {}", path.display());
        println!("the approvers in {APPROVERS} must sign it before root can run it");
    }
    Ok(())
}

fn parse_generate_args(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
) -> Result<Option<PathBuf>> {
    let mut catalog = None;
    while let Some(raw) = args.next() {
        let arg = raw
            .into_string()
            .map_err(|_| anyhow::anyhow!("generate arguments must be UTF-8"))?;
        match arg.as_str() {
            "--apply-to-live" => bail!(
                "generate changes no grant; it writes a script that the approvers sign and root runs"
            ),
            "--catalog" => {
                catalog = Some(PathBuf::from(
                    args.next().context("generate --catalog requires a path")?,
                ));
            }
            other if other.starts_with('-') => {
                bail!("unknown generate flag '{other}'");
            }
            other => bail!("unexpected generate argument '{other}'"),
        }
    }
    Ok(catalog)
}

fn paths() -> (PathBuf, PathBuf, PathBuf) {
    (
        std::env::var_os("OP_GRANTS_SOURCE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_SOURCE)),
        std::env::var_os("OP_GRANTS_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_TARGET)),
        std::env::var_os("OP_GRANTS_READY")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_READY)),
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args
        .next()
        .and_then(|value| value.into_string().ok())
        .unwrap_or_default();
    let (source, target, ready) = paths();

    match command.as_str() {
        "validate" => {
            let path = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| source.clone());
            if args.next().is_some() {
                bail!("validate accepts at most one path");
            }
            validate_document(&fs::read(&path).with_context(|| path.display().to_string())?)?;
            println!("Valid");
        }
        "validate-audience" => {
            let path = args
                .next()
                .map(PathBuf::from)
                .context("validate-audience requires one path")?;
            if args.next().is_some() {
                bail!("validate-audience accepts exactly one path");
            }
            parse_audience_policy(&fs::read(&path).with_context(|| path.display().to_string())?)?;
            println!("Valid");
        }
        "validate-toolsets" => {
            let path = args
                .next()
                .map(PathBuf::from)
                .context("validate-toolsets requires one path")?;
            if args.next().is_some() {
                bail!("validate-toolsets accepts exactly one path");
            }
            parse_toolset_manifest(&fs::read(&path).with_context(|| path.display().to_string())?)?;
            println!("Valid");
        }
        "check" => {
            if args.next().is_some() {
                bail!("check accepts no arguments");
            }
            if check(&source, &target)? {
                println!("Fresh");
            } else {
                println!("Stale");
                std::process::exit(1);
            }
        }
        "once" => {
            if args.next().is_some() {
                bail!("once accepts no arguments");
            }
            println!("{:?}", reconcile(&source, &target, &ready)?);
        }
        "generate" => {
            generate(&source, parse_generate_args(&mut args)?, Path::new(SCRIPT_DIR))?;
        }
        "run" => {
            if args.next().is_some() {
                bail!("run accepts no arguments");
            }
            let mut last_message = String::new();
            loop {
                let message = match reconcile(&source, &target, &ready) {
                    Ok(ReconcileState::Fresh) => "Fresh".to_string(),
                    Ok(ReconcileState::Materialized) => "Grants materialized".to_string(),
                    Err(error) => format!("Fail-closed: {error:#}"),
                };
                if message != last_message {
                    eprintln!("grants materializer: {message}");
                    last_message = message;
                }
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => break,
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
            }
        }
        _ => bail!(
            "unknown command '{command}'; expected run, check, once, generate [--catalog <dir>], validate [path], validate-audience <path>, or validate-toolsets <path>"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_exact_principal_grants() {
        validate_document(
            br#"{
                "937d6d2b-ecae-ed53-f3a2-d7bd09f544ff": {
                    "display_alias": "jeremy-laptop",
                    "capabilities": ["cognitive.read", "cognitive.invoke"]
                }
            }"#,
        )
        .unwrap();
    }

    #[test]
    fn accepts_group_membership() {
        validate_document(
            br#"{
                "$GUEST": {"capabilities": ["cap.data.cozo.system-graph.read@v1"]},
                "937d6d2b-ecae-ed53-f3a2-d7bd09f544ff": {
                    "groups": ["$GUEST"],
                    "capabilities": ["cognitive.read"]
                }
            }"#,
        )
        .unwrap();
    }

    #[test]
    fn rejects_unknown_group() {
        assert!(validate_document(br#"{"$NOPE":{"capabilities":[]}}"#).is_err());
    }

    #[test]
    fn rejects_wildcard_and_legacy_footprint_keys() {
        assert!(validate_document(br#"{"*":{"capabilities":[]}}"#).is_err());
        assert!(
            validate_document(
                br#"{
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef": {
                    "capabilities": []
                }
            }"#
            )
            .is_err()
        );
    }

    fn sample_document(root_caps: &[&str]) -> Vec<u8> {
        let caps: Vec<String> = root_caps.iter().map(|cap| format!("\"{cap}\"")).collect();
        format!(
            "{{\n  \"$ROOT\": {{\"capabilities\":[{}]}},\n  \"$GUEST\": {{\"capabilities\":[\"cap.data.cozo.system-graph.read@v1\"]}},\n  \"principal\": {{\"groups\":[\"$GUEST\"],\"capabilities\":[]}}\n}}\n",
            caps.join(", ")
        )
        .into_bytes()
    }

    fn required(names: &[&str]) -> Required {
        names
            .iter()
            .map(|name| (name.to_string(), BTreeSet::from(["demo.method".to_string()])))
            .collect()
    }

    fn script(document: &[u8], names: &[&str]) -> Result<Option<String>> {
        grant_script(
            document,
            &required(names),
            Path::new("/etc/opdbus/capability-grants.json"),
            Path::new("/usr/bin/op-grants-materializer"),
        )
    }

    #[test]
    fn script_lists_only_missing_capabilities_and_what_needs_them() {
        let document = sample_document(&["already.held", "retired"]);
        let script = script(&document, &["already.held", "cap.demo.one@v1"])
            .unwrap()
            .unwrap();
        assert!(script.contains("  'cap.demo.one@v1'  # demo.method\n"));
        assert!(!script.contains("'already.held'"));
        assert!(script.contains("#   retired\n"));
        assert!(script.contains(&format!("{:x}", Sha256::digest(&document))));
        assert!(!script.contains("@COUNT@") && !script.contains("@ADDITIONS@"));
    }

    #[test]
    fn script_file_is_private_to_its_owner() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("scripts");
        let path = write_script(&dir, "one").unwrap();
        assert_eq!(write_script(&dir, "one").unwrap(), path);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir), mode(&path)), (0o700, 0o700));
    }

    #[test]
    fn no_script_when_root_already_has_the_catalog() {
        assert!(script(&sample_document(&["one", "two"]), &["one", "two"])
            .unwrap()
            .is_none());
    }

    #[test]
    fn script_refuses_a_document_without_root_and_unsafe_names() {
        let document = br#"{"$GUEST":{"capabilities":["cap.data.cozo.system-graph.read@v1"]}}"#;
        assert!(script(document, &["cap.demo.one@v1"]).is_err());
        assert!(script(&sample_document(&["held"]), &["x'; reboot; '"]).is_err());
    }

    #[test]
    fn generate_changes_nothing_and_fails_on_an_empty_catalog() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("capability-grants.json");
        fs::write(&source, sample_document(&["held"])).unwrap();
        let catalog = root.path().join("catalog");
        fs::create_dir(&catalog).unwrap();
        assert!(generate(&source, Some(catalog), &root.path().join("scripts")).is_err());
        assert_eq!(fs::read(&source).unwrap(), sample_document(&["held"]));
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    }

    const PRINCIPAL: &str = "937d6d2b-ecae-4d53-b3a2-d7bd09f544ff";

    fn scoped_document() -> Vec<u8> {
        serde_json::to_vec_pretty(&serde_json::json!({
            "$ROOT": {"capabilities": ["held"]},
            (PRINCIPAL): {
                "capabilities": ["cap.service.host.access@v1"],
                "resource_grants": [{
                    "capability": "cap.service.host.access@v1",
                    "resource": {"kind": "host_service",
                                 "host_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                                 "service": "op-desktop-pilot"},
                    "binding_revision": 1, "not_before": 0, "expires_at": 4102444800i64
                }]
            }
        }))
        .unwrap()
    }

    #[test]
    fn scoped_rows_on_a_group_reject_the_whole_document_and_withdraw_readiness() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("durable.json");
        let target = root.path().join("shm/grants.json");
        let ready = root.path().join("run/ready");
        fs::write(&source, scoped_document()).unwrap();
        assert_eq!(
            reconcile(&source, &target, &ready).unwrap(),
            ReconcileState::Materialized
        );
        assert!(ready.exists());
        let mut document: serde_json::Value =
            serde_json::from_slice(&scoped_document()).unwrap();
        document[ROOT_GROUP]["resource_grants"] = serde_json::json!([]);
        fs::write(&source, serde_json::to_vec(&document).unwrap()).unwrap();
        assert!(reconcile(&source, &target, &ready).is_err());
        assert_eq!(fs::read(&target).unwrap(), INVALID_DOCUMENT);
        assert!(!ready.exists());
    }

    #[test]
    fn a_failed_replacement_leaves_no_ready_generation_for_old_bytes() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("durable.json");
        let target = root.path().join("shm/grants.json");
        let ready = root.path().join("run/ready");
        fs::write(&source, sample_document(&["first"])).unwrap();
        reconcile(&source, &target, &ready).unwrap();
        assert!(ready.exists());
        // Replace the projection path with a directory so the next
        // publication cannot rename over it. The revised source must not be
        // reported ready while the earlier bytes cannot be replaced.
        fs::remove_file(&target).unwrap();
        fs::create_dir(&target).unwrap();
        fs::write(&source, sample_document(&["second"])).unwrap();
        assert!(reconcile(&source, &target, &ready).is_err());
        assert!(!ready.exists());
        fs::remove_dir(&target).unwrap();
        assert_eq!(
            reconcile(&source, &target, &ready).unwrap(),
            ReconcileState::Materialized
        );
        assert!(ready.exists());
        assert_eq!(fs::read(&target).unwrap(), sample_document(&["second"]));
    }

    #[test]
    fn invalid_source_publishes_empty_fail_closed_projection() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("durable.json");
        let target = root.path().join("shm/grants.json");
        let ready = root.path().join("run/ready");
        fs::write(&source, br#"{"*":{"capabilities":["admin"]}}"#).unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, br#"{"principal":{"capabilities":["admin"]}}"#).unwrap();

        assert!(reconcile(&source, &target, &ready).is_err());
        assert_eq!(fs::read(target).unwrap(), INVALID_DOCUMENT);
        assert!(!ready.exists());
    }
}
