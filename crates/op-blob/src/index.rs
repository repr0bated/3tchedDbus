//! Per-blob method index: `<plugin_id>.<hash16>.idx` beside its sealed blob.
//!
//! The index holds only the plugin's methods, each as its typed schema
//! (`MethodDecl`: generated input/output JSON Schemas, side effect,
//! capability, subid). A caller resolving one method reads this small file
//! instead of loading and parsing the whole sealed schema. The blob remains
//! the plugin and the single source; the index is derived from the sealed
//! bytes by the sealer only, in the same commit, and carries the blob's
//! schema hash so a reader pins it against the catalog manifest without
//! re-hashing.
//!
//! Layout (little-endian):
//! ```text
//! 0   8   magic "OPIDX001"
//! 8   4   method count n (u32)
//! 12  4   plugin version length v (u32)
//! 16  32  schema hash of the indexed blob (sha256 of its SCHEMA_JSON)
//! 48  16n entries sorted by key: key u64, offset u32, len u32
//! ..  v   plugin version (UTF-8), for compiled-contract admission
//! ..      payloads: one JSON-encoded MethodDecl per entry
//! ```
//! `key` is the first 8 bytes of blake3(method name). Equal keys are resolved
//! by comparing the decoded declaration's name.

use crate::blob::BlobRef;
use op_state_store::MethodDecl;
use std::io;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"OPIDX001";
const HEADER_LEN: usize = 48;
const ENTRY_LEN: usize = 16;

/// `<plugin_id>.<hash16>.idx` for a manifest-pinned blob.
pub fn index_file_name(plugin_id: &str, schema_hash: &str) -> String {
    format!("{plugin_id}.{}.idx", &schema_hash[..16.min(schema_hash.len())])
}

/// The index path beside a `<plugin_id>.<hash16>.blob` path.
pub fn index_path_for_blob(blob_path: &Path) -> PathBuf {
    blob_path.with_extension("idx")
}

/// Read and validate the index of a manifest-pinned plugin. Returns the raw
/// bytes; borrow them with [`MethodIndex::from_manifest_pinned`].
pub fn read_index(dir: &Path, plugin_id: &str, schema_hash: &str) -> io::Result<Vec<u8>> {
    std::fs::read(dir.join(index_file_name(plugin_id, schema_hash)))
}

fn method_key(name: &str) -> u64 {
    let hash = blake3::hash(name.as_bytes());
    u64::from_le_bytes(hash.as_bytes()[..8].try_into().expect("8 bytes"))
}

/// Build the index from verified sealed blob bytes.
pub fn build_index(blob: &BlobRef<'_>) -> Result<Vec<u8>, String> {
    let schema = blob.state_store_schema()?;
    let mut entries: Vec<(u64, &str, Vec<u8>)> = schema
        .methods
        .iter()
        .map(|(name, decl)| {
            serde_json::to_vec(decl)
                .map(|bytes| (method_key(name), name.as_str(), bytes))
                .map_err(|error| format!("encode method {name}: {error}"))
        })
        .collect::<Result<_, _>>()?;
    entries.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
    let count = u32::try_from(entries.len()).map_err(|_| "too many methods")?;
    let version = schema.version.as_bytes();
    let version_len = u32::try_from(version.len()).map_err(|_| "version too long")?;
    let mut out = Vec::with_capacity(HEADER_LEN + ENTRY_LEN * entries.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&version_len.to_le_bytes());
    out.extend_from_slice(
        &hex::decode(blob.schema_hash_hex()).map_err(|error| error.to_string())?,
    );
    let mut offset = HEADER_LEN + ENTRY_LEN * entries.len() + version.len();
    for (key, _, bytes) in &entries {
        out.extend_from_slice(&key.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(offset)
                .map_err(|_| "index too large")?
                .to_le_bytes(),
        );
        out.extend_from_slice(
            &u32::try_from(bytes.len())
                .map_err(|_| "method too large")?
                .to_le_bytes(),
        );
        offset += bytes.len();
    }
    out.extend_from_slice(version);
    for (_, _, bytes) in &entries {
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Atomically write the index for `blob` into `dir` (tmp + rename).
pub fn write_index(dir: &Path, plugin_id: &str, blob: &BlobRef<'_>) -> io::Result<PathBuf> {
    let bytes = build_index(blob).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let name = index_file_name(plugin_id, &blob.schema_hash_hex());
    let path = dir.join(&name);
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Borrowed view over index bytes, checked against the manifest hash.
pub struct MethodIndex<'a> {
    bytes: &'a [u8],
    count: usize,
    version: &'a str,
}

impl<'a> MethodIndex<'a> {
    /// Validate structure and that the index belongs to `expected_hash`
    /// (taken from the trusted catalog manifest). Never re-hashes.
    pub fn from_manifest_pinned(bytes: &'a [u8], expected_hash: &str) -> Result<Self, String> {
        if bytes.len() < HEADER_LEN || &bytes[..8] != MAGIC {
            return Err("not an OPIDX001 index".into());
        }
        if hex::encode(&bytes[16..48]) != expected_hash.to_ascii_lowercase() {
            return Err("index schema hash differs from the manifest".into());
        }
        let count = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes")) as usize;
        let table_end = count
            .checked_mul(ENTRY_LEN)
            .and_then(|len| len.checked_add(HEADER_LEN))
            .ok_or("index table overflows")?;
        let version_len = u32::from_le_bytes(bytes[12..16].try_into().expect("4 bytes")) as usize;
        let payload_start = table_end
            .checked_add(version_len)
            .filter(|end| *end <= bytes.len())
            .ok_or("index table overruns file")?;
        let version = std::str::from_utf8(&bytes[table_end..payload_start])
            .map_err(|_| "index version is not UTF-8")?;
        let index = Self {
            bytes,
            count,
            version,
        };
        for slot in 0..count {
            let (_, offset, len) = index.entry(slot);
            if offset < payload_start || offset.checked_add(len).is_none_or(|end| end > bytes.len()) {
                return Err("index entry overruns file".into());
            }
        }
        Ok(index)
    }

    fn entry(&self, slot: usize) -> (u64, usize, usize) {
        let at = HEADER_LEN + slot * ENTRY_LEN;
        let b = &self.bytes[at..at + ENTRY_LEN];
        (
            u64::from_le_bytes(b[..8].try_into().expect("8 bytes")),
            u32::from_le_bytes(b[8..12].try_into().expect("4 bytes")) as usize,
            u32::from_le_bytes(b[12..16].try_into().expect("4 bytes")) as usize,
        )
    }

    fn decode(&self, slot: usize) -> Result<MethodDecl, String> {
        let (_, offset, len) = self.entry(slot);
        serde_json::from_slice(&self.bytes[offset..offset + len])
            .map_err(|error| format!("index method decode: {error}"))
    }

    /// The sealed plugin version the methods belong to.
    pub fn version(&self) -> &'a str {
        self.version
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Look up one method's typed schema by hash probe.
    pub fn method(&self, name: &str) -> Result<Option<MethodDecl>, String> {
        let key = method_key(name);
        let mut low = 0;
        let mut high = self.count;
        while low < high {
            let mid = (low + high) / 2;
            if self.entry(mid).0 < key {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        let mut slot = low;
        while slot < self.count && self.entry(slot).0 == key {
            let decl = self.decode(slot)?;
            if decl.name == name {
                return Ok(Some(decl));
            }
            slot += 1;
        }
        Ok(None)
    }

    /// Every method's typed schema, in index order.
    pub fn methods(&self) -> Result<Vec<MethodDecl>, String> {
        (0..self.count).map(|slot| self.decode(slot)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_round_trips_every_sealed_method() {
        let mut schema = op_state_store::PluginSchema::builder("demo")
            .version("1.0.0")
            .description("index fixture")
            .string_field("id", true, "Identifier")
            .build();
        for name in ["get", "set", "list"] {
            schema.methods.insert(
                name.into(),
                MethodDecl {
                    name: name.into(),
                    args: serde_json::json!({"type": "object"}),
                    returns: None,
                    side_effect: op_state_store::SideEffect::Read,
                    idempotent: true,
                    required_capability: Some(format!("cap.demo.{name}@v1")),
                    subid: format!("mut.demo.{name}@v1"),
                },
            );
        }
        let bytes = crate::blobify_plugin_schema("demo", schema.clone()).seal();
        let blob = BlobRef::new(&bytes).unwrap();
        let sealed = blob.state_store_schema().unwrap();
        let index_bytes = build_index(&blob).unwrap();
        let index = MethodIndex::from_manifest_pinned(&index_bytes, &blob.schema_hash_hex()).unwrap();
        assert_eq!(index.len(), sealed.methods.len());
        assert_eq!(index.version(), sealed.version);
        for name in ["get", "set", "list"] {
            assert_eq!(index.method(name).unwrap(), sealed.methods.get(name).cloned());
        }
        assert_eq!(index.method("absent").unwrap(), None);
        assert!(MethodIndex::from_manifest_pinned(&index_bytes, &"0".repeat(64)).is_err());
    }
}
