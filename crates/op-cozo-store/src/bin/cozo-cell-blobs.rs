//! Portable per-cell recovery envelopes. This is a conversion tool, not a
//! replacement for Cozo's native tuple storage or a Btrfs send stream.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
const MAGIC: &[u8; 8] = b"CELLBL01";
const FORMAT: &str = "opdbus-cozo-relations-v1";
const CODEC: &str = "opdbus-cozo-tagged-values-v1";
const LIMIT: usize = 64 * 1024 * 1024;
const MAX_RELATIONS: usize = 256;
fn hash(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
fn bytes(v: &Value) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(v)?)
}
fn number(v: &Value) -> Result<usize> {
    usize::try_from(v.as_u64().context("expected unsigned integer")?)
        .context("integer out of range")
}
fn arr(v: &Value) -> Result<&Vec<Value>> {
    v.as_array().context("expected array")
}
fn schema(meta: &Value) -> Result<(usize, usize)> {
    let cols = arr(&meta["columns"])?;
    let keys = number(&meta["relation"]["n_keys"])?;
    ensure!(keys > 0 && keys <= cols.len(), "invalid key count");
    ensure!(
        number(&meta["relation"]["arity"])? == cols.len(),
        "invalid arity"
    );
    ensure!(
        number(&meta["relation"]["n_non_keys"])? == cols.len() - keys,
        "invalid value count"
    );
    let mut names = HashSet::new();
    for (i, c) in cols.iter().enumerate() {
        ensure!(
            number(&c["index"])? == i && c["is_key"].as_bool() == Some(i < keys),
            "invalid column order"
        );
        ensure!(
            names.insert(c["column"].as_str().context("column name")?),
            "duplicate column"
        );
        ensure!(c["type"].is_string(), "missing column type");
    }
    Ok((cols.len(), keys))
}
fn validate_archive(a: &Value) -> Result<&Vec<Value>> {
    ensure!(
        a["format"] == FORMAT
            && a["value_codec"] == CODEC
            && a.as_object().is_some_and(|o| o.len() == 3),
        "unsupported archive"
    );
    let relations = arr(&a["relations"])?;
    ensure!(relations.len() <= MAX_RELATIONS, "relation count limit");
    let mut names = HashSet::new();
    let mut row_count = 0usize;
    for r in relations {
        let meta = &r["metadata"];
        let (width, keys) = schema(meta)?;
        ensure!(
            names.insert(
                meta["relation"]["name"]
                    .as_str()
                    .context("missing relation name")?
            ),
            "duplicate relation"
        );
        let mut seen = HashSet::new();
        for row in arr(&r["rows"])? {
            let cells = arr(row)?;
            ensure!(cells.len() == width, "row arity mismatch");
            ensure!(
                seen.insert(serde_json::to_vec(&cells[..keys])?),
                "duplicate primary key"
            );
            row_count += 1;
            ensure!(row_count <= 100_000, "archive row limit");
        }
    }
    Ok(relations)
}
fn put(w: &mut impl Write, header: &Value, payload: &Value) -> Result<()> {
    let h = bytes(header)?;
    let raw = bytes(payload)?;
    ensure!(
        h.len() <= LIMIT && raw.len() <= LIMIT,
        "frame exceeds limit"
    );
    let compressed = zstd::bulk::compress(&raw, 1)?;
    ensure!(compressed.len() <= LIMIT, "compressed frame exceeds limit");
    w.write_all(MAGIC)?;
    for n in [h.len(), raw.len(), compressed.len()] {
        w.write_all(&(n as u64).to_le_bytes())?;
    }
    let mut d = Sha256::new();
    d.update(&h);
    d.update(&raw);
    w.write_all(&d.finalize())?;
    w.write_all(&h)?;
    w.write_all(&compressed)?;
    Ok(())
}
fn next(r: &mut impl Read) -> Result<Option<(Value, Value)>> {
    let mut m = [0u8; 8];
    if r.read(&mut m[..1])? == 0 {
        return Ok(None);
    }
    r.read_exact(&mut m[1..])?;
    ensure!(&m == MAGIC, "invalid frame magic");
    let mut sizes = [0usize; 3];
    for n in &mut sizes {
        let mut b = [0u8; 8];
        r.read_exact(&mut b)?;
        *n = usize::try_from(u64::from_le_bytes(b))?;
        ensure!(*n <= LIMIT, "frame length exceeds limit");
    }
    let mut digest = [0u8; 32];
    r.read_exact(&mut digest)?;
    let mut h = vec![0; sizes[0]];
    r.read_exact(&mut h)?;
    let mut c = vec![0; sizes[2]];
    r.read_exact(&mut c)?;
    let raw = zstd::bulk::decompress(&c, sizes[1])?;
    ensure!(raw.len() == sizes[1], "decompressed length mismatch");
    let mut d = Sha256::new();
    d.update(&h);
    d.update(&raw);
    ensure!(d.finalize().as_slice() == digest, "frame digest mismatch");
    Ok(Some((
        serde_json::from_slice(&h)?,
        serde_json::from_slice(&raw)?,
    )))
}
fn required(r: &mut impl Read) -> Result<(Value, Value)> {
    next(r)?.context("truncated archive")
}
fn encode(a: &Value, w: &mut impl Write) -> Result<()> {
    let relations = validate_archive(a)?;
    let normalized = bytes(a)?;
    ensure!(normalized.len() <= LIMIT, "archive exceeds limit");
    put(
        w,
        &json!({"kind":"manifest","version":1,"format":FORMAT,"value_codec":CODEC}),
        &json!({"relations":relations.len(),"sha256":hash(&normalized)}),
    )?;
    for (ri, relation) in relations.iter().enumerate() {
        let meta = &relation["metadata"];
        let (_, keys) = schema(meta)?;
        let rows = arr(&relation["rows"])?;
        let schema_hash = hash(&bytes(meta)?);
        put(
            w,
            &json!({"kind":"relation","version":1,"relation_index":ri,"schema":meta,"schema_sha256":schema_hash}),
            &json!({"row_count":rows.len()}),
        )?;
        for (row_i, row) in rows.iter().enumerate() {
            let cells = arr(row)?;
            for (col_i, cell) in cells.iter().enumerate() {
                put(
                    w,
                    &json!({"kind":"cell","version":1,"value_codec":CODEC,"relation_index":ri,
                    "row_index":row_i,"column_index":col_i,"column":meta["columns"][col_i],
                    "schema":meta,"schema_sha256":schema_hash}),
                    &json!({"primary_key":&cells[..keys],"value":cell}),
                )?;
            }
        }
    }
    put(
        w,
        &json!({"kind":"end","version":1}),
        &json!({"sha256":hash(&normalized)}),
    )?;
    Ok(())
}
fn decode(r: &mut impl Read) -> Result<Value> {
    let (manifest, body) = required(r)?;
    ensure!(
        manifest == json!({"kind":"manifest","version":1,"format":FORMAT,"value_codec":CODEC}),
        "unsupported manifest"
    );
    let expected = body["sha256"].as_str().context("manifest digest")?;
    let count = number(&body["relations"])?;
    ensure!(count <= MAX_RELATIONS, "relation count limit");
    let mut relations = Vec::new();
    let mut total = 0usize;
    let mut decoded_bytes = 0usize;
    for ri in 0..count {
        let (h, b) = required(r)?;
        let meta = &h["schema"];
        let schema_hash = hash(&bytes(meta)?);
        ensure!(
            h == json!({"kind":"relation","version":1,"relation_index":ri,"schema":meta,"schema_sha256":schema_hash}),
            "relation envelope mismatch"
        );
        let (width, keys) = schema(meta)?;
        let rows_count = number(&b["row_count"])?;
        total = total
            .checked_add(rows_count)
            .context("row count overflow")?;
        ensure!(total <= 100_000, "row count limit");
        let mut rows = Vec::new();
        for row_i in 0..rows_count {
            let mut row = Vec::new();
            let mut row_key: Option<Value> = None;
            for col_i in 0..width {
                let (h, b) = required(r)?;
                ensure!(
                    h == json!({"kind":"cell","version":1,"value_codec":CODEC,"relation_index":ri,
                    "row_index":row_i,"column_index":col_i,"column":meta["columns"][col_i],
                    "schema":meta,"schema_sha256":schema_hash}),
                    "cell envelope mismatch"
                );
                let key = b.get("primary_key").context("missing primary key")?;
                ensure!(arr(key)?.len() == keys, "bad primary key arity");
                if let Some(prior) = &row_key {
                    ensure!(prior == key, "row primary key mismatch");
                } else {
                    row_key = Some(key.clone());
                }
                let v = b.get("value").context("missing cell")?.clone();
                decoded_bytes = decoded_bytes
                    .checked_add(bytes(&v)?.len())
                    .context("size overflow")?;
                ensure!(decoded_bytes <= LIMIT, "decoded archive exceeds limit");
                row.push(v);
            }
            ensure!(
                row_key == Some(json!(&row[..keys])),
                "key cells do not match primary key"
            );
            rows.push(row);
        }
        decoded_bytes = decoded_bytes
            .checked_add(bytes(meta)?.len())
            .context("size overflow")?;
        ensure!(decoded_bytes <= LIMIT, "decoded archive exceeds limit");
        relations.push(json!({"metadata":meta,"rows":rows}));
    }
    let (h, b) = required(r)?;
    ensure!(
        h == json!({"kind":"end","version":1}) && b["sha256"] == expected,
        "footer mismatch"
    );
    ensure!(next(r)?.is_none(), "trailing frames");
    let archive = json!({"format":FORMAT,"value_codec":CODEC,"relations":relations});
    validate_archive(&archive)?;
    let normalized = bytes(&archive)?;
    ensure!(
        normalized.len() <= LIMIT && hash(&normalized) == expected,
        "archive digest mismatch"
    );
    Ok(archive)
}
fn atomic(
    path: &Path,
    f: impl FnOnce(&mut BufWriter<File>) -> Result<()>,
    check: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    ensure!(!path.exists(), "destination already exists");
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = parent.join(format!(".cell-blobs-{}.partial", uuid::Uuid::new_v4()));
    let result = (|| {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let mut w = BufWriter::new(file);
        f(&mut w)?;
        w.flush()?;
        w.get_ref().sync_all()?;
        check(&tmp)?;
        fs::hard_link(&tmp, path)?;
        fs::remove_file(&tmp)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
fn run() -> Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [action, input, output] if action == "pack" => {
            let mut data = Vec::new();
            File::open(input)?
                .take((LIMIT + 1) as u64)
                .read_to_end(&mut data)?;
            ensure!(data.len() <= LIMIT, "input exceeds archive limit");
            let a: Value = serde_json::from_slice(&data)?;
            atomic(
                Path::new(output),
                |w| encode(&a, w),
                |p| {
                    let recovered = decode(&mut BufReader::new(File::open(p)?))?;
                    ensure!(recovered == a, "independent readback mismatch");
                    Ok(())
                },
            )?;
            println!("verified {}", hash(&bytes(&a)?));
        }
        [action, input, output] if action == "unpack" => {
            let a = decode(&mut BufReader::new(File::open(input)?))?;
            atomic(
                Path::new(output),
                |w| {
                    w.write_all(&bytes(&a)?)?;
                    Ok(())
                },
                |p| {
                    let recovered: Value = serde_json::from_reader(File::open(p)?)?;
                    ensure!(recovered == a, "independent readback mismatch");
                    Ok(())
                },
            )?;
            println!("verified {}", hash(&bytes(&a)?));
        }
        [action, input, output] if action == "migrate-native" => {
            let stats = op_cozo_store::migrate_offline_cell_store(Path::new(input), Path::new(output))?;
            println!("MIGRATION_VERIFIED {:?}", stats);
        }
        [action, input] if action == "inspect-native" => {
            let mut data = Vec::new();
            File::open(input)?
                .take((2 * LIMIT + 53) as u64)
                .read_to_end(&mut data)?;
            let (consumed, cell) =
                cozo::inspect_native_cell_blob(&data).map_err(|err| anyhow::anyhow!("{err}"))?;
            ensure!(
                consumed == data.len(),
                "expected exactly one standalone native cell blob"
            );
            println!("{}", serde_json::to_string_pretty(&cell)?);
        }
        [action, input] if action == "verify" => {
            let a = decode(&mut BufReader::new(File::open(input)?))?;
            println!("verified {}", hash(&bytes(&a)?));
        }
        _ => bail!(
            "usage: cozo-cell-blobs pack <archive.json> <bundle> | verify <bundle> | unpack <bundle> <archive.json> | inspect-native <CELLBL02-frame> | migrate-native <offline-source-copy> <new-destination>"
        ),
    }
    Ok(())
}
fn main() -> Result<()> {
    run()
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Value {
        let meta = json!({"relation":{"name":"sample","arity":2,"n_keys":1,"n_non_keys":1,"access_level":"normal","n_put_triggers":0,"n_rm_triggers":0,"n_replace_triggers":0,"description":""},"columns":[{"column":"key","is_key":true,"index":0,"type":"Int","has_default":false},{"column":"datum","is_key":false,"index":1,"type":"Any","has_default":false}],"indices":[],"triggers":[]});
        let mut empty = meta.clone();
        empty["relation"]["name"] = json!("empty");
        json!({"format":FORMAT,"value_codec":CODEC,"relations":[{"metadata":meta,"rows":[[{"Num":{"Int":9007199254740993i64}},{"List":[{"VecF32Bits":[1065353216u32,2147483648u32]},{"Str":"example"}]}]]},{"metadata":empty,"rows":[]}]})
    }
    #[test]
    fn exact_round_trip_and_corruption() {
        let a = fixture();
        let mut v = Vec::new();
        encode(&a, &mut v).unwrap();
        assert_eq!(decode(&mut &v[..]).unwrap(), a);
        assert!(decode(&mut &v[..v.len() - 1]).is_err());
        let mut damaged = v.clone();
        let i = damaged.len() / 2;
        damaged[i] ^= 0x80;
        assert!(decode(&mut &damaged[..]).is_err());
        let mut trailing = v;
        trailing.extend_from_slice(MAGIC);
        assert!(decode(&mut &trailing[..]).is_err());
    }
}
