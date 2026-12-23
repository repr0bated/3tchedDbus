//! Schema-bearing logical cell codec for the opt-in persistent store format.
//! Ordered keys remain a derived native index. Every key and non-key cell is
//! encoded independently before the containing row is written atomically.
use crate::data::functions::TERMINAL_VALIDITY;
use crate::data::value::{DataValue, Num, Vector};
use crate::runtime::relation::RelationHandle;
use miette::{bail, ensure, miette, IntoDiagnostic, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) const MAGIC: &[u8; 8] = b"CELLBL02";
const MAX: usize = 64 * 1024 * 1024;
const MAX_CELLS: usize = 16_384;

#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct ColumnSchema {
    name: String,
    declared_type: String,
    is_key: bool,
    has_default: bool,
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct Header {
    version: u8,
    relation: String,
    relation_id: u64,
    // Full native relation metadata including key/non-key columns and
    // defaults, not a reference to another catalog. Kept uncompressed.
    schema_msgpack: Vec<u8>,
    schema_sha256: [u8; 32],
    columns: Vec<ColumnSchema>,
    column: usize,
    key_count: usize,
    cell_count: usize,
    codec: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    primary_key: Vec<Value>,
    cell: Value,
}
fn tagged(v: &DataValue, depth: usize) -> Result<Value> {
    ensure!(depth <= 64, "cell nesting exceeds limit");
    Ok(match v {
        DataValue::Num(Num::Float(n)) => json!({"FloatBits": n.to_bits()}),
        DataValue::Vec(Vector::F32(v)) => {
            json!({"VecF32Bits": v.iter().map(|n|n.to_bits()).collect::<Vec<_>>()})
        }
        DataValue::Vec(Vector::F64(v)) => {
            json!({"VecF64Bits": v.iter().map(|n|n.to_bits()).collect::<Vec<_>>()})
        }
        DataValue::List(v) => {
            json!({"List": v.iter().map(|v|tagged(v,depth+1)).collect::<Result<Vec<_>>>()?})
        }
        DataValue::Regex(_) | DataValue::Set(_) | DataValue::Bot => {
            bail!("internal Cozo value is not a persistent cell")
        }
        _ => serde_json::to_value(v).into_diagnostic()?,
    })
}
fn untag(v: &Value, depth: usize) -> Result<DataValue> {
    ensure!(depth <= 64, "cell nesting exceeds limit");
    if v == "Null" {
        return Ok(DataValue::Null);
    }
    let obj = v.as_object().ok_or_else(|| miette!("invalid cell tag"))?;
    ensure!(obj.len() == 1, "invalid cell tag count");
    let (tag, val) = obj.iter().next().unwrap();
    Ok(match tag.as_str() {
        "FloatBits" => DataValue::Num(Num::Float(f64::from_bits(
            val.as_u64().ok_or_else(|| miette!("invalid float bits"))?,
        ))),
        "List" => DataValue::List(
            val.as_array()
                .ok_or_else(|| miette!("invalid list"))?
                .iter()
                .map(|v| untag(v, depth + 1))
                .collect::<Result<Vec<_>>>()?,
        ),
        "VecF32Bits" | "VecF64Bits" => {
            let vs = val
                .as_array()
                .ok_or_else(|| miette!("invalid vector bits"))?;
            ensure!(vs.len() <= 1_000_000, "vector exceeds cell limit");
            if tag == "VecF32Bits" {
                let ns = vs
                    .iter()
                    .map(|v| {
                        v.as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .map(f32::from_bits)
                            .ok_or_else(|| miette!("invalid f32 bits"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                DataValue::Vec(Vector::F32(ns.into()))
            } else {
                let ns = vs
                    .iter()
                    .map(|v| {
                        v.as_u64()
                            .map(f64::from_bits)
                            .ok_or_else(|| miette!("invalid f64 bits"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                DataValue::Vec(Vector::F64(ns.into()))
            }
        }
        "Bool" | "Num" | "Str" | "Bytes" | "Uuid" | "Json" | "Validity" => {
            serde_json::from_value(v.clone()).into_diagnostic()?
        }
        _ => bail!("invalid or internal cell type"),
    })
}
fn digest(h: &[u8], raw: &[u8]) -> [u8; 32] {
    let mut d = Sha256::new();
    d.update((h.len() as u64).to_le_bytes());
    d.update(h);
    d.update((raw.len() as u64).to_le_bytes());
    d.update(raw);
    d.finalize().into()
}
pub(crate) fn encode(rel: &RelationHandle, row: &[DataValue], out: &mut Vec<u8>) -> Result<()> {
    let keys = rel.metadata.keys.len();
    ensure!(
        keys > 0 && row.len() == rel.arity() && row.len() <= MAX_CELLS,
        "invalid cell row arity"
    );
    let schema = rmp_serde::to_vec_named(rel).into_diagnostic()?;
    let schema_sha256 = Sha256::digest(&schema).into();
    let columns = rel
        .metadata
        .keys
        .iter()
        .chain(&rel.metadata.non_keys)
        .enumerate()
        .map(|(i, c)| ColumnSchema {
            name: c.name.to_string(),
            declared_type: c.typing.to_string(),
            is_key: i < keys,
            has_default: c.default_gen.is_some(),
        })
        .collect::<Vec<_>>();
    let mut compressor = zstd::bulk::Compressor::new(1).into_diagnostic()?;
    let key = row[..keys]
        .iter()
        .map(|v| tagged(v, 0))
        .collect::<Result<Vec<_>>>()?;
    for (i, v) in row.iter().enumerate() {
        let header = Header {
            version: 2,
            relation: rel.name.to_string(),
            relation_id: rel.id.0,
            schema_msgpack: schema.clone(),
            schema_sha256,
            columns: columns.clone(),
            column: i,
            key_count: keys,
            cell_count: row.len(),
            codec: "cozo-tagged-json-bits-v2/zstd".into(),
        };
        let h = serde_json::to_vec(&header).into_diagnostic()?;
        let raw = serde_json::to_vec(&Payload {
            primary_key: key.clone(),
            cell: tagged(v, 0)?,
        })
        .into_diagnostic()?;
        ensure!(
            h.len() <= MAX && raw.len() <= MAX,
            "cell envelope exceeds limit"
        );
        let comp = compressor.compress(&raw).into_diagnostic()?;
        ensure!(comp.len() <= MAX, "compressed cell exceeds limit");
        out.extend_from_slice(MAGIC);
        for n in [h.len(), raw.len(), comp.len()] {
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
        out.extend_from_slice(&digest(&h, &raw));
        out.extend_from_slice(&h);
        out.extend_from_slice(&comp);
    }
    Ok(())
}
fn take<'a>(src: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    ensure!(n <= src.len(), "truncated cell envelope");
    let (a, b) = src.split_at(n);
    *src = b;
    Ok(a)
}
fn frame(src: &mut &[u8]) -> Result<(Header, Payload)> {
    ensure!(take(src, 8)? == MAGIC, "invalid cell envelope magic");
    let mut sizes = [0usize; 3];
    for n in &mut sizes {
        *n = u32::from_le_bytes(take(src, 4)?.try_into().unwrap()) as usize;
        ensure!(*n <= MAX, "cell envelope size exceeds limit");
    }
    let expected = take(src, 32)?;
    let h = take(src, sizes[0])?;
    let comp = take(src, sizes[2])?;
    let raw = zstd::bulk::decompress(comp, sizes[1]).into_diagnostic()?;
    ensure!(
        raw.len() == sizes[1] && digest(h, &raw).as_slice() == expected,
        "cell envelope integrity failure"
    );
    let header: Header = serde_json::from_slice(h).into_diagnostic()?;
    ensure!(
        header.version == 2 && header.codec == "cozo-tagged-json-bits-v2/zstd",
        "unsupported cell codec"
    );
    ensure!(
        Sha256::digest(&header.schema_msgpack).as_slice() == header.schema_sha256,
        "cell schema digest mismatch"
    );
    ensure!(
        header.key_count > 0
            && header.key_count <= header.cell_count
            && header.cell_count <= MAX_CELLS
            && header.column < header.cell_count
            && header.columns.len() == header.cell_count
            && header
                .columns
                .iter()
                .enumerate()
                .all(|(i, c)| c.is_key == (i < header.key_count)),
        "invalid cell schema dimensions"
    );
    let payload: Payload = serde_json::from_slice(&raw).into_diagnostic()?;
    ensure!(
        payload.primary_key.len() == header.key_count,
        "invalid cell primary key"
    );
    for k in &payload.primary_key {
        let _ = untag(k, 0)?;
    }
    let _ = untag(&payload.cell, 0)?;
    if header.column < header.key_count {
        ensure!(
            payload.primary_key[header.column] == payload.cell,
            "key cell disagrees with row identity"
        );
    }
    Ok((header, payload))
}
pub(crate) fn decode(
    projected: &mut Vec<DataValue>,
    mut src: &[u8],
    relation_id: u64,
    validity_scan: bool,
) -> Result<()> {
    let (first, first_payload) = frame(&mut src)?;
    ensure!(
        first.relation_id == relation_id
            && first.column == 0
            && first.key_count > 0
            && first.key_count == projected.len()
            && first.key_count <= first.cell_count
            && first.cell_count <= MAX_CELLS,
        "invalid start of cell row"
    );
    let mut cells = Vec::with_capacity(first.cell_count);
    let key = first_payload.primary_key;
    ensure!(key.len() == first.key_count, "invalid cell key length");
    cells.push(untag(&first_payload.cell, 0)?);
    for i in 1..first.cell_count {
        let (h, p) = frame(&mut src)?;
        ensure!(
            h.column == i
                && h.version == first.version
                && h.relation == first.relation
                && h.relation_id == first.relation_id
                && h.schema_msgpack == first.schema_msgpack
                && h.schema_sha256 == first.schema_sha256
                && h.columns == first.columns
                && h.key_count == first.key_count
                && h.cell_count == first.cell_count
                && h.codec == first.codec
                && p.primary_key == key,
            "mismatched cell row"
        );
        cells.push(untag(&p.cell, 0)?);
    }
    ensure!(src.is_empty(), "unexpected additional cell envelopes");
    for i in 0..first.key_count {
        ensure!(tagged(&cells[i], 0)? == key[i], "cell key value mismatch");
        if validity_scan
            && i + 1 == first.key_count
            && matches!((&projected[i],&cells[i]),(DataValue::Validity(v),DataValue::Validity(_)) if *v==TERMINAL_VALIDITY)
        {
            cells[i] = projected[i].clone();
        } else {
            ensure!(
                cells[i] == projected[i],
                "ordered key projection differs from cell blob"
            );
        }
    }
    *projected = cells;
    Ok(())
}

/// Recover a complete verified logical cell from a standalone native frame.
/// No relation catalog or live Cozo database is required. Returns the number
/// of bytes consumed, and JSON containing readable columns, exact native
/// schema metadata, row keys and a lossless tagged value.
pub fn inspect_native_cell_blob(input: &[u8]) -> Result<(usize, Value)> {
    let mut remaining = input;
    let (header, payload) = frame(&mut remaining)?;
    Ok((
        input.len() - remaining.len(),
        json!({"header":header,"primary_key":payload.primary_key,"cell":payload.cell}),
    ))
}

pub(crate) fn rows_equal(a: &[DataValue], b: &[DataValue]) -> Result<bool> {
    if a.len() != b.len() {
        return Ok(false);
    }
    for (left, right) in a.iter().zip(b) {
        if tagged(left, 0)? != tagged(right, 0)? {
            return Ok(false);
        }
    }
    Ok(true)
}
