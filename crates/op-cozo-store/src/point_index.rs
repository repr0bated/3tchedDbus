use super::*;
use anyhow::{Context, ensure};

pub const VOYAGE_POINT_FAMILY: &str = "voyage-4";
pub const VOYAGE_POINT_DIM: usize = 1024;
const POINT_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x926b_e3f4_4ec1_4c8d_a648_74f4_1462_e9b2);

/// Links that every record carries. A writer cannot set them itself.
const COMMON_LINKS: [&str; 4] = ["collection", "embedding_model", "source", "content_hash"];

/// The vector space a Voyage model writes to. Only the three general
/// Voyage 4 models are documented as sharing one; the others stand alone.
pub fn voyage_model_family(model: &str) -> Option<&'static str> {
    match model {
        "voyage-4-large" | "voyage-4" | "voyage-4-lite" => Some(VOYAGE_POINT_FAMILY),
        "voyage-code-4" => Some("voyage-code-4"),
        "voyage-context-4" => Some("voyage-context-4"),
        _ => None,
    }
}

/// What Cozo keeps about one vector. Every vector writer passes this to
/// [`CozoGraphShuttle::register_vector`], so all of them leave the same record.
#[derive(Debug, Clone)]
pub struct VectorRecord<'a> {
    /// Kind and key of what was embedded, such as `sled:event:<hash>`.
    pub entity: String,
    pub point_id: &'a str,
    pub collection: &'a str,
    pub embedding_model: &'a str,
    pub source: &'a str,
    pub content_hash: &'a str,
    pub chunker_ver: &'a str,
    /// Links only some kinds have. Empty values are left out.
    pub links: Vec<(String, String)>,
}

struct PointIndexEntry {
    entity: String,
    point_id: String,
    collection: String,
    model_family: String,
    dim: usize,
    chunker_ver: String,
}

pub fn vector_point_id(content_hash: &str, model_family: &str, chunker_ver: &str) -> uuid::Uuid {
    let identity = serde_json::json!([content_hash, model_family, chunker_ver]).to_string();
    uuid::Uuid::new_v5(&POINT_NAMESPACE, identity.as_bytes())
}

impl CozoGraphShuttle {
    /// Record a vector before it is stored in Qdrant. Registering the same
    /// record again changes nothing.
    pub fn register_vector(&self, record: &VectorRecord<'_>) -> Result<()> {
        let family = voyage_model_family(record.embedding_model)
            .with_context(|| format!("unknown embedding model '{}'", record.embedding_model))?;
        let mut links = Vec::with_capacity(COMMON_LINKS.len() + record.links.len());
        for (kind, value) in COMMON_LINKS.into_iter().zip([
            record.collection,
            record.embedding_model,
            record.source,
            record.content_hash,
        ]) {
            ensure!(!value.is_empty(), "vector record requires '{kind}'");
            links.push((kind.to_owned(), value.to_owned()));
        }
        for (kind, value) in &record.links {
            ensure!(
                !COMMON_LINKS.contains(&kind.as_str()),
                "'{kind}' is set by the record itself"
            );
            if !value.is_empty() {
                links.push((kind.clone(), value.clone()));
            }
        }
        self.register_vector_point(
            &PointIndexEntry {
                entity: record.entity.clone(),
                point_id: record.point_id.to_owned(),
                collection: record.collection.to_owned(),
                model_family: family.to_owned(),
                dim: VOYAGE_POINT_DIM,
                chunker_ver: record.chunker_ver.to_owned(),
            },
            &links,
        )
    }

    /// Remove the records of something whose vectors were deleted.
    pub fn forget_vectors(&self, collection: &str, entity: &str) -> Result<()> {
        cozo_run(
            &self.db,
            r#"
            { ?[point_id, kind] := *point_index{collection: $collection, point_id, entity: $entity},
                *chain_vector_link{point_id, kind}
              :rm chain_vector_link {point_id, kind} }
            { ?[collection, point_id] := collection = $collection,
                *point_index{collection, point_id, entity: $entity}
              :rm point_index {collection, point_id} }
        "#,
            Params::from([
                ("collection".into(), collection.into()),
                ("entity".into(), entity.into()),
            ]),
        )?;
        Ok(())
    }

    /// Store provenance and graph links atomically before publishing a derived vector.
    fn register_vector_point(
        &self,
        entry: &PointIndexEntry,
        links: &[(String, String)],
    ) -> Result<()> {
        ensure!(
            !entry.entity.is_empty()
                && !entry.collection.is_empty()
                && !entry.chunker_ver.is_empty(),
            "point registry requires an entity, collection and chunker version"
        );
        uuid::Uuid::parse_str(&entry.point_id).context("point registry requires a UUID")?;
        ensure!(
            entry.dim == VOYAGE_POINT_DIM,
            "expected {VOYAGE_POINT_DIM} dimensions"
        );
        let rows = links
            .iter()
            .map(|(kind, value)| {
                DataValue::List(vec![
                    entry.point_id.as_str().into(),
                    kind.as_str().into(),
                    value.as_str().into(),
                ])
            })
            .collect();
        cozo_run(
            &self.db,
            r#"
            { ?[entity] := *point_index{collection: $collection, point_id: $id, entity, model_family, dim, chunker_ver},
                entity != $entity || model_family != $family || dim != $dim || chunker_ver != $chunker
              :assert none }
            { ?[collection, point_id, entity, model_family, dim, chunker_ver] <-
                [[$collection, $id, $entity, $family, $dim, $chunker]]
              :put point_index {collection, point_id => entity, model_family, dim, chunker_ver} }
            { ?[point_id, kind] := point_id = $id, *chain_vector_link{point_id, kind}
              :rm chain_vector_link {point_id, kind} }
            { ?[point_id, kind, value] <- $links :put chain_vector_link {point_id, kind => value} }
        "#,
            Params::from([
                ("collection".into(), entry.collection.as_str().into()),
                ("id".into(), entry.point_id.as_str().into()),
                ("entity".into(), entry.entity.as_str().into()),
                ("family".into(), entry.model_family.as_str().into()),
                ("dim".into(), i64::try_from(entry.dim)?.into()),
                ("chunker".into(), entry.chunker_ver.as_str().into()),
                ("links".into(), DataValue::List(rows)),
            ]),
        )?;
        Ok(())
    }

    /// Graph read for the IDs returned by Qdrant, scoped to their source collection.
    pub fn vector_point_links(&self, collection: &str, ids: &[String]) -> Result<NamedRows> {
        cozo_run(
            &self.db,
            r#"
            ?[point_id, entity, kind, value] := point_id in $ids,
                *point_index{collection: $collection, point_id, entity},
                *chain_vector_link{point_id, kind, value}
        "#,
            Params::from([
                ("collection".into(), collection.into()),
                (
                    "ids".into(),
                    DataValue::List(ids.iter().map(|id| id.as_str().into()).collect()),
                ),
            ]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_writer_leaves_the_same_record() -> Result<()> {
        let db = CozoGraphShuttle::new_in_memory()?;
        let id = vector_point_id("hash", "voyage-code-4", "v1").to_string();
        let mut record = VectorRecord {
            entity: "corpus:coding:chk_1".into(),
            point_id: &id,
            collection: "cc_chunks_coding",
            embedding_model: "voyage-code-4",
            source: "corpus",
            content_hash: "hash",
            chunker_ver: "v1",
            links: vec![
                ("document_id".into(), "doc_1".into()),
                ("commit".into(), String::new()),
            ],
        };
        db.register_vector(&record)?;
        db.register_vector(&record)?;
        let ids = [id.clone()];
        // Four common links and the one that has a value.
        assert_eq!(
            db.vector_point_links("cc_chunks_coding", &ids)?.rows.len(),
            5
        );

        record.links = vec![("source".into(), "other".into())];
        assert!(db.register_vector(&record).is_err());
        record.links.clear();
        record.embedding_model = "voyage-code-3";
        assert!(db.register_vector(&record).is_err());

        db.forget_vectors("cc_chunks_coding", "corpus:coding:chk_1")?;
        assert!(
            db.vector_point_links("cc_chunks_coding", &ids)?
                .rows
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn registers_provenance_without_vectors_and_refuses_conflicting_identity() -> Result<()> {
        let db = CozoGraphShuttle::new_in_memory()?;
        let mut entry = PointIndexEntry {
            entity: "block:1".into(),
            point_id: vector_point_id("hash", VOYAGE_POINT_FAMILY, "v1").to_string(),
            collection: "footprints".into(),
            model_family: VOYAGE_POINT_FAMILY.into(),
            dim: VOYAGE_POINT_DIM,
            chunker_ver: "v1".into(),
        };
        let links = [("event_hash".into(), "hash".into())];
        db.register_vector_point(&entry, &links)?;
        db.register_vector_point(&entry, &links)?;
        entry.entity = "block:2".into();
        assert!(db.register_vector_point(&entry, &[]).is_err());
        let ids = [entry.point_id];
        assert_eq!(db.vector_point_links("footprints", &ids)?.rows.len(), 1);
        assert!(
            db.vector_point_links("another_collection", &ids)?
                .rows
                .is_empty()
        );
        Ok(())
    }
}
