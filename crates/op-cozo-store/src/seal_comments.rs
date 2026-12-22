//! Comments on sealed Snowball ledger entries, in a dedicated Cozo domain.
//!
//! A comment is NOT authoritative. It is a note linked to one seal's ledger
//! event by that event's hash. It is never chained, signed or folded into the
//! sealed record, and it never changes what the seal says. The ledger entry is
//! the record; a comment is commentary on it. Comments are append-only and
//! keyed by the commenting call's operation id, so each one also points back to
//! the ledger operation that wrote it.

use super::identity_transactions::commit_checked;
use super::*;
use cozo::MultiTransaction;

/// Largest comment text.
pub const MAX_SEAL_COMMENT_BYTES: usize = 4 * 1024;
/// Most comments one seal can carry.
pub const MAX_SEAL_COMMENTS_PER_ENTRY: usize = 200;
const MAX_KEY_BYTES: usize = 128;
const MAX_AUTHOR_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealCommentRecord {
    /// The commented seal's ledger event hash (the link).
    pub event_hash: String,
    /// The commenting call's ledger operation id.
    pub comment_id: String,
    /// The principal that wrote it.
    pub author: String,
    /// RFC 3339.
    pub created_at: String,
    pub text: String,
}

fn error(message: &str) -> CozoError {
    CozoError::Other(message.into())
}

fn bounded(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && !value.chars().any(char::is_control)
        && value.trim() == value
}

fn validate(row: &SealCommentRecord) -> std::result::Result<(), CozoError> {
    if !bounded(&row.event_hash, MAX_KEY_BYTES)
        || !bounded(&row.comment_id, MAX_KEY_BYTES)
        || !bounded(&row.author, MAX_AUTHOR_BYTES)
        || !bounded(&row.created_at, MAX_KEY_BYTES)
    {
        return Err(error("invalid seal comment key"));
    }
    if row.text.trim().is_empty()
        || row.text.len() > MAX_SEAL_COMMENT_BYTES
        || row
            .text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(error("seal comment text must be 1..=4096 bytes of text"));
    }
    Ok(())
}

fn text(value: &str) -> DataValue {
    DataValue::Str(value.into())
}

fn run(
    tx: &MultiTransaction,
    script: &str,
    values: Params,
    what: &str,
) -> std::result::Result<NamedRows, CozoError> {
    tx.run_script(script, values)
        .map_err(|error| CozoError::Other(format!("seal comment {what} failed: {error}")))
}

const COLUMNS: &str = "event_hash, comment_id, author, created_at, text";

impl CozoGraphShuttle {
    /// Opt this handle into the seal comment domain. Generic Cozo stores
    /// deliberately do not expose this relation.
    pub fn initialize_seal_comment_store(&self) -> std::result::Result<(), CozoError> {
        let _guard = self
            .episode_transaction
            .lock()
            .map_err(|_| error("seal comment owner is poisoned"))?;
        self.runtime_document_preflight()?;
        let relation = r#":create seal_comments {
            event_hash: String, comment_id: String
            =>
            author: String,
            created_at: String,
            text: String
        }"#;
        if let Err(error) = self
            .db
            .run_script(relation, BTreeMap::new(), ScriptMutability::Mutable)
        {
            let message = error.to_string();
            if !message.contains("already exists")
                && !message.contains("AlreadyExists")
                && !message.contains("conflicts with an existing")
            {
                return Err(CozoError::Other(format!(
                    "seal comment relation initialization failed: {message}"
                )));
            }
        }
        self.db
            .run_script(
                &format!("?[{COLUMNS}] := *seal_comments{{{COLUMNS}}} :limit 0"),
                BTreeMap::new(),
                ScriptMutability::Immutable,
            )
            .map_err(|error| {
                CozoError::Other(format!("seal comment relation verification failed: {error}"))
            })?;
        self.sync_runtime_document_store()
    }

    /// Append one comment to a seal. Refuses a repeated comment id and a seal
    /// that already carries [`MAX_SEAL_COMMENTS_PER_ENTRY`] comments.
    pub fn add_seal_comment(&self, row: &SealCommentRecord) -> std::result::Result<(), CozoError> {
        validate(row)?;
        let _guard = self
            .episode_transaction
            .lock()
            .map_err(|_| error("seal comment owner is poisoned"))?;
        self.runtime_document_preflight()?;
        let tx = self.db.multi_transaction(true);
        let key = BTreeMap::from([("event".into(), text(&row.event_hash))]);
        let existing = run(
            &tx,
            "?[comment_id] := *seal_comments{event_hash, comment_id}, event_hash = $event",
            key,
            "count",
        )?;
        if existing.rows.len() >= MAX_SEAL_COMMENTS_PER_ENTRY {
            let _ = tx.abort();
            return Err(error("this seal already has the most comments it can carry"));
        }
        if existing
            .rows
            .iter()
            .any(|value| matches!(value.as_slice(), [DataValue::Str(id)] if id.as_str() == row.comment_id))
        {
            let _ = tx.abort();
            return Err(error("seal comment already exists"));
        }
        run(
            &tx,
            &format!(
                "?[{COLUMNS}] <- [[$event, $comment, $author, $created, $text]] :put seal_comments {{event_hash, comment_id => author, created_at, text}}"
            ),
            BTreeMap::from([
                ("event".into(), text(&row.event_hash)),
                ("comment".into(), text(&row.comment_id)),
                ("author".into(), text(&row.author)),
                ("created".into(), text(&row.created_at)),
                ("text".into(), text(&row.text)),
            ]),
            "write",
        )?;
        commit_checked(&tx)?;
        self.sync_runtime_document_store()
    }

    /// The comments linked to one seal, oldest first.
    pub fn list_seal_comments(
        &self,
        event_hash: &str,
    ) -> std::result::Result<Vec<SealCommentRecord>, CozoError> {
        let tx = self.db.multi_transaction(false);
        let rows = run(
            &tx,
            &format!(
                "?[{COLUMNS}] := *seal_comments{{{COLUMNS}}}, event_hash = $event :order created_at, comment_id"
            ),
            BTreeMap::from([("event".into(), text(event_hash))]),
            "read",
        );
        let _ = tx.abort();
        rows?
            .rows
            .into_iter()
            .map(|row| match row.as_slice() {
                [
                    DataValue::Str(event_hash),
                    DataValue::Str(comment_id),
                    DataValue::Str(author),
                    DataValue::Str(created_at),
                    DataValue::Str(text),
                ] => Ok(SealCommentRecord {
                    event_hash: event_hash.to_string(),
                    comment_id: comment_id.to_string(),
                    author: author.to_string(),
                    created_at: created_at.to_string(),
                    text: text.to_string(),
                }),
                _ => Err(error("corrupt seal comment row")),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(comment: &str, at: &str) -> SealCommentRecord {
        SealCommentRecord {
            event_hash: "abc123".into(),
            comment_id: comment.into(),
            author: "principal-1".into(),
            created_at: at.into(),
            text: "looks right".into(),
        }
    }

    #[test]
    fn comments_are_linked_append_only_and_ordered() {
        let store = CozoGraphShuttle::new_in_memory().unwrap();
        store.initialize_seal_comment_store().unwrap();
        store.add_seal_comment(&row("op-2", "2026-12-22T19:00:02Z")).unwrap();
        store.add_seal_comment(&row("op-1", "2026-12-22T19:00:01Z")).unwrap();
        assert!(store.add_seal_comment(&row("op-1", "2026-12-22T19:00:03Z")).is_err());
        let listed = store.list_seal_comments("abc123").unwrap();
        assert_eq!(
            listed.iter().map(|c| c.comment_id.as_str()).collect::<Vec<_>>(),
            ["op-1", "op-2"]
        );
        assert!(store.list_seal_comments("other").unwrap().is_empty());
        let mut empty = row("op-3", "2026-12-22T19:00:04Z");
        empty.text = " ".into();
        assert!(store.add_seal_comment(&empty).is_err());
    }
}
