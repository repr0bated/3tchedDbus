//! Compact field labels, version 2. They describe what a field holds and
//! whether it is secret, personal or restricted. Descriptive metadata for
//! compliance: never a permission, a validation rule or proof of compliance.
//!
//! The type list, the questions and who answered them are recorded once per
//! plugin; each label refers to them by index. `field_semantic_context` is
//! the version 1 format, readable for as long as a sealed plugin carries it.
use serde::{Deserialize, Serialize};

pub const FIELD_LABELS_VERSION: u16 = 2;

/// One way of asking: labels made by later incremental updates add a run.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LabelRun {
    /// Model that gave the stored probabilities.
    pub model: String,
    /// Digest of the exact questions and type descriptions.
    pub questions_sha256: String,
    /// Digest of the skill shown beside the fields, when there was one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skill_sha256: Option<String>,
    /// Day of the answers, `YYYY-MM-DD`.
    pub date: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Yes,
    No,
    /// Nobody could tell. Readers must not treat it as `no`.
    Unresolved,
}

/// Who settled an answer.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SettledBy {
    /// Read from the declaration itself.
    Schema,
    /// The run's model alone.
    Model,
    /// Two further models, which agreed.
    Panel,
    /// The two disagreed and the run's stored probability decided.
    Tiebreak,
    /// What the record contains.
    Contents,
    Owner,
}

/// `[verdict, probability in thousandths, settled by]`. The probability is
/// the run model's, also when somebody else settled the answer.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct Answer(pub Verdict, pub u16, pub SettledBy);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldLabel {
    /// Index into `runs`.
    pub run: u16,
    /// Index into `categories`; absent when the value has no single meaning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<u16>,
    /// `[index into types, probability in thousandths]`; absent when only the
    /// category is sure.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub kind: Option<(u16, u16)>,
    pub secret: Answer,
    pub personal: Answer,
    pub restricted: Verdict,
    /// Indexes into `restricted_reasons`; empty unless restricted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<u16>,
    /// Exact canonical locations, `<root>#<JSON pointer>`.
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FieldLabels {
    pub version: u16,
    pub runs: Vec<LabelRun>,
    /// Only the names this plugin uses.
    pub categories: Vec<String>,
    pub types: Vec<String>,
    pub restricted_reasons: Vec<String>,
    pub labels: Vec<FieldLabel>,
}

fn sha(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn names(list: &[String]) -> bool {
    list.len() <= 1024
        && list
            .iter()
            .all(|s| !s.is_empty() && s.len() <= 128 && !s.contains('\n'))
        && list.iter().collect::<std::collections::BTreeSet<_>>().len() == list.len()
}
fn date(s: &str) -> bool {
    s.len() == 10
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
}

impl FieldLabels {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != FIELD_LABELS_VERSION {
            return Err(format!("unsupported field label version {}", self.version));
        }
        if self.runs.is_empty() || self.runs.len() > 1024 || self.labels.is_empty() {
            return Err("field labels need runs and labels".into());
        }
        for run in &self.runs {
            if run.model.trim().is_empty()
                || run.model.len() > 128
                || !sha(&run.questions_sha256)
                || run.skill_sha256.as_deref().is_some_and(|s| !sha(s))
                || !date(&run.date)
            {
                return Err("invalid field label run".into());
            }
        }
        if ![&self.categories, &self.types, &self.restricted_reasons]
            .into_iter()
            .all(|list| names(list))
        {
            return Err("invalid field label names".into());
        }
        let mut count = 0usize;
        for label in &self.labels {
            count += label.targets.len();
            let known = usize::from(label.run) < self.runs.len()
                && label
                    .category
                    .is_none_or(|c| usize::from(c) < self.categories.len())
                && label
                    .kind
                    .is_none_or(|(t, p)| usize::from(t) < self.types.len() && p <= 1000)
                && label
                    .reasons
                    .iter()
                    .all(|r| usize::from(*r) < self.restricted_reasons.len());
            if !known || label.secret.1 > 1000 || label.personal.1 > 1000 {
                return Err("field label index or probability out of range".into());
            }
            if label.kind.is_some() && label.category.is_none() {
                return Err("a field type needs its category".into());
            }
            if (label.restricted == Verdict::Yes) == label.reasons.is_empty() {
                return Err("a restricted field, and only that, states its reasons".into());
            }
            if label.restricted == Verdict::No
                && [label.secret.0, label.personal.0].contains(&Verdict::Yes)
            {
                return Err("a secret or personal field is restricted".into());
            }
            if label.targets.is_empty()
                || label
                    .targets
                    .iter()
                    .any(|t| t.len() > 8192 || !t.contains("#/"))
            {
                return Err("invalid field label targets".into());
            }
        }
        if count > 262_144 {
            return Err("too many field label targets".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels() -> FieldLabels {
        FieldLabels {
            version: 2,
            runs: vec![LabelRun {
                model: "jev-1.16.0".into(),
                questions_sha256: "a".repeat(64),
                skill_sha256: None,
                date: "2026-12-28".into(),
            }],
            categories: vec!["security_secrets_cryptography".into()],
            types: vec!["password".into()],
            restricted_reasons: vec!["secret".into()],
            labels: vec![FieldLabel {
                run: 0,
                category: Some(0),
                kind: Some((0, 990)),
                secret: Answer(Verdict::Yes, 990, SettledBy::Panel),
                personal: Answer(Verdict::No, 10, SettledBy::Model),
                restricted: Verdict::Yes,
                reasons: vec![0],
                targets: vec!["state#/fields/password".into()],
            }],
        }
    }

    #[test]
    fn labels_round_trip_in_their_compact_form() {
        let text = serde_json::to_string(&labels()).unwrap();
        assert!(text.contains(r#""type":[0,990],"secret":["yes",990,"panel"]"#), "{text}");
        let back: FieldLabels = serde_json::from_str(&text).unwrap();
        assert_eq!(back, labels());
        back.validate().unwrap();
    }

    #[test]
    fn a_secret_cannot_be_labelled_unrestricted_or_without_a_reason() {
        let mut l = labels();
        l.labels[0].restricted = Verdict::No;
        l.labels[0].reasons.clear();
        assert!(l.validate().is_err());
        let mut l = labels();
        l.labels[0].reasons.clear();
        assert!(l.validate().is_err());
    }

    #[test]
    fn indexes_and_versions_are_checked() {
        let mut l = labels();
        l.labels[0].kind = Some((1, 990));
        assert!(l.validate().is_err());
        let mut l = labels();
        l.version = 3;
        assert!(l.validate().is_err());
    }
}
