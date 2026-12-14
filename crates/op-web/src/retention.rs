//! Email retention: how much of a sign-up address an instance keeps.
//!
//! The privacy scale runs from the private end, where the magic-link address
//! is used once to send the link and then dropped, to the enterprise end,
//! where the operator keeps everything. Each instance picks its end with
//! `OP_PRIVACY_EMAIL_RETENTION`:
//!
//! * `store` (default, enterprise): the address is saved on the user record,
//!   looked up on repeat sign-ups and written to the service log.
//! * `none` (private): the address is held only in memory for the one send.
//!   It is not written to the user store or the log, and repeat sign-ups are
//!   not matched by address, so each sign-up is a new key-bound identity.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::sync::OnceLock;

pub const ENV: &str = "OP_PRIVACY_EMAIL_RETENTION";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmailRetention {
    /// Keep the address (enterprise end of the scale).
    Store,
    /// Use the address once for the send, keep nothing (private end).
    None,
}

impl EmailRetention {
    /// Parse a configured value. Unknown values fail closed to `None`, so a
    /// typo never turns a private instance into one that keeps addresses.
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()) {
            None => Self::Store,
            Some(v) if v.is_empty() || v == "store" => Self::Store,
            Some(_) => Self::None,
        }
    }

    pub fn from_env() -> Self {
        Self::parse(std::env::var(ENV).ok().as_deref())
    }

    pub fn keeps_email(self) -> bool {
        self == Self::Store
    }

    /// The address as it may appear in a log line.
    pub fn for_log(self, email: &str) -> String {
        if self.keeps_email() {
            email.to_string()
        } else {
            "[not kept]".to_string()
        }
    }

    /// In-memory rate-limit key. At the private end this is a keyed hash
    /// whose key exists only in this process, so the address itself is not
    /// held between requests.
    pub fn rate_limit_key(self, email: &str) -> String {
        if self.keeps_email() {
            return email.to_string();
        }
        static KEY: OnceLock<RandomState> = OnceLock::new();
        let hash = KEY.get_or_init(RandomState::new).hash_one(email);
        format!("h:{hash:016x}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_and_store_keep_email() {
        assert_eq!(EmailRetention::parse(None), EmailRetention::Store);
        assert_eq!(EmailRetention::parse(Some("store")), EmailRetention::Store);
        assert_eq!(EmailRetention::parse(Some("")), EmailRetention::Store);
    }

    #[test]
    fn none_and_unknown_values_keep_nothing() {
        assert_eq!(EmailRetention::parse(Some("none")), EmailRetention::None);
        assert_eq!(EmailRetention::parse(Some("NONE")), EmailRetention::None);
        assert_eq!(EmailRetention::parse(Some("stroe")), EmailRetention::None);
    }

    #[test]
    fn private_end_never_logs_or_keys_by_address() {
        let r = EmailRetention::None;
        let addr = "someone@example.test";
        assert!(!r.for_log(addr).contains(addr));
        let key = r.rate_limit_key(addr);
        assert!(!key.contains("someone") && !key.contains("example"));
        assert_eq!(key, r.rate_limit_key(addr));
        assert_eq!(EmailRetention::Store.for_log(addr), addr);
    }
}
