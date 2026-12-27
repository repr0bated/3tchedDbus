//! Isolated ticket, expiry, lockout and audit-redaction boundaries. These do not
//! invoke PAM or the retired MutationEngine/gallery integration fixture.
use super::*;
use serde_json::json;

fn clock() -> DateTime<Utc> {
    DateTime::from_timestamp(1_700_000_000, 0).unwrap()
}

fn input(candidate: usize) -> AuthorizeTaskInput {
    AuthorizeTaskInput {
        plugin: "json_render".into(),
        method: "promote_candidate".into(),
        args: json!({"candidate_id": candidate, "name": "Status", "description": ""}),
        password: "fixture-password".into(),
    }
}

#[test]
fn only_an_explicit_fresh_policy_allow_is_accepted() {
    let empty = HashMap::new();
    assert!(require_polkit_allow(true, false, &empty).is_ok());
    for (allowed, challenge) in [(false, false), (false, true), (true, true)] {
        assert!(require_polkit_allow(allowed, challenge, &empty).is_err());
    }
    for key in ["polkit.temporary_authorization_id", "polkit.dismissed"] {
        let details = HashMap::from([(key.to_owned(), "true".to_owned())]);
        assert!(require_polkit_allow(true, false, &details).is_err());
    }
}

#[test]
fn a_new_login_or_restarted_container_cannot_spend_an_existing_approval() {
    struct Bound(u32, u64);
    #[async_trait::async_trait]
    impl crate::runtime::CallerAuthority for Bound {
        fn approval_subject(&self) -> Option<(u32, u64)> {
            Some((self.0, self.1))
        }

        async fn revalidate(&self) -> Result<()> {
            bail!("scope checks must not contact the host")
        }
    }

    let mut caller = crate::runtime::caller_fixture();
    assert!(ticket_scope(&caller).is_err());
    caller.authority = Arc::new(Bound(123, 456));
    let scope = ticket_scope(&caller).unwrap();
    let elevation = TaskElevation::default();
    let input = input(1);
    let now = clock();
    elevation.issue(&caller.principal_id, &scope, &input, now).unwrap();
    let consume = |who: &VerifiedCaller| {
        elevation.consume_at(
            &who.principal_id,
            Some(&ticket_scope(who)?),
            &input.plugin,
            &input.method,
            &input.args,
            now,
        )
    };
    let mut changed = caller.clone();
    changed.authority = Arc::new(Bound(123, 457));
    assert!(consume(&changed).is_err());
    changed.authority = Arc::new(Bound(124, 456));
    assert!(consume(&changed).is_err());
    changed.authority = caller.authority.clone();
    changed.session_genesis.push('2');
    assert!(consume(&changed).is_err());
    consume(&caller).unwrap();
    assert!(consume(&caller).is_err());
}

struct RejectAllSudo;

impl SudoAuthority for RejectAllSudo {
    fn verify(&self, user: &str, _: &str) -> Result<bool> {
        ensure!(user == "root", "elevation checks only the root password");
        Ok(false)
    }
}

#[test]
fn test_authority_override_is_honored_by_password_check() {
    let elevation = TaskElevation::default();
    elevation.set_authority_for_test(std::sync::Arc::new(RejectAllSudo));
    assert!(
        !elevation
            .authority()
            .verify("root", "fixture-password")
            .unwrap()
    );
}

#[test]
fn exact_owner_session_method_and_arguments_are_required_without_spending_the_ticket() {
    let elevation = TaskElevation::default();
    let input = input(1);
    let now = clock();
    elevation.issue("alice", "session-a", &input, now).unwrap();
    for (principal, session, method, args) in [
        (
            "bob",
            Some("session-a"),
            input.method.as_str(),
            input.args.clone(),
        ),
        (
            "alice",
            Some("session-b"),
            input.method.as_str(),
            input.args.clone(),
        ),
        ("alice", None, input.method.as_str(), input.args.clone()),
        (
            "alice",
            Some("session-a"),
            "retire_catalog_entry",
            input.args.clone(),
        ),
        (
            "alice",
            Some("session-a"),
            input.method.as_str(),
            json!({"candidate_id": 2}),
        ),
    ] {
        assert!(
            elevation
                .consume_at(principal, session, &input.plugin, method, &args, now)
                .is_err()
        );
    }
    // Canonical argument order does not change the authorized call.
    let reordered = json!({"description": "", "name": "Status", "candidate_id": 1});
    elevation
        .consume_at(
            "alice",
            Some("session-a"),
            &input.plugin,
            &input.method,
            &reordered,
            now,
        )
        .unwrap();
    assert!(
        elevation
            .consume_at(
                "alice",
                Some("session-a"),
                &input.plugin,
                &input.method,
                &input.args,
                now
            )
            .is_err()
    );
}

#[test]
fn tickets_expire_at_the_deadline_not_after_it() {
    let elevation = TaskElevation::default();
    let input = input(1);
    let now = clock();
    let expires = elevation.issue("alice", "session-a", &input, now).unwrap();
    assert_eq!(expires, now + Duration::seconds(TICKET_TTL_SECONDS));
    assert!(
        elevation
            .consume_at(
                "alice",
                Some("session-a"),
                &input.plugin,
                &input.method,
                &input.args,
                expires
            )
            .is_err()
    );
    elevation.issue("alice", "session-a", &input, now).unwrap();
    elevation
        .consume_at(
            "alice",
            Some("session-a"),
            &input.plugin,
            &input.method,
            &input.args,
            expires - Duration::nanoseconds(1),
        )
        .unwrap();
}

#[test]
fn failure_lockout_is_per_principal_and_resets_at_its_deadline() {
    let elevation = TaskElevation::default();
    let now = clock();
    for _ in 0..MAX_FAILURES - 1 {
        elevation.record_failure("alice", now);
        elevation.check_lockout("alice", now).unwrap();
    }
    elevation.record_failure("alice", now);
    assert!(elevation.check_lockout("alice", now).is_err());
    elevation.check_lockout("bob", now).unwrap();
    let deadline = now + Duration::minutes(LOCKOUT_MINUTES);
    assert!(
        elevation
            .check_lockout("alice", deadline - Duration::nanoseconds(1))
            .is_err()
    );
    elevation.check_lockout("alice", deadline).unwrap();
    elevation.record_failure("alice", deadline);
    elevation.check_lockout("alice", deadline).unwrap();
}

#[test]
fn outstanding_ticket_bound_is_per_principal_and_reclaims_consumed_and_expired_entries() {
    let elevation = TaskElevation::default();
    let now = clock();
    for index in 0..MAX_TICKETS_PER_PRINCIPAL {
        elevation
            .issue("alice", "session-a", &input(index), now)
            .unwrap();
    }
    let extra = input(MAX_TICKETS_PER_PRINCIPAL);
    assert!(elevation.issue("alice", "session-a", &extra, now).is_err());
    elevation.issue("bob", "session-b", &extra, now).unwrap();
    let first = input(0);
    elevation
        .consume_at(
            "alice",
            Some("session-a"),
            &first.plugin,
            &first.method,
            &first.args,
            now,
        )
        .unwrap();
    elevation.issue("alice", "session-a", &extra, now).unwrap();
    let after_expiry = now + Duration::seconds(TICKET_TTL_SECONDS);
    elevation
        .issue(
            "alice",
            "session-a",
            &input(MAX_TICKETS_PER_PRINCIPAL + 1),
            after_expiry,
        )
        .unwrap();
}

#[test]
fn audit_allowlist_excludes_passwords_nested_payloads_and_request_hashes() {
    let args = json!({
        "plugin": "json_render",
        "method": "promote_candidate",
        "password": "SUDO-PASSWORD-SENTINEL",
        "args": {"token": "NESTED-SECRET"},
        "request_hash": "PASSWORD-DERIVED-HASH"
    });
    assert_eq!(
        audit_arguments(&args),
        json!({
            "plugin": "json_render", "method": "promote_candidate", "redacted": true
        })
    );
    assert_eq!(
        audit_arguments(&json!({
            "plugin": {"password": "MALFORMED-SECRET"}, "method": ["MALFORMED-SECRET"]
        })),
        json!({"plugin": null, "method": null, "redacted": true})
    );
}
