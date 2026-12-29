//! Owner rules (2026-11-22), enforced on the source so a bypass fails the test
//! suite:
//!
//! * The door is the sole ingress; every tool/method call from any origin
//!   (door CallMethod/Mutate/SetProperty, FUSE, plugins bus, nested agent/workflow/
//!   chat calls, the exchange point) enters `Runtime::call`.
//! * The execution tracker is the sole gate before real egress: a plugin
//!   effect needs a core operation (`begin_operation*`) and a `BackendContext`,
//!   which exist only in `Runtime::call_owned`, after the tracker commits
//!   `Running` (`checkpoint_transition` -> `checkpoint_record`).
//! * The sled ledger is written only by the tracker's ReceiptCompleted commit,
//!   as one action (`checkpoint_record` -> `runtime_sled_ledger::append_from_tracker`).

use std::path::PathBuf;

fn sources() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    let mut stack = vec![dir];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name.ends_with("_tests.rs") || name == "tracker_hub_tests.rs" {
                    continue;
                }
                out.push((name, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    out
}

/// Modules actually compiled into the bridge: `lib.rs` `#[path]`/`mod`
/// declarations plus one level of nested `#[path]` modules.
fn live(sources: &[(String, String)]) -> Vec<(String, String)> {
    let lib = &sources.iter().find(|(name, _)| name == "lib.rs").unwrap().1;
    let mut names: Vec<String> = vec!["lib.rs".into()];
    let declared = |text: &str, names: &mut Vec<String>| {
        for line in text.lines().map(str::trim) {
            if let Some(rest) = line.strip_prefix("#[path = \"") {
                if let Some(file) = rest.split('"').next() {
                    names.push(file.rsplit('/').next().unwrap().to_owned());
                }
            } else if let Some(rest) = line
                .strip_prefix("pub mod ")
                .or_else(|| line.strip_prefix("pub(crate) mod "))
                .or_else(|| line.strip_prefix("mod "))
            {
                if let Some(module) = rest.strip_suffix(';') {
                    names.push(format!("{module}.rs"));
                }
            }
        }
    };
    declared(lib, &mut names);
    let first: Vec<String> = names.clone();
    for name in first {
        if let Some((_, text)) = sources.iter().find(|(file, _)| *file == name) {
            declared(text, &mut names);
        }
    }
    sources
        .iter()
        .filter(|(name, _)| names.contains(name))
        .cloned()
        .collect()
}

fn files_containing(sources: &[(String, String)], needle: &str) -> Vec<String> {
    let mut files: Vec<String> = sources
        .iter()
        .filter(|(_, text)| text.contains(needle))
        .map(|(name, _)| name.clone())
        .collect();
    files.sort();
    files
}

#[test]
fn core_operations_begin_and_complete_only_in_the_tracked_call() {
    let live = live(&sources());
    assert_eq!(
        files_containing(&live, ".begin_operation_attributed("),
        ["runtime.rs"]
    );
    // core_operations.rs: the core's own `complete_operation` wrapper, which
    // nothing outside the core calls (asserted below).
    assert_eq!(
        files_containing(&live, ".complete_operation_with_updates("),
        ["core_operations.rs", "runtime.rs"]
    );
    assert!(files_containing(&live, ".complete_operation(").is_empty());
    assert!(files_containing(&live, ".begin_operation(").is_empty());
    // decoy_network.rs: the separate op-decoy-network process admitting a call
    // the bridge already tracked (runtime_network -> decoy_network::dispatch).
    assert_eq!(
        files_containing(&live, "call_owned("),
        ["decoy_network.rs", "runtime.rs"]
    );
}

#[test]
fn backend_contexts_are_built_only_inside_an_admitted_call() {
    // runtime_chat_conversations derives the asking session's context from an
    // already-admitted ctx (same operation); every other literal is a bypass.
    let live = live(&sources());
    assert_eq!(
        files_containing(&live, "BackendContext {"),
        ["runtime.rs", "runtime_chat_conversations.rs"]
    );
}

#[test]
fn tracker_running_commit_precedes_backend_dispatch() {
    let runtime =
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/runtime.rs"))
            .unwrap();
    let owned = runtime.find("async fn call_owned(").expect("call_owned");
    let body = &runtime[owned..];
    let running = body
        .find("ExecutionStatus::Running")
        .expect("Running commit");
    let dispatch = body.find("self.dispatch(&ctx").expect("backend dispatch");
    assert!(
        running < dispatch,
        "tracker Running commit must precede backend egress"
    );
}

#[test]
fn sled_ledger_is_written_only_from_the_tracker_commit() {
    let live = live(&sources());
    assert_eq!(
        files_containing(&live, "append_from_tracker("),
        ["runtime_checkpoint.rs", "runtime_sled_ledger.rs"]
    );
    assert_eq!(
        files_containing(&live, "runtime_sled_ledger::entry_for("),
        ["runtime.rs"]
    );
    assert_eq!(
        files_containing(&live, "\"current.jsonl\""),
        ["runtime_sled_ledger.rs"]
    );
    let checkpoint = &live
        .iter()
        .find(|(name, _)| name == "runtime_checkpoint.rs")
        .unwrap()
        .1;
    let commit = checkpoint
        .find("apply_committed(record.clone())")
        .expect("tracker commit");
    let append = checkpoint
        .find("append_from_tracker(")
        .expect("sled append");
    assert!(
        commit < append,
        "sled append must follow the tracker commit"
    );
}

/// Every live site of a real-egress primitive, audited 2026-11-22. A new site
/// fails here until it is routed through `Runtime::call` (or classified).
///
/// * Inside a tracked call (`BackendContext`, after the `Running` commit):
///   gateway_chat (ZeroClaw gateway), model_registry_dispatch (provider HTTP),
///   shared_link (anonymous public HTTPS GET for a live mounted chat tool),
///   runtime_platform (EMQX plugin), runtime_chat_conversations (approval wake),
///   proxy_methods (forwarder configured by a tracked call), nlm_cli (via runtime_cognitive), runtime_misc_cozo
///   (generic Cozo), publish_backend_state
///   callers (state projections of tracked operations; never the sled).
/// * runtime_mqtt_wake: content-free wake for a commit the tracker already
///   made; the tracker's own checkpoints emit these notices, so tracking a
///   wake would recurse. runtime_mqtt_auth: kick on revoked authority.
/// * mqtt_doorbell_relay, tls_door: byte transport on the door ingress.
/// * Accepted untracked, recorded in the spec: compliance_http (the
///   /compliance/api proxy, behind the verified door identity since the owner
///   decision of 2026-11-22). A browser turn is chat_sdk.Turn on the identity
///   mount. ChatLink and the chat-responder wake do not carry it.
#[test]
fn real_egress_sites_are_the_audited_set() {
    let live = live(&sources());
    let audited: &[(&str, &[&str])] = &[
        (
            "dispatch_emqx_method(",
            &[
                "runtime_chat_conversations.rs",
                "runtime_mqtt_auth.rs",
                "runtime_mqtt_wake.rs",
                "runtime_platform.rs",
            ],
        ),
        ("publish_responder_wake(", &["responder_wake.rs"]),
        (
            "publish_backend_state(",
            &[
                "runtime.rs",
                "runtime_chat.rs",
                "runtime_chat_conversations.rs",
                "runtime_creation.rs",
                "runtime_desktop.rs",
                "runtime_network.rs",
            ],
        ),
        ("Command::new(", &["nlm_cli.rs"]),
        (
            "reqwest::",
            &[
                "compliance_http.rs",
                "cron_gateway.rs",
                "gateway_chat.rs",
                "model_registry_dispatch.rs",
                "shared_link.rs",
            ],
        ),
        (
            "TcpStream::connect",
            &["mqtt_doorbell_relay.rs", "proxy_methods.rs", "shared_link.rs", "tls_door.rs"],
        ),
        ("UnixStream::connect", &[]),
        ("dispatch_cozo_method(", &["runtime_misc_cozo.rs"]),
    ];
    for (needle, expected) in audited {
        assert_eq!(&files_containing(&live, needle), expected, "{needle}");
    }
}

#[test]
fn generic_cozo_refuses_personal_relations_before_opening_the_store() {
    let cozo = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/runtime_misc_cozo.rs"),
    )
    .unwrap();
    let dispatch = cozo
        .find("pub(super) async fn dispatch(")
        .expect("dispatch");
    let body = &cozo[dispatch..];
    let guard = body
        .find("refuse_personal_relations(method, args)")
        .expect("personal relation guard");
    let open = body.find(".cozo_shuttle()").expect("store open");
    let native = body.find("dispatch_cozo_method(").expect("native dispatch");
    assert!(guard < open && guard < native);
}

fn source(name: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join(name),
    )
    .unwrap()
}

/// Owner rule 2026-11-22: personal memory lives inside `identity-<session>`
/// but apart from the sled. The sled ledger and its finalize/vectorization
/// read only `ledger/` (non-recursively); the personal store is `memory/cozo`;
/// nothing else in the live bridge names or walks an identity volume.
#[test]
fn personal_store_is_outside_every_sled_reader() {
    let ledger = source("runtime_sled_ledger.rs");
    let cognitive = source("runtime_cognitive.rs");
    assert!(ledger.contains("let ledger = sled.join(\"ledger\");"));
    assert!(!ledger.contains("\"memory\""));
    assert_eq!(ledger.matches("read_dir(").count(), 1);
    assert!(ledger.contains("std::fs::read_dir(&ledger)?"));
    assert!(cognitive.contains("let memory = volume.join(\"memory\");"));
    assert!(!cognitive.contains("join(\"ledger\")"));
    let live = live(&sources());
    assert_eq!(
        files_containing(&live, "default_identity-"),
        [
            "runtime_cognitive.rs",
            "runtime_identity_owner.rs",
            "runtime_sled_ledger.rs"
        ]
    );
}

/// Owner rule 2026-12-14: a Personal session's calls and chat turns stay off
/// the sled ledger and are saved to that identity's own personal store, never
/// dropped and never vectorized. Only the tracker's sled commit hands them over.
#[test]
fn personal_calls_are_saved_to_the_personal_store_not_dropped() {
    let ledger = source("runtime_sled_ledger.rs");
    let cognitive = source("runtime_cognitive.rs");
    assert!(ledger.contains("return Ok(personal.then_some(staged));"));
    assert!(ledger.contains("record_personal(runtime, personal).await"));
    assert!(cognitive.contains("pub(crate) async fn record_personal_activity("));
    assert!(cognitive.contains("personal_record"));
    let live = live(&sources());
    assert_eq!(
        files_containing(&live, ".record_personal_activity("),
        ["runtime_sled_ledger.rs"]
    );
}

#[test]
fn compliance_api_is_mounted_only_behind_the_door_identity() {
    let server = source("server.rs");
    assert!(server.contains("crate::compliance_http::authenticated_compliance_api_proxy("));
    assert!(!server.contains("compliance_http::compliance_api_proxy"));
}

#[test]
fn the_resolved_action_is_rechecked_before_running_and_before_host_egress() {
    let read = |name: &str| {
        std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src").join(name))
            .unwrap()
    };
    let runtime = read("runtime.rs");
    let owned = &runtime[runtime.find("async fn call_owned(").expect("call_owned")..];
    let recheck = owned
        .find("desktop_resources::confirm_unchanged(")
        .expect("queued admission is compared with the saved action");
    let running = owned.find("ExecutionStatus::Running").expect("Running commit");
    let dispatch = owned.find("self.dispatch(&ctx").expect("backend dispatch");
    assert!(recheck < running && running < dispatch);
    let platform = read("runtime_platform.rs");
    let dispatch = &platform[platform.find("pub(crate) async fn dispatch(").unwrap()..];
    let consumed = dispatch.find("ctx.resolved.scope").expect("location consumed");
    let egress = dispatch
        .find("native::service::dispatch_service_method")
        .expect("host service egress");
    let confirmed = dispatch
        .find("desktop_resources::confirm_unchanged(")
        .expect("host resource rechecked");
    assert!(consumed < confirmed && confirmed < egress);
    // Only the runtime platform adapter reaches the host service supervisor.
    let live = live(&sources());
    assert_eq!(
        files_containing(&live, "service::dispatch_service_method("),
        ["runtime_platform.rs"]
    );
}
