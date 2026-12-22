use super::*;
use axum::body::Body;
use axum::http::{Request as HttpRequest, header};
use std::sync::Mutex;
use tower::ServiceExt;

const PLUGIN: &str = "demo";
const CAP: &str = "cap.demo.read@v1";

fn schema() -> PluginSchema {
    serde_json::from_value(json!({
        "name": PLUGIN, "version": "1.0.0", "public_state": {"paths": ["/shown"]},
        "methods": {"read": {
            "name": "read", "subid": "demo.read", "side_effect": "read",
            "idempotent": true, "required_capability": CAP,
            "args": {"type": "object"}, "returns": {"type": "object"}
        }}
    }))
    .unwrap()
}

type Outcome = fn() -> Result<Value>;
type Calls = Arc<Mutex<Vec<(String, Value)>>>;

struct Fake(Calls, Outcome);
impl UiNamespace for Fake {
    fn view(&self) -> Result<Value> {
        Ok(json!({"objects": {PLUGIN: "hash", "identity_sled": "identity"},
            "publication_schema_hashes": {PLUGIN: "schema"}, "source_catalog_hash":"catalog"}))
    }
    fn schema(&self, plugin: &str) -> Result<PluginSchema> {
        if plugin == "identity_sled" {
            let identity = op_plugins::state_plugins::identity_sled::IdentitySledPlugin::new();
            let schema = op_state::StatePlugin::schema(&identity).context("missing sled schema")?;
            return _3tched_fs::model::from_sealed(schema);
        }
        Ok(schema())
    }
    fn publication(&self, req: Select) -> Result<Vec<u8>> {
        let Select::Current(plugin_id) = req else { anyhow::bail!("unexpected selection") };
        Ok(StateChange {
            plugin_id, new_value:Some(json_to_proto_value(&json!({"shown":1}))),
            state_generation:3, schema_hash:"schema".into(), catalog_hash:"catalog".into(),
            ..Default::default()
        }.encode_to_vec())
    }
    fn wait_publication(&self) -> Result<bool> { anyhow::bail!("fixture has no publisher") }
    fn close_publication(&self) {}
    fn invoke(&self, path: &str, arguments: Value) -> Result<Value> {
        self.0.lock().unwrap().push((path.to_owned(), arguments));
        (self.1)()
    }
}

fn completed() -> Result<Value> {
    Ok(json!({"plugin_id": PLUGIN, "method": "read", "result": {
        "success": true, "outcome": "completed", "operation_id": "op-1",
        "terminal_event_id": 7, "terminal_event_hash": "ab", "result": {"value": "seen"}
    }}))
}
fn diagnostic(stage: &str) -> Result<Value> {
    Err(
        MountedDiagnostic(json!({"plugin": PLUGIN, "method": "read", "stage": stage,
        "error": "method admission refused", "operation_id": "op-2"}))
        .into(),
    )
}

fn service(outcome: Outcome) -> (UiService, Calls) {
    let calls = Calls::default();
    let seen = calls.clone();
    let open: Open =
        Arc::new(move || Ok(Box::new(Fake(seen.clone(), outcome)) as Box<dyn UiNamespace>));
    (UiService::with_opener(open), calls)
}

fn call() -> Request<CallMethodRequest> {
    Request::new(CallMethodRequest {
        plugin_id: PLUGIN.into(),
        method_name: "read".into(),
        ..Default::default()
    })
}

#[tokio::test]
async fn call_is_one_call_file_write_and_returns_its_receipt() {
    let (service, calls) = service(completed);
    let response = service.call_method(call()).await.unwrap();
    assert_eq!(
        response.metadata().get("x-opdbus-operation-id").unwrap(),
        "op-1"
    );
    let body = response.into_inner();
    assert!(body.success && body.error.is_none());
    assert_eq!((body.event_id, body.event_hash.as_str()), (7, "ab"));
    assert_eq!(
        proto_value_to_json(&body.result.unwrap()),
        json!({"value": "seen"})
    );
    assert_eq!(
        *calls.lock().unwrap(),
        [("plugins/demo/operations/read/call".to_owned(), json!({}))]
    );
}

fn human_attachment_response(method: &str, outcome: Outcome) -> Value {
    let mut args = json!({
        "wireguard_pubkey": "public", "creation_mode": "attach_existing_human",
        "desktop_mode": "on_demand"
    });
    if method == "provision_container" {
        args["plan_sha256"] = json!("a".repeat(64));
    }
    let (body, operation) = UiService::call_mounted(
        &Fake(Calls::default(), outcome),
        "identity_sled".into(),
        method.into(),
        args,
        vec![],
        None,
    )
    .unwrap();
    assert!(body.success);
    assert_eq!(operation.as_deref(), Some("call-1"));
    proto_value_to_json(&body.result.unwrap())
}

fn private_instance() -> Value {
    json!({
        "name":"work", "type":"container", "status":"Running",
        "config":{"volatile.uuid":"native", "user.user-data":"login data"},
        "expanded_config":{"password":"private"}, "devices":{"disk":{"source":"/private"}},
        "description":"private text"
    })
}

#[test]
fn human_preflight_withholds_native_and_stored_configuration_from_browser() {
    let result = human_attachment_response("inspect_provision_preflight", || {
        Ok(json!({"result":{"success":true, "operation_id":"call-1", "result":{
            "session_id":"session", "wireguard_pubkey":"public", "desktop_mode":"on_demand",
            "expected_revision":7, "expected_revision_operation_id":"previous",
            "previous_instance_etag":"etag", "previous_instance":private_instance(),
            "previous_native_instance":private_instance()
        }}}))
    });
    let public = json!({"name":"work", "type":"container", "status":"Running",
                        "config":{"volatile.uuid":"native"}});
    assert_eq!(result["previous_instance"], public);
    assert_eq!(result["previous_native_instance"], public);
    assert_eq!(result["previous_instance_etag"], "etag");
    assert_eq!(result["expected_revision_operation_id"], "previous");
}

#[test]
fn human_provision_replay_withholds_credentials_and_preserves_receipt_pins() {
    let result = human_attachment_response("provision_container", || {
        Ok(json!({"result":{"success":true, "operation_id":"call-1", "result":{
            "identity":{
                "session_id":"session", "wireguard_pubkey":"public", "principal_kind":"human",
                "sealed_id":"private SID1", "genesis":"private", "instance":private_instance(),
                "btrfs_device":{"device_path":"/private"}, "future_field":"private"
            },
            "plan_sha256":"a".repeat(64), "operation_id":"native-attachment",
            "committed_revision":8, "replayed":true, "desktop_mode":"on_demand"
        }}}))
    });
    assert_eq!(result["identity"], json!({
        "session_id":"session", "wireguard_pubkey":"public", "principal_kind":"human",
        "instance":{"name":"work", "type":"container", "status":"Running",
                    "config":{"volatile.uuid":"native"}}
    }));
    assert_eq!(result["operation_id"], "native-attachment");
    assert_eq!(result["replayed"], true);
    assert_eq!(result["desktop_mode"], "on_demand");
}

#[tokio::test]
async fn refusal_is_returned_as_the_receipt() {
    let (service, calls) = service(|| diagnostic("call"));
    let body = service.call_method(call()).await.unwrap().into_inner();
    assert!(!body.success);
    assert_eq!(body.error.unwrap().code, ErrorCode::PermissionDenied as i32);
    assert_eq!(
        proto_value_to_json(&body.result.unwrap())["operation_id"],
        "op-2"
    );
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn unknown_outcome_is_neither_success_refusal_nor_retried() {
    for outcome in [
        (|| diagnostic("outcome_unknown")) as Outcome,
        || diagnostic("transport"),
        || anyhow::bail!("receipt unreadable"),
    ] {
        let (service, calls) = service(outcome);
        let body = service.call_method(call()).await.unwrap().into_inner();
        assert!(!body.success && body.error.is_none());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn capability_must_match_the_sealed_one() {
    let (service, calls) = service(completed);
    let mut request = call();
    request
        .metadata_mut()
        .insert("x-opdbus-capability", "cap.other@v1".parse().unwrap());
    let status = service.call_method(request).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::PermissionDenied);
    assert!(calls.lock().unwrap().is_empty());
    let mut request = call();
    request
        .metadata_mut()
        .insert("x-opdbus-capability", CAP.parse().unwrap());
    assert!(
        service
            .call_method(request)
            .await
            .unwrap()
            .into_inner()
            .success
    );
}

#[tokio::test]
async fn caller_operation_id_is_refused() {
    let (service, calls) = service(completed);
    let mut request = call();
    request
        .metadata_mut()
        .insert("x-opdbus-operation-id", "op".parse().unwrap());
    assert!(service.call_method(request).await.is_err());
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn identity_metadata_is_refused() {
    for name in [
        op_identity::sealed_id::HTTP_HEADER_NAME,
        "x-oracle-identity-assertion-bin",
    ] {
        let mut request = Request::new(());
        request.metadata_mut().insert_bin(
            name,
            tonic::metadata::MetadataValue::from_bytes(b"identity"),
        );
        assert_eq!(
            refuse_identity(request).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
    }
    assert!(refuse_identity(Request::new(())).is_ok());
}

#[tokio::test]
async fn other_rpcs_are_unimplemented() {
    let (service, calls) = service(completed);
    let app = router(service);
    for path in [
        "operation.v1.StateSync/Mutate",
        "operation.v1.StateSync/BatchMutate",
        "operation.v1.StateSync/GetState",
        "operation.v1.PluginService/SetProperty",
        "operation.v1.PluginService/GetProperty",
        "operation.v1.EventChainService/GetEvents",
    ] {
        let response = app
            .clone()
            .oneshot(
                HttpRequest::post(format!("/{path}"))
                    .header(header::CONTENT_TYPE, "application/grpc")
                    .body(Body::from(vec![0u8; 5]))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.headers()["grpc-status"], "12", "{path}");
    }
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn only_the_dedicated_guest_address_is_accepted() {
    assert!(guest_address(None).is_err());
    assert_eq!(guest_address(Some("127.0.0.1:8443")).unwrap(), SocketAddr::from((Ipv4Addr::LOCALHOST,8443)));
    for exposed in ["10.0.0.2:8090", "0.0.0.0:8443", "10.0.0.2:8443", "10.0.0.4:8443", "[::]:8443", "127.0.0.1:8080"] {
        assert!(guest_address(Some(exposed)).is_err());
    }
}

#[test]
fn interrupted_publications_can_reopen_but_authorization_failures_stop_the_feed() {
    for errno in [libc::ESTALE, libc::EBADF, libc::EPIPE] {
        let error = || std::io::Error::from_raw_os_error(errno).into();
        assert_eq!(publication_failed(error()).code(), tonic::Code::Unavailable);
        assert_eq!(mount_unavailable(error()).code(), tonic::Code::Unavailable);
        assert_eq!(read_failed(error()).code(), tonic::Code::Unavailable);
    }
    for errno in [libc::EACCES, libc::EPERM] {
        let status = publication_failed(std::io::Error::from_raw_os_error(errno).into());
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
    }
    let status = mount_unavailable(anyhow::anyhow!("publication belongs to another native container"));
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);
}

#[test]
fn state_frames_carry_only_the_mounts_projection() {
    let (_, calls) = service(completed);
    let namespace = Fake(calls, completed);
    let view = namespace.view().unwrap();
    let select = || Select::Current(PLUGIN.into());
    let shown = UiService::mounted_frame(&namespace, &view, PLUGIN, select())
        .unwrap()
        .unwrap();
    assert_eq!(
        proto_value_to_json(&shown.new_value.unwrap()),
        json!({"shown": 1})
    );
    assert_eq!(shown.state_generation, 3);
    assert!(
        UiService::mounted_frame(&namespace, &view, "absent", select())
            .unwrap()
            .is_none()
    );
    let mut replaced = view;
    replaced["source_catalog_hash"] = "other".into();
    assert!(UiService::mounted_frame(&namespace, &replaced, PLUGIN, select()).is_err());
}

#[test]
fn sealed_schema_without_defaults_matches_the_mounted_one() {
    let mounted = serde_json::to_value(schema()).unwrap();
    let mut sealed = mounted.clone();
    sealed.as_object_mut().unwrap().remove("capability_grants");
    sealed.as_object_mut().unwrap().remove("org");
    assert_ne!(sealed, mounted, "sealed JSON omits the mount's defaults");
    assert!(enforces(Some(&sealed), &mounted));
    sealed["version"] = json!("2.0.0");
    assert!(!enforces(Some(&sealed), &mounted));
    assert!(!enforces(None, &mounted));
}

#[tokio::test]
async fn native_request_without_a_provider_has_no_effect_and_chat_stays_usable() {
    let (service, calls) = service(completed);
    for (plugin, method) in [("media_player", "pause"), ("linux_desktop", "start_service")] {
        let request = Request::new(CallMethodRequest {
            plugin_id: plugin.into(),
            method_name: method.into(),
            ..Default::default()
        });
        let status = service.call_method(request).await.unwrap_err();
        assert_eq!(status.code(), tonic::Code::NotFound, "{plugin}.{method}");
    }
    // No call file was opened for the absent native provider.
    assert!(calls.lock().unwrap().is_empty());
    // The same door keeps serving the admitted operations it already has.
    let body = service.call_method(call()).await.unwrap().into_inner();
    assert!(body.success && body.error.is_none());
    assert_eq!(
        *calls.lock().unwrap(),
        [("plugins/demo/operations/read/call".to_owned(), json!({}))]
    );
}
