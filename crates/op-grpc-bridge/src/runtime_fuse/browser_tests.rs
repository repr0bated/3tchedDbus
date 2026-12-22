use super::*;
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn binding(caller: &VerifiedCaller) -> ContainerBinding {
    let pid = std::process::id();
    let user = NamespaceIdentity::read(pid, "user").unwrap();
    let process = NamespaceIdentity::read(pid, "pid").unwrap();
    ContainerBinding {
        session_id: caller.session_id.clone(),
        session_genesis: caller.session_genesis.clone(),
        native_name: "browser".into(),
        native_uuid: uuid::Uuid::new_v4().to_string(),
        init_pid: pid,
        init_start_ticks: read_start_ticks(pid).unwrap(),
        init_user_namespace: user.clone(),
        init_pid_namespace: process.clone(),
        host_user_namespace: user,
        host_pid_namespace: process,
    }
}

fn queue_client_hello(
    calls: &FuseCalls,
    caller: &VerifiedCaller,
    binding: &ContainerBinding,
    lease: &crate::browser_route_generation::Lease,
) -> (TcpStream, Vec<u8>) {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut tls = rustls::ClientConnection::new(
        Arc::new(config),
        "localhost".try_into().unwrap(),
    ).unwrap();
    let mut hello = Vec::new();
    tls.write_tls(&mut hello).unwrap();
    assert!(!hello.is_empty());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (socket, _) = listener.accept().unwrap();
    socket.set_nonblocking(true).unwrap();
    client.write_all(&hello).unwrap();
    calls.browsers.lock().unwrap().pending.push_back(PreparedDuplex {
        id: uuid::Uuid::new_v4(),
        caller: caller.clone(),
        binding: binding.clone(),
        fingerprint: binding_fingerprint(binding),
        lease: lease.clone(),
        schema_hash: String::new(),
        socket,
        announced: false,
        watcher: PendingLeaseWatcher(tokio::spawn(lease_ended(lease.clone())).abort_handle()),
    });
    (client, hello)
}

#[tokio::test]
async fn notices_leave_the_original_tls_streams_intact_and_in_order() {
    let calls = Arc::new(FuseCalls::new());
    let caller = crate::runtime::caller_fixture();
    let binding = binding(&caller);
    let lease = calls.routes.replace(
        &binding.session_id, binding_fingerprint(&binding), i64::MAX,
    ).unwrap();
    // Both connections arrived before the guest subscribed.
    let first = queue_client_hello(&calls, &caller, &binding, &lease);
    let second = queue_client_hello(&calls, &caller, &binding, &lease);
    let id = uuid::Uuid::new_v4();
    let claim = DuplexOpen::Claim(id);
    assert!(calls.open_browser(&binding, None, claim).is_err());
    let BrowserOpen::Notices(control) =
        calls.open_browser(&binding, None, DuplexOpen::Subscribe(id)).unwrap() else {
        panic!("initial open consumed a browser connection");
    };
    assert!(calls.open_browser(&binding, None, claim).is_err());
    for (client, hello) in [first, second] {
        let mut notice = [0; 1];
        assert_eq!(control.read(&mut notice).unwrap(), 1);
        assert_eq!(notice, [1]);
        assert!(!control.notice(false).unwrap());
        let mut changed = binding.clone();
        changed.init_start_ticks += 1;
        assert!(calls.open_browser(&changed, None, claim).is_err());
        let replacement = uuid::Uuid::new_v4();
        assert!(calls.open_browser(&binding, None, DuplexOpen::Subscribe(replacement)).is_err());
        assert!(calls.open_browser(&binding, None, DuplexOpen::Claim(replacement)).is_err());
        let BrowserOpen::Connection(mut connection) = calls.open_browser(&binding, None, claim).unwrap() else {
            panic!("announced connection was lost");
        };
        assert_eq!(connection.socket.peer_addr().unwrap(), client.local_addr().unwrap());
        connection.socket.set_nonblocking(false).unwrap();
        connection.socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut received = vec![0; hello.len()];
        connection.socket.read_exact(&mut received).unwrap();
        assert_eq!(received, hello);
    }
    assert_eq!(control.read(&mut [0]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
}

#[tokio::test]
async fn control_replacement_reannounces_pending_connections_but_logout_cancels_them() {
    let calls = Arc::new(FuseCalls::new());
    let caller = crate::runtime::caller_fixture();
    let binding = binding(&caller);
    let lease = calls.routes.replace(
        &binding.session_id, binding_fingerprint(&binding), i64::MAX,
    ).unwrap();
    let _client = queue_client_hello(&calls, &caller, &binding, &lease);
    let old = uuid::Uuid::new_v4();
    {
        let BrowserOpen::Notices(control) =
            calls.open_browser(&binding, None, DuplexOpen::Subscribe(old)).unwrap() else {
            panic!("a new control descriptor must start with a notice");
        };
        assert_eq!(control.read(&mut [0]).unwrap(), 1);
        assert!(!control.notice(false).unwrap());
    }
    let id = uuid::Uuid::new_v4();
    let BrowserOpen::Notices(control) =
        calls.open_browser(&binding, None, DuplexOpen::Subscribe(id)).unwrap() else {
        panic!("control descriptor unavailable");
    };
    assert_eq!(control.read(&mut [0]).unwrap(), 1);
    assert!(calls.open_browser(&binding, None, DuplexOpen::Claim(old)).is_err());
    calls.routes.revoke(&binding.session_id, lease.generation()).unwrap();
    assert!(calls.open_browser(&binding, None, DuplexOpen::Claim(id)).is_err());
}

#[tokio::test]
async fn closed_peer_does_not_spend_a_notice_ahead_of_a_live_client() {
    let calls = Arc::new(FuseCalls::new());
    let caller = crate::runtime::caller_fixture();
    let binding = binding(&caller);
    let lease = calls.routes.replace(
        &binding.session_id, binding_fingerprint(&binding), i64::MAX,
    ).unwrap();
    let (closed, hello) = queue_client_hello(&calls, &caller, &binding, &lease);
    closed.shutdown(Shutdown::Write).unwrap();
    {
        let queue = calls.browsers.lock().unwrap();
        let mut peer = &queue.pending.front().unwrap().socket;
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).unwrap();
        assert_eq!(received, hello);
        peer.set_nonblocking(true).unwrap();
    }
    let (client, _) = queue_client_hello(&calls, &caller, &binding, &lease);
    let id = uuid::Uuid::new_v4();
    let BrowserOpen::Notices(control) =
        calls.open_browser(&binding, None, DuplexOpen::Subscribe(id)).unwrap() else {
        panic!("expected subscription");
    };
    assert_eq!(control.read(&mut [0]).unwrap(), 1);
    let BrowserOpen::Connection(connection) =
        calls.open_browser(&binding, None, DuplexOpen::Claim(id)).unwrap() else {
        panic!("expected one live peer");
    };
    assert_eq!(connection.socket.peer_addr().unwrap(), client.local_addr().unwrap());
    assert!(!control.notice(false).unwrap());
}

/// One committed human sled bound to its native container, as the identity
/// owner writes it. Agent-free login resolves only from records of this shape.
fn committed(key: &str, container: &str, native_uuid: &str) -> ContainerIdentitySled {
    let session = op_identity::session::derive_session_id(key);
    serde_json::from_value(serde_json::json!({
        "session_id": session, "wireguard_pubkey": key, "principal_kind": "human",
        "genesis": "anchor", "active": true, "arrival_timestamp": 1,
        "chain_head_at_arrival": "head",
        "instance": {"name": container, "type": "container", "status": "Running", "config": {
            "volatile.uuid": native_uuid,
            "user.opdbus.session_id": session, "user.opdbus.wireguard_public_key": key,
        }},
    }))
    .unwrap()
}

const DEMO_UUID: &str = "00000000-0000-4000-8000-0000000000d1";

#[test]
fn agent_free_login_resolves_only_one_active_anchored_owner() {
    let demo = committed("demo-key", "gnoppix-demo", DEMO_UUID);
    let other = committed("other-key", "other", "00000000-0000-4000-8000-0000000000d2");
    let sessions = [demo.clone(), other.clone()];
    // The committed name and the native UUID select the same record.
    for name in ["gnoppix-demo", DEMO_UUID] {
        let selected = select_container_sled(&sessions, name).unwrap();
        assert_eq!(selected.session_id, demo.session_id);
    }
    // Missing: no record owns the label, and a session id is not a label.
    assert!(select_container_sled(&sessions, "absent").is_err());
    assert!(select_container_sled(&sessions, &demo.session_id).is_err());
    assert!(select_container_sled(&[], "gnoppix-demo").is_err());
    // An inactive or unanchored owner is no owner at all.
    let mut inactive = demo.clone();
    inactive.active = false;
    assert!(select_container_sled(&[inactive, other.clone()], "gnoppix-demo").is_err());
    for unanchor in [
        (|sled: &mut ContainerIdentitySled| sled.genesis = None) as fn(&mut ContainerIdentitySled),
        |sled| sled.genesis = Some(String::new()),
        |sled| sled.arrival_timestamp = 0,
        |sled| sled.chain_head_at_arrival.clear(),
    ] {
        let mut unanchored = demo.clone();
        unanchor(&mut unanchored);
        assert!(!unanchored.is_anchored());
        assert!(select_container_sled(&[unanchored, other.clone()], "gnoppix-demo").is_err());
    }
    // Two owners of one container deny instead of choosing either.
    let mut twin = committed("twin-key", "gnoppix-demo", DEMO_UUID);
    assert!(select_container_sled(&[demo.clone(), twin.clone()], "gnoppix-demo").is_err());
    assert!(select_container_sled(&[demo.clone(), twin.clone()], DEMO_UUID).is_err());
    // The duplicate stops counting once it is inactive.
    twin.active = false;
    let sessions = [twin, demo.clone()];
    let selected = select_container_sled(&sessions, "gnoppix-demo").unwrap();
    assert_eq!(selected.session_id, demo.session_id);
}

#[tokio::test]
async fn unusable_bindings_are_refused_before_any_native_container_lookup() {
    let store = Arc::new(op_cozo_store::CozoGraphShuttle::new_in_memory().unwrap());
    let refuse = |sled: ContainerIdentitySled| {
        let store = store.clone();
        async move {
            pin_container_init(&store, &sled, |_| -> Result<()> {
                panic!("a refused binding must not pin a native process")
            })
            .await
            .map(|_| ())
        }
    };
    let demo = || committed("demo-key", "gnoppix-demo", DEMO_UUID);
    let mut inactive = demo();
    inactive.active = false;
    let mut unanchored = demo();
    unanchored.chain_head_at_arrival.clear();
    let mut expired = demo();
    expired.expires_at = Some(chrono::Utc::now().timestamp() - 1);
    let mut missing = demo();
    missing.instance = None;
    let mut foreign = demo();
    foreign
        .instance
        .as_mut()
        .unwrap()
        .config
        .as_mut()
        .unwrap()
        .insert("user.opdbus.session_id".into(), "another session".into());
    let mut malformed = demo();
    malformed
        .instance
        .as_mut()
        .unwrap()
        .config
        .as_mut()
        .unwrap()
        .insert("volatile.uuid".into(), "not-a-uuid".into());
    for sled in [inactive, unanchored, expired, missing, foreign, malformed] {
        assert!(refuse(sled).await.is_err());
    }
}

#[tokio::test]
async fn login_replacement_drops_the_old_generation_without_a_second_login() {
    let calls = Arc::new(FuseCalls::new());
    let caller = crate::runtime::caller_fixture();
    let binding = binding(&caller);
    let fingerprint = binding_fingerprint(&binding);
    let old = calls.routes.replace(&binding.session_id, fingerprint, i64::MAX).unwrap();
    let _stale = queue_client_hello(&calls, &caller, &binding, &old);
    let current = calls.routes.replace(&binding.session_id, fingerprint, i64::MAX).unwrap();
    assert!(!old.is_active() && current.is_active());
    assert!(current.generation() > old.generation());
    let now = chrono::Utc::now().timestamp();
    assert!(calls.routes.validate(&old, &fingerprint, now).is_err());
    assert!(calls.routes.validate(&current, &fingerprint, now).is_ok());
    // The superseded owner cannot revoke the generation that replaced it.
    assert!(!calls.routes.revoke(&binding.session_id, old.generation()).unwrap());
    assert!(current.is_active());
    let (client, hello) = queue_client_hello(&calls, &caller, &binding, &current);
    let id = uuid::Uuid::new_v4();
    let BrowserOpen::Notices(control) =
        calls.open_browser(&binding, None, DuplexOpen::Subscribe(id)).unwrap() else {
        panic!("expected subscription");
    };
    assert_eq!(control.read(&mut [0]).unwrap(), 1);
    let BrowserOpen::Connection(mut connection) =
        calls.open_browser(&binding, None, DuplexOpen::Claim(id)).unwrap() else {
        panic!("the current generation's connection was lost");
    };
    // Only the connection admitted under the current login reaches the guest.
    assert_eq!(connection.socket.peer_addr().unwrap(), client.local_addr().unwrap());
    connection.socket.set_nonblocking(false).unwrap();
    connection.socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut received = vec![0; hello.len()];
    connection.socket.read_exact(&mut received).unwrap();
    assert_eq!(received, hello);
    assert!(!control.notice(false).unwrap());
    assert!(calls.open_browser(&binding, None, DuplexOpen::Claim(id)).is_err());
}
