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
