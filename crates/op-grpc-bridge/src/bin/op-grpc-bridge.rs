//! Start the authenticated production door, the plugins bus seat and required owners.
//!
//! `op-grpc-bridge acknowledge-omitted [ledger-dir]` records an unapplied
//! tail and checkpoints past it. The service must be stopped.
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args();
    let _argv0 = args.next();
    let mode = args.next();
    if mode.as_deref() == Some("desktop-agent") {
        if args.next().is_some() {
            anyhow::bail!("desktop-agent takes no arguments");
        }
        // No host bootstrap, TLS, logging subscriber or ambient bus selection.
        return op_grpc_bridge::run_desktop_agent().await;
    }
    if mode.as_deref() == Some("desktop-probe") {
        let display = args.next().unwrap_or_else(|| ":0".into());
        let seconds: u64 = args.next().and_then(|value| value.parse().ok()).unwrap_or(10);
        return op_grpc_bridge::desktop_stream_probe(display, seconds).await;
    }
    if mode.as_deref() == Some("acknowledge-omitted") {
        let path = args.next();
        if args.next().is_some() {
            anyhow::bail!("acknowledge-omitted takes at most one ledger path");
        }
        let ack = op_grpc_bridge::core::acknowledge_omitted_ledger(
            path.as_deref().map(std::path::Path::new),
        )?;
        println!("{}", serde_json::to_string(&ack)?);
        return Ok(());
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    match (mode.as_deref(), args.next()) {
        (None, None) => op_grpc_bridge::run_from_env().await,
        (Some("guest-ui"), None) => op_grpc_bridge::run_guest_ui().await,
        _ => anyhow::bail!("usage: op-grpc-bridge [guest-ui | desktop-agent | acknowledge-omitted [ledger-dir]]"),
    }
}
