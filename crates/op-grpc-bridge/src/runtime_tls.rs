//! Public TLS selections from rustls, scoped to the requesting stream.
//! No session registry, handshake parsing, key export or shared state.

use _3tched_fs::mounted::NegotiatedTls;
use anyhow::{Context, Result, ensure};
use op_plugins::state_plugins::tls::{
    CipherSuites, GET_CONNECTION, GET_PROFILE, LOGIN, RegisteredAlgorithm, TlsConnection,
    TlsHandoff, TlsProfile, TlsRead, TlsVersions,
};
use rustls::{CipherSuite, HandshakeKind, NamedGroup, ProtocolVersion};
use serde_json::Value;

use crate::core::BackendStateUpdate;
use crate::runtime::{BackendContext, BackendOutcome, RuntimeError};

const ALPN: [&str; 2] = ["h2", "http/1.1"];

pub(crate) fn alpn_protocols() -> Vec<Vec<u8>> {
    ALPN.iter().map(|name| name.as_bytes().to_vec()).collect()
}

pub(crate) fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// The guest obtains these facts directly after a successful accept.
pub(crate) fn negotiated(tls: &rustls::ServerConnection) -> Option<NegotiatedTls> {
    if tls.is_handshaking() { return None; }
    let alpn = match tls.alpn_protocol() {
        None => 0,
        Some(bytes) => u8::try_from(ALPN.iter().position(|name| name.as_bytes() == bytes)? + 1).ok()?,
    };
    Some(NegotiatedTls {
        version: tls.protocol_version()?.into(),
        cipher: tls.negotiated_cipher_suite()?.suite().into(),
        group: tls.negotiated_key_exchange_group().map(|group| group.name().into()),
        alpn,
        resumed: tls.handshake_kind()? == HandshakeKind::Resumed,
    })
}

fn version(id: u16) -> Result<&'static str> {
    match ProtocolVersion::from(id) {
        ProtocolVersion::TLSv1_2 => Ok("1.2"),
        ProtocolVersion::TLSv1_3 => Ok("1.3"),
        _ => anyhow::bail!("unsupported door TLS version"),
    }
}

fn cipher_name(suite: CipherSuite) -> Result<String> {
    // rustls prefixes TLS 1.3 variants with TLS13_. IANA uses TLS_.
    Ok(suite.as_str().context("unregistered TLS cipher suite")?.replacen("TLS13_", "TLS_", 1))
}

fn group_name(group: NamedGroup) -> Result<String> {
    Ok(match group {
        NamedGroup::X25519 => "x25519",
        NamedGroup::X448 => "x448",
        _ => group.as_str().context("unregistered TLS group")?,
    }.into())
}

fn profile() -> Result<TlsProfile> {
    let provider = provider();
    let versions = rustls::DEFAULT_VERSIONS.iter().map(|v| u16::from(v.version));
    let identity = |id| -> Result<String> {
        Ok(format!("ietf-tls-common:tls{}", version(id)?.replace('.', "")))
    };
    let tls_versions = TlsVersions {
        min: identity(versions.clone().min().context("no enabled TLS versions")?)?,
        max: identity(versions.max().context("no enabled TLS versions")?)?,
    };
    let mut names = Vec::new();
    let mut cipher_suite_ids = Vec::new();
    for suite in &provider.cipher_suites {
        if rustls::DEFAULT_VERSIONS.contains(&suite.version()) {
            names.push(cipher_name(suite.suite())?);
            cipher_suite_ids.push(u16::from(suite.suite()));
        }
    }
    let supported_groups = provider.kx_groups.iter().map(|group| {
        let name = group.name();
        Ok(RegisteredAlgorithm { id: name.into(), name: group_name(name)? })
    }).collect::<Result<_>>()?;
    Ok(TlsProfile {
        tls_versions,
        cipher_suites: CipherSuites { names },
        cipher_suite_ids,
        supported_groups,
        alpn_protocols: ALPN.into_iter().map(String::from).collect(),
        client_authentication: false,
    })
}

fn connection(info: NegotiatedTls) -> Result<TlsConnection> {
    let provider = provider();
    let suite = provider.cipher_suites.iter().find(|suite| {
        u16::from(suite.suite()) == info.cipher && u16::from(suite.version().version) == info.version
            && rustls::DEFAULT_VERSIONS.contains(&suite.version())
    }).context("TLS suite and protocol do not match the door")?;
    let group = match info.group {
        Some(id) => {
            ensure!(provider.kx_groups.iter().any(|g| u16::from(g.name()) == id),
                "TLS group unavailable");
            Some(group_name(NamedGroup::from(id))?)
        }
        None => None,
    };
    let next_protocol = match info.alpn {
        0 => None,
        id => Some(ALPN.get(usize::from(id - 1)).context("invalid ALPN selection")?.to_string()),
    };
    Ok(TlsConnection {
        established: true,
        protocol: "tls".into(),
        version: version(info.version)?.into(),
        cipher: cipher_name(suite.suite())?,
        resumed: info.resumed,
        next_protocol,
        curve: group,
        version_id: info.version,
        cipher_suite_id: info.cipher,
        named_group_id: info.group,
    })
}

pub(crate) async fn dispatch(
    ctx: &BackendContext<'_>, method: &str, args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    crate::runtime_misc::revalidate(ctx).await?;
    serde_json::from_value::<TlsRead>(args.clone())
        .map_err(|error| RuntimeError::before_effect(error.into()))?;
    let output = match method {
        LOGIN => {
            use crate::runtime_fuse::{BROWSER_CARRIER_PLUGIN as plugin, BROWSER_CARRIER_STREAM as stream};
            let (schema, declaration) = ctx.runtime.pinned_duplex_stream(plugin, stream)?;
            ctx.runtime.authorize_duplex_stream(ctx.caller, plugin, stream).await?;
            serde_json::to_value(TlsHandoff {
                plugin: plugin.into(), stream: declaration.name, schema_hash: schema.schema_hash,
            })
        }
        GET_PROFILE => serde_json::to_value(profile().map_err(RuntimeError::before_effect)?),
        GET_CONNECTION => {
            let (_, info) = ctx.caller.tls_connection
                .filter(|(operation, _)| *operation == ctx.operation_id)
                .ok_or_else(|| RuntimeError::denied("current mounted TLS connection required"))?;
            serde_json::to_value(connection(info).map_err(RuntimeError::before_effect)?)
        }
        _ => return Err(RuntimeError::unsupported_before_effect("unknown TLS read")),
    }.map_err(|error| RuntimeError::before_effect(error.into()))?;
    Ok(crate::runtime_misc::private_result(ctx, output, BackendStateUpdate::Unchanged))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[tokio::test]
    async fn the_door_reports_its_own_negotiated_values_with_no_selectors() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let identity = crate::tls_door::PemIdentity::from_pem(
            cert.cert.pem(), cert.key_pair.serialize_pem(),
        );
        let acceptor = TlsAcceptor::from(identity.server_config().unwrap());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
            .with_safe_default_protocol_versions().unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client));
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (server, client) = tokio::join!(
            acceptor.accept(a),
            connector.connect("localhost".try_into().unwrap(), b)
        );
        let (server, client) = (server.unwrap(), client.unwrap());
        let selection = negotiated(server.get_ref().1).unwrap();
        let info = connection(NegotiatedTls::decode(&selection.encode()).unwrap()).unwrap();
        let profile = profile().unwrap();
        assert_eq!(info.next_protocol.as_deref(), Some("h2"));
        assert_eq!(info.cipher_suite_id, u16::from(client.get_ref().1.negotiated_cipher_suite().unwrap().suite()));
        assert!(profile.cipher_suites.names.contains(&info.cipher));
        assert!(info.cipher.starts_with("TLS_"));
        let output = serde_json::to_value(info).unwrap();
        assert_eq!(output["tls.established"], true);
        assert_eq!(output["tls.protocol.name"], "tls");
        assert!(serde_json::from_value::<TlsRead>(serde_json::json!({"container":"other"})).is_err());
        assert!(connection(NegotiatedTls { cipher: 0, ..selection }).is_err());
    }
}
