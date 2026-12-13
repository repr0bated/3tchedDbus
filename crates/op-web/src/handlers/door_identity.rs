//! Identity headers for ordinary HTTP doors. Not a model client.

use axum::{
    body::Body,
    http::{HeaderMap, StatusCode},
    response::Response,
};
use base64::Engine as _;
use op_grpc_bridge::GhostbridgeCallMetadata;
use simd_json::json;

#[allow(clippy::result_large_err)]
pub(crate) fn ghostbridge_metadata(
    headers: &HeaderMap,
) -> Result<GhostbridgeCallMetadata, Response> {
    let decode = |name| {
        decode_identity_header(headers, name)
            .map_err(|message| json_error_response(StatusCode::BAD_REQUEST, message))
    };
    let sid = decode(op_identity::sealed_id::HTTP_HEADER_NAME)?;
    let oia = decode("x-oracle-identity-assertion-bin")?;
    if sid.is_some() == oia.is_some() {
        return Err(json_error_response(
            StatusCode::UNAUTHORIZED,
            "send exactly one identity credential",
        ));
    }
    Ok(GhostbridgeCallMetadata {
        sealed_id: sid,
        oracle_assertion: oia,
        session_genesis: None,
        trace_id: None,
        wireguard_pubkey: None,
    })
}

#[allow(clippy::result_large_err)]
pub(crate) fn sid1_metadata(headers: &HeaderMap) -> Result<GhostbridgeCallMetadata, Response> {
    let sid = decode_identity_header(headers, op_identity::sealed_id::HTTP_HEADER_NAME)
        .map_err(|message| json_error_response(StatusCode::BAD_REQUEST, message))?
        .ok_or_else(|| {
            json_error_response(StatusCode::UNAUTHORIZED, "SID1 identity is required")
        })?;
    let oracle = decode_identity_header(headers, "x-oracle-identity-assertion-bin")
        .map_err(|message| json_error_response(StatusCode::BAD_REQUEST, message))?;
    if oracle.is_some() || !sid.starts_with(b"SID1") {
        return Err(json_error_response(
            StatusCode::UNAUTHORIZED,
            "private UI workspace requires exactly one SID1 identity",
        ));
    }
    Ok(GhostbridgeCallMetadata {
        sealed_id: Some(sid),
        oracle_assertion: None,
        session_genesis: None,
        trace_id: None,
        wireguard_pubkey: None,
    })
}

fn decode_identity_header(
    headers: &HeaderMap,
    name: &'static str,
) -> Result<Option<Vec<u8>>, &'static str> {
    let values: Vec<_> = headers.get_all(name).iter().collect();
    if values.is_empty() {
        return Ok(None);
    }
    if values.len() != 1 {
        return Err("identity header must occur once");
    }
    let encoded = values[0]
        .to_str()
        .map_err(|_| "identity header is not valid ASCII")?;
    if encoded.len() > (16_usize * 1024 * 4).div_ceil(3) {
        return Err("identity credential is too large");
    }
    let wire = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| "identity header is not canonical base64url")?;
    if wire.is_empty()
        || wire.len() > 16 * 1024
        || base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&wire) != encoded
    {
        return Err("identity header is not canonical base64url");
    }
    Ok(Some(wire))
}

fn json_error_response(status: StatusCode, message: &str) -> Response {
    let body = simd_json::to_string(&json!({"error": message})).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json")
        .body(Body::from(body))
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Body::empty())
                .expect("empty body should always succeed")
        })
}
