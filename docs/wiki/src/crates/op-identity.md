# op-identity

> (no description in Cargo.toml)

| | |
|---|---|
| Path | `crates/op-identity` |
| Package | `op-identity` |
| Workspace member | yes |
| Source lines | 8371 |
| Entry | `crates/op-identity/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

Identity crate – WireGuard pubkey as identity + OAuth token cache via
org.freedesktop.secrets. Zero passwords; the WireGuard handshake is the login.

## Binaries

- `op-decoy-browser-carrier`
- `op-decoy-issuer`
- `op-identity-accept`
- `op-identity-headers`

## Top-level modules (19)

`browser_route_carrier`, `browser_route_lease`, `decoy_browser_route`, `depreciated-wg`, `gcloud_auth`, `identity_projection_reads_tests`, `identity_vault`, `issued_identity`, `oracle_assertion`, `perspective`, `recovery`, `registration`, `schema_bridge`, `sealed_id`, `session`, `session_genesis`, `session_projection`, `wg`, `wireguard`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-identity/src/bin/op-decoy-browser-carrier.rs`: Separate Decoy browser carrier.
- `crates/op-identity/src/bin/op-decoy-issuer/private_registration_cli.rs`: Restricted preparation in the existing Decoy issuer. It initializes the
- `crates/op-identity/src/bin/op-decoy-issuer.rs`: Oracle decoy assertion issuer.
- `crates/op-identity/src/bin/op-identity-accept.rs`: op-identity-accept — install a decoy-issued identity as `sealed_id`.
- `crates/op-identity/src/bin/op-identity-headers.rs`: Emit the selected sled's MutationEngine-authored identity as direct MCP
- `crates/op-identity/src/browser_route_carrier.rs`: Signed Decoy-to-host frames for browser route admission. Public: FRAME_LEN `usize`, ACK `u8`, NACK `u8`, MAX_FRAME_LIFETIME_SECS `i64`, MAX_CLOCK_SKEW_SECS `i64`, fn `rolling_frame_expiry`, enum `CarrierFrameKind`, enum `CarrierFrameError`, struct `SignedCarrierFrame`, fn `connect_and_wait_ack`.
- `crates/op-identity/src/browser_route_lease.rs`: Root-owned, bounded browser-route leases shared by the Decoy login issuer Public: DEFAULT_LEASE_DIR `&str`, DEFAULT_MAX_ACTIVE_LEASES `usize`, LOGIN_ROUTE_UNTIL_REVOKED `i64`, enum `BrowserRouteLeaseState`, struct `BrowserRouteLease`, struct `BrowserRouteLeaseStore`.
- `crates/op-identity/src/decoy_browser_route.rs`: Decoy-only helpers shared by the login issuer and browser carrier. Public: fn `load_signing_key`, fn `pubkey_for_ip`, fn `kernel_pubkey_for_ip`, fn `reusable_tcp_socket`, fn `bind_wireguard_socket`, fn `matches_interface_address`.
- `crates/op-identity/src/depreciated-wg.rs`: Public: struct `WireGuardIdentity`, struct `PeerInfo`, fn `get_peer_pubkey`, fn `get_local_pubkey`.
- `crates/op-identity/src/gcloud_auth.rs`: Google Cloud authentication for cloudaicompanion.googleapis.com Public: OAUTH_SCOPES `&[&str]`, struct `GCloudAuth`.
- `crates/op-identity/src/identity_vault.rs`: Local, non-custodial identity vault. Public: DEFAULT_VAULT_PATH `&str`, struct `UserRecord`, struct `IdentityVault`.
- `crates/op-identity/src/issued_identity.rs`: Decoy-issued identity (IID1). Public: PRINCIPAL_KIND `&str`, TRANSPORT_SCOPE `&str`, SCHEMA_VERSION `u32`, enum `IssuedIdentityError`, struct `IssueRequest`, struct `IssuedIdentity`, fn `parse_trust_store`.
- `crates/op-identity/src/lib.rs`: Identity crate – WireGuard pubkey as identity + OAuth token cache via Public: mod `browser_route_carrier`, mod `browser_route_lease`, mod `decoy_browser_route`, mod `gcloud_auth`, mod `identity_vault`, mod `issued_identity`, mod `oracle_assertion`, mod `perspective`, mod `recovery`, mod `registration`, mod `schema_bridge`, mod `sealed_id`, and 5 more.
- `crates/op-identity/src/oracle_assertion.rs`: Oracle identity assertions (OIA1). Public: MAX_LIFETIME_SECS `u64`, enum `AssertionError`, struct `OracleIdentityAssertion`, struct `SignedAssertion`, struct `DecoyIssuer`, fn `verify_signature`.
- `crates/op-identity/src/perspective.rs`: Perspective key: the container's signing key (owner, 2026-12-18). Public: KDF_CONTEXT `&str`, KEY_FILE `&str`, BINDING_FILE `&str`, PROVIDER_MAGIC `&[u8`, fn `derive`, fn `wireguard_public`, struct `PerspectiveBinding`, struct `Perspective`, fn `verify_seal`, fn `load`, fn `load_binding`.
- `crates/op-identity/src/recovery.rs`: Seed-derived WireGuard identity + local, non-custodial recovery. Public: fn `generate_seed`, fn `seed_to_mnemonic`, fn `mnemonic_to_seed`, fn `derive_keypair`, fn `recover_keypair`, fn `store_mnemonic_local`, fn `load_mnemonic_local`, fn `provision_local_identity`.
- `crates/op-identity/src/registration/download.rs`: Encrypted, expiring, single-use delivery of ordinary WireGuard configuration. Public: struct `DownloadBinding`, struct `DownloadToken`, fn `issue`, fn `redeem`.
- `crates/op-identity/src/registration/peers.rs`: Decoy transport credential binding. This is not a second identity registry: Public: STORE_ENV `&str`, enum `PeerState`, struct `LoginPeerBinding`, fn `resolve_kernel_peer`, fn `resolve_at`.
- `crates/op-identity/src/registration/private.rs`: Fresh-registration cryptography. The WG root is never serialized except Public: enum `Purpose`, struct `KeyRevision`, struct `PublicBinding`, enum `PurposeCode`, struct `PrivateRegistration`, struct `WireGuardLogin`.
- `crates/op-identity/src/registration.rs`: Registration helpers for signup flows. Public: mod `download`, mod `peers`, mod `private`, struct `WireGuardKeyPair`, fn `generate_wireguard_keypair`, fn `generate_magic_link_token`.
- `crates/op-identity/src/schema_bridge.rs`: Session-genesis verification and sealed schema-catalog identity. Public: enum `SubidCategory`, struct `SubidTaxonomy`, enum `SessionGenesisVerifyError`, fn `resolve_verified_session`, fn `verify_session_genesis`, fn `schema_catalog_hash_previous`, fn `schema_catalog_hash`.
- `crates/op-identity/src/sealed_id.rs`: SID1 — the sealed, server-authored session identity carried by local clients. Public: INLINE_PREFIX `&str`, HTTP_HEADER_NAME `&str`, struct `NextDnsContext`, struct `SealedId`, enum `SealedIdError`.
- `crates/op-identity/src/session_genesis.rs`: Session genesis — the single author of the session identity anchor. Public: fn `mint_genesis`.
- `crates/op-identity/src/session_projection.rs`: Read-only access to the authoritative per-session identity projection. Public: SESSION_SELECTOR_ENV `&str`, PRINCIPAL_KIND_HUMAN `&str`, PRINCIPAL_KIND_SERVICE `&str`, struct `SessionIdentity`, enum `SessionProjectionError`, fn `read_identity_sessions`, fn `read_identity_credential_sessions`, fn `resolve_identity_session`, fn `resolve_identity_credential_session`, fn `configured_identity_session`.
- `crates/op-identity/src/session.rs`: Session management using WireGuard pubkey as identity. Public: fn `session_proof`, fn `verify_session_proof`, fn `derive_session_id`, fn `derive_principal_id`, struct `Session`, struct `SessionManager`.
- `crates/op-identity/src/wireguard.rs`: Compatibility identity API for callers that inject a verified pubkey. Public: struct `WireGuardIdentity`, struct `PeerInfo`.

## Path dependencies

- [op-core](op-core.md)

## Used by

- [op-assistant-grpc](op-assistant-grpc.md)
- [op-chat-responder](op-chat-responder.md)
- [op-cognitive](op-cognitive.md)
- [op-cozo-store](op-cozo-store.md)
- [op-dbus-cli](op-dbus-cli.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-mcp-door](op-mcp-door.md)
- [op-services](op-services.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_identity` rustdoc](../api/op_identity/index.html).
The link works only after that build; `cargo doc` is not run by default.

