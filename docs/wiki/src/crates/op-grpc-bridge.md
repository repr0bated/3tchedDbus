# op-grpc-bridge

> Bidirectional D-Bus <-> gRPC bridge with event chain integration

| | |
|---|---|
| Path | `crates/op-grpc-bridge` |
| Package | `op-grpc-bridge` |
| Workspace member | yes |
| Source lines | 203064 |
| Entry | `crates/op-grpc-bridge/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-grpc-bridge — fresh, catalog-driven D-Bus &lt;-> gRPC bridge.

Design (from the wire contract in `proto/operation.proto` plus the
plugin-catalog shape used by the SHM snapshots):

- The **catalog** is the route source of truth: one entry per plugin
  (`id`, `schema_hash`, declared `methods`, optional JSON `schema`).
- The **catalog hash** stamped on every state frame is blake3 over the
  sorted `(plugin_id, schema_hash)` pairs, exactly as `StateChange`
  documents, so frames are self-describing without polling.
- The **router** maps `(plugin_id, method)` to a synchronous handler.
  Handlers are pure value-in/value-out; async or D-Bus-backed behavior
  plugs in behind `BridgeCore` call sites, not inside the router.
- The **core** owns the state store and an append-only hash-chained
  journal. Every accepted mutation appends one journal event and
  publishes one `StateChange` frame. `VerifyChain` recomputes the
  chain, so audit needs no external store.
- The **service** layer is a thin tonic translation of the three
  proto services onto the core. `EventChainService` proof/snapshot
  RPCs are honestly `UNIMPLEMENTED`; everything else is real.

- OvsdbMirror, RuntimeMirror, ComponentRegistry, MailService, PrivacyNetworkService, DbusPassthrough — dropped, surface already covered by plugin state/catalog.
- HookProvider — dropped from bridge, hooks move to the EMQX plugin (user-defined category field, separate work).
- RegistrationService — dropped, super old, fresh start later.

Deliberately gone (the old pollution): build-time live-host schema
capture, generated per-plugin protos, chat-router legacy,
and the ~140 dispatch modules. Old files remain on disk unreferenced;
remove them with `git rm` when convenient — they no longer compile
into this crate (see `autobins`/`autotests` in Cargo.toml).

## Binaries

- `desktop-probe-server`
- `dump-protos`
- `op-browser-route-adapter`
- `op-chat-shell`
- `op-decoy-network`
- `op-grants-materializer`
- `op-grpc-bridge`
- `op-perspective-tls-projector`
- `repair-adopt`

## Top-level modules (267)

`accountability_search`, `admission`, `agent_catalog_dispatch`, `agent_runs`, `agent_triggers`, `agent_ui_proxy`, `agent_workflow`, `anna_scribe`, `antigravity_canonical_tests`, `antigravity_dispatch`, `bound_state_subscription`, `browser_login_owner`, `browser_route_generation`, `catalog`, `catalog_ordinary_profile`, `chain_vector_projector`, `chat_components`, `chat_end`, `chat_link`, `chat_mode_policy`, `chat_mode_routing`, `chat_response_dispatch`, `chat_response_state`, `chat_response_tests`, `chat_response_turns`, `chat_service`, `chat_shell`, `chat_stream`, `chatbot_episode_state`, `chatbot_episode_stream`, `cockpit`, `compliance_http`, `container_ui`, `container_ui_door`, `container_ui_door_tests`, `context_bundle`, `control_plane_routing`, `core`, `core_checkpoint`, `core_operations`, `core_orchestration`, `core_owner_definitions`, `core_persistence`, `core_projection`, `core_snowball_edges`, `core_snowball_ledger`, `core_state_commit`, `cron_dispatch`, `cron_gateway`, `cron_gateway_tests`, `cron_methods`, `cron_methods_tests`, `cron_observer`, `ctl_plane_chatbot_dispatch`, `datastore_methods`, `dbus_identity`, `decoy_canonical_tests`, `decoy_network`, `descriptor_mount`, `descriptor_router`, `desktop_adapter`, `desktop_agent`, `desktop_agent_bus`, `desktop_authority`, `desktop_capacity`, `desktop_capture`, `desktop_input`, `desktop_launch`, `desktop_native`, `desktop_policy`, `desktop_provider`, `desktop_resources`, `desktop_stop`, `desktop_stream`, `desktop_turn`, `desktop_wire`, `desktop_workspace`, `dynamic_codec`, `dynamic_reflection`, `emqx_hook_provider`, `event_chain_access`, `exchange_point`, `external_mcp_session`, `freedesktop_dispatch`, `gateway_chat`, `gateway_picker`, `gemma_taxonomy_dispatch_tests`, `grant_admin`, `grant_document`, `grant_store`, `grpc_client`, `grpc_client_large_response_tests`, `grpc_preview`, `grpc_server`, `grpc_web`, `human_principal_dispatch`, `human_principal_registry`, `identity_binding`, `identity_clean_provision`, `identity_delete_provision`, `identity_mcp`, `identity_nextdns`, `identity_physical_root`, `identity_publication`, `identity_publication_tests`, `identity_receiver`, `identity_root_repair`, `identity_seed_provision`, `identity_sled_dispatch`, `identity_sled_private_fixture_tests`, `incus_observer`, `interceptor`, `jev`, `json_render_gallery_dispatch`, `json_render_gallery_tests`, `json_schema_proto`, `knowledge_delivery`, `knowledge_inbox`, `large_language_model_dispatch`, `mail_canonical_tests`, `mcp_config_dispatch`, `mcp_config_dispatch_tests`, `mcp_dbus_dispatch`, `mcp_frontend`, `mcp_policy`, `memory_binding`, `method_contract_admission`, `method_contract_admission_tests`, `method_receipt_audit`, `model_providers_validation`, `model_registry_dispatch`, `model_registry_dispatch_tests`, `mount_door`, `mqtt_doorbell_relay`, `mutation_engine`, `native_container_creation`, `native_generation_admission`, `native_sled_identity`, `nlm_cli`, `notebooklm_queries`, `obfuscation_canonical_tests`, `obfuscation_methods`, `openflow_canonical_tests`, `openflow_methods`, `openflow_permit`, `oracle_assertion`, `oracle_assertion_client`, `oracle_receiver`, `oracle_test_support`, `oscal_dispatch`, `ovsdb_observer`, `owned_method_task`, `owned_method_task_tests`, `pam_auth`, `per_plugin_reflection`, `plugin_grpc_gen`, `plugin_object_blob`, `project_dispatch`, `project_dispatch_tests`, `proto_gen`, `provider_socket`, `proxy_canonical_tests`, `proxy_methods`, `registration_download`, `release_stage`, `request_registry`, `responder_wake`, `router`, `routing_catalog`, `routing_dispatch`, `routing_resources`, `routing_store`, `runtime`, `runtime_agents`, `runtime_bootstrap`, `runtime_caller_identity`, `runtime_catalog`, `runtime_chat`, `runtime_chat_conversations`, `runtime_chat_ctl`, `runtime_chat_recall`, `runtime_checkpoint`, `runtime_cognitive`, `runtime_creation`, `runtime_desktop`, `runtime_execution_delegation`, `runtime_fuse`, `runtime_guest`, `runtime_identity`, `runtime_identity_clean`, `runtime_identity_delete`, `runtime_identity_exec`, `runtime_identity_human`, `runtime_identity_lxd`, `runtime_identity_native`, `runtime_identity_owner`, `runtime_identity_physical`, `runtime_identity_rename`, `runtime_identity_retirement`, `runtime_identity_root`, `runtime_identity_seed`, `runtime_identity_upgrade`, `runtime_misc`, `runtime_misc_cozo`, `runtime_misc_freedesktop`, `runtime_misc_livelog`, `runtime_misc_session_bus`, `runtime_misc_snowball`, `runtime_mqtt`, `runtime_mqtt_auth`, `runtime_mqtt_hooks`, `runtime_mqtt_wake`, `runtime_network`, `runtime_platform`, `runtime_plugin_bus`, `runtime_publication`, `runtime_sled_ledger`, `runtime_snowball_identity`, `runtime_step`, `runtime_subsidiary`, `runtime_tls`, `runtime_tunnel`, `runtime_workspace`, `runtime_workspace_cms`, `runtime_workspace_gallery`, `runtime_workspace_project`, `runtime_workspace_routing`, `runtime_workspace_workflows`, `schema_integer_arguments`, `schema_loader`, `schema_renderer_dispatch`, `schema_router`, `sealed_catalog_tests`, `sealed_schema_reader`, `server`, `service`, `service_runtime`, `shared_socket`, `shared_socket_tests`, `sid1_checks`, `specialist`, `state_reader`, `state_stream`, `state_tree_fold`, `system_graph_auto`, `system_graph_dispatch`, `system_graph_projection`, `system_graph_projection_tests`, `task_elevation`, `task_elevation_tests`, `tls_door`, `tracing`, `tracker_hub_tests`, `turn_view`, `ui_decision`, `ui_render_stream`, `ui_workspace_dispatch`, `ui_workspace_dispatch_tests`, `ui_workspace_stream`, `ui_workspace_stream_selection`, `ui_workspace_stream_tests`, `wake_doorbell`, `web_ui_dispatch`, `workstack_runner`, `workstack_service`, `xray_methods`, `xray_methods_tests`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.
The first 60 of 294 files, in path order.

- `crates/op-grpc-bridge/src/accountability_search.rs`: Caller-scoped semantic evidence retrieval through the canonical Snowball plugin.
- `crates/op-grpc-bridge/src/admission.rs`: Exact method grant checks for already verified SID1 identities. Public: type `FinalAdmission`, fn `check_sid1_method_grant`.
- `crates/op-grpc-bridge/src/agent_catalog_dispatch.rs`: Execution behind the sealed cognitive agent methods. The caller has passed
- `crates/op-grpc-bridge/src/agent_runs.rs`: Event-triggered agent runs (OD-63): trigger → run → actions → run record.
- `crates/op-grpc-bridge/src/agent_triggers.rs`: The exhook side of OD-63: match a published topic against the sealed
- `crates/op-grpc-bridge/src/agent_ui_proxy.rs`: Fixed private WireGuard virtual hosts for native agent interfaces.
- `crates/op-grpc-bridge/src/agent_workflow.rs`: Authenticated execution of the cognitive orchestration catalog. Public: fn `dispatch`, fn `list_steps`, fn `validate`.
- `crates/op-grpc-bridge/src/anna_scribe.rs`: A.N.N.A. Scribe: the arrival gate that binds a key to its credential.
- `crates/op-grpc-bridge/src/antigravity_dispatch.rs`: Canonical method owner for the `antigravity` and `antigravity_chat` plugins.
- `crates/op-grpc-bridge/src/bin/desktop-probe-server.rs`: Temporary standalone Axum server for the output-only desktop probe.
- `crates/op-grpc-bridge/src/bin/dump-protos.rs`: Dump every proto available to the system into a target directory.
- `crates/op-grpc-bridge/src/bin/op-browser-route-adapter.rs`: Root host adapter for Decoy-owned browser route carriers.
- `crates/op-grpc-bridge/src/bin/op-chat-shell.rs`: `op-chat-shell`: the shell ZeroClaw's chat agents run (`[runtime] shell`).
- `crates/op-grpc-bridge/src/bin/op-decoy-network.rs`: Explicit decoy-only binary. Normal bridge startup never calls this path.
- `crates/op-grpc-bridge/src/bin/op-grants-materializer.rs`: Principal-bound capability-grant materializer.
- `crates/op-grpc-bridge/src/bin/op-grpc-bridge.rs`: Start the authenticated production door, the plugins bus seat and required owners.
- `crates/op-grpc-bridge/src/bin/op-perspective-tls-projector.rs`: Publish the host's Perspective wildcard identity into each identity's
- `crates/op-grpc-bridge/src/bin/repair-adopt.rs`: Operator repair: re-adopt an identity volume whose provision record was
- `crates/op-grpc-bridge/src/bound_state_subscription.rs`: Preserve the receiver's assigned browser binding for existing SHM streams.
- `crates/op-grpc-bridge/src/browser_login_owner.rs`: Trusted local handoff for an already-authenticated browser login.
- `crates/op-grpc-bridge/src/browser_route_generation.rs`: Process-local lifetime for an already-admitted browser route.
- `crates/op-grpc-bridge/src/catalog.rs`: Plugin catalog: the route source of truth. Public: enum `CatalogError`, struct `PluginMethod`, struct `PluginEntry`, struct `Catalog`.
- `crates/op-grpc-bridge/src/catalog_ordinary_profile.rs`: Materialize missing ordinary native profiles from `model-providers.toml` metadata
- `crates/op-grpc-bridge/src/chain_vector_projector.rs`: Vectorize on mutation (OD-64). Public: struct `SchemaProjectionPolicy`.
- `crates/op-grpc-bridge/src/chat_components.rs`: One resolver for chat_sdk streaming turns and ai_sdk completions. All
- `crates/op-grpc-bridge/src/chat_components/search.rs`: Per-turn discovery. Only summaries enter ranking; fetch the selected definition by id.
- `crates/op-grpc-bridge/src/chat_end.rs`: Session end belongs to the sled, not to a particular chat client. Only
- `crates/op-grpc-bridge/src/chat_link.rs`: Authenticated ChatLink on the existing TLS door. Node workers are retired,
- `crates/op-grpc-bridge/src/chat_mode_policy.rs`: One chat-mode rule shared by both mode resolvers (Runtime
- `crates/op-grpc-bridge/src/chat_mode_routing.rs`: Resolve the model route for a verified session's selected chat mode.
- `crates/op-grpc-bridge/src/chat_response_dispatch.rs`: Canonical bridge dispatch for `chat_response` (OD-90 stage 1).
- `crates/op-grpc-bridge/src/chat_response_state.rs`: MutationEngine-owned private `chat_response` snapshots, one per human
- `crates/op-grpc-bridge/src/chat_response_tests.rs`: End-to-end `chat_response` dispatch through the canonical MutationEngine
- `crates/op-grpc-bridge/src/chat_response_turns.rs`: Bridge-side chat turn registry: the only issuer of `turn_id`.
- `crates/op-grpc-bridge/src/chat_service.rs`: ChatService gRPC server implementation. Public: struct `ChatServiceImpl`.
- `crates/op-grpc-bridge/src/chat_shell.rs`: The chat agents' shell, redirected to the tracker.
- `crates/op-grpc-bridge/src/chat_stream.rs`: The live state of one chat turn (`chat_sdk.Turn`), keyed by its operation
- `crates/op-grpc-bridge/src/chatbot_episode_state.rs`: MutationEngine-owned private episode snapshots. Cozo owns durable records;
- `crates/op-grpc-bridge/src/chatbot_episode_stream.rs`: Private chatbot episode views on the existing StateSync transport.
- `crates/op-grpc-bridge/src/cockpit/discovery.rs`: Read-only development discovery (tasks 1.2/1.3). No operation file is opened, Public: struct `SourceCapture`, fn `capture_source`, fn `collect_runtime`.
- `crates/op-grpc-bridge/src/cockpit/mod.rs`: Cockpit-specific evidence and integration for the preserved control-plane Public: mod `discovery`, mod `records`, mod `safety`, mod `secret_guard`, mod `writer`.
- `crates/op-grpc-bridge/src/cockpit/records.rs`: Cockpit evidence documents (spec task 1.1). These are evidence schemas, not Public: COCKPIT `&str`, MAIN_SESSION `&str`, enum `ViewKind`, struct `CatalogPin`, struct `RecordHeader`, enum `Finding`, struct `SourceLocation`, struct `SourceSymbol`, struct `SourceInterface`, struct `TraceTransition`, enum `TraceEnd`, struct `OperationTrace`, and 30 more.
- `crates/op-grpc-bridge/src/cockpit/safety.rs`: Whole-record credential gate. Uses the base Secret_Guard, adding evidence Public: enum `RecordError`, struct `EvidenceDigest`, struct `RecordGuard`.
- `crates/op-grpc-bridge/src/cockpit/secret_guard/credential_registry.rs`: Partition-local held credential values (spec task 3.1). Public: struct `CredentialRegistry`.
- `crates/op-grpc-bridge/src/cockpit/secret_guard/guard.rs`: `checkItem` detection (spec tasks 3.1, 3.5, 3.7): held values, Public: CHECK_LIMIT `Duration`, enum `OutputChannel`, enum `GuardVerdict`, enum `GuardErrorKind`, struct `SecretGuard`.
- `crates/op-grpc-bridge/src/cockpit/secret_guard/mod.rs`: Secret_Guard and credential registry for base cockpit evidence records. Public: mod `credential_registry`, mod `guard`, enum `CredentialClass`.
- `crates/op-grpc-bridge/src/cockpit/writer.rs`: Private, root-confined evidence storage. The held directory descriptor pins Public: struct `EvidenceRecorder`.
- `crates/op-grpc-bridge/src/compliance_http.rs`: Door Axum `/compliance` static files and `/compliance/api/*` proxy. Public: fn `rewrite_compliance_api`, fn `compliance_static_dir`, fn `compliance_static_service`, fn `compliance_api_proxy`.
- `crates/op-grpc-bridge/src/container_ui.rs`: Private browser assets and the container's own FUSE namespace. Only the
- `crates/op-grpc-bridge/src/container_ui_door.rs`: The container's own browser door: UI assets and the four RPCs the UI uses. Public: fn `run_guest_ui`.
- `crates/op-grpc-bridge/src/context_bundle.rs`: What the control-plane chatbot recalls before it answers. Public: TURN_BUDGET_CHARS `usize`, struct `ContextBundle`, fn `assemble_for_turn`, fn `assemble_for_context`.
- `crates/op-grpc-bridge/src/control_plane_routing.rs`: Control-plane chat follows the dedicated native agent's configured model.
- `crates/op-grpc-bridge/src/core.rs`: Catalog-driven bridge state and its append-only audit ledger. Public: struct `AcknowledgedOmission`, fn `acknowledge_omitted_ledger`, fn `now_timestamp`, fn `proto_value_to_json`, fn `json_to_proto_value`, fn `json_map_to_proto_struct`, struct `StateStore`, struct `JournalEvent`, struct `LedgerPublication`, struct `JournalDraft`, struct `ChainVerification`, struct `Journal`, and 12 more.
- `crates/op-grpc-bridge/src/core_checkpoint.rs`: Redacted execution checkpoints share the existing append owner. The core
- `crates/op-grpc-bridge/src/core_operations.rs`: Native method accountability in the same append ledger as committed state. Public: struct `MethodOperation`.
- `crates/op-grpc-bridge/src/core_orchestration.rs`: Scoped orchestration records are projections of the existing core append Public: struct `OrchestrationRecord`, struct `OrchestrationCommit`, struct `OrchestrationRecordUpdate`.
- `crates/op-grpc-bridge/src/core_owner_definitions.rs`: Native owner-definition locators, derived only from the existing ledger.
- `crates/op-grpc-bridge/src/core_persistence.rs`: One bridge-owned append ledger: the Snowball ledger on the bridge's identity

## Path dependencies

- [_3tched-fs](_3tched-fs.md)
- [op-agents](op-agents.md)
- [op-blob](op-blob.md)
- [op-cognitive](op-cognitive.md)
- [op-container](op-container.md)
- [op-cozo-store](op-cozo-store.md)
- [op-identity](op-identity.md)
- [op-llm](op-llm.md)
- [op-network](op-network.md)
- [op-plugins](op-plugins.md)
- [op-snowball](op-snowball.md)
- [op-state](op-state.md)
- [op-state-store](op-state-store.md)
- [op-tunnel-mux](op-tunnel-mux.md)
- [op-xray-daemon](op-xray-daemon.md)

## Used by

- [op-web](op-web.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_grpc_bridge` rustdoc](../api/op_grpc_bridge/index.html).
The link works only after that build; `cargo doc` is not run by default.

