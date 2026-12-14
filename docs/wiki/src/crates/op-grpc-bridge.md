# op-grpc-bridge

> Bidirectional D-Bus <-> gRPC bridge with event chain integration

| | |
|---|---|
| Path | `crates/op-grpc-bridge` |
| Package | `op-grpc-bridge` |
| Workspace member | yes |
| Source lines | 163782 |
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

- `dump-protos`
- `op-browser-route-adapter`
- `op-decoy-network`
- `op-grants-materializer`
- `op-grpc-bridge`
- `op-perspective-tls-projector`

## Top-level modules (237)

`accountability_search`, `admission`, `agent_catalog_dispatch`, `agent_runs`, `agent_triggers`, `agent_ui_proxy`, `agent_workflow`, `anna_scribe`, `antigravity_canonical_tests`, `antigravity_dispatch`, `bound_state_subscription`, `browser_login_owner`, `browser_route_generation`, `catalog`, `catalog_ordinary_profile`, `chain_vector_projector`, `chat_components`, `chat_link`, `chat_mode_policy`, `chat_mode_routing`, `chat_response_dispatch`, `chat_response_state`, `chat_response_tests`, `chat_response_turns`, `chat_service`, `chat_stream`, `chatbot_episode_state`, `chatbot_episode_stream`, `cockpit`, `compliance_http`, `container_ui`, `container_ui_browser_push`, `container_ui_door`, `container_ui_door_tests`, `context_bundle`, `control_plane_routing`, `core`, `core_checkpoint`, `core_operations`, `core_orchestration`, `core_owner_definitions`, `core_persistence`, `core_projection`, `core_snowball_edges`, `core_snowball_ledger`, `core_state_commit`, `cron_dispatch`, `cron_gateway`, `cron_gateway_tests`, `cron_methods`, `cron_methods_tests`, `cron_observer`, `ctl_plane_chatbot_dispatch`, `datastore_methods`, `dbus_identity`, `decoy_canonical_tests`, `decoy_network`, `descriptor_mount`, `descriptor_router`, `dynamic_codec`, `dynamic_reflection`, `emqx_hook_provider`, `event_chain_access`, `exchange_point`, `external_mcp_session`, `freedesktop_dispatch`, `gateway_chat`, `gateway_picker`, `gemma_taxonomy_dispatch_tests`, `grant_document`, `grpc_client`, `grpc_client_large_response_tests`, `grpc_preview`, `grpc_server`, `grpc_web`, `human_principal_dispatch`, `human_principal_registry`, `identity_binding`, `identity_clean_provision`, `identity_delete_provision`, `identity_mcp`, `identity_nextdns`, `identity_physical_root`, `identity_publication`, `identity_publication_tests`, `identity_receiver`, `identity_root_repair`, `identity_seed_provision`, `identity_sled_dispatch`, `identity_sled_private_fixture_tests`, `incus_observer`, `interceptor`, `jev`, `json_render_gallery_dispatch`, `json_render_gallery_tests`, `json_schema_proto`, `knowledge_delivery`, `knowledge_inbox`, `large_language_model_dispatch`, `lungs_socket`, `mail_canonical_tests`, `mcp_config_dispatch`, `mcp_config_dispatch_tests`, `mcp_dbus_dispatch`, `mcp_frontend`, `mcp_policy`, `memory_binding`, `method_contract_admission`, `method_contract_admission_tests`, `method_receipt_audit`, `model_providers_validation`, `model_registry_dispatch`, `model_registry_dispatch_tests`, `mqtt_doorbell_relay`, `mutation_engine`, `native_container_creation`, `native_generation_admission`, `native_sled_identity`, `nlm_cli`, `notebooklm_queries`, `obfuscation_canonical_tests`, `obfuscation_methods`, `openflow_canonical_tests`, `openflow_methods`, `openflow_permit`, `oracle_assertion`, `oracle_assertion_client`, `oracle_receiver`, `oracle_test_support`, `oscal_dispatch`, `ovsdb_observer`, `owned_method_task`, `owned_method_task_tests`, `pam_auth`, `per_plugin_reflection`, `plugin_grpc_gen`, `plugin_object_blob`, `project_dispatch`, `project_dispatch_tests`, `proto_gen`, `proxy_canonical_tests`, `proxy_methods`, `release_stage`, `request_registry`, `responder_wake`, `router`, `routing_catalog`, `routing_dispatch`, `routing_resources`, `routing_store`, `runtime`, `runtime_bootstrap`, `runtime_browser_ingress`, `runtime_catalog`, `runtime_chat`, `runtime_chat_conversations`, `runtime_chat_ctl`, `runtime_checkpoint`, `runtime_cognitive`, `runtime_creation`, `runtime_execution_delegation`, `runtime_fuse`, `runtime_guest`, `runtime_identity`, `runtime_identity_clean`, `runtime_identity_delete`, `runtime_identity_exec`, `runtime_identity_human`, `runtime_identity_lxd`, `runtime_identity_native`, `runtime_identity_owner`, `runtime_identity_physical`, `runtime_identity_rename`, `runtime_identity_root`, `runtime_identity_seed`, `runtime_identity_upgrade`, `runtime_lungs`, `runtime_lungs_browser`, `runtime_lungs_identity`, `runtime_lungs_shared`, `runtime_misc`, `runtime_misc_cozo`, `runtime_misc_freedesktop`, `runtime_misc_snowball`, `runtime_mqtt`, `runtime_mqtt_auth`, `runtime_mqtt_hooks`, `runtime_mqtt_wake`, `runtime_network`, `runtime_platform`, `runtime_publication`, `runtime_sled_ledger`, `runtime_snowball_identity`, `runtime_subsidiary`, `runtime_tunnel`, `runtime_workspace`, `runtime_workspace_gallery`, `runtime_workspace_project`, `runtime_workspace_routing`, `runtime_workspace_workflows`, `schema_integer_arguments`, `schema_loader`, `schema_renderer_dispatch`, `schema_router`, `sealed_catalog_tests`, `sealed_schema_reader`, `server`, `service`, `service_runtime`, `shared_socket`, `shared_socket_tests`, `sid1_checks`, `specialist`, `state_reader`, `state_stream`, `state_tree_fold`, `system_graph_auto`, `system_graph_dispatch`, `system_graph_projection`, `system_graph_projection_tests`, `task_elevation`, `task_elevation_tests`, `tls_door`, `tracing`, `tracker_hub_tests`, `ui_render_stream`, `ui_workspace_dispatch`, `ui_workspace_dispatch_tests`, `ui_workspace_stream`, `ui_workspace_stream_selection`, `ui_workspace_stream_tests`, `wake_doorbell`, `web_ui_dispatch`, `workstack_runner`, `workstack_service`, `xray_methods`, `xray_methods_tests`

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

