# op-cozo-store

> (no description in Cargo.toml)

| | |
|---|---|
| Path | `crates/op-cozo-store` |
| Package | `op-cozo-store` |
| Workspace member | yes |
| Source lines | 31560 |
| Entry | `crates/op-cozo-store/src/lib.rs` |

## Binaries

- `cozo-cell-blobs`
- `desktop-policy`
- `identity-sled-bind`
- `identity_sled_bind`
- `inventory`
- `list-genesis`
- `rev-row`
- `sled-row`
- `system_graph_inventory`
- `tombstone-row`
- `ublk-block-store`

## Top-level modules (20)

`block_store`, `cblk`, `chat_response_conversations`, `compliance_vector`, `ctl_plane_chatbot_episodes`, `execution_delegations`, `external_mcp_sessions`, `identity_inventory`, `identity_transactions`, `identity_transactions_tests`, `model_registry`, `orchestration`, `point_index`, `runtime_document_transactions`, `runtime_document_transactions_tests`, `seal_comments`, `system_graph`, `system_graph_tests`, `ui_gallery`, `workflow_executions`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-cozo-store/src/bin/cozo-cell-blobs.rs`: Portable per-cell recovery envelopes. This is a conversion tool, not a
- `crates/op-cozo-store/src/bin/desktop-policy.rs`: Operator tool: read or set one human workspace's desktop mode through
- `crates/op-cozo-store/src/bin/identity_sled_bind.rs`: Bind provisioned identity containers into Cozo: instance JSON + btrfs
- `crates/op-cozo-store/src/bin/inventory/mod.rs`: Bounded inventory of explicitly supplied prepared bytes, not deployed state. Public: fn `run`.
- `crates/op-cozo-store/src/bin/list-genesis.rs`: List identity genesis records to find seed FSID.
- `crates/op-cozo-store/src/bin/rev-row.rs`: Read-only: print identity revision metadata and native-upgrade journal
- `crates/op-cozo-store/src/bin/sled-row.rs`: Read-only: print the fixed identity columns of one identity sled row as
- `crates/op-cozo-store/src/bin/system_graph_inventory.rs`: Offline graph preparation. Never opens a live service or database.
- `crates/op-cozo-store/src/bin/tombstone-row.rs`: Operator repair: retire one identity record (record + genesis) via CAS,
- `crates/op-cozo-store/src/bin/ublk-block-store.rs`: Set up and check the ublk Cozo block store. Touches only the database:
- `crates/op-cozo-store/src/block_store.rs`: Sparse, self-describing block store for the ublk device that persists the Public: DEFAULT_UBLK_COZO_DB_PATH `&str`, UBLK_COZO_DB_PATH_ENV `&str`, UBLK_LOGICAL_BLOCK_BYTES `u32`, UBLK_CHUNK_BYTES `u32`, POOL_DEFAULT_PERSIST_DEVICE `&str`, POOL_DEFAULT_PERSIST_BYTES `u64`, POOL_PERSIST_ROLE `&str`, fn `ublk_cozo_db_path`, struct `BlockDevice`, struct `BlockStoreCounts`, struct `CozoBlockStore`.
- `crates/op-cozo-store/src/cblk.rs`: Self-describing CBLK chunk format (Variant B) for the ublk Cozo block store. Public: CBLK_MAGIC `&[u8`, CBLK_VERSION `u16`, CBLK_SCHEMA_ID `u32`, CBLK_CHUNK_SIZE `u32`, CBLK_FIXED_HEADER_LEN `usize`, CBLK_ZSTD_LEVEL `i32`, CBLK_SCHEMA_INLINE_INTERVAL `u64`, CBLK_FLAG_ZSTD `u16`, CBLK_FLAG_INLINE_SCHEMA `u16`, CBLK_FLAG_TOMBSTONE `u16`, CBLK_SCHEMA_DESCRIPTION `&[u8]`, enum `CblkError`, and 14 more.
- `crates/op-cozo-store/src/chat_response_conversations.rs`: Durable private `chat_response` conversations in a dedicated Cozo domain Public: MAX_CHAT_TURN_BYTES `usize`, MAX_CHAT_CONVERSATION_BYTES `usize`, MAX_CHAT_TURN_WINDOW_BYTES `usize`, struct `ChatConversationRecord`, struct `ChatTurnRecord`, struct `ChatTurnDraft`, struct `ChatResponseSnapshot`, struct `ChatTurnPage`.
- `crates/op-cozo-store/src/compliance_vector.rs`: Shared compliance-pipeline helpers for chatbot episodes and (later) Public: COMPLIANCE_POINT_NAMESPACE `Uuid`, REL_BELONGS_TO `&str`, REL_ACTED_BY `&str`, REL_HAS_VECTOR `&str`, REL_PROVENANCE_CHATBOT `&str`, fn `compliance_point_id`, fn `scoped_record_point_id`, struct `ComplianceVectorInput`, struct `ComplianceRelationship`.
- `crates/op-cozo-store/src/ctl_plane_chatbot_episodes.rs`: Durable private chatbot episodes in a dedicated Cozo domain owner. Public: MAX_CHATBOT_EPISODE_BYTES `usize`, MAX_CHATBOT_SNAPSHOT_BYTES `usize`, struct `EpisodeScope`, struct `EpisodeEmbeddingRecord`, struct `ScopedEpisodeRecord`, struct `ScopedKnowledgeRecord`, struct `EpisodeSnapshot`, KNOWLEDGE_SNAPSHOT_LIMIT `usize`, struct `EpisodePage`.
- `crates/op-cozo-store/src/execution_delegations.rs`: Durable, CAS-fenced bindings from one exact requestor session to one exact Public: struct `ExecutionDelegationRecord`.
- `crates/op-cozo-store/src/external_mcp_sessions.rs`: Durable external human MCP anchors. These are never container or SID1 records. Public: struct `ExternalMcpSessionRecord`.
- `crates/op-cozo-store/src/identity_inventory.rs`: Bounded metadata-only inspection through the private identity store owner. Public: struct `IdentityInventoryQuery`, struct `IdentityInventoryCounts`, struct `IdentityInventoryEntry`, struct `IdentityInventoryPage`.
- `crates/op-cozo-store/src/identity_transactions/clean_provision.rs`: Atomic fresh same-key adoption. History is private and never projected into the new record. Public: struct `IdentityCleanProvision`, struct `CleanProvisionReceipt`, fn `clean_provision_instance_binding_matches`.
- `crates/op-cozo-store/src/identity_transactions/container_exec.rs`: Exactly one guest exec POST per immutable caller operation. Unknown is never retry permission. Public: struct `ContainerExecRequest`, struct `ContainerExecJournal`.
- `crates/op-cozo-store/src/identity_transactions/container_rename.rs`: One durable native-name cutover for an existing identity. Original creation, Public: CONTROL_PLANE_NATIVE_NAME `&str`, HISTORICAL_CONTROL_PLANE_NATIVE_NAME `&str`, struct `ContainerRenameRequest`, struct `ContainerRenameJournal`, fn `container_rename_native_matches`.
- `crates/op-cozo-store/src/identity_transactions/desktop_policy.rs`: Private graphics policy in the identity store. Adoption evidence stays in Public: enum `DesktopMode`, struct `DesktopBinding`, enum `DesktopGeneration`, struct `DesktopInit`, struct `DesktopPolicy`.
- `crates/op-cozo-store/src/identity_transactions/desktop_resources.rs`: Owner-scoped Linux desktop resources in the identity store, separate from Public: DESKTOP_PILOT_UNIT `&str`, struct `DesktopResourceOwner`, enum `DesktopRole`, enum `BindingState`, struct `HostServiceResource`, struct `RoleBinding`, struct `RevocationFloors`, struct `InstallationResource`, struct `DesktopResources`, enum `DesktopResourceChange`.
- `crates/op-cozo-store/src/identity_transactions/guest_release.rs`: The release a guest runs is laid over an unmodified distribution root as Public: GUEST_RELEASE_MOUNTS `&[`, fn `guest_release_version`.
- `crates/op-cozo-store/src/identity_transactions/lxd_subsidiary.rs`: Durable creation intent for one LXD subsidiary per session. The stored Public: struct `LxdSubsidiary`.
- `crates/op-cozo-store/src/identity_transactions/native_attachment.rs`: Native-pool adoption has a distinct intent: it never relaxes clean replacement.
- `crates/op-cozo-store/src/identity_transactions/native_creation.rs`: Persistent allocation of human-facing Incus names, not identity authority. Public: struct `NativeCreationRequest`, struct `NativeCreationRecord`, fn `is_numbered_native_name`.
- `crates/op-cozo-store/src/identity_transactions/native_policy.rs`: The only permitted configuration change during an explicit root upgrade. Public: IDENTITY_STORAGE_SYSCALL_DENY `&str`, fn `native_root_policy_transition_matches`, fn `project_human_bus_cutover`.
- `crates/op-cozo-store/src/identity_transactions/native_upgrade.rs`: Durable own-native-root exchange fence. Old roots and credentials are retained. Public: struct `NativeRootUpgradeJournal`.
- `crates/op-cozo-store/src/identity_transactions/physical_root.rs`: Explicit one-time storage migration. Original repair/provision journals are Public: struct `IdentityPhysicalRootMigration`, struct `PhysicalRootMigrationReceipt`, fn `physical_root_instance_binding_matches`.
- `crates/op-cozo-store/src/identity_transactions.rs`: Atomic identity row/genesis/revision operations for the single store owner. Public: struct `IdentityRevision`, struct `IdentityCompareExchange`, enum `IdentityIntent`, struct `IdentityCommit`, struct `IdentityRecoverySnapshot`, struct `RootRepairJournal`, struct `SeedProvisionJournal`.
- `crates/op-cozo-store/src/lib.rs`: Public: mod `cblk`, enum `CozoError`, struct `PolicyVerdict`, struct `WgSessionRecord`, struct `IdentitySledRecord`, struct `GenesisInputsRecord`, struct `SessionEventRecord`, struct `HumanPrincipalRecord`, DEFAULT_HUMAN_PRINCIPAL_COZO_DB_PATH `&str`, fn `human_principal_cozo_db_path`, struct `CozoGraphShuttle`, fn `named_rows_to_json`, and 1 more.
- `crates/op-cozo-store/src/model_registry.rs`: The system-wide model registry: every configured provider's refresh Public: struct `RegistryModel`, struct `RegistryModelRecord`, struct `RegistryProviderRecord`, struct `RegistryRefreshCounts`.
- `crates/op-cozo-store/src/orchestration.rs`: Scoped Cozo materialization for workflow object graphs, runs, checkpoints, Public: ORCHESTRATION_MAX_PAGE `usize`, ORCHESTRATION_MAX_RECORD_BYTES `usize`, ORCHESTRATION_MAX_DETAIL_BYTES `usize`, ORCHESTRATION_MAX_ID_BYTES `usize`, struct `OrchestrationScope`, struct `AgentActivityRow`, struct `ObjectGraphNodeRow`, struct `ObjectGraphEdgeRow`, struct `StoredObjectWorkflow`, struct `StoredWorkflowRun`, struct `StoredPendingCheckpoint`, struct `WorkflowActivityRow`, and 6 more.
- `crates/op-cozo-store/src/point_index.rs`: Public: VOYAGE_POINT_FAMILY `&str`, VOYAGE_POINT_DIM `usize`, fn `voyage_model_family`, struct `VectorRecord`, fn `vector_point_id`.
- `crates/op-cozo-store/src/runtime_document_transactions.rs`: Typed runtime-document CAS over the existing Cozo relation and owner. Public: struct `RuntimeDocumentFailure`, struct `RuntimeDocumentRecord`, enum `RuntimeDocumentUncertainPhase`, enum `RuntimeDocumentCommit`.
- `crates/op-cozo-store/src/seal_comments.rs`: Comments on sealed Snowball ledger entries, in a dedicated Cozo domain. Public: MAX_SEAL_COMMENT_BYTES `usize`, MAX_SEAL_COMMENTS_PER_ENTRY `usize`, struct `SealCommentRecord`.
- `crates/op-cozo-store/src/system_graph.rs`: Namespace-scoped, evidence-bearing system inventory snapshots. The typed Public: SYSTEM_GRAPH_FORMAT_VERSION `u32`, MAX_SYSTEM_GRAPH_NODES `usize`, MAX_SYSTEM_GRAPH_EDGES `usize`, MAX_SYSTEM_GRAPH_BYTES `usize`, MAX_SYSTEM_GRAPH_PAGE `u32`, MAX_SYSTEM_GRAPH_NAMESPACES `usize`, MAX_SYSTEM_GRAPH_RESULT_BYTES `usize`, enum `GraphProvenanceKind`, enum `GraphAssertion`, struct `GraphEvidence`, struct `GraphProvenance`, struct `GraphNode`, and 15 more.
- `crates/op-cozo-store/src/ui_gallery.rs`: Durable json_render UI gallery candidates and the active chat Canvas Public: MAX_UI_GALLERY_DOCUMENT_BYTES `usize`, struct `UiCandidateRecord`, struct `UiCandidatePage`, struct `UiCatalogRecord`, struct `UiCatalogPage`.
- `crates/op-cozo-store/src/workflow_executions.rs`: Private workflow execution receipts in the existing episode domain owner. Public: struct `WorkflowExecutionRecord`.

## Path dependencies

- [op-identity](op-identity.md)

## Used by

- [op-grpc-bridge](op-grpc-bridge.md)
- [op-web](op-web.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_cozo_store` rustdoc](../api/op_cozo_store/index.html).
The link works only after that build; `cargo doc` is not run by default.

