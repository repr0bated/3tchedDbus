# op-plugins

> Plugin system with state management, domain plugins, and snowball footprints

| | |
|---|---|
| Path | `crates/op-plugins` |
| Package | `op-plugins` |
| Workspace member | yes |
| Source lines | 170037 |
| Entry | `crates/op-plugins/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-plugins: Plugin system with state management and snowball footprints

Features:
- Plugin trait with desired state management
- State plugins for network, LXC, systemd, OpenFlow, etc.
- BTRFS subvolume storage per plugin
- Automatic hash footprints for snowball audit trail
- Auto-creation of missing plugins
- Lifecycle hooks
- Canonical plugin-document persistence into the schema catalog

## Binaries

- `opblob`
- `op-guest-backend`
- `op-mail-admin`

## Top-level modules (13)

`auto_create`, `builtin`, `canonical`, `chat`, `default_registry`, `dynamic_loading`, `plugin`, `registry`, `service_def`, `state`, `state_plugins`, `state_publisher`, `threetched_runtime_types`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.
The first 60 of 177 files, in path order.

- `crates/op-plugins/src/auto_create.rs`: Auto-Discovery and Creation of Plugins Public: struct `SystemdAutoCreator`, struct `AutoPlugin`.
- `crates/op-plugins/src/bin/opblob.rs`: opblob — drive the schema→blob→catalog→btrfs pipeline from the shell.
- `crates/op-plugins/src/bin/op-guest-backend.rs`: One native operation inside an identity-owned guest. The host admits and
- `crates/op-plugins/src/bin/op-guest-backend/service.rs`: The subsidiary boots systemd; only its own system bus is reachable here.
- `crates/op-plugins/src/bin/op-mail-admin.rs`: Private Postfix/Dovecot administration D-Bus peer for `mail-3tched`.
- `crates/op-plugins/src/builtin.rs`: Built-in plugins Public: struct `EchoPlugin`.
- `crates/op-plugins/src/canonical.rs`: Canonical Plugin Path and Interface Constants Public: DBUS_ROOT_PATH `&str`, PLUGIN_BASE_PATH `&str`, PLUGIN_BASE_INTERFACE `&str`, PLUGIN_INTERFACE `&str`, PLUGINS_INTERFACE `&str`, BASE_SERVICE_NAME `&str`, OBJECT_MANAGER_INTERFACE `&str`, PROPERTIES_INTERFACE `&str`, INTROSPECTABLE_INTERFACE `&str`, PEER_INTERFACE `&str`, LEGACY_PLUGIN_PATH `&str`, LEGACY_ALT_PLUGIN_PATH `&str`, and 8 more.
- `crates/op-plugins/src/chat.rs`: Chat schema types - canonical definitions for chat/LLM interactions Public: enum `ChatRole`, struct `ChatMessage`, struct `ToolCall`, struct `ChatRequest`, struct `ChatResponse`, struct `TokenUsage`, enum `ExecutionStatus`, struct `DesiredState`, struct `ValidationResult`.
- `crates/op-plugins/src/default_registry.rs`: Plugin loader - discovers state plugins and instantiates them Public: RETIRED_PLUGIN_IDS `&[&str]`, fn `is_retired_plugin`, struct `PluginCtx`, struct `PluginReg`, struct `PluginRegistryConfig`, struct `DefaultPluginRegistry`.
- `crates/op-plugins/src/dynamic_loading.rs`: Dynamic Loading Plugin - Manages tool loading and caching Public: struct `DynamicLoadingConfig`, struct `CacheStatistics`, struct `DynamicLoadingPlugin`.
- `crates/op-plugins/src/lib.rs`: op-plugins: Plugin system with state management and snowball footprints Public: mod `auto_create`, mod `builtin`, mod `canonical`, mod `chat`, mod `dynamic_loading`, mod `plugin`, mod `registry`, mod `service_def`, mod `state`, mod `default_registry`, mod `state_plugins`, fn `cognitive_plugin_schema`, and 3 more.
- `crates/op-plugins/src/plugin.rs`: Public: struct `PluginContext`, struct `PluginTunables`, struct `FeatureSchema`, trait `Plugin`, type `BoxedPlugin`.
- `crates/op-plugins/src/registry.rs`: Runtime plugin catalog. Public: struct `PluginRecord`, struct `PluginRegistry`.
- `crates/op-plugins/src/service_def.rs`: Runit service definitions and lifecycle management. Public: struct `ServiceName`, enum `ValidationError`, enum `ServiceType`, enum `ActiveState`, struct `ExecCommand`, struct `ResourceLimits`, enum `RestartCondition`, enum `LogType`, enum `ReadyNotification`, struct `RestartPolicy`, struct `ServiceDef`, struct `ServiceState`, and 4 more.
- `crates/op-plugins/src/state_plugins/_3tched_fs_contract.rs`: Plugin-owned 3tchedFS contract, imported once from the fs-schema-20261005 audit. Public: SCHEMA_VERSION `&str`, SOURCE_COMMIT `&str`, fn `schema_version`, fn `source_commit`, fn `document`, fn `schema_document`.
- `crates/op-plugins/src/state_plugins/_3tched_fs_mount.rs`: 3tchedFS host view mount owner: mount/unmount/start/stop/status. Public: struct `MountInput`, struct `UnmountInput`, struct `StatusInput`, struct `MountStatus`, fn `status`, fn `mount`, fn `run_foreground`, fn `unmount`.
- `crates/op-plugins/src/state_plugins/_3tched_fs.rs`: 3tchedFS filesystem registration, typed contract, and shared invocation convention. Public: mod `mount`, PLUGIN_NAME `&str`, struct `ContractDescriptor`, struct `FilesystemContract`, struct `GetContractOutput`, struct `Invocation`, struct `FilesystemProtocol`, enum `PluginSelectionMode`, struct `PluginSelection`, struct `MountOptions`, struct `MountBacking`, struct `MountIdentitySource`, and 7 more.
- `crates/op-plugins/src/state_plugins/adc.rs`: Public: struct `AdcState`, struct `GetStatusInput`, struct `AdcPlugin`, fn `adc_schema`, fn `dispatch_adc_method`.
- `crates/op-plugins/src/state_plugins/agent_config.rs`: Public: struct `AgentConfigState`, struct `AgentConfig`, struct `AgentNameInput`, struct `UpdateConfigInput`, struct `RegisterToolInput`, struct `AgentConfigOutput`, struct `AgentToolsOutput`, struct `AgentMutationOutput`, struct `AgentConfigPlugin`, fn `agent_config_schema`, fn `dispatch_agent_config_method`, fn `dispatch_agent_config_with_store`.
- `crates/op-plugins/src/state_plugins/agent_triggers.rs`: Event triggers for agent runs (OD-63): sealed plugin state owned by the Public: TRIGGERS_DOCUMENT `&str`, MAX_TRIGGERS `usize`, MAX_PAYLOAD_BYTES_CEILING `usize`, MAX_ACTIONS_CEILING `u32`, MAX_TIMEOUT_MS_CEILING `u64`, struct `AgentTrigger`, struct `TriggerDocument`, struct `ListTriggersInput`, struct `ListTriggersOutput`, struct `SetTriggerInput`, struct `SetTriggerOutput`, struct `DeleteTriggerInput`, and 10 more.
- `crates/op-plugins/src/state_plugins/ai_sdk.rs`: `ai_sdk`: the AI SDK as an identity-run binary (`ai-sdk`, built in the Public: PLUGIN_NAME `&str`, MODEL_METHOD `&str`, struct `ModelCallInput`, fn `prepare_schema_capture`, fn `prepare_build_contract`.
- `crates/op-plugins/src/state_plugins/antigravity_chat.rs`: Public: struct `ChatConfig`, struct `NativeBridgeStatus`, struct `TokenRefreshReceipt`, struct `ConfigureInput`, struct `ConfigureOutput`, struct `AntigravityChatState`, struct `AntigravityChatPlugin`.
- `crates/op-plugins/src/state_plugins/antigravity.rs`: Antigravity SDK provider plugin. Public: struct `VertexAuth`, struct `ApiKey`, struct `ApiKeys`, struct `OauthBridge`, struct `Auth`, struct `Project`, struct `ThinkingConfig`, struct `GenerationDefaultsEntry`, struct `GenerationDefaults`, struct `GenerationConfig`, struct `SafetySetting`, struct `AntigravityAuthStatus`, and 18 more.
- `crates/op-plugins/src/state_plugins/browser_carrier.rs`: Sealed declaration for the identity container's opaque browser TLS carrier. Public: struct `BrowserCarrierState`, struct `BrowserCarrierPlugin`.
- `crates/op-plugins/src/state_plugins/browser_desktop.rs`: Sealed policy for the browser's own workspace. The guest owns capture Public: PLUGIN_NAME `&str`, VIEW_CAPABILITY `&str`, START_CAPABILITY `&str`, CONTROL_CAPABILITY `&str`, CONFIGURE_CAPABILITY `&str`, enum `DesktopPhase`, struct `BrowserDesktopState`, struct `OpenDesktopInput`, enum `OpenDisposition`, enum `DesktopAccess`, struct `OpenDesktopOutput`, struct `StopConfirmation`, and 3 more.
- `crates/op-plugins/src/state_plugins/btrfs_plugin.rs`: Public: struct `SnapshotInput`, struct `DeviceAddInput`, struct `DeviceRemoveInput`, struct `SubvolumeRecord`, struct `SubvolumeMutationOutput`, struct `DeleteSubvolumeOutput`, struct `ListSubvolumesOutput`, struct `ScrubProgressRecord`, enum `ScrubState`, struct `ScrubOutput`, enum `BalanceState`, struct `BalanceProgressRecord`, and 9 more.
- `crates/op-plugins/src/state_plugins/chat_response_methods.rs`: Typed method contracts and pure rules for `chat_response`: input bounds, Public: GENESIS_DOMAIN `&str`, TURN_DOMAIN `&str`, MAX_TITLE_BYTES `usize`, MAX_MESSAGE_BYTES `usize`, MAX_QUESTION_BYTES `usize`, MAX_CONTEXT_BYTES `usize`, MAX_REASON_BYTES `usize`, MAX_LIST_ITEMS `usize`, MAX_LIST_ITEM_BYTES `usize`, MAX_ACTION_BYTES `usize`, MAX_VIEW_BYTES `usize`, MAX_TURN_BYTES `usize`, and 47 more.
- `crates/op-plugins/src/state_plugins/chat_response.rs`: Chat response plugin (OD-90 stage 1). Public: PLUGIN_ID `&str`, PLUGIN_VERSION `&str`, RESPOND_CAPABILITY `&str`, READ_CAPABILITY `&str`, SUBMIT_CAPABILITY `&str`, RESPONSE_COMMITTED_SIGNAL `&str`, enum `MessageType`, enum `RefusalCategory`, enum `ResponseContent`, struct `ChatTurn`, struct `ConversationSummary`, struct `ResponseCommittedSignal`, and 5 more.
- `crates/op-plugins/src/state_plugins/chat_sdk.rs`: `chat_sdk`: the Chat SDK as an identity-run binary (`chat-sdk`, built in the Public: PLUGIN_NAME `&str`, TURN_METHOD `&str`, TURN_CAPABILITY `&str`, TURN_SUBID `&str`, struct `TurnInput`, enum `TurnStatus`, struct `TurnOutput`, fn `prepare_schema_capture`, fn `prepare_build_contract`.
- `crates/op-plugins/src/state_plugins/cognitive_agents.rs`: Canonical sealed declarations for the built-in agent catalog. Public: struct `CatalogPersonaInput`, struct `CatalogExecutionOutput`, struct `RustPathInput`, struct `RustBuildRunInput`, struct `PythonRunInput`, struct `PythonPathArgsInput`, struct `PythonLintInput`, struct `PythonPathInput`, struct `PythonInstallInput`, struct `JavaScriptRunInput`, struct `GoRunInput`, struct `ShellInput`, and 14 more.
- `crates/op-plugins/src/state_plugins/cognitive.rs`: Cognitive state plugin — GB.Cognitive. Public: struct `CognitivePlugin`, enum `AuthStatus`, enum `GeminiMode`, enum `MemoryOperation`, enum `NamespaceKind`, enum `SourceType`, enum `FileType`, enum `ActivityType`, enum `CodeIndexMode`, struct `Citation`, struct `SourceInfo`, struct `GeminiQueryRequest`, and 49 more.
- `crates/op-plugins/src/state_plugins/common/errors.rs`: 3tched Router error taxonomy (spec §14). Public: enum `ChatRouterError`.
- `crates/op-plugins/src/state_plugins/common/llm_projection.rs`: LLM projection types and UI surface metadata for plugin schemas. Public: struct `Provider`, struct `ModelRoute`, struct `Router`, struct `LlmTool`, struct `ConfigSchema`, struct `SelectorPolicy`, struct `UiSurface`, fn `rewrite_projection_subids_for_plugin`, struct `StructuredOutput`, struct `LlmProjection`, mod `schema_helpers`.
- `crates/op-plugins/src/state_plugins/common/mod.rs`: Shared utilities used by multiple state plugins. Public: mod `errors`, mod `llm_projection`, mod `oscal`.
- `crates/op-plugins/src/state_plugins/common/oscal.rs`: OSCAL subid taxonomy helpers. Public: fn `validate_subid`, fn `category_required_fields`, fn `ensure_category_metadata_fields`.
- `crates/op-plugins/src/state_plugins/config.rs`: Public: struct `ConfigSchemaState`, struct `ConfigStoreState`, struct `ConfigKeyInput`, struct `ConfigValueInput`, struct `ConfigKeysOutput`, struct `ConfigValueOutput`, struct `ConfigDeleteOutput`, struct `ConfigExportOutput`, struct `ConfigPlugin`, fn `dispatch_config_method`, fn `dispatch_config_with_store`.
- `crates/op-plugins/src/state_plugins/cozo_methods.rs`: Native operations on the bridge-owned cognitive Cozo database. Public: struct `RelationRows`, struct `QueryOutput`, struct `ImportOutput`, struct `ExportOutput`, struct `RelationSummary`, struct `ColumnDescription`, struct `IndexDescription`, struct `TriggerDescription`, struct `RelationDescription`, struct `ListRelationsOutput`, struct `ArchiveReceipt`, struct `RestoreReceipt`, and 2 more.
- `crates/op-plugins/src/state_plugins/cozo.rs`: CozoDB relational-graph-vector database plugin. Public: mod `methods`, struct `RunQueryInput`, struct `ImportRelationsInput`, struct `ExportRelationsInput`, struct `BackupInput`, struct `RestoreInput`, struct `ListRelationsInput`, struct `DescribeRelationInput`, struct `ReplaceSystemGraphInput`, struct `SystemGraphStatusInput`, struct `SystemGraphStatusOutput`, struct `RefreshSystemGraphInput`, and 7 more.
- `crates/op-plugins/src/state_plugins/cron.rs`: Global operator cron surface backed by the v0.8.4 chat-router gateway. Public: MAX_CRON_JOBS `usize`, MAX_CRON_HISTORY `u32`, MAX_CRON_TEXT_BYTES `usize`, MAX_CRON_TOOL_NAMES `usize`, enum `CronScope`, enum `CronEventSequencing`, enum `CronEventDelivery`, struct `CronEventStreamIntegrity`, enum `CronSchedule`, enum `CronJobType`, enum `CronSessionTarget`, enum `CronShellOutputFormat`, and 19 more.
- `crates/op-plugins/src/state_plugins/ctl_plane_chatbot_methods.rs`: Durable singleton configuration and pure significance rules for the Public: CONFIG_DOCUMENT_ID `&str`, MAX_TOOLS `usize`, MAX_TOOL_ENTRY_BYTES `usize`, struct `CompletedChatEpisode`, struct `CompletedAgentRun`, fn `build_completed_agent_run`, fn `build_completed_chat_episode`, struct `GetConfigInput`, struct `GetConfigOutput`, struct `SetConfigInput`, enum `ConfigPublication`, struct `SetConfigOutput`, and 35 more.
- `crates/op-plugins/src/state_plugins/ctl_plane_chatbot.rs`: Control-plane chatbot reasoning episode plugin Public: struct `ChatMessage`, struct `ChatInput`, struct `ChatOutput`, struct `CtlPlaneChatbotConfig`, enum `MatryoshkaDim`, enum `OutputDtype`, enum `InputType`, enum `NestingPolicy`, enum `Trigger`, enum `ExitReason`, enum `OutcomeClass`, enum `SignificanceLevel`, and 8 more.
- `crates/op-plugins/src/state_plugins/datastore.rs`: `datastore` indexes the canonical committed public plugin projections. Public: MAX_DATASTORE_SELECTION `usize`, MAX_DATASTORE_RESPONSE_BYTES `usize`, struct `DataStoreState`, enum `PublicObjectExposure`, struct `DataStoreObjectRef`, struct `DataStoreObject`, struct `SnapshotBinding`, struct `PluginSelection`, struct `GetObjectInput`, struct `QueryInput`, struct `GetStatsInput`, struct `ListObjectsOutput`, and 5 more.
- `crates/op-plugins/src/state_plugins/decoy_network/mod.rs`: Native network owners constructed only by the decoy service binary. Public: mod `wgcf_owner`, mod `wireguard_owner`.
- `crates/op-plugins/src/state_plugins/decoy_network/wgcf_owner.rs`: Private Cloudflare WARP account owner. The API protocol is pinned to wgcf Public: trait `WgcfWireGuard`, struct `WireGuardApplyReceipt`, struct `StoredProfile`, struct `WgcfReceipt`, struct `WgcfOwner`.
- `crates/op-plugins/src/state_plugins/decoy_network/wireguard_owner.rs`: Single Linux-kernel WireGuard authority shared by `wireguard`, `wg_opdbus`, Public: enum `DecoyRole`, struct `WireGuardKeyPair`, struct `WireGuardReceipt`, trait `KernelWireGuard`, struct `LinuxKernelWireGuard`, struct `WireGuardOwner`.
- `crates/op-plugins/src/state_plugins/dnsresolver.rs`: Public: struct `DnsState`, enum `Mode`, struct `DnsItem`, struct `DnsResolverPlugin`, fn `observe_dnsresolver_manager`, struct `DnsAddress`, struct `DnsName`, struct `DnsRecord`, struct `DnsServiceRecord`, struct `ResolveHostnameOutput`, struct `ResolveAddressOutput`, struct `ResolveRecordOutput`, and 26 more.
- `crates/op-plugins/src/state_plugins/elevation.rs`: elevation — per-task root-password elevation for protected operations. Public: PLUGIN_ID `&str`, AUTHORIZE_CAPABILITY `&str`, READ_CAPABILITY `&str`, TICKET_TTL_SECONDS `i64`, MAX_PASSWORD_BYTES `usize`, CONTROL_PLANE_CONFIGURE `&str`, ROUTER_PROVIDERS_CONFIGURE `&str`, ROUTER_CONFIG_MIGRATE `&str`, CATALOG_PROMOTE `&str`, CATALOG_RETIRE `&str`, struct `ProtectedAction`, fn `protected_actions`, and 9 more.
- `crates/op-plugins/src/state_plugins/embedding_model_methods.rs`: Native embedding adapters. Protocol references: Public: enum `EmbeddingProvider`, struct `EmbeddingConfig`, struct `EmptyInput`, enum `EmbeddingInputType`, struct `EmbedInput`, struct `EmbedOutput`, struct `ListModelsOutput`, struct `ConfigOutput`, struct `SetModelInput`, struct `UpdateConfigInput`, fn `validate_voyage_credential_endpoint`, fn `dispatch_embedding_model_method`, and 3 more.
- `crates/op-plugins/src/state_plugins/embedding_model.rs`: Provider-agnostic embedding contracts and native request adapters. Public: mod `methods`, struct `EmbeddingModelState`, enum `VoyageModel`, struct `VoyageEmbedParams`, fn `voyage_embed_params`, struct `EmbeddingModelPlugin`.
- `crates/op-plugins/src/state_plugins/emqx.rs`: Standalone local EMQX broker plugin — GB.Emqx. Public: EMQX_RELEASE_VERSION `&str`, EMQX_SERVICE `&str`, EMQX_DATA_DIR `&str`, EMQX_CONFIG_DIR `&str`, EMQX_LOG_DIR `&str`, EMQX_DASHBOARD_URL `&str`, EMQX_API_BASE `&str`, EMQX_MQTT_TCP_BIND `&str`, EMQX_MQTT_WSS_HOST `&str`, EMQX_MQTT_WSS_PORT `u16`, EMQX_MQTT_WSS_BIND `&str`, WAKE_TOPIC_PREFIX `&str`, and 51 more.
- `crates/op-plugins/src/state_plugins/endpoint.rs`: Public: struct `EndpointState`, struct `EndpointPlugin`, struct `EndpointInput`, struct `ListEndpointsOutput`, struct `GetEndpointOutput`, struct `EndpointRegistrationOutput`, fn `dispatch_endpoint_method`, fn `dispatch_endpoint_with_store`, fn `endpoint_schema`.
- `crates/op-plugins/src/state_plugins/execution_delegation.rs`: Schema-owned authority for delegating an admitted requestor operation to Public: PLUGIN_NAME `&str`, MANAGE_CAPABILITY `&str`, READ_CAPABILITY `&str`, RESOLVE_CAPABILITY `&str`, enum `CanonicalExecutorRole`, struct `BindExecutorInput`, struct `RevokeExecutorInput`, struct `ListExecutorsInput`, struct `ResolveExecutorInput`, struct `DelegationOwnerProof`, struct `ExecutionDelegationBinding`, struct `BindExecutorOutput`, and 6 more.
- `crates/op-plugins/src/state_plugins/fail2ban_methods.rs`: Native Fail2ban control-socket adapter. Public: struct `Fail2banMethods`.
- `crates/op-plugins/src/state_plugins/fail2ban.rs`: Fail2ban control-plane schema. Public: struct `Fail2banState`, struct `JailInput`, struct `BanIpInput`, enum `MonitorSourceKind`, struct `JailStatusOutput`, struct `BanIpOutput`, struct `UnbanIpOutput`, struct `ReloadOutput`, struct `Fail2banPlugin`.
- `crates/op-plugins/src/state_plugins/freedesktop.rs`: FreeDesktop Plugin Public: struct `GetManagedObjectsInput`, struct `GetPropertyInput`, struct `GetAllPropertiesInput`, struct `SetPropertyInput`, struct `IntrospectInput`, struct `PingInput`, struct `GetMachineIdInput`, struct `ManagedPluginObject`, struct `GetManagedObjectsOutput`, struct `GetPropertyOutput`, struct `GetAllPropertiesOutput`, struct `SetPropertyOutput`, and 10 more.
- `crates/op-plugins/src/state_plugins/full_system.rs`: Full System State Plugin Public: struct `FullSystemState`, struct `SystemInfo`, struct `NetworkState`, struct `InterfaceInfo`, struct `RouteInfo`, struct `BridgeInfo`, struct `ServiceState`, struct `PackageInfo`, struct `UserInfo`, struct `StorageState`, struct `MountInfo`, struct `BlockDeviceInfo`, and 4 more.
- `crates/op-plugins/src/state_plugins/fuse.rs`: fuse.rs — the libfuse plugin as ONE file. Public: enum `FuseError`, struct `StrBool`, struct `StrInt`, FUSE_KERNEL_VERSION `u32`, FUSE_KERNEL_MINOR_VERSION `u32`, FUSE_ROOT_ID `u64`, FUSE_MIN_READ_BUFFER `u32`, enum `FuseExtType`, enum `FuseOpcode`, enum `FuseNotifyCode`, enum `FuseUringCmd`, struct `FuseAttr`, and 440 more.

## Path dependencies

- [_3tched-fs](_3tched-fs.md)
- [ai-sdk](ai-sdk.md)
- [op-agents](op-agents.md)
- [op-core](op-core.md)
- [op-network](op-network.md)
- [op-plugin-lint](op-plugin-lint.md)
- [op-snowball](op-snowball.md)
- [op-state](op-state.md)
- [op-state-store](op-state-store.md)

## Used by

- [op-cognitive](op-cognitive.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-llm](op-llm.md)
- [op-services](op-services.md)
- [op-workflows](op-workflows.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_plugins` rustdoc](../api/op_plugins/index.html).
The link works only after that build; `cargo doc` is not run by default.

