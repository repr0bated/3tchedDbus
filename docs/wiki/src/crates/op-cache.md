# op-cache

> BTRFS-based caching with NUMA awareness and gRPC services

| | |
|---|---|
| Path | `crates/op-cache` |
| Package | `op-cache` |
| Workspace member | yes |
| Source lines | 11833 |
| Entry | `crates/op-cache/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-cache: BTRFS-based caching with NUMA awareness and agent orchestration.

Features:
- BTRFS subvolume cache management
- NUMA-aware memory allocation
- Snapshot management for rollback
- Agent registry with capabilities
- Workstack orchestration with caching
- Pattern tracking for workstack promotion
- gRPC services

## Top-level modules (14)

`agent`, `agent_registry`, `btrfs_cache`, `capability_resolver`, `grpc`, `managed_process`, `numa`, `orchestrator`, `pattern_tracker`, `snapshot_manager`, `workflow_cache`, `workflow_executor`, `workflow_tracker`, `workstack_cache`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.

- `crates/op-cache/src/agent.rs`: Agent type aliases for op-cache.
- `crates/op-cache/src/agent_registry.rs`: Agent registry with capability definitions Public: enum `AgentCapability`, enum `AgentPriority`, struct `AgentDefinition`, type `AgentExecutor`, struct `RegisteredAgent`, struct `AgentRegistry`, struct `RegistryStats`.
- `crates/op-cache/src/btrfs_cache.rs`: BTRFS-backed cache with CozoDB index, compression, and NUMA optimization Public: enum `CachePlacementStrategy`, enum `MemoryPolicy`, struct `BtrfsCache`, struct `CacheStats`, struct `NumaInfo`.
- `crates/op-cache/src/capability_resolver.rs`: Capability resolver - maps requests to agent sequences Public: struct `CapabilityRequest`, struct `ResolvedSequence`, struct `CapabilityResolver`, struct `ResolverStats`.
- `crates/op-cache/src/grpc/agent_service.rs`: Agent service implementation Public: type `AgentExecutor`, struct `AgentServiceImpl`.
- `crates/op-cache/src/grpc/cache_service.rs`: Cache service implementation Public: struct `CacheServiceImpl`.
- `crates/op-cache/src/grpc/mcp_service.rs`: MCP (Model Context Protocol) service implementation Public: struct `McpServiceImpl`.
- `crates/op-cache/src/grpc/mod.rs`: gRPC service implementations for op-cache Public: mod `agent_service`, mod `cache_service`, mod `mcp_service`, mod `orchestrator_service`, mod `server`, mod `proto`.
- `crates/op-cache/src/grpc/orchestrator_service.rs`: Orchestrator service implementation Public: struct `OrchestratorServiceImpl`.
- `crates/op-cache/src/grpc/server.rs`: gRPC server setup and configuration Public: struct `GrpcServerConfig`, struct `GrpcServer`.
- `crates/op-cache/src/lib.rs`: op-cache: BTRFS-based caching with NUMA awareness and agent orchestration. Public: mod `agent`, mod `agent_registry`, mod `btrfs_cache`, mod `capability_resolver`, mod `numa`, mod `orchestrator`, mod `pattern_tracker`, mod `snapshot_manager`, mod `workflow_cache`, mod `workflow_executor`, mod `workflow_tracker`, mod `workstack_cache`, and 3 more.
- `crates/op-cache/src/managed_process.rs`: Bounded process I/O and explicit ownership for cache filesystem/transport work.
- `crates/op-cache/src/numa.rs`: Enterprise-grade NUMA topology detection and management Public: struct `NumaNode`, struct `NumaTopology`, struct `NumaStats`, enum `NumaStrategy`, enum `MemoryPolicy`, enum `NumaMemoryPolicy`, struct `NumaConfig`, struct `NumaOptimizer`.
- `crates/op-cache/src/orchestrator.rs`: Request orchestrator with capability resolution and workstack routing Public: struct `OrchestratorConfig`, struct `OrchestrationResult`, struct `StepResult`, struct `Orchestrator`, struct `OrchestratorStats`.
- `crates/op-cache/src/pattern_tracker.rs`: Pattern tracking for multi-agent sequences Public: struct `PatternTrackerConfig`, struct `TrackedPattern`, struct `PromotionSuggestion`, struct `PatternTracker`, struct `TrackerStats`.
- `crates/op-cache/src/snapshot_manager.rs`: Btrfs cache snapshot sets with retention. Public: CACHE_MEMBERS `[&str`, struct `SnapshotConfig`, struct `SnapshotManager`, struct `SnapshotInfo`.
- `crates/op-cache/src/workflow_cache.rs`: Workflow step caching with TTL and input-based keying Public: struct `WorkflowCacheConfig`, struct `CachedStepResult`, struct `WorkflowCache`, struct `CleanupResult`, struct `CacheStats`, struct `WorkflowCacheStats`.
- `crates/op-cache/src/workflow_executor.rs`: NUMA-aware workflow execution engine Public: struct `WorkflowExecutorConfig`, struct `StepResult`, struct `WorkflowResult`, type `AgentFn`, type `ProgressCallback`, struct `WorkflowExecutor`, struct `ExecutorStats`.
- `crates/op-cache/src/workflow_tracker.rs`: Workflow pattern detection and automatic promotion Public: struct `WorkflowTrackerConfig`, struct `WorkflowPattern`, struct `PromotionSuggestion`, struct `WorkflowTracker`, struct `PromotedWorkflow`, struct `TrackerStats`, struct `CleanupStats`.
- `crates/op-cache/src/workstack_cache.rs`: Workstack intermediate result caching Public: struct `WorkstackCacheConfig`, struct `WorkstackCache`, struct `CleanupResult`, struct `CacheStats`.

## Used by

- [op-snowball](op-snowball.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_cache` rustdoc](../api/op_cache/index.html).
The link works only after that build; `cargo doc` is not run by default.

