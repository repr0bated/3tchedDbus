# op-agents

> Secure agent registry and D-Bus agent implementations for op-dbus-v2

| | |
|---|---|
| Path | `crates/op-agents` |
| Package | `op-agents` |
| Workspace member | yes |
| Source lines | 36423 |
| Entry | `crates/op-agents/src/lib.rs` |

## Crate documentation

From the `//!` comments in `lib.rs`:

op-agents: Agent implementations for op-dbus

This crate provides agent types and the factory function to create them.
Agents are domain-specific AI assistants that can be invoked via D-Bus or MCP.

## Binaries

- `dbus-agent`
- `dbus-agent-manager`
- `gen-agent-defs`
- `op-agent-manager`

## Top-level modules (20)

`agent`, `agent_catalog`, `agent_registry`, `agents`, `agent_schema`, `dbus_service`, `dynamic`, `execution_plan`, `generator`, `historical_sources`, `improvement`, `inference`, `judgment`, `object_graph`, `orchestration`, `recipes`, `router`, `security`, `step`, `unified`

## Source files

Each file's first `//!` line and its top-level `pub` items, read from the source.
The first 60 of 155 files, in path order.

- `crates/op-agents/src/agent_catalog.rs`: Agent catalog for tool registration. Public: struct `AgentDescriptor`, fn `builtin_agent_descriptors`.
- `crates/op-agents/src/agent_registry.rs`: Agent registry for dynamic agent management Public: struct `AgentSpec`, enum `RestartPolicy`, struct `HealthCheck`, struct `AgentInstance`, enum `AgentStatus`, trait `AgentFactory`, enum `AgentBackend`, struct `AgentHandle`, struct `InProcessAgentFactory`, struct `ProcessAgentFactory`, struct `AgentRegistry`, fn `load_default_specs`.
- `crates/op-agents/src/agent.rs`: Lasting agent, message, state, version and workstack records. Public: AGENT_DOMAIN `&str`, MAX_AGENT_ID_BYTES `usize`, MAX_COMPONENT_ID_BYTES `usize`, MAX_MESSAGE_TEXT_REF_BYTES `usize`, MAX_WORKSTACK_PHASES `usize`, MAX_WORKSTACK_AGENTS `usize`, MAX_WORKSTACK_EVIDENCE `usize`, MAX_MESSAGE_PAYLOAD_BYTES `usize`, AGENT_STATE_BYTES `usize`, MAX_STEP_SOURCE_BYTES `usize`, MAX_ASKS_PER_ROOT `u32`, MAX_ASK_DEPTH `u8`, and 34 more.
- `crates/op-agents/src/agents/advise.rs`: Shared natural-language advise helpers for domain agents. Public: fn `is_advise_op`, fn `extract_query`, fn `route_advise_to_op`.
- `crates/op-agents/src/agents/aiml/ai_engineer.rs`: AI Engineer Agent - LLM applications, RAG systems, AI integration Public: struct `AIEngineerAgent`.
- `crates/op-agents/src/agents/aiml/data_engineer.rs`: Data Engineer Agent - ETL pipelines, data warehouses, data quality Public: struct `DataEngineerAgent`.
- `crates/op-agents/src/agents/aiml/data_scientist.rs`: Data Scientist Agent - Data analysis, visualization, experimentation Public: struct `DataScientistAgent`.
- `crates/op-agents/src/agents/aiml/ml_engineer.rs`: ML Engineer Agent - Model training, optimization, deployment Public: struct `MLEngineerAgent`.
- `crates/op-agents/src/agents/aiml/mlops_engineer.rs`: MLOps Engineer Agent - ML pipelines, model serving, monitoring Public: struct `MLOpsEngineerAgent`.
- `crates/op-agents/src/agents/aiml/mod.rs`: AI/ML Agents Public: mod `prompt_engineer`.
- `crates/op-agents/src/agents/aiml/prompt_engineer.rs`: Prompt Engineer Agent - Prompt design, optimization, evaluation Public: struct `PromptEngineerAgent`.
- `crates/op-agents/src/agents/analysis/code_reviewer.rs`: Code Reviewer Agent Public: struct `CodeReviewerAgent`.
- `crates/op-agents/src/agents/analysis/debugger.rs`: Legacy debugger diagnostics require an admitted log/process projection. Public: struct `DebuggerAgent`.
- `crates/op-agents/src/agents/analysis/mod.rs`: Code analysis and review agents Public: mod `code_reviewer`, mod `debugger`, mod `performance`, mod `security_auditor`.
- `crates/op-agents/src/agents/analysis/performance.rs`: Performance Engineer Agent Public: struct `PerformanceEngineerAgent`.
- `crates/op-agents/src/agents/analysis/security_auditor.rs`: Security Auditor Agent Public: struct `SecurityAuditorAgent`.
- `crates/op-agents/src/agents/architecture/backend_architect.rs`: Backend Architect Agent Public: struct `BackendArchitectAgent`.
- `crates/op-agents/src/agents/architecture/frontend_developer.rs`: Frontend Developer Agent Public: struct `FrontendDeveloperAgent`.
- `crates/op-agents/src/agents/architecture/graphql_architect.rs`: GraphQL Architect Agent Public: struct `GraphQLArchitectAgent`.
- `crates/op-agents/src/agents/architecture/mod.rs`: Architecture Agents
- `crates/op-agents/src/agents/base.rs`: Base agent trait and common types Public: struct `AgentTask`, struct `TaskResult`, struct `AgentContext`, trait `AgentTrait`, mod `validation`.
- `crates/op-agents/src/agents/business/business_analyst.rs`: Business Analyst Agent Public: struct `BusinessAnalystAgent`.
- `crates/op-agents/src/agents/business/customer_support.rs`: Customer Support Agent Public: struct `CustomerSupportAgent`.
- `crates/op-agents/src/agents/business/hr_pro.rs`: HR Pro Agent Public: struct `HRProAgent`.
- `crates/op-agents/src/agents/business/legal_advisor.rs`: Legal Advisor Agent Public: struct `LegalAdvisorAgent`.
- `crates/op-agents/src/agents/business/mod.rs`: Business & Operations Agents
- `crates/op-agents/src/agents/business/payment_integration.rs`: Payment Integration Agent Public: struct `PaymentIntegrationAgent`.
- `crates/op-agents/src/agents/business/sales_automator.rs`: Sales Automator Agent Public: struct `SalesAutomatorAgent`.
- `crates/op-agents/src/agent_schema.rs`: Per-agent / per-operation JSON Schema builders. Public: struct `AgentOperationSchema`, fn `schema_for_operation`, fn `schemas_for_operations`, fn `infer_category`.
- `crates/op-agents/src/agents/compliance/fedram_agent.rs`: FedRAMP Agent Public: struct `FedRampAgent`.
- `crates/op-agents/src/agents/compliance/gdpr_counsel.rs`: GDPR Counsel Agent Public: struct `GdprCounselAgent`.
- `crates/op-agents/src/agents/compliance/mod.rs`: Public: mod `fedram_agent`, mod `gdpr_counsel`, mod `opencontrol`, mod `oscal_auditor`, mod `policy_enforcer`, mod `schema_as_code`, mod `stig_auditor`, mod `trestle`.
- `crates/op-agents/src/agents/compliance/opencontrol.rs`: OpenControl Agent Public: struct `OpenControlAgent`.
- `crates/op-agents/src/agents/compliance/oscal_auditor.rs`: OSCAL Auditor Agent Public: struct `OscalAuditorAgent`.
- `crates/op-agents/src/agents/compliance/policy_enforcer.rs`: Policy Enforcer Agent Public: struct `PolicyEnforcerAgent`.
- `crates/op-agents/src/agents/compliance/schema_as_code.rs`: Schema-as-Code Agent Public: struct `SchemaAsCodeAgent`.
- `crates/op-agents/src/agents/compliance/stig_auditor.rs`: STIG Auditor Agent Public: struct `StigAuditorAgent`.
- `crates/op-agents/src/agents/compliance/trestle.rs`: Compliance Trestle Agent Public: struct `ComplianceTrestleAgent`.
- `crates/op-agents/src/agents/content/api_documenter.rs`: API Documenter Agent Public: struct `ApiDocumenterAgent`.
- `crates/op-agents/src/agents/content/docs_architect.rs`: Docs Architect Agent Public: struct `DocsArchitectAgent`.
- `crates/op-agents/src/agents/content/mermaid_expert.rs`: Mermaid Expert Agent Public: struct `MermaidExpertAgent`.
- `crates/op-agents/src/agents/content/mod.rs`: Content generation and documentation agents Public: mod `api_documenter`, mod `docs_architect`, mod `mermaid_expert`, mod `tutorial_engineer`.
- `crates/op-agents/src/agents/content/tutorial_engineer.rs`: Tutorial Engineer Agent Public: struct `TutorialEngineerAgent`.
- `crates/op-agents/src/agents/database/database_architect.rs`: Database Architect Agent Public: struct `DatabaseArchitectAgent`.
- `crates/op-agents/src/agents/database/database_optimizer.rs`: Database Optimizer Agent Public: struct `DatabaseOptimizerAgent`.
- `crates/op-agents/src/agents/database/mod.rs`: Database-related agents Public: mod `database_architect`, mod `database_optimizer`, mod `sql_pro`.
- `crates/op-agents/src/agents/database/sql_pro.rs`: SQL Pro Agent Public: struct `SqlProAgent`.
- `crates/op-agents/src/agents/infrastructure/cloud.rs`: Cloud Architect Agent Public: struct `CloudArchitectAgent`.
- `crates/op-agents/src/agents/infrastructure/deployment.rs`: Deployment Engineer Agent Public: struct `DeploymentAgent`.
- `crates/op-agents/src/agents/infrastructure/kubernetes.rs`: Kubernetes Architect Agent Public: struct `KubernetesAgent`.
- `crates/op-agents/src/agents/infrastructure/mod.rs`: Infrastructure and DevOps agents Public: mod `cloud`, mod `deployment`, mod `kubernetes`, mod `network`, mod `terraform`.
- `crates/op-agents/src/agents/infrastructure/network.rs`: Network Engineer Agent Public: struct `NetworkEngineerAgent`.
- `crates/op-agents/src/agents/infrastructure/terraform.rs`: Terraform Specialist Agent Public: struct `TerraformAgent`.
- `crates/op-agents/src/agents/language/bash_pro.rs`: Bash Pro Agent - Shell scripting environment Public: struct `BashProAgent`.
- `crates/op-agents/src/agents/language/cpp_pro.rs`: C++ Pro Agent - C++ development environment Public: struct `CppProAgent`.
- `crates/op-agents/src/agents/language/c_pro.rs`: C Pro Agent - C development environment Public: struct `CProAgent`.
- `crates/op-agents/src/agents/language/csharp_pro.rs`: C# Pro Agent - .NET development environment Public: struct `CSharpProAgent`.
- `crates/op-agents/src/agents/language/elixir_pro.rs`: Elixir Pro Agent - Elixir development environment Public: struct `ElixirProAgent`.
- `crates/op-agents/src/agents/language/golang_pro.rs`: Go Pro Agent - Go development environment Public: struct `GolangProAgent`.
- `crates/op-agents/src/agents/language/java_pro.rs`: Java Pro Agent - Java development environment Public: struct `JavaProAgent`.

## Path dependencies

- [op-state-store](op-state-store.md)

## Used by

- [op-chat](op-chat.md)
- [op-cognitive](op-cognitive.md)
- [op-grpc-bridge](op-grpc-bridge.md)
- [op-plugins](op-plugins.md)
- [op-tools](op-tools.md)
- [op-web](op-web.md)

## API documentation

Built by `sh docs/wiki/build.sh --api`: [`op_agents` rustdoc](../api/op_agents/index.html).
The link works only after that build; `cargo doc` is not run by default.

