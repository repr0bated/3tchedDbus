//! Mandatory private post-FUSE execution control. Prepared semantic evidence is
//! read here; this module never starts a provider/child operation under a root.
use super::*;
use op_execution_tracker::{
    DelegationAttribution, ExecutionContext, ExecutionProof, ExecutionRecord, ExecutionStatus,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckpointStage {
    Preflight,
    Postflight,
    AgentFinal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GroundedOutcome {
    Succeeded,
    DomainFailed,
    Unverified,
    NeedsReview,
}

#[derive(Clone, Debug)]
pub(crate) enum CheckpointPolicy {
    /// The trusted native owner explicitly supplies deterministic task/schema/
    /// receipt/source checks sufficient for this exact operation and release.
    DeterministicOnly,
    RequireJudgment {
        policy_revision: u64,
        question_version: String,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum CallClass {
    Ordinary,
    /// Trusted final-claim release; source/task support is checked by the owner.
    AgentFinal,
    /// Selected by trusted infrastructure, never a flag in operation arguments.
    JudgmentInfrastructure {
        parent_operation_id: String,
        depth: u8,
    },
}

#[derive(Clone, Debug)]
pub(crate) struct CheckpointTarget {
    pub operation_id: Uuid,
    pub plugin_id: String,
    pub method: String,
    pub schema_hash: String,
    pub arguments_digest: String,
    pub result_digest: Option<String>,
    pub attribution: Option<DelegationAttribution>,
}

#[async_trait::async_trait]
pub(crate) trait CheckpointEvidenceOwner: Send + Sync {
    /// Recheck actual role, policy, resource scope, pins, budget and prepared
    /// continuation. Correlation fields never supply authority.
    async fn revalidate_binding(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        stage: CheckpointStage,
    ) -> Result<(), RuntimeError>;
    /// Compare the actual selected native route with the approved role pin
    /// immediately before provider bytes. An alias alone is not a route pin.
    async fn revalidate_provider_binding(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        profile: &op_agents::inference::NativeProviderProfile,
    ) -> Result<(), RuntimeError>;
    /// Capture the actual native Completed response before current disclosure
    /// can withhold it. Verify original scope/request/result/proofs and bound
    /// the private transient frame; no SHM publication or provider/child calls.
    async fn capture_completed(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<(), RuntimeError>;
    /// Read exact prepared core-backed request/response and apply the atomic
    /// judgment policy. No provider call, recursive judgment or heuristic here.
    async fn validate_committed_judgment(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        stage: CheckpointStage,
    ) -> Result<(), RuntimeError>;
    /// Native typed domain/source grounding, distinct from method completion.
    /// Raw result stays private; this owner must not send it to a model by default.
    async fn ground_response(
        &self,
        runtime: &Runtime,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        result: &Value,
        receipt: &MethodExecutionReceipt,
    ) -> Result<GroundedOutcome, RuntimeError>;
}

#[derive(Clone)]
pub(crate) struct CallCheckpoint {
    pub policy: CheckpointPolicy,
    pub class: CallClass,
    /// Owner-approved native agent configuration alias; never model selection
    /// from arguments, a global dashboard or an ambient provider fallback.
    pub native_agent_alias: Option<String>,
    pub attribution: DelegationAttribution,
    pub owner: Arc<dyn CheckpointEvidenceOwner>,
}

impl CallCheckpoint {
    pub(crate) fn validate_caller(&self, caller: &VerifiedCaller) -> Result<(), RuntimeError> {
        if self.attribution.executor_principal_id != caller.principal_id
            || self.attribution.executor_session_id != caller.session_id
            || self.attribution.executor_session_genesis != caller.session_genesis
        {
            return Err(RuntimeError::denied(
                "checkpoint executor differs from the verified container",
            ));
        }
        if let CheckpointPolicy::RequireJudgment {
            policy_revision,
            question_version,
        } = &self.policy
        {
            if *policy_revision == 0 || question_version.is_empty() || question_version.len() > 128
            {
                return Err(RuntimeError::denied("required judgment policy is invalid"));
            }
        }
        if let CallClass::JudgmentInfrastructure {
            parent_operation_id,
            depth,
        } = &self.class
        {
            if *depth != 1
                || Uuid::parse_str(parent_operation_id).is_err()
                || self.native_agent_alias.as_deref().is_none_or(|alias| {
                    alias.is_empty() || alias.len() > 128 || alias.chars().any(char::is_control)
                })
            {
                return Err(RuntimeError::denied(
                    "judgment infrastructure binding is invalid",
                ));
            }
        }
        Ok(())
    }
}

/// A mounted child is chosen by the bridge under an admitted root. Pin its
/// exact target before lending it the gate. Only a canvas may switch actors.
struct MountedChildCheckpoint {
    requester: VerifiedCaller,
    parent: Uuid,
    expected: CheckpointTarget,
    same_actor: Option<(CheckpointTarget, Option<CallCheckpoint>)>,
}

impl BackendContext<'_> {
    pub(crate) fn require_control_plane_embedding(&self) -> Result<(), RuntimeError> {
        if self.checkpoint_target.plugin_id != "ctl_plane_chatbot"
            || !matches!(self.checkpoint_target.method.as_str(), "vectorize" | "query_context")
        {
            return Err(RuntimeError::denied("invalid episode embedding route"));
        }
        let caller = self.caller;
        if caller.direct_user_action() { return Ok(()); }
        if let Some(turn) = &caller.chat_turn
            && turn.control_plane() && turn.is_current()
            && caller.parent_operation_id() == Some(turn.operation.to_string().as_str())
            && crate::chat_stream::turn_consent(turn.operation) == Some(true)
        {
            return Ok(());
        }
        Err(RuntimeError::denied("a direct request or consenting control-plane turn is required"))
    }

    /// This continuation is prepared under the original caller. It cannot
    /// outlive its chat consent or carry new arguments selected outside Rust.
    pub(crate) fn schedule_search_observation(
        &self, partition: String, request: op_plugins::state_plugins::cognitive::SearchInput,
    ) -> Result<(), RuntimeError> {
        if self.checkpoint_target.plugin_id != "cognitive" || self.checkpoint_target.method != "search"
            || request.source.is_none() || request.limit != Some(1)
        {
            return Err(RuntimeError::denied("invalid search observation scope"));
        }
        self.schedule_search_callback("cognitive", "search", serde_json::to_value(request)?, partition)
    }

    pub(crate) fn schedule_search_improvement(&self) -> Result<(), RuntimeError> {
        if self.checkpoint_target.plugin_id != "cognitive"
            || !matches!(self.checkpoint_target.method.as_str(), "search" | "search_outcome")
        {
            return Err(RuntimeError::denied("invalid improvement source"));
        }
        self.schedule_search_callback(
            "agents", "search_improvement", serde_json::json!({"id":"search"}),
            self.operation_id.to_string(),
        )
    }

    fn schedule_search_callback(
        &self, plugin: &'static str, method: &'static str, args: Value, partition: String,
    ) -> Result<(), RuntimeError> {
        let release = self.runtime.root_release(self.caller)?;
        let runtime = self.runtime.clone();
        let mut actor = self.caller.for_background();
        actor.set_parent_operation_id(self.operation_id);
        let operation = Uuid::new_v4();
        let args = runtime.declared_arguments(plugin, method, args);
        let target = runtime.checkpoint_target(&actor, plugin, method, &args, operation)?;
        let checkpoint = child_checkpoint(
            self, &actor, Some("search".into()), target, true,
            Some((self.operation_id.to_string(), partition)),
        );
        tokio::spawn(async move {
            release.wait().await;
            if actor.validate_chat_tool(plugin, method, &args).is_err() { return; }
            if runtime.invoke_fuse_with_checkpoint(
                &actor, plugin, method, args, operation, checkpoint,
            ).await.is_err() {
                tracing::warn!(%method, "search callback did not complete");
            }
        });
        Ok(())
    }

    pub(crate) fn search_observation(&self, partition: Option<&str>) -> Result<Option<String>, RuntimeError> {
        let Some(binding) = self.checkpoint_target.attribution.as_ref()
            .filter(|binding| binding.policy_id == "search-observation")
        else { return Ok(None) };
        if self.caller.parent_operation_id() != Some(binding.run_id.as_str())
            || partition != Some(binding.root_id.as_str())
        {
            return Err(RuntimeError::denied("search observation partition changed"));
        }
        Ok(Some(binding.run_id.clone()))
    }

    /// Pin only the private timer locator. The operation has no authority
    /// to select an action, agent, or executor outside its committed wait.
    pub(crate) fn timer_checkpoint(
        &self, actor: &VerifiedCaller, operation: Uuid, args: &Value,
        workstack: &str, root: &str, agent_id: &str,
    ) -> Result<CallCheckpoint, RuntimeError> {
        let mut target = self.runtime.checkpoint_target(actor, "agents", "timer_elapsed", args, operation)?;
        let attribution = DelegationAttribution {
            requestor_principal_id: self.caller.principal_id.clone(),
            requestor_session_id: self.caller.session_id.clone(),
            requestor_session_genesis: self.caller.session_genesis.clone(),
            executor_principal_id: actor.principal_id.clone(),
            executor_session_id: actor.session_id.clone(),
            executor_session_genesis: actor.session_genesis.clone(),
            policy_id: "agent-timer".into(), policy_revision: 1,
            run_id: workstack.into(), root_id: root.into(), agent_id: Some(agent_id.into()),
            task_id: "timer_elapsed".into(), attempt_id: operation.to_string(),
        };
        target.attribution = Some(attribution.clone());
        // A workflow's submission lease ended on acceptance. Delivery
        // validates the live waiting child instead of replaying submission.
        let parent = self.checkpoint.filter(|p| p.attribution.policy_id != "workflow-object-graph").cloned();
        Ok(CallCheckpoint {
            class: CallClass::Ordinary,
            policy: CheckpointPolicy::DeterministicOnly,
            native_agent_alias: None,
            attribution,
            owner: Arc::new(MountedChildCheckpoint {
                requester: self.caller.for_background(),
                parent: self.operation_id,
                expected: target,
                same_actor: Some((self.checkpoint_target.clone(), parent)),
            }),
        })
    }

    /// Only the next sealed method of an admitted adapter route may borrow
    /// the gate. No external caller, alias or grant can be supplied.
    pub(crate) async fn mounted_child(
        &self,
        plugin: &str,
        method: &str,
        args: Value,
    ) -> Result<RuntimeResult, RuntimeError> {
        self.mounted_adapter(plugin, method, args, None).await
    }

    pub(crate) async fn mounted_workflow(
        &self, method: &str, args: Value, agent_id: &str,
    ) -> Result<RuntimeResult, RuntimeError> {
        self.mounted_adapter("workflows", method, args, Some(agent_id)).await
    }

    async fn mounted_adapter(
        &self, plugin: &str, method: &str, args: Value, lead: Option<&str>,
    ) -> Result<RuntimeResult, RuntimeError> {
        let [(parent_plugin, parent_method)] = self.caller.call_path() else {
            return Err(RuntimeError::denied("mounted adapter requires its own execution gate"));
        };
        let route = (parent_plugin.as_str(), parent_method.as_str(), plugin, method);
        if matches!(route, ("ctl_plane_chatbot", "vectorize" | "query_context", "embedding_model", "embed")) {
            self.require_control_plane_embedding()?;
        } else if !matches!(route,
            ("cognitive", "workflow_query", "workflows", "query_workflows")
            | ("cognitive", "workflow_run", "workflows", "start_workflow")
            | ("cognitive", _, "agents", "submit_request")
            | ("notebooklm", "select_notebook", "notebooklm", "notebook_get")
            | ("agents", "submit_request" | "resume_checkpoint" | "resume_workstack"
                | "workflow_changed" | "release_agent" | "timer_elapsed", "workflows", "run_workflow" | "run_workflow_node")
        ) && !(parent_plugin == "persona" && parent_method == "execute" && plugin == "cognitive"
            && op_plugins::state_plugins::cognitive_agents::method_by_name(method).is_some())
        && !(parent_plugin == "cognitive" && plugin == "cognitive"
            && method != "invoke_tool" && method != parent_method
            && (parent_method == "invoke_tool"
                || op_plugins::state_plugins::cognitive_agents::method_by_name(method).is_some()))
            && !(parent_plugin == "cognitive" && plugin == "workflows"
                && matches!(method, "discover_nodes" | "validate_workflow" | "create_workflow")
                && op_plugins::state_plugins::cognitive_agents::method_by_name(parent_method)
                    .is_some_and(|entry| entry.category == "orchestration"
                        && (method != "create_workflow" || matches!(entry.operation.as_str(), "run" | "run_workflow"))))
        {
            return Err(RuntimeError::denied("unsupported mounted child operation"));
        }
        let mut actor = self.caller.for_background();
        actor.set_parent_operation_id(self.operation_id);
        let operation = Uuid::new_v4();
        let args = self.runtime.declared_arguments(plugin, method, args);
        actor.validate_chat_tool(plugin, method, &args)?;
        let target = self.runtime.checkpoint_target(&actor, plugin, method, &args, operation)?;
        if (parent_plugin == "agents") != lead.is_some() {
            return Err(RuntimeError::denied("workflow caller and lead disagree"));
        }
        let agent = lead.map(str::to_owned).or_else(||
            self.checkpoint_target.attribution.as_ref().and_then(|a| a.agent_id.clone()));
        let workflow = if parent_plugin == "agents" {
            let id = |field: &str| {
                args[field].as_str().filter(|value| !value.is_empty()).map(str::to_owned)
                    .ok_or_else(|| RuntimeError::denied("workflow correlation is missing"))
            };
            let run = if method == "run_workflow_node" && args["workstack_id"].is_null() {
                id("run_id")?
            } else {
                id("workstack_id")?
            };
            Some((run, id("root_id")?))
        } else {
            None
        };
        let checkpoint = child_checkpoint(self, &actor, agent, target, true, workflow);
        let child = self.await_mounted_callback(self.runtime.invoke_fuse_with_checkpoint(
            &actor, plugin, method, args, operation, checkpoint,
        )).await??;
        if self.runtime.grounded_outcome(&child).await? != GroundedOutcome::Succeeded {
            return Err(RuntimeError::review("adapter result not grounded").at_operation(operation));
        }
        Ok(child)
    }
}

pub(super) fn canvas_checkpoint(
    ctx: &BackendContext<'_>,
    actor: &VerifiedCaller,
    agent_id: Option<String>,
    expected: CheckpointTarget,
) -> CallCheckpoint {
    child_checkpoint(ctx, actor, agent_id, expected, false, None)
}

fn child_checkpoint(
    ctx: &BackendContext<'_>,
    actor: &VerifiedCaller,
    agent_id: Option<String>,
    mut expected: CheckpointTarget,
    same_actor: bool,
    correlation: Option<(String, String)>,
) -> CallCheckpoint {
    let policy = match (same_actor, correlation.is_some(), expected.plugin_id.as_str(), expected.method.as_str()) {
        (true, true, "cognitive", "search") => "search-observation",
        (true, true, "agents", "search_improvement") => "search-improvement",
        (true, _, _, _) => "native-adapter",
        _ => "chat-canvas",
    };
    let (run_id, root_id) = correlation.unwrap_or_else(|| {
        let parent = ctx.operation_id.to_string();
        (parent.clone(), parent)
    });
    let attribution = DelegationAttribution {
        requestor_principal_id: ctx.caller.principal_id.clone(),
        requestor_session_id: ctx.caller.session_id.clone(),
        requestor_session_genesis: ctx.caller.session_genesis.clone(),
        executor_principal_id: actor.principal_id.clone(),
        executor_session_id: actor.session_id.clone(),
        executor_session_genesis: actor.session_genesis.clone(),
        policy_id: policy.into(),
        policy_revision: 1,
        run_id,
        task_id: format!("{}.{}", expected.plugin_id, expected.method),
        attempt_id: expected.operation_id.to_string(),
        root_id,
        agent_id,
    };
    expected.attribution = Some(attribution.clone());
    CallCheckpoint {
        class: CallClass::Ordinary,
        policy: CheckpointPolicy::DeterministicOnly,
        native_agent_alias: None,
        attribution,
        owner: Arc::new(MountedChildCheckpoint {
            requester: ctx.caller.for_background(),
            parent: ctx.operation_id,
            expected,
            same_actor: same_actor.then(|| (ctx.checkpoint_target.clone(), ctx.checkpoint.cloned())),
        }),
    }
}

impl MountedChildCheckpoint {
    fn check_target(&self, target: &CheckpointTarget) -> Result<(), RuntimeError> {
        let expected = &self.expected;
        if target.operation_id != expected.operation_id || target.plugin_id != expected.plugin_id
            || target.method != expected.method || target.schema_hash != expected.schema_hash
            || target.arguments_digest != expected.arguments_digest || target.attribution != expected.attribution
        {
            return Err(RuntimeError::denied("canvas operation differs from its admitted target"));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl CheckpointEvidenceOwner for MountedChildCheckpoint {
    async fn revalidate_binding(
        &self, runtime: &Runtime, caller: &VerifiedCaller, target: &CheckpointTarget, stage: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        self.check_target(target)?;
        let binding = target.attribution.as_ref()
            .ok_or_else(|| RuntimeError::denied("canvas attribution missing"))?;
        if caller.parent_operation_id.as_deref() != Some(self.parent.to_string().as_str())
            || caller.principal_id != binding.executor_principal_id
            || caller.session_id != binding.executor_session_id
            || caller.session_genesis != binding.executor_session_genesis
        {
            return Err(RuntimeError::denied("canvas executor changed"));
        }
        self.requester.authority.revalidate().await?;
        if let Some((parent, checkpoint)) = &self.same_actor {
            if caller.principal_id != self.requester.principal_id
                || caller.session_id != self.requester.session_id
                || caller.session_genesis != self.requester.session_genesis
            {
                return Err(RuntimeError::denied("mounted adapter changed identity"));
            }
            runtime.authorize_nested(&self.requester, &parent.plugin_id, &parent.method).await?;
            if parent.plugin_id == "ctl_plane_chatbot" && target.plugin_id == "embedding_model" {
                if !crate::identity_mcp::current_mode_is_control_plane(runtime, &self.requester).await {
                    return Err(RuntimeError::denied("control-plane binding changed"));
                }
                if let Some(turn) = &self.requester.chat_turn {
                    let tool = format!("chat_sdk.{}", op_plugins::state_plugins::chat_sdk::TURN_METHOD);
                    if !runtime.tracker().running_as(&turn.operation.to_string(), &tool,
                        &self.requester.principal_id, &self.requester.session_id).await
                        || !turn.control_plane() || !turn.is_current()
                        || crate::chat_stream::turn_consent(turn.operation) != Some(true)
                    {
                        return Err(RuntimeError::denied("episode embedding lost its originating user or consent"));
                    }
                }
            }
            if let Some(checkpoint) = checkpoint {
                checkpoint.owner.revalidate_binding(runtime, &self.requester, parent, stage).await?;
            }
            return Ok(());
        }
        let search = matches!((target.plugin_id.as_str(), target.method.as_str()), ("cognitive", "search" | "search_outcome"));
        if search || (target.plugin_id == "agents" && target.method == "record_chat_turn") {
            let consent = crate::chat_stream::turn_consent(self.parent);
            if consent.is_none() || (search && consent != Some(true))
                || (target.method != "search" && !crate::chat_stream::turn_recordable(self.parent))
                || caller.private_scope() != self.requester.private_scope()
                || binding.agent_id.is_some()
            {
                return Err(RuntimeError::denied("private turn callback lost its requester or consent"));
            }
            use op_plugins::state_plugins::chat_sdk;
            runtime.authorize_nested(&self.requester, chat_sdk::PLUGIN_NAME, chat_sdk::TURN_METHOD).await?;
        }
        if let Some(alias) = binding.agent_id.as_deref() {
            if crate::chat_stream::turn_consent(self.parent).is_none()
                || crate::chat_stream::turn_agent(self.parent).as_deref() != Some(alias)
            {
                return Err(RuntimeError::denied("canvas turn ended or changed agent"));
            }
            let current = crate::identity_mcp::canvas_actor(runtime, alias, &self.requester).await
                .ok_or_else(|| RuntimeError::denied("canvas requester no longer bound"))?;
            if current.session_id != caller.session_id || current.principal_id != caller.principal_id
                || current.session_genesis != caller.session_genesis
            {
                return Err(RuntimeError::denied("canvas actor changed"));
            }
        }
        Ok(())
    }

    async fn capture_completed(
        &self, _: &Runtime, _: &VerifiedCaller, target: &CheckpointTarget,
        result: &Value, receipt: &MethodExecutionReceipt,
    ) -> Result<(), RuntimeError> {
        self.check_target(target)?;
        receipt.validate_attribution(&target.plugin_id, &target.method)?;
        if receipt.operation_id != target.operation_id.to_string() || receipt.result != *result
            || target.result_digest.as_ref() != Some(&BridgeCore::method_value_digest(result)?)
        {
            return Err(RuntimeError::review("canvas response does not match its receipt"));
        }
        Ok(())
    }

    async fn ground_response(
        &self, runtime: &Runtime, caller: &VerifiedCaller, target: &CheckpointTarget,
        result: &Value, receipt: &MethodExecutionReceipt,
    ) -> Result<GroundedOutcome, RuntimeError> {
        // The tracker already checked the sealed output and durable result
        // proof. Domain decisions (including Jev verdicts) remain with search.
        self.capture_completed(runtime, caller, target, result, receipt).await?;
        Ok(GroundedOutcome::Succeeded)
    }

    async fn revalidate_provider_binding(
        &self, _: &Runtime, _: &VerifiedCaller, _: &CheckpointTarget,
        _: &op_agents::inference::NativeProviderProfile,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::denied("canvas subcalls cannot select a provider"))
    }

    async fn validate_committed_judgment(
        &self, _: &Runtime, _: &VerifiedCaller, _: &CheckpointTarget, _: CheckpointStage,
    ) -> Result<(), RuntimeError> {
        Err(RuntimeError::denied("canvas receipt is not a judgment"))
    }
}
impl Runtime {
    pub(crate) fn execution_context(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
        operation_id: Uuid,
    ) -> Result<ExecutionContext, RuntimeError> {
        let parent_operation_id = caller
            .checkpoint
            .as_ref()
            .and_then(|checkpoint| match &checkpoint.class {
                CallClass::JudgmentInfrastructure {
                    parent_operation_id,
                    ..
                } => Some(parent_operation_id.clone()),
                CallClass::Ordinary | CallClass::AgentFinal => None,
            })
            .or_else(|| caller.parent_operation_id.clone());
        let context = ExecutionContext {
            operation_id: operation_id.to_string(),
            trace_id: caller.trace_id.clone(),
            parent_operation_id,
            tool_name: format!("{plugin}.{method}"),
            executor_principal_id: Some(caller.principal_id.clone()),
            executor_session_id: Some(caller.session_id.clone()),
            attribution: caller
                .checkpoint
                .as_ref()
                .map(|checkpoint| checkpoint.attribution.clone()),
        };
        context
            .validate()
            .map_err(|_| RuntimeError::denied("execution checkpoint attribution is invalid"))?;
        if let Some(checkpoint) = &caller.checkpoint {
            checkpoint.validate_caller(caller)?;
        }
        Ok(context)
    }

    pub(super) fn checkpoint_target(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
        args: &Value,
        operation_id: Uuid,
    ) -> Result<CheckpointTarget, RuntimeError> {
        let (pinned, _) = self.pinned_method(plugin, method)?;
        op_state_store::method_receipt::validate_json_size(
            args,
            op_state_store::method_receipt::MAX_METHOD_ARGUMENT_BYTES,
        )?;
        Ok(CheckpointTarget {
            operation_id,
            plugin_id: plugin.to_owned(),
            method: method.to_owned(),
            schema_hash: pinned.schema_hash,
            arguments_digest: BridgeCore::method_value_digest(args)?,
            result_digest: None,
            attribution: caller
                .checkpoint
                .as_ref()
                .map(|checkpoint| checkpoint.attribution.clone()),
        })
    }

    pub(super) async fn checkpoint_preflight(
        &self,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        args: &Value,
        pinned: &crate::sealed_schema_reader::ManifestPinnedSchemaDocument,
        declaration: &MethodDecl,
    ) -> Result<(), RuntimeError> {
        op_state_store::method_receipt::validate_json_size(
            args,
            op_state_store::method_receipt::MAX_METHOD_ARGUMENT_BYTES,
        )?;
        crate::method_contract_admission::validate_admitted_arguments(declaration, args).map_err(
            |_| RuntimeError::denied("method input contract is unavailable or not satisfied"),
        )?;
        self.authorize_nested(caller, &target.plugin_id, &target.method)
            .await?;
        let subsidiary = declaration
            .required_capability
            .as_ref()
            .and_then(|capability| pinned.schema.purpose.subsidiary.get(capability))
            .copied()
            .unwrap_or(false);
        crate::runtime::subsidiary::admit(self, caller, subsidiary).await?;
        if caller.requires_checkpoint && caller.checkpoint.is_none() {
            return Err(RuntimeError::denied(
                "tool call, chat or delegated operation has no trusted execution-tracker checkpoint binding",
            ));
        }
        // Only operations explicitly marked as tool calls, chat or delegated
        // execution (`requires_checkpoint`) need a grounding owner. A plain
        // direct call (gRPC door, plugins bus, mounted FUSE) is admitted by its exact
        // sealed grant and input contract above and is still recorded by the
        // execution tracker in `Runtime::call`.
        let Some(checkpoint) = caller.checkpoint.as_ref() else {
            return Ok(());
        };
        checkpoint.validate_caller(caller)?;
        checkpoint
            .owner
            .revalidate_binding(self, caller, target, CheckpointStage::Preflight)
            .await?;
        if matches!(&checkpoint.policy, CheckpointPolicy::RequireJudgment { .. })
            && !matches!(&checkpoint.class, CallClass::JudgmentInfrastructure { .. })
        {
            checkpoint
                .owner
                .validate_committed_judgment(self, caller, target, CheckpointStage::Preflight)
                .await?;
        }
        Ok(())
    }

    /// Runs after the native effect root is released. Withholding cannot erase
    /// a committed effect or authorize another attempt with a new UUID.
    pub(super) async fn checkpoint_postflight(
        &self,
        caller: &VerifiedCaller,
        target: &CheckpointTarget,
        completed: &RuntimeResult,
    ) -> Result<GroundedOutcome, RuntimeError> {
        completed
            .receipt
            .validate_attribution(&target.plugin_id, &target.method)?;
        if completed.receipt.operation_id != target.operation_id.to_string() {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "checkpoint receipt operation differs"
            )));
        }
        let (_, declaration) = self.pinned_method(&target.plugin_id, &target.method)?;
        crate::method_contract_admission::validate_admitted_output(
            &declaration,
            &completed.result,
        )?;
        self.revalidate_result(completed, &target.plugin_id, &target.method)
            .await?;
        let mut target = target.clone();
        target.result_digest = Some(BridgeCore::method_value_digest(&completed.result)?);
        self.core().verify_operation_result(
            &target.operation_id.to_string(),
            &caller.principal_id,
            &caller.session_id,
            &completed.result,
        )?;
        let Some(checkpoint) = caller.checkpoint.as_ref() else {
            if caller.requires_checkpoint {
                return Err(RuntimeError::unknown(anyhow::anyhow!(
                    "response grounding policy owner unavailable"
                )));
            }
            // Plain direct call: no grounding owner; receipt, output contract,
            // disclosure and the durable result proof were verified above.
            return Ok(GroundedOutcome::Succeeded);
        };
        let stage = if matches!(&checkpoint.class, CallClass::AgentFinal) {
            CheckpointStage::AgentFinal
        } else {
            CheckpointStage::Postflight
        };
        // The original receipt remains scoped to the immutable principal and
        // session; only the native refresh owner may replace disclosure authority.
        let disclosure_caller = &completed.disclosure_caller;
        checkpoint
            .owner
            .revalidate_binding(self, disclosure_caller, &target, stage)
            .await?;
        let outcome = checkpoint
            .owner
            .ground_response(
                self,
                disclosure_caller,
                &target,
                &completed.result,
                &completed.receipt,
            )
            .await?;
        if matches!(&checkpoint.policy, CheckpointPolicy::RequireJudgment { .. })
            && !matches!(&checkpoint.class, CallClass::JudgmentInfrastructure { .. })
        {
            checkpoint
                .owner
                .validate_committed_judgment(self, disclosure_caller, &target, stage)
                .await?;
        }
        // Grounding does not replace the final current disclosure boundary.
        self.revalidate_result(completed, &target.plugin_id, &target.method)
            .await?;
        Ok(outcome)
    }

    pub(super) async fn checkpoint_transition(
        &self,
        context: &ExecutionContext,
        target: &CheckpointTarget,
        status: ExecutionStatus,
        proof: Option<ExecutionProof>,
    ) -> Result<ExecutionRecord, RuntimeError> {
        self.checkpoint_record(
            context,
            &target.plugin_id,
            &target.method,
            Some(&target.schema_hash),
            status,
            proof,
            None,
        )
        .await
    }

    /// The tracker's ReceiptCompleted commit and the sled ledger append, as one
    /// action (owner, 2026-11-22). The only caller-facing way to reach the sled.
    pub(super) async fn checkpoint_receipt_completed(
        &self,
        context: &ExecutionContext,
        target: &CheckpointTarget,
        proof: ExecutionProof,
        sled: Option<crate::runtime_sled_ledger::SledEntry>,
    ) -> Result<ExecutionRecord, RuntimeError> {
        self.checkpoint_record(
            context,
            &target.plugin_id,
            &target.method,
            Some(&target.schema_hash),
            ExecutionStatus::ReceiptCompleted,
            Some(proof),
            sled,
        )
        .await
    }

    /// Invalid input has no accepted request digest or attempt. Only resolvable
    /// canonical method metadata is persisted; no body/hash is fabricated.
    pub(super) async fn checkpoint_rejection(
        &self,
        context: &ExecutionContext,
        plugin: &str,
        method: &str,
    ) -> Result<ExecutionRecord, RuntimeError> {
        self.checkpoint_record(
            context,
            plugin,
            method,
            None,
            ExecutionStatus::Denied,
            None,
            None,
        )
        .await
    }

    async fn checkpoint_record(
        &self,
        context: &ExecutionContext,
        plugin: &str,
        method: &str,
        expected_schema: Option<&str>,
        status: ExecutionStatus,
        proof: Option<ExecutionProof>,
        sled: Option<crate::runtime_sled_ledger::SledEntry>,
    ) -> Result<ExecutionRecord, RuntimeError> {
        let mut record = self
            .tracker()
            .get_execution(context, &context.operation_id)
            .await
            .ok_or_else(|| {
                RuntimeError::unknown(anyhow::anyhow!("checkpoint reservation unavailable"))
            })?;
        record.status = status;
        record.proof = proof;
        record.updated_at = chrono::Utc::now();
        record.duration_ms = (record.updated_at - record.created_at)
            .num_milliseconds()
            .max(0) as u64;
        let (pinned, declaration) = self.pinned_method(plugin, method)?;
        if expected_schema.is_some_and(|expected| expected != pinned.schema_hash) {
            return Err(RuntimeError::denied("checkpoint sealed method changed"));
        }
        let capability = declaration
            .required_capability
            .as_deref()
            .ok_or_else(|| RuntimeError::denied("sealed checkpoint capability absent"))?;
        let record = self
            .core()
            .record_execution_control(record, plugin, method, &pinned.schema_hash, capability)
            .map_err(|error| {
                if BridgeCore::is_control_admission_capacity_refusal(&error) {
                    RuntimeError::denied("execution checkpoint capacity refused before admission")
                } else {
                    RuntimeError::unknown(error)
                }
            })?;
        self.tracker().apply_committed(record.clone()).await?;
        // call -> execution tracker -> sled, one action: the ReceiptCompleted
        // commit carries its ledger line; personal content is filtered inline
        // (owner, 2026-11-22; task 27.2/27.7).
        if let Some(entry) = sled {
            crate::runtime_sled_ledger::append_from_tracker(self, &record, entry).await;
        }
        let (cursor, stats) = self.core().execution_control_stats(&StateScope::Private {
            principal_id: context
                .executor_principal_id
                .clone()
                .expect("validated checkpoint scope"),
            session_id: context
                .executor_session_id
                .clone()
                .expect("validated checkpoint scope"),
        })?;
        self.tracker()
            .materialize_stats(context, cursor, stats)
            .await;
        Ok(record)
    }

    /// Lagged subscribers recover the original scoped core cursor, never a
    /// broadcast history or a private domain result from another executor.
    pub(crate) async fn execution_checkpoint_page(
        &self,
        caller: &VerifiedCaller,
        after: u64,
        limit: usize,
    ) -> Result<Vec<ExecutionRecord>, RuntimeError> {
        caller
            .authority
            .revalidate()
            .await
            .map_err(|_| RuntimeError::denied("checkpoint disclosure authority expired"))?;
        let page = self
            .core()
            .execution_control_page(&caller.private_scope(), after, limit)?;
        for record in &page {
            let (plugin, method) = record
                .context
                .tool_name
                .split_once('.')
                .ok_or_else(|| RuntimeError::denied("checkpoint method reference invalid"))?;
            self.authorize_nested(caller, plugin, method).await?;
        }
        Ok(page)
    }
}

impl Runtime {
    /// Verify the result already read from the SAME mounted call descriptor.
    /// This performs no namespace/socket/transport I/O and is not caller ingress.
    pub(crate) async fn result_from_mounted(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
        arguments: &Value,
        receipt: MethodExecutionReceipt,
    ) -> Result<RuntimeResult, RuntimeError> {
        receipt.validate_attribution(plugin, method)?;
        let operation_id = Uuid::parse_str(&receipt.operation_id)
            .map_err(|_| RuntimeError::denied("mounted receipt operation is not canonical"))?;
        let mut target = self.checkpoint_target(caller, plugin, method, arguments, operation_id)?;
        self.core().verify_operation_binding(
            &receipt.operation_id,
            &caller.principal_id,
            &caller.session_id,
            plugin,
            method,
            &target.schema_hash,
            arguments,
            caller
                .checkpoint
                .as_ref()
                .map(|checkpoint| &checkpoint.attribution),
        )?;
        self.core().verify_operation_result(
            &receipt.operation_id,
            &caller.principal_id,
            &caller.session_id,
            &receipt.result,
        )?;
        target.result_digest = Some(BridgeCore::method_value_digest(&receipt.result)?);
        let mut disclosure_caller = caller.for_background();
        disclosure_caller.checkpoint = caller.checkpoint.clone();
        let completed = RuntimeResult {
            result: receipt.result.clone(),
            receipt,
            // A mounted method receipt is not proof of the current object's
            // effective hash; leave unavailable rather than invent one.
            effective_hash: String::new(),
            disclosure_caller,
            checkpoint_target: target,
            sled_entry: None,
        };
        match self.grounded_outcome(&completed).await? {
            GroundedOutcome::Succeeded | GroundedOutcome::DomainFailed => Ok(completed),
            GroundedOutcome::Unverified | GroundedOutcome::NeedsReview => Err(
                RuntimeError::unknown(anyhow::anyhow!("mounted response remains unverified"))
                    .at_operation(operation_id),
            ),
        }
    }

    /// Native consumers use the actual postflight decision, not receipt.success
    /// or guessed domain exit/status fields, to advance a task.
    pub(crate) async fn grounded_outcome(
        &self,
        completed: &RuntimeResult,
    ) -> Result<GroundedOutcome, RuntimeError> {
        self.revalidate_result(
            completed,
            &completed.receipt.plugin_id,
            &completed.receipt.method,
        )
        .await?;
        let record = self
            .core()
            .execution_control_latest(
                &completed.disclosure_caller.private_scope(),
                &completed.receipt.operation_id,
            )?
            .ok_or_else(|| RuntimeError::review("postflight decision unavailable"))?;
        let proof = record
            .proof
            .as_ref()
            .ok_or_else(|| RuntimeError::review("postflight proof unavailable"))?;
        if proof.operation_id != completed.receipt.operation_id
            || proof.attempt.event_id != completed.receipt.event_id
            || proof.attempt.event_hash != completed.receipt.event_hash
            || proof.terminal.as_ref().is_none_or(|terminal| {
                terminal.event_id != completed.receipt.terminal_event_id
                    || terminal.event_hash != completed.receipt.terminal_event_hash
            })
        {
            return Err(RuntimeError::unknown(anyhow::anyhow!(
                "postflight receipt proof differs"
            )));
        }
        Ok(match record.status {
            ExecutionStatus::Completed => GroundedOutcome::Succeeded,
            ExecutionStatus::DomainFailed => GroundedOutcome::DomainFailed,
            ExecutionStatus::NeedsReview => GroundedOutcome::NeedsReview,
            _ => GroundedOutcome::Unverified,
        })
    }

    /// Reconcile a privately captured ORIGINAL response after deferred judgment.
    /// This never dispatches a method, reserves a new attempt or replays effects.
    /// A missing/lost body or missing trusted evidence remains NeedsReview.
    pub(crate) async fn reconcile_checkpoint(
        &self,
        caller: &VerifiedCaller,
        plugin: &str,
        method: &str,
        arguments: &Value,
        receipt: MethodExecutionReceipt,
        checkpoint: CallCheckpoint,
    ) -> Result<RuntimeResult, RuntimeError> {
        if caller.execution.is_some() {
            return Err(RuntimeError::denied(
                "checkpoint reconciliation requires ancestor-root release",
            ));
        }
        let mut caller = caller.for_background();
        caller.attach_checkpoint(Arc::new(checkpoint))?;
        receipt.validate_attribution(plugin, method)?;
        let operation_id = Uuid::parse_str(&receipt.operation_id)
            .map_err(|_| RuntimeError::review("original checkpoint operation is invalid"))?;
        let mut target =
            self.checkpoint_target(&caller, plugin, method, arguments, operation_id)?;
        self.core().verify_operation_binding(
            &receipt.operation_id,
            &caller.principal_id,
            &caller.session_id,
            plugin,
            method,
            &target.schema_hash,
            arguments,
            caller
                .checkpoint
                .as_ref()
                .map(|checkpoint| &checkpoint.attribution),
        )?;
        let original = self.core().verify_operation_result(
            &receipt.operation_id,
            &caller.principal_id,
            &caller.session_id,
            &receipt.result,
        )?;
        let attempt = original
            .attempt
            .ok_or_else(|| RuntimeError::review("original attempt proof unavailable"))?;
        let terminal = original
            .terminal
            .ok_or_else(|| RuntimeError::review("original terminal proof unavailable"))?;
        if attempt.event_id != receipt.event_id
            || attempt.event_hash != receipt.event_hash
            || terminal.event_id != receipt.terminal_event_id
            || terminal.event_hash != receipt.terminal_event_hash
        {
            return Err(RuntimeError::review(
                "captured response differs from the original native proof",
            ));
        }
        let context = self.execution_context(&caller, plugin, method, operation_id)?;
        let previous = self
            .core()
            .execution_control_latest(&caller.private_scope(), &receipt.operation_id)?
            .ok_or_else(|| RuntimeError::review("original control reference unavailable"))?;
        if previous.context != context {
            return Err(RuntimeError::review(
                "original checkpoint policy or task attribution differs",
            ));
        }
        target.result_digest = Some(BridgeCore::method_value_digest(&receipt.result)?);
        let completed = RuntimeResult {
            result: receipt.result.clone(),
            receipt,
            effective_hash: String::new(),
            disclosure_caller: caller,
            checkpoint_target: target,
            sled_entry: None,
        };
        if previous.status.is_terminal() {
            // A final decision cannot be reclassified by later evidence. Current
            // policy/disclosure still applies before any original body is returned.
            return match self.grounded_outcome(&completed).await? {
                GroundedOutcome::Succeeded | GroundedOutcome::DomainFailed => Ok(completed),
                _ => Err(RuntimeError::review(
                    "original final checkpoint is not releasable",
                )),
            };
        }
        // Only original core-backed records may hydrate a cold tracker. Neither
        // the private body cache nor supplied JSON supplies a control decision.
        self.tracker().apply_committed(previous).await?;
        let outcome = self
            .checkpoint_postflight(
                &completed.disclosure_caller,
                &completed.checkpoint_target,
                &completed,
            )
            .await?;
        let status = match outcome {
            GroundedOutcome::Succeeded => ExecutionStatus::Completed,
            GroundedOutcome::DomainFailed => ExecutionStatus::DomainFailed,
            GroundedOutcome::Unverified | GroundedOutcome::NeedsReview => {
                ExecutionStatus::NeedsReview
            }
        };
        self.checkpoint_transition(
            &context,
            &completed.checkpoint_target,
            status,
            Some(ExecutionProof {
                operation_id: context.operation_id.clone(),
                attempt,
                terminal: Some(terminal),
            }),
        )
        .await?;
        if status == ExecutionStatus::NeedsReview {
            return Err(RuntimeError::review(
                "original response still requires trusted grounding",
            ));
        }
        self.revalidate_result(&completed, plugin, method).await?;
        Ok(completed)
    }
}
