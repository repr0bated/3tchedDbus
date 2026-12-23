//! Runit lifecycle through the existing root-guarded native D-Bus provider.
use super::{InitInput, InspectInput, RunInput, ServiceName, ShutdownInput};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use zbus::{Connection, Proxy};

const DESTINATION: &str = "org.opdbus.v1.plugins.runit";
const PATH: &str = "/org/opdbus/v1/plugins/runit";

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceInitOutput {
    pub name: String,
    pub definition_type: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceStatus {
    pub name: String,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
    pub up_time: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ServiceOperationOutput {
    pub name: String,
    pub operation: String,
    /// The native supervisor accepted the operation. This alone is the
    /// lifecycle result; it asserts no readiness or health.
    pub disposition: String,
    /// The observed process state, present only when a separate readback
    /// succeeded, named this service, and the caller may inspect it. A
    /// missing status never turns an accepted operation into a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ServiceStatus>,
}

/// A lifecycle request that provably had no effect: it was invalid, the
/// supervisor could not be reached before anything was sent, or runit itself
/// refused it. Every other failure may have had an effect.
#[derive(Debug, thiserror::Error)]
pub enum ServiceRefused {
    #[error("service request refused before sending: {0}")]
    BeforeSend(String),
    #[error("runit {operation} rejected for {name}: {diagnostic}")]
    Rejected {
        operation: String,
        name: String,
        diagnostic: String,
    },
}

/// Inspection proved that no definition or supervised entry exists for the
/// name on the admitted host. Distinct from a state that cannot be read.
#[derive(Debug, thiserror::Error)]
#[error("service {0} is not present on this host")]
pub struct ServiceAbsent(pub String);

/// The provider's inspection reply. Anything else is unreadable.
#[derive(Deserialize)]
#[serde(tag = "presence", rename_all = "snake_case", deny_unknown_fields)]
enum Inspection {
    Present {
        name: String,
        active_state: String,
        sub_state: String,
        main_pid: Option<u32>,
        up_time: Option<String>,
    },
    Absent {
        name: String,
    },
    Unreadable {
        name: String,
        reason: String,
    },
}

async fn inspect_on(connection: &Connection, args: &Value) -> Result<Value> {
    let input: InspectInput = serde_json::from_value(args.clone())?;
    ServiceName::new(&input.name)?;
    let proxy = Proxy::new(connection, DESTINATION, PATH, DESTINATION).await?;
    let raw: String = proxy.call("Inspect", &(input.name.as_str(),)).await?;
    let inspection: Inspection =
        serde_json::from_str(&raw).context("runit inspection reply is malformed")?;
    let status = match inspection {
        Inspection::Present {
            name,
            active_state,
            sub_state,
            main_pid,
            up_time,
        } => {
            ensure!(
                matches!(
                    (active_state.as_str(), sub_state.as_str()),
                    ("active", "running") | ("inactive", "dead" | "unsupervised")
                ),
                "runit inspection reported an unknown state"
            );
            ServiceStatus {
                name,
                active_state,
                sub_state,
                main_pid,
                up_time,
            }
        }
        Inspection::Absent { name } => {
            ensure!(name == input.name, "provider status refers to another service");
            return Err(ServiceAbsent(name).into());
        }
        Inspection::Unreadable { name, reason } => {
            ensure!(name == input.name, "provider status refers to another service");
            anyhow::bail!("status of {name} is unreadable: {reason}");
        }
    };
    ensure!(
        status.name == input.name,
        "provider status refers to another service"
    );
    Ok(serde_json::to_value(status)?)
}

/// Host pilot lifecycle: only `run` and an orderly `shutdown` of the approved
/// pilot, checked before anything is sent, through the provider's pilot
/// methods that neither create runlevel links nor escalate a stop.
pub async fn dispatch_pilot_method(method: &str, args: &Value) -> Result<Value> {
    let (name, operation) = pilot_request(method, args)
        .map_err(|error| ServiceRefused::BeforeSend(format!("{error:#}")))?;
    tokio::time::timeout(Duration::from_secs(30), async {
        let connection = Connection::system().await.map_err(|error| {
            ServiceRefused::BeforeSend(format!("system bus unavailable: {error}"))
        })?;
        pilot_on(&connection, name, operation).await
    })
    .await
    .context("pilot lifecycle request timed out; inspect the service before retrying")?
}

fn pilot_request(method: &str, args: &Value) -> Result<(String, &'static str)> {
    let (name, operation) = match method {
        "run" => {
            let input: RunInput = serde_json::from_value(args.clone())?;
            ensure!(input.args.is_empty(), "argument overrides are not accepted");
            (input.name, "PilotStart")
        }
        "shutdown" => {
            let input: ShutdownInput = serde_json::from_value(args.clone())?;
            ensure!(!input.force, "a forced stop is not offered for the host pilot");
            (input.name, "PilotStop")
        }
        _ => anyhow::bail!("{method} is not a host pilot operation"),
    };
    ServiceName::new(&name)?;
    ensure!(
        name == op_core::runit::DESKTOP_PILOT,
        "only the approved desktop pilot may be controlled on this host"
    );
    Ok((name, operation))
}

async fn pilot_on(connection: &Connection, name: String, operation: &'static str) -> Result<Value> {
    let proxy = Proxy::new(connection, DESTINATION, PATH, DESTINATION)
        .await
        .map_err(|error| ServiceRefused::BeforeSend(format!("runit provider unavailable: {error}")))?;
    let (accepted, diagnostic): (bool, String) = proxy.call(operation, &(name.as_str(),)).await?;
    if !accepted {
        Err(ServiceRefused::Rejected {
            operation: operation.to_owned(),
            name: name.clone(),
            diagnostic,
        })?;
    }
    // Acceptance only; the caller reads the state through `inspect`.
    Ok(serde_json::to_value(ServiceOperationOutput {
        name,
        operation: operation.trim_start_matches("Pilot").to_owned(),
        disposition: "accepted".to_owned(),
        status: None,
    })?)
}

pub async fn dispatch_service_method(method: &str, args: &Value) -> Result<Value> {
    if method == "inspect" {
        return tokio::time::timeout(Duration::from_secs(30), async {
            inspect_on(&Connection::system().await?, args).await
        })
        .await
        .context("runit inspection timed out")?;
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let connection = Connection::system()
            .await
            .map_err(|error| ServiceRefused::BeforeSend(format!("system bus unavailable: {error}")))?;
        dispatch_on(&connection, method, args).await
    })
    .await
    .context(
        "runit lifecycle request timed out; supervisor state must be checked before retrying",
    )?
}

async fn dispatch_on(connection: &Connection, method: &str, args: &Value) -> Result<Value> {
    // Validate before making even a read-only provider call.
    let (name, operation, expected_type) =
        validate(method, args).map_err(|error| ServiceRefused::BeforeSend(format!("{error:#}")))?;
    perform(connection, name, operation, expected_type).await
}

fn validate(method: &str, args: &Value) -> Result<(String, &'static str, Option<String>)> {
    let (name, operation, expected_type) = match method {
        "init" => {
            let input: InitInput = serde_json::from_value(args.clone())?;
            (input.name, "Enable", Some(input.service_type))
        }
        "run" => {
            let input: RunInput = serde_json::from_value(args.clone())?;
            ensure!(
                input.args.is_empty(),
                "runit arguments belong in the installed service definition"
            );
            (input.name, "Start", None)
        }
        "shutdown" => {
            let input: ShutdownInput = serde_json::from_value(args.clone())?;
            (
                input.name,
                if input.force { "ForceStop" } else { "Stop" },
                None,
            )
        }
        _ => anyhow::bail!("unknown service method: {method}"),
    };
    ServiceName::new(&name)?;
    Ok((name, operation, expected_type))
}

async fn perform(
    connection: &Connection,
    name: String,
    operation: &'static str,
    expected_type: Option<String>,
) -> Result<Value> {
    let proxy = Proxy::new(connection, DESTINATION, PATH, DESTINATION)
        .await
        .map_err(|error| ServiceRefused::BeforeSend(format!("runit provider unavailable: {error}")))?;
    let definition_type = if let Some(expected) = expected_type {
        // A read-only precheck: failing it sends no lifecycle operation.
        let native: String = proxy
            .call("GetUnitType", &(name.as_str(),))
            .await
            .map_err(|error| ServiceRefused::BeforeSend(format!("definition type unavailable: {error}")))?;
        if native.is_empty() {
            Err(ServiceRefused::BeforeSend("provider returned no definition type".into()))?;
        }
        if !expected.is_empty() && native != expected {
            Err(ServiceRefused::BeforeSend(
                "installed service type does not match requested type".into(),
            ))?;
        }
        Some(native)
    } else {
        None
    };
    let (accepted, diagnostic): (bool, String) = proxy.call(operation, &(name.as_str(),)).await?;
    if !accepted {
        Err(ServiceRefused::Rejected {
            operation: operation.to_owned(),
            name: name.clone(),
            diagnostic,
        })?;
    }
    if let Some(definition_type) = definition_type {
        let enabled: String = proxy.call("IsEnabled", &(name.as_str(),)).await?;
        ensure!(
            enabled == "enabled",
            "service enablement accepted but readback is {enabled}"
        );
        return Ok(serde_json::to_value(ServiceInitOutput {
            name,
            definition_type,
            enabled: true,
        })?);
    }
    // The operation is accepted; the readback is separate and optional. An
    // unreadable or contradictory status is omitted, never synthesized.
    let status = match proxy.call::<_, _, String>("Status", &(name.as_str(),)).await {
        Ok(raw) => serde_json::from_str::<ServiceStatus>(&raw)
            .ok()
            .filter(|status| status.name == name),
        Err(_) => None,
    };
    Ok(serde_json::to_value(ServiceOperationOutput {
        name,
        operation: operation.to_owned(),
        disposition: "accepted".to_owned(),
        status,
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    struct Fixture {
        calls: Arc<Mutex<Vec<String>>>,
        reject: bool,
    }
    #[zbus::interface(name = "org.opdbus.v1.plugins.runit")]
    impl Fixture {
        fn get_unit_type(&self, _name: &str) -> &str {
            "longrun"
        }
        fn is_enabled(&self, _name: &str) -> &str {
            "enabled"
        }
        fn enable(&self, name: &str) -> (bool, String) {
            self.reply("Enable", name)
        }
        fn start(&self, name: &str) -> (bool, String) {
            self.reply("Start", name)
        }
        fn stop(&self, name: &str) -> (bool, String) {
            self.reply("Stop", name)
        }
        fn force_stop(&self, name: &str) -> (bool, String) {
            self.reply("ForceStop", name)
        }
        fn pilot_start(&self, name: &str) -> (bool, String) {
            self.reply("PilotStart", name)
        }
        fn pilot_stop(&self, name: &str) -> (bool, String) {
            self.reply("PilotStop", name)
        }
        fn status(&self, name: &str) -> zbus::fdo::Result<String> {
            match name {
                "unreadable" => Err(zbus::fdo::Error::Failed("no supervisor".into())),
                "contradictory" => Ok(json!({"name":"other","active_state":"active","sub_state":"running"}).to_string()),
                _ => Ok(json!({"name":name,"active_state":"active","sub_state":"running","main_pid":123,"up_time":"2s"}).to_string()),
            }
        }
        fn inspect(&self, name: &str) -> String {
            self.calls.lock().unwrap().push(format!("Inspect:{name}"));
            match name {
                "absent" => json!({"presence":"absent","name":name}),
                "unreadable" => json!({"presence":"unreadable","name":name,"reason":"no supervisor"}),
                "malformed" => json!({"presence":"present","name":name,"active_state":"active","sub_state":"running","main_pid":1,"up_time":null,"ready":true}),
                "strange" => json!({"presence":"present","name":name,"active_state":"activating","sub_state":"start","main_pid":null,"up_time":null}),
                "redirect" => json!({"presence":"present","name":"other","active_state":"active","sub_state":"running","main_pid":1,"up_time":null}),
                _ => json!({"presence":"present","name":name,"active_state":"active","sub_state":"running","main_pid":7,"up_time":"3s"}),
            }
            .to_string()
        }
    }
    impl Fixture {
        fn reply(&self, operation: &str, name: &str) -> (bool, String) {
            self.calls
                .lock()
                .unwrap()
                .push(format!("{operation}:{name}"));
            (!self.reject, "fixture diagnostic".into())
        }
    }
    async fn pair(reject: bool) -> (Connection, Connection, Arc<Mutex<Vec<String>>>) {
        let (server, client) = tokio::net::UnixStream::pair().unwrap();
        let guid = zbus::Guid::generate();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let server = zbus::connection::Builder::unix_stream(server)
            .server(guid)
            .unwrap()
            .p2p()
            .serve_at(
                PATH,
                Fixture {
                    calls: calls.clone(),
                    reject,
                },
            )
            .unwrap()
            .build();
        let client = zbus::connection::Builder::unix_stream(client).p2p().build();
        let (server, client) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::try_join!(server, client)
        })
        .await
        .unwrap()
        .unwrap();
        (server, client, calls)
    }
    #[tokio::test]
    async fn pilot_lifecycle_is_bounded_before_dispatch() {
        let pilot = op_core::runit::DESKTOP_PILOT;
        for (method, args) in [
            ("init", json!({"name": pilot})),
            ("run", json!({"name": pilot, "args": ["--debug"]})),
            ("shutdown", json!({"name": pilot, "force": true})),
            ("run", json!({"name": "sshd"})),
            ("inspect", json!({"name": pilot})),
        ] {
            assert!(pilot_request(method, &args).is_err(), "{method} {args}");
        }
        let (_server, client, calls) = pair(false).await;
        for (method, args, sent) in [
            ("run", json!({"name": pilot}), "PilotStart"),
            ("shutdown", json!({"name": pilot}), "PilotStop"),
        ] {
            let (name, operation) = pilot_request(method, &args).unwrap();
            assert_eq!(operation, sent);
            let result = pilot_on(&client, name, operation).await.unwrap();
            assert_eq!(result["disposition"], "accepted");
            assert!(result.get("status").is_none());
        }
        assert_eq!(
            *calls.lock().unwrap(),
            [format!("PilotStart:{pilot}"), format!("PilotStop:{pilot}")]
        );
        let (_server, client, _) = pair(true).await;
        let refused = pilot_on(&client, pilot.into(), "PilotStart").await.unwrap_err();
        assert!(matches!(
            refused.downcast_ref::<ServiceRefused>(),
            Some(ServiceRefused::Rejected { .. })
        ));
    }

    #[tokio::test]
    async fn inspection_reads_only_and_distinguishes_absence() {
        let (_server, client, calls) = pair(false).await;
        let status: ServiceStatus = serde_json::from_value(
            inspect_on(&client, &json!({"name":"fixture"})).await.unwrap(),
        )
        .unwrap();
        assert_eq!((status.main_pid, status.active_state.as_str()), (Some(7), "active"));
        let absent = inspect_on(&client, &json!({"name":"absent"})).await.unwrap_err();
        assert!(absent.downcast_ref::<ServiceAbsent>().is_some());
        for name in ["unreadable", "malformed", "strange", "redirect"] {
            let error = inspect_on(&client, &json!({ "name": name })).await.unwrap_err();
            assert!(error.downcast_ref::<ServiceAbsent>().is_none(), "{name}");
        }
        for bad in [json!({"name":"../x"}), json!({"name":"ok","force":true}), json!({})] {
            assert!(inspect_on(&client, &bad).await.is_err());
        }
        // Inspection is the only provider call it ever makes.
        assert!(calls.lock().unwrap().iter().all(|call| call.starts_with("Inspect:")));
        assert_eq!(calls.lock().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn lifecycle_wire_calls_and_observed_receipts() {
        let (_server, client, calls) = pair(false).await;
        let init = dispatch_on(
            &client,
            "init",
            &json!({"name":"fixture","service_type":"longrun"}),
        )
        .await
        .unwrap();
        assert_eq!(init["definition_type"], "longrun");
        for (method, args, operation) in [
            ("run", json!({"name":"fixture","args":[]}), "Start"),
            ("shutdown", json!({"name":"fixture","force":false}), "Stop"),
            (
                "shutdown",
                json!({"name":"fixture","force":true}),
                "ForceStop",
            ),
        ] {
            let result = dispatch_on(&client, method, &args).await.unwrap();
            assert_eq!(result["operation"], operation);
            assert_eq!(result["status"]["main_pid"], 123);
            assert_eq!(result["disposition"], "accepted");
        }
        assert_eq!(
            *calls.lock().unwrap(),
            [
                "Enable:fixture",
                "Start:fixture",
                "Stop:fixture",
                "ForceStop:fixture"
            ]
        );
        // A failed or contradictory readback keeps the acceptance and omits
        // the status; it never invents one.
        for name in ["unreadable", "contradictory"] {
            let result = dispatch_on(&client, "run", &json!({ "name": name })).await.unwrap();
            assert_eq!(result["disposition"], "accepted");
            assert!(result.get("status").is_none(), "{name}");
        }
        // An older receipt with a status still parses; one without it too.
        for receipt in [
            json!({"name":"x","operation":"Start","disposition":"accepted",
                   "status":{"name":"x","active_state":"active","sub_state":"running"}}),
            json!({"name":"x","operation":"Start","disposition":"accepted"}),
        ] {
            serde_json::from_value::<ServiceOperationOutput>(receipt).unwrap();
        }
    }
    #[tokio::test]
    async fn invalid_requests_never_reach_lifecycle_and_rejections_propagate() {
        let (_server, client, calls) = pair(false).await;
        for (method, args) in [
            ("run", json!({"name":"../bad"})),
            ("run", json!({"name":"fixture","args":["override"]})),
            ("init", json!({"name":"fixture","service_type":"mismatch"})),
        ] {
            assert!(dispatch_on(&client, method, &args).await.is_err());
        }
        assert!(calls.lock().unwrap().is_empty());
        let (_server, client, calls) = pair(true).await;
        let error = dispatch_on(&client, "run", &json!({"name":"fixture"}))
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ServiceRefused>(),
            Some(ServiceRefused::Rejected { .. })
        ));
        // An invalid request is refused before anything reaches the provider.
        let before = calls.lock().unwrap().len();
        let error = dispatch_on(&client, "run", &json!({"name":"../escape"}))
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<ServiceRefused>(),
            Some(ServiceRefused::BeforeSend(_))
        ));
        assert_eq!(calls.lock().unwrap().len(), before);
    }
}
