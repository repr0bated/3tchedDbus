//! ZeroClaw cron routes on the loopback gateway at `threetched::gateway_addr`.

use std::time::Duration;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use op_plugins::state_plugins::cron::*;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::cron_methods::{CronGateway, ProviderMutation};

const CONFIG_TIMEOUT: Duration = Duration::from_secs(15);
const RUN_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_CONFIG_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_RUN_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobsResponse {
    jobs: Vec<CronJobRecord>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunsResponse {
    runs: Vec<CronRunRecord>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobResponse {
    status: String,
    job: CronJobRecord,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusResponse {
    status: String,
}

#[derive(Debug)]
enum TransportError {
    BeforeEffect(String),
    ProviderRejected { status: u16 },
    InvalidResponse(String),
    IndeterminateMutation(String),
}

/// Loopback cron client. `origin` is `http://127.0.0.1:<port>` or the same
/// for `[::1]`. A bad origin fails the first request before any write.
pub(crate) struct LoopbackCronGateway {
    origin: std::result::Result<String, String>,
    http: reqwest::Client,
}

impl LoopbackCronGateway {
    pub(crate) fn production() -> Self {
        Self::at(
            op_plugins::state_plugins::threetched::gateway_addr()
                .map(|addr| format!("http://{addr}"))
                .map_err(|error| error.to_string()),
        )
    }

    pub(crate) fn at(origin: std::result::Result<String, String>) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("loopback cron client");
        Self { origin, http }
    }

    async fn send_json<T: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&Value>,
        mutation: bool,
        timeout: Duration,
        max_bytes: usize,
    ) -> std::result::Result<T, TransportError> {
        let origin = self
            .origin
            .as_ref()
            .map_err(|error| TransportError::BeforeEffect(error.clone()))?;
        let url = format!("{origin}{path}");
        let mut builder = self.http.request(method, &url).timeout(timeout);
        if !query.is_empty() {
            builder = builder.query(query);
        }
        if let Some(body) = body {
            builder = builder.json(body);
        }
        let response = builder.send().await.map_err(|error| {
            if error.is_connect() || !mutation {
                TransportError::BeforeEffect(format!("cron request was not written: {error}"))
            } else {
                TransportError::IndeterminateMutation(
                    "native cron request may have taken effect; observe current state before retrying"
                        .into(),
                )
            }
        })?;
        let status = response.status();
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            return Err(if mutation && status.is_success() {
                TransportError::IndeterminateMutation(
                    "native cron response was invalid after mutation submission; observe current state before retrying"
                        .into(),
                )
            } else if mutation && status.is_server_error() {
                TransportError::IndeterminateMutation(
                    "native cron request may have taken effect; observe current state before retrying"
                        .into(),
                )
            } else if status.is_success() {
                TransportError::InvalidResponse("cron response was unavailable or invalid".into())
            } else {
                TransportError::ProviderRejected {
                    status: status.as_u16(),
                }
            });
        }
        let bytes = response.bytes().await.map_err(|_| {
            if mutation {
                TransportError::IndeterminateMutation(
                    "native cron response was invalid after mutation submission; observe current state before retrying"
                        .into(),
                )
            } else {
                TransportError::InvalidResponse("cron response was unavailable or invalid".into())
            }
        })?;
        if bytes.len() > max_bytes {
            return Err(if mutation {
                TransportError::IndeterminateMutation(
                    "native cron response was invalid after mutation submission; observe current state before retrying"
                        .into(),
                )
            } else {
                TransportError::InvalidResponse("cron response was unavailable or invalid".into())
            });
        }
        if !status.is_success() {
            return Err(if mutation && status.is_server_error() {
                TransportError::IndeterminateMutation(
                    "native cron request may have taken effect; observe current state before retrying"
                        .into(),
                )
            } else {
                TransportError::ProviderRejected {
                    status: status.as_u16(),
                }
            });
        }
        serde_json::from_slice(&bytes).map_err(|_| {
            if mutation {
                TransportError::IndeterminateMutation(
                    "native cron response was invalid after mutation submission; observe current state before retrying"
                        .into(),
                )
            } else {
                TransportError::InvalidResponse("cron response was unavailable or invalid".into())
            }
        })
    }

    pub(crate) async fn open_events(&self) -> Result<reqwest::Response> {
        let origin = self
            .origin
            .as_ref()
            .map_err(|error| anyhow!(error.clone()))?;
        let response = tokio::time::timeout(
            CONFIG_TIMEOUT,
            self.http
                .get(format!("{origin}/api/events"))
                .header(reqwest::header::ACCEPT, "text/event-stream")
                .send(),
        )
        .await
        .map_err(|_| anyhow!("native cron event subscription is unavailable"))?
        .map_err(|_| anyhow!("native cron event subscription is unavailable"))?;
        if !response.status().is_success() {
            anyhow::bail!("native cron event subscription is unavailable");
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !content_type
            .split(';')
            .next()
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
        {
            anyhow::bail!("native cron event subscription is unavailable");
        }
        Ok(response)
    }
}

fn encoded_segment(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[(byte >> 4) as usize]));
            out.push(char::from(HEX[(byte & 0x0f) as usize]));
        }
    }
    out
}

fn read_error(error: TransportError) -> anyhow::Error {
    match error {
        TransportError::BeforeEffect(_) => {
            anyhow!("cron request failed before a provider result")
        }
        TransportError::InvalidResponse(_) => {
            anyhow!("cron response was unavailable or invalid")
        }
        TransportError::IndeterminateMutation(_) => {
            anyhow!("unexpected indeterminate classification for cron read")
        }
        TransportError::ProviderRejected { status } => {
            anyhow!("gateway rejected cron request with HTTP {status}")
        }
    }
}

fn mutation<T>(result: std::result::Result<T, TransportError>) -> Result<ProviderMutation<T>> {
    match result {
        Ok(value) => Ok(ProviderMutation::Completed(value)),
        Err(TransportError::IndeterminateMutation(detail)) => {
            Ok(ProviderMutation::Indeterminate(detail))
        }
        Err(TransportError::BeforeEffect(_)) => {
            Err(anyhow!("cron mutation failed before submission"))
        }
        Err(TransportError::ProviderRejected { status }) => {
            Err(anyhow!("gateway rejected cron mutation with HTTP {status}"))
        }
        Err(TransportError::InvalidResponse(_)) => Ok(ProviderMutation::Indeterminate(
            "native cron response was invalid after mutation submission; observe current state before retrying".into(),
        )),
    }
}

fn completed_job(
    result: std::result::Result<JobResponse, TransportError>,
) -> Result<ProviderMutation<CronJobRecord>> {
    match mutation(result)? {
        ProviderMutation::Completed(response) => {
            if response.status == "ok" {
                Ok(ProviderMutation::Completed(response.job))
            } else {
                Ok(ProviderMutation::Indeterminate(
                    "native cron response did not establish mutation completion; observe current state before retrying".into(),
                ))
            }
        }
        ProviderMutation::Indeterminate(detail) => Ok(ProviderMutation::Indeterminate(detail)),
    }
}

#[async_trait]
impl CronGateway for LoopbackCronGateway {
    async fn list_jobs(&self) -> Result<Vec<CronJobRecord>> {
        let response: JobsResponse = self
            .send_json(
                reqwest::Method::GET,
                "/api/cron",
                &[],
                None,
                false,
                CONFIG_TIMEOUT,
                MAX_CONFIG_RESPONSE_BYTES,
            )
            .await
            .map_err(read_error)?;
        // The job list is authoritative. The event stream is only the wakeup
        // channel: admit it here, then release it. A closed subscribe must not
        // hide the snapshot, and this observation does not keep a subscriber.
        if let Err(error) = self.open_events().await {
            tracing::debug!(%error, "cron event stream was not admitted during job observation");
        }
        Ok(response.jobs)
    }

    async fn list_runs(&self, job_id: &str, limit: u32) -> Result<Vec<CronRunRecord>> {
        let path = format!("/api/cron/{}/runs", encoded_segment(job_id));
        let limit = limit.to_string();
        let response: RunsResponse = self
            .send_json(
                reqwest::Method::GET,
                &path,
                &[("limit", limit.as_str())],
                None,
                false,
                CONFIG_TIMEOUT,
                MAX_CONFIG_RESPONSE_BYTES,
            )
            .await
            .map_err(read_error)?;
        Ok(response.runs)
    }

    async fn create_job(&self, input: CreateJobInput) -> Result<ProviderMutation<CronJobRecord>> {
        let body = serde_json::to_value(input)?;
        completed_job(
            self.send_json(
                reqwest::Method::POST,
                "/api/cron",
                &[],
                Some(&body),
                true,
                CONFIG_TIMEOUT,
                MAX_CONFIG_RESPONSE_BYTES,
            )
            .await,
        )
    }

    async fn update_job(&self, input: UpdateJobInput) -> Result<ProviderMutation<CronJobRecord>> {
        let path = format!("/api/cron/{}", encoded_segment(&input.job_id));
        let mut body = serde_json::to_value(&input)?;
        let object = body
            .as_object_mut()
            .expect("typed update serializes as object");
        object.remove("job_id");
        object.retain(|_, value| !value.is_null());
        completed_job(
            self.send_json(
                reqwest::Method::PATCH,
                &path,
                &[],
                Some(&body),
                true,
                CONFIG_TIMEOUT,
                MAX_CONFIG_RESPONSE_BYTES,
            )
            .await,
        )
    }

    async fn delete_job(&self, job_id: &str) -> Result<ProviderMutation<()>> {
        let path = format!("/api/cron/{}", encoded_segment(job_id));
        match mutation::<StatusResponse>(
            self.send_json(
                reqwest::Method::DELETE,
                &path,
                &[],
                None,
                true,
                CONFIG_TIMEOUT,
                MAX_CONFIG_RESPONSE_BYTES,
            )
            .await,
        )? {
            ProviderMutation::Completed(response) => {
                if response.status == "ok" {
                    Ok(ProviderMutation::Completed(()))
                } else {
                    Ok(ProviderMutation::Indeterminate(
                        "native cron response did not establish delete completion; observe current state before retrying".into(),
                    ))
                }
            }
            ProviderMutation::Indeterminate(detail) => Ok(ProviderMutation::Indeterminate(detail)),
        }
    }

    async fn run_job(&self, job_id: &str) -> Result<ProviderMutation<ManualRunResult>> {
        let path = format!("/api/cron/{}/run", encoded_segment(job_id));
        mutation(
            self.send_json(
                reqwest::Method::POST,
                &path,
                &[],
                None,
                true,
                RUN_TIMEOUT,
                MAX_RUN_RESPONSE_BYTES,
            )
            .await,
        )
    }
}

#[cfg(test)]
#[path = "cron_gateway_tests.rs"]
mod tests;
