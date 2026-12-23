//! User-account operations backed by AccountsService on the system D-Bus.

use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::time::Duration;
use zbus::zvariant::OwnedObjectPath;

const DESTINATION: &str = "org.freedesktop.Accounts";
const MANAGER_PATH: &str = "/org/freedesktop/Accounts";
const MANAGER_INTERFACE: &str = "org.freedesktop.Accounts";
const USER_INTERFACE: &str = "org.freedesktop.Accounts.User";
const PROVIDER_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-category" = "service"))]
pub struct UsersState {
    pub provider: String,
    pub list_scope: String,
}
impl Default for UsersState {
    fn default() -> Self {
        Self {
            provider: "accountsservice".into(),
            list_scope: "cached_accounts".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AccountType {
    Standard,
    Administrator,
}
impl AccountType {
    fn code(self) -> i32 {
        match self {
            Self::Standard => 0,
            Self::Administrator => 1,
        }
    }
    fn from_code(code: i32) -> Result<Self> {
        match code {
            0 => Ok(Self::Standard),
            1 => Ok(Self::Administrator),
            _ => anyhow::bail!("AccountsService returned unknown account type {code}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateUserInput {
    pub username: String,
    pub real_name: String,
    pub account_type: AccountType,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteUserInput {
    pub username: String,
    #[serde(default)]
    pub remove_files: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ModifyUserInput {
    pub username: String,
    #[serde(default)]
    pub real_name: Option<String>,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub account_type: Option<AccountType>,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListUsersInput {
    #[serde(default)]
    pub include_system_accounts: bool,
    #[serde(default)]
    pub account_type: Option<AccountType>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserRecord {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"33b2957c6c6d6ad30653b46883ccec47e17237315aa24af6df06146983637334","unstructured":"unresolved"} */ pub uid: u64,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"4892ae994116a428e3370681677fc3f31d44b0ea0eab04f85d3e21ade292b873","unstructured":"yes"} */ pub username: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"0a6cc2a93ad6198b481eab0676009dc560f02dcdb6c629664888f20bc4d2862f","unstructured":"yes"} */ pub real_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7ee2bda5ed15106921fe863a98a8a44fe56649278aa808ba7f6e794e505fa7f9","unstructured":"unresolved"} */ pub account_type: AccountType,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fd60455f7be788c6c9f2500f0d98976a0edb00606bece18bd5255870ac72b397","unstructured":"yes"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9b64de6f064c9f8bc27c8aef614f66aa741a0ae08c3054e7f1dec487e34a17cd","unstructured":"no"} */ pub system_account: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserMutationOutput {
    pub operation: String,
    pub changed: bool,
    pub user: UserRecord,
    pub changed_fields: Vec<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteUserOutput {
    pub username: String,
    pub uid: Option<u64>,
    pub deleted: bool,
    pub remove_files_requested: bool,
    pub provider_completed: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListUsersOutput {
    pub scope: String,
    pub exhaustive: bool,
    pub users: Vec<UserRecord>,
    pub total: u64,
}

fn validate_username(value: &str) -> Result<()> {
    anyhow::ensure!(
        !value.is_empty() && !value.contains('\0'),
        "username must be nonempty and contain no NUL"
    );
    Ok(())
}
fn validate_text(value: &str, field: &str, allow_empty: bool) -> Result<()> {
    anyhow::ensure!(
        (allow_empty || !value.is_empty()) && !value.contains('\0'),
        "{field} is invalid"
    );
    Ok(())
}
fn is_missing(error: &zbus::Error) -> bool {
    matches!(error, zbus::Error::MethodError(name, _, _) if name.as_str() == "org.freedesktop.Accounts.Error.UserDoesNotExist")
}

#[async_trait]
trait AccountsProvider: Send + Sync {
    async fn list_cached(&self) -> Result<Vec<String>>;
    async fn find(&self, username: &str) -> Result<Option<String>>;
    async fn read(&self, path: &str) -> Result<UserRecord>;
    async fn create(
        &self,
        username: &str,
        real_name: &str,
        account_type: AccountType,
    ) -> Result<String>;
    async fn delete(&self, uid: i64, remove_files: bool) -> Result<()>;
    async fn set_real_name(&self, path: &str, value: &str) -> Result<()>;
    async fn set_shell(&self, path: &str, value: &str) -> Result<()>;
    async fn set_account_type(&self, path: &str, value: AccountType) -> Result<()>;
}

struct DbusAccountsProvider {
    connection: zbus::Connection,
}
impl DbusAccountsProvider {
    async fn manager(&self) -> Result<zbus::Proxy<'_>> {
        zbus::Proxy::new(
            &self.connection,
            DESTINATION,
            MANAGER_PATH,
            MANAGER_INTERFACE,
        )
        .await
        .context("create AccountsService manager proxy")
    }
    async fn user<'a>(&'a self, path: &'a str) -> Result<zbus::Proxy<'a>> {
        zbus::Proxy::new(&self.connection, DESTINATION, path, USER_INTERFACE)
            .await
            .context("create AccountsService user proxy")
    }
}

#[async_trait]
impl AccountsProvider for DbusAccountsProvider {
    async fn list_cached(&self) -> Result<Vec<String>> {
        let paths: Vec<OwnedObjectPath> = self
            .manager()
            .await?
            .call("ListCachedUsers", &())
            .await
            .context("AccountsService ListCachedUsers")?;
        Ok(paths.into_iter().map(|path| path.to_string()).collect())
    }
    async fn find(&self, username: &str) -> Result<Option<String>> {
        match self
            .manager()
            .await?
            .call::<_, _, OwnedObjectPath>("FindUserByName", &(username,))
            .await
        {
            Ok(path) => Ok(Some(path.to_string())),
            Err(error) if is_missing(&error) => Ok(None),
            Err(error) => Err(error).context("AccountsService FindUserByName"),
        }
    }
    async fn read(&self, path: &str) -> Result<UserRecord> {
        let proxy = self.user(path).await?;
        Ok(UserRecord {
            uid: proxy
                .get_property("Uid")
                .await
                .context("read AccountsService Uid")?,
            username: proxy
                .get_property("UserName")
                .await
                .context("read AccountsService UserName")?,
            real_name: proxy
                .get_property("RealName")
                .await
                .context("read AccountsService RealName")?,
            account_type: AccountType::from_code(
                proxy
                    .get_property("AccountType")
                    .await
                    .context("read AccountsService AccountType")?,
            )?,
            shell: proxy
                .get_property("Shell")
                .await
                .context("read AccountsService Shell")?,
            system_account: proxy
                .get_property("SystemAccount")
                .await
                .context("read AccountsService SystemAccount")?,
        })
    }
    async fn create(
        &self,
        username: &str,
        real_name: &str,
        account_type: AccountType,
    ) -> Result<String> {
        let path: OwnedObjectPath = self
            .manager()
            .await?
            .call("CreateUser", &(username, real_name, account_type.code()))
            .await
            .context("AccountsService CreateUser")?;
        Ok(path.to_string())
    }
    async fn delete(&self, uid: i64, remove_files: bool) -> Result<()> {
        self.manager()
            .await?
            .call::<_, _, ()>("DeleteUser", &(uid, remove_files))
            .await
            .context("AccountsService DeleteUser")
    }
    async fn set_real_name(&self, path: &str, value: &str) -> Result<()> {
        self.user(path)
            .await?
            .call("SetRealName", &(value,))
            .await
            .context("AccountsService SetRealName")
    }
    async fn set_shell(&self, path: &str, value: &str) -> Result<()> {
        self.user(path)
            .await?
            .call("SetShell", &(value,))
            .await
            .context("AccountsService SetShell")
    }
    async fn set_account_type(&self, path: &str, value: AccountType) -> Result<()> {
        self.user(path)
            .await?
            .call("SetAccountType", &(value.code(),))
            .await
            .context("AccountsService SetAccountType")
    }
}

async fn dispatch_with_provider(
    provider: &dyn AccountsProvider,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    match method {
        "create_user" => {
            let input: CreateUserInput =
                serde_json::from_value(args.clone()).context("invalid create_user arguments")?;
            validate_username(&input.username)?;
            validate_text(&input.real_name, "real_name", true)?;
            anyhow::ensure!(
                provider.find(&input.username).await?.is_none(),
                "user already exists"
            );
            let path = provider
                .create(&input.username, &input.real_name, input.account_type)
                .await?;
            let user = provider.read(&path).await.context(
                "user creation completed but readback failed; account state is indeterminate",
            )?;
            anyhow::ensure!(
                user.username == input.username
                    && user.real_name == input.real_name
                    && user.account_type == input.account_type,
                "user creation completed but readback does not match request"
            );
            Ok(serde_json::to_value(UserMutationOutput {
                operation: "created".into(),
                changed: true,
                user,
                changed_fields: vec!["username".into(), "real_name".into(), "account_type".into()],
            })?)
        }
        "delete_user" => {
            let input: DeleteUserInput =
                serde_json::from_value(args.clone()).context("invalid delete_user arguments")?;
            validate_username(&input.username)?;
            let Some(path) = provider.find(&input.username).await? else {
                return Ok(serde_json::to_value(DeleteUserOutput {
                    username: input.username,
                    uid: None,
                    deleted: false,
                    remove_files_requested: input.remove_files,
                    provider_completed: false,
                })?);
            };
            let user = provider.read(&path).await?;
            anyhow::ensure!(
                user.username == input.username,
                "AccountsService lookup returned foreign username '{}' for requested '{}'",
                user.username,
                input.username
            );
            let uid = i64::try_from(user.uid)
                .context("AccountsService UID exceeds signed D-Bus range")?;
            provider.delete(uid, input.remove_files).await?;
            anyhow::ensure!(provider.find(&input.username).await.context("user deletion completed but absence readback failed; deletion state is indeterminate")?.is_none(), "user deletion returned but account remains present");
            Ok(serde_json::to_value(DeleteUserOutput {
                username: input.username,
                uid: Some(user.uid),
                deleted: true,
                remove_files_requested: input.remove_files,
                provider_completed: true,
            })?)
        }
        "modify_user" => {
            let input: ModifyUserInput =
                serde_json::from_value(args.clone()).context("invalid modify_user arguments")?;
            validate_username(&input.username)?;
            if let Some(value) = &input.real_name {
                validate_text(value, "real_name", true)?;
            }
            if let Some(value) = &input.shell {
                validate_text(value, "shell", false)?;
                anyhow::ensure!(value.starts_with('/'), "shell must be an absolute path");
            }
            let path = provider
                .find(&input.username)
                .await?
                .context("user does not exist")?;
            let before = provider.read(&path).await?;
            anyhow::ensure!(
                before.username == input.username,
                "AccountsService lookup returned foreign username '{}' for requested '{}'",
                before.username,
                input.username
            );
            let mut changed_fields = Vec::new();
            if input
                .real_name
                .as_ref()
                .is_some_and(|value| value != &before.real_name)
            {
                provider
                    .set_real_name(&path, input.real_name.as_deref().unwrap())
                    .await?;
                changed_fields.push("real_name".into());
            }
            if input
                .shell
                .as_ref()
                .is_some_and(|value| value != &before.shell)
            {
                provider
                    .set_shell(&path, input.shell.as_deref().unwrap())
                    .await
                    .with_context(|| {
                        format!(
                            "modify_user failed after fields {:?} were applied",
                            changed_fields
                        )
                    })?;
                changed_fields.push("shell".into());
            }
            if input
                .account_type
                .is_some_and(|value| value != before.account_type)
            {
                provider
                    .set_account_type(&path, input.account_type.unwrap())
                    .await
                    .with_context(|| {
                        format!(
                            "modify_user failed after fields {:?} were applied",
                            changed_fields
                        )
                    })?;
                changed_fields.push("account_type".into());
            }
            let user = provider.read(&path).await.context(
                "user modification completed but readback failed; applied state is indeterminate",
            )?;
            anyhow::ensure!(
                user.uid == before.uid && user.username == before.username,
                "user identity changed during modification"
            );
            if let Some(value) = input.real_name {
                anyhow::ensure!(
                    user.real_name == value,
                    "real_name readback mismatch after modification"
                );
            }
            if let Some(value) = input.shell {
                anyhow::ensure!(
                    user.shell == value,
                    "shell readback mismatch after modification"
                );
            }
            if let Some(value) = input.account_type {
                anyhow::ensure!(
                    user.account_type == value,
                    "account_type readback mismatch after modification"
                );
            }
            Ok(serde_json::to_value(UserMutationOutput {
                operation: "modified".into(),
                changed: !changed_fields.is_empty(),
                user,
                changed_fields,
            })?)
        }
        "list_users" => {
            let input: ListUsersInput =
                serde_json::from_value(args.clone()).context("invalid list_users arguments")?;
            let mut users = Vec::new();
            for path in provider.list_cached().await? {
                let user = provider.read(&path).await?;
                if (!input.include_system_accounts && user.system_account)
                    || input
                        .account_type
                        .is_some_and(|kind| kind != user.account_type)
                {
                    continue;
                }
                users.push(user);
            }
            users.sort_by(|a, b| a.username.cmp(&b.username));
            Ok(serde_json::to_value(ListUsersOutput {
                scope: "cached_accounts".into(),
                exhaustive: false,
                total: u64::try_from(users.len())?,
                users,
            })?)
        }
        other => anyhow::bail!("unknown users method '{other}'"),
    }
}

pub async fn dispatch_users_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    let connection = zbus::Connection::system()
        .await
        .context("connect to AccountsService system bus")?;
    tokio::time::timeout(
        PROVIDER_DEADLINE,
        dispatch_with_provider(&DbusAccountsProvider { connection }, method, args),
    )
    .await
    .context("AccountsService operation timeout")?
}

pub(crate) fn users_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(UsersState)).unwrap();
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "users",
        "2.0.0",
        "AccountsService cached-account management",
        &root,
    );
    macro_rules! method {
        ($name:literal,$input:ty,$output:ty,$effect:expr_2021,$idem:expr_2021,$cap:literal,$subid:literal) => {{
            schema.methods.insert(
                $name.into(),
                super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
                    $input,
                    $output,
                >($name, $effect, $idem, $cap, $subid),
            );
        }};
    }
    method!(
        "create_user",
        CreateUserInput,
        UserMutationOutput,
        SideEffect::Mutation,
        false,
        "users.write",
        "mut.software.plugin.users.create@v2"
    );
    method!(
        "delete_user",
        DeleteUserInput,
        DeleteUserOutput,
        SideEffect::Mutation,
        false,
        "users.write",
        "mut.software.plugin.users.delete@v2"
    );
    method!(
        "modify_user",
        ModifyUserInput,
        UserMutationOutput,
        SideEffect::Mutation,
        false,
        "users.write",
        "mut.software.plugin.users.modify@v2"
    );
    method!(
        "list_users",
        ListUsersInput,
        ListUsersOutput,
        SideEffect::Read,
        true,
        "users.read",
        "obs.software.plugin.users.list@v2"
    );
    schema.capabilities.insert(
        "users.write".into(),
        CapabilityDecl {
            id: "users.write".into(),
            description: "Grants: create_user, delete_user, modify_user.".into(),
        },
    );
    schema.capabilities.insert(
        "users.read".into(),
        CapabilityDecl {
            id: "users.read".into(),
            description: "Grants: list_users.".into(),
        },
    );
    schema.example =
        Some(simd_json::json!({"provider":"accountsservice","list_scope":"cached_accounts"}));
    schema
}

pub struct UsersPlugin;
impl Default for UsersPlugin {
    fn default() -> Self {
        Self
    }
}
impl UsersPlugin {
    pub fn new() -> Self {
        Self
    }
}
#[async_trait]
impl StatePlugin for UsersPlugin {
    fn name(&self) -> &str {
        "users"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(
            users_schema()
                .subsidiary(|capability| matches!(capability, "users.read" | "users.write")),
        )
    }
    async fn calculate_diff(&self, _: &Value, _: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().into(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
            },
        })
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }
    async fn verify_state(&self, _: &Value) -> Result<bool> {
        Ok(true)
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().into(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(UsersState::default())?,
            backend_checkpoint: None,
        })
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        Ok(())
    }
    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}
inventory::submit! {crate::default_registry::PluginReg::new("users",|_ctx|std::sync::Arc::new(UsersPlugin::new()))}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::time::Duration;
    use zbus::{Guid, connection::Builder};

    const USER_PATH: &str = "/org/freedesktop/Accounts/User1000";

    #[derive(Debug, zbus::DBusError)]
    #[zbus(prefix = "org.freedesktop.Accounts.Error")]
    enum FixtureError {
        UserDoesNotExist(String),
        Failed(String),
    }

    #[derive(Clone)]
    struct FixtureState {
        user: Arc<Mutex<Option<UserRecord>>>,
        calls: Arc<Mutex<Vec<String>>>,
        fail_shell: bool,
    }
    #[derive(Clone)]
    struct ManagerFixture(FixtureState);
    #[derive(Clone)]
    struct UserFixture(FixtureState);

    #[zbus::interface(name = "org.freedesktop.Accounts")]
    impl ManagerFixture {
        async fn list_cached_users(&self) -> Vec<OwnedObjectPath> {
            if self.0.user.lock().unwrap().is_some() {
                vec![OwnedObjectPath::try_from(USER_PATH).unwrap()]
            } else {
                vec![]
            }
        }
        async fn find_user_by_name(
            &self,
            name: &str,
        ) -> std::result::Result<OwnedObjectPath, FixtureError> {
            if name == "provider-failure" {
                return Err(FixtureError::Failed("provider unavailable".into()));
            }
            match self.0.user.lock().unwrap().as_ref() {
                Some(user) if user.username == name => {
                    Ok(OwnedObjectPath::try_from(USER_PATH).unwrap())
                }
                _ => Err(FixtureError::UserDoesNotExist(name.into())),
            }
        }
        async fn create_user(
            &self,
            name: &str,
            real_name: &str,
            account_type: i32,
        ) -> std::result::Result<OwnedObjectPath, FixtureError> {
            self.0.calls.lock().unwrap().push("CreateUser".into());
            let account_type = AccountType::from_code(account_type)
                .map_err(|error| FixtureError::Failed(error.to_string()))?;
            *self.0.user.lock().unwrap() = Some(UserRecord {
                uid: 1000,
                username: name.into(),
                real_name: real_name.into(),
                account_type,
                shell: "/bin/sh".into(),
                system_account: false,
            });
            Ok(OwnedObjectPath::try_from(USER_PATH).unwrap())
        }
        async fn delete_user(
            &self,
            uid: i64,
            _remove_files: bool,
        ) -> std::result::Result<(), FixtureError> {
            self.0.calls.lock().unwrap().push("DeleteUser".into());
            if uid != 1000 {
                return Err(FixtureError::UserDoesNotExist(uid.to_string()));
            }
            *self.0.user.lock().unwrap() = None;
            Ok(())
        }
    }

    #[zbus::interface(name = "org.freedesktop.Accounts.User")]
    impl UserFixture {
        async fn set_real_name(&self, value: &str) {
            self.0.calls.lock().unwrap().push("SetRealName".into());
            self.0.user.lock().unwrap().as_mut().unwrap().real_name = value.into();
        }
        async fn set_shell(&self, value: &str) -> std::result::Result<(), FixtureError> {
            self.0.calls.lock().unwrap().push("SetShell".into());
            if self.0.fail_shell {
                return Err(FixtureError::Failed("shell rejected".into()));
            }
            self.0.user.lock().unwrap().as_mut().unwrap().shell = value.into();
            Ok(())
        }
        async fn set_account_type(&self, value: i32) -> std::result::Result<(), FixtureError> {
            self.0.calls.lock().unwrap().push("SetAccountType".into());
            self.0.user.lock().unwrap().as_mut().unwrap().account_type =
                AccountType::from_code(value)
                    .map_err(|error| FixtureError::Failed(error.to_string()))?;
            Ok(())
        }
        #[zbus(property)]
        async fn uid(&self) -> u64 {
            self.0.user.lock().unwrap().as_ref().unwrap().uid
        }
        #[zbus(property)]
        async fn user_name(&self) -> String {
            self.0
                .user
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .username
                .clone()
        }
        #[zbus(property)]
        async fn real_name(&self) -> String {
            self.0
                .user
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .real_name
                .clone()
        }
        #[zbus(property)]
        async fn account_type(&self) -> i32 {
            self.0
                .user
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .account_type
                .code()
        }
        #[zbus(property)]
        async fn shell(&self) -> String {
            self.0.user.lock().unwrap().as_ref().unwrap().shell.clone()
        }
        #[zbus(property)]
        async fn system_account(&self) -> bool {
            self.0.user.lock().unwrap().as_ref().unwrap().system_account
        }
    }

    async fn fixture(
        user: Option<UserRecord>,
        fail_shell: bool,
    ) -> (
        zbus::Connection,
        DbusAccountsProvider,
        Arc<Mutex<Vec<String>>>,
    ) {
        let (server_stream, client_stream) = tokio::net::UnixStream::pair().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let state = FixtureState {
            user: Arc::new(Mutex::new(user)),
            calls: calls.clone(),
            fail_shell,
        };
        let server = Builder::unix_stream(server_stream)
            .server(Guid::generate())
            .unwrap()
            .p2p()
            .serve_at(MANAGER_PATH, ManagerFixture(state.clone()))
            .unwrap()
            .serve_at(USER_PATH, UserFixture(state))
            .unwrap()
            .build();
        let client = Builder::unix_stream(client_stream).p2p().build();
        let (server, client) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(server, client)
        })
        .await
        .unwrap()
        .unwrap();
        (server, DbusAccountsProvider { connection: client }, calls)
    }
    fn user() -> UserRecord {
        UserRecord {
            uid: 1000,
            username: "alice".into(),
            real_name: "Alice".into(),
            account_type: AccountType::Standard,
            shell: "/bin/sh".into(),
            system_account: false,
        }
    }

    #[tokio::test]
    async fn all_four_methods_use_accountsservice_and_typed_readback() {
        let (_server, provider, calls) = fixture(None, false).await;
        let created = dispatch_with_provider(
            &provider,
            "create_user",
            &serde_json::json!({"username":"alice","real_name":"Alice","account_type":"standard"}),
        )
        .await
        .unwrap();
        assert_eq!(created["user"]["uid"], 1000);
        let modified=dispatch_with_provider(&provider,"modify_user",&serde_json::json!({"username":"alice","real_name":"Alice A","shell":"/bin/bash","account_type":"administrator"})).await.unwrap();
        assert_eq!(modified["user"]["shell"], "/bin/bash");
        let listed = dispatch_with_provider(&provider, "list_users", &serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(listed["scope"], "cached_accounts");
        assert_eq!(listed["exhaustive"], false);
        assert_eq!(listed["total"], 1);
        let deleted = dispatch_with_provider(
            &provider,
            "delete_user",
            &serde_json::json!({"username":"alice","remove_files":true}),
        )
        .await
        .unwrap();
        assert_eq!(deleted["deleted"], true);
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                "CreateUser",
                "SetRealName",
                "SetShell",
                "SetAccountType",
                "DeleteUser"
            ]
        );
    }

    #[tokio::test]
    async fn modify_noop_and_partial_failure_are_honest() {
        let (_server, provider, _) = fixture(Some(user()), false).await;
        let output = dispatch_with_provider(
            &provider,
            "modify_user",
            &serde_json::json!({"username":"alice","real_name":"Alice"}),
        )
        .await
        .unwrap();
        assert_eq!(output["changed"], false);

        let (_server, provider, calls) = fixture(Some(user()), true).await;
        let error = dispatch_with_provider(
            &provider,
            "modify_user",
            &serde_json::json!({"username":"alice","real_name":"Applied","shell":"/bad"}),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("after fields"));
        assert_eq!(*calls.lock().unwrap(), vec!["SetRealName", "SetShell"]);
    }

    #[tokio::test]
    async fn unsupported_old_fields_and_missing_users_are_distinct() {
        let (_server, provider, calls) = fixture(None, false).await;
        assert!(dispatch_with_provider(&provider,"create_user",&serde_json::json!({"username":"alice","real_name":"Alice","account_type":"standard","uid":1000})).await.is_err());
        assert!(calls.lock().unwrap().is_empty());
        let deleted = dispatch_with_provider(
            &provider,
            "delete_user",
            &serde_json::json!({"username":"absent"}),
        )
        .await
        .unwrap();
        assert_eq!(deleted["deleted"], false);

        let error = dispatch_with_provider(
            &provider,
            "delete_user",
            &serde_json::json!({"username":"provider-failure"}),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("FindUserByName"));
    }

    #[test]
    fn schema_is_typed_and_preserves_capability_ids() {
        let schema = users_schema();
        assert_eq!(schema.methods.len(), 4);
        assert!(schema.capabilities.contains_key("users.write"));
        assert!(schema.capabilities.contains_key("users.read"));
        let encoded = serde_json::to_string(&schema).unwrap();
        assert!(!encoded.contains("AckOutput"));
        assert!(!encoded.contains("groups"));
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "users",
        contract_sha256: "4759130b3f6a019bc7d093c59189b96f43726c6e1053b76486dc065ef22c2565",
        annotations_json: r####"{
"group#33b2957c6c6d6ad30653b46883ccec47e17237315aa24af6df06146983637334":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"33b2957c6c6d6ad30653b46883ccec47e17237315aa24af6df06146983637334","unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/uid","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/uid","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/uid"]},
"group#4892ae994116a428e3370681677fc3f31d44b0ea0eab04f85d3e21ade292b873":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"4892ae994116a428e3370681677fc3f31d44b0ea0eab04f85d3e21ade292b873","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/username","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/username","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/username"]},
"group#0a6cc2a93ad6198b481eab0676009dc560f02dcdb6c629664888f20bc4d2862f":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"0a6cc2a93ad6198b481eab0676009dc560f02dcdb6c629664888f20bc4d2862f","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/real_name","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/real_name","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/real_name"]},
"group#7ee2bda5ed15106921fe863a98a8a44fe56649278aa808ba7f6e794e505fa7f9":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"7ee2bda5ed15106921fe863a98a8a44fe56649278aa808ba7f6e794e505fa7f9","unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/account_type","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/account_type","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/account_type"]},
"group#fd60455f7be788c6c9f2500f0d98976a0edb00606bece18bd5255870ac72b397":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fd60455f7be788c6c9f2500f0d98976a0edb00606bece18bd5255870ac72b397","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/shell","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/shell","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/shell"]},
"group#9b64de6f064c9f8bc27c8aef614f66aa741a0ae08c3054e7f1dec487e34a17cd":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9b64de6f064c9f8bc27c8aef614f66aa741a0ae08c3054e7f1dec487e34a17cd","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/system_account","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/system_account","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/system_account"]},
"group#9d9eb75bc8a678b31df7da814088a52af69cf3c1d0389954a13fdadad6058b8e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d9eb75bc8a678b31df7da814088a52af69cf3c1d0389954a13fdadad6058b8e","unstructured":"yes","targets":["state#/fields/list_scope"]},
"group#1d1bb7b2ccaa016cc1e00cfdf95e794562a8b22df59d754127b049aa573ee0cf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d1bb7b2ccaa016cc1e00cfdf95e794562a8b22df59d754127b049aa573ee0cf","unstructured":"yes","targets":["state#/fields/provider"]},
"group#55d0330615a2e24b15dc52100c6c7963372ae7fbcf7392a6102b5ff30aac1567":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55d0330615a2e24b15dc52100c6c7963372ae7fbcf7392a6102b5ff30aac1567","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args"]},
"group#8e894cc57b712a3cf55effc97c7f1da52f4396917c1552e6a8c745ab3f07d9e7":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"8e894cc57b712a3cf55effc97c7f1da52f4396917c1552e6a8c745ab3f07d9e7","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/$defs/AccountType","method_input:list_users#/methods/list_users/args/$defs/AccountType","method_input:modify_user#/methods/modify_user/args/$defs/AccountType","method_result:create_user#/methods/create_user/returns/$defs/AccountType","method_result:list_users#/methods/list_users/returns/$defs/AccountType","method_result:modify_user#/methods/modify_user/returns/$defs/AccountType"]},
"group#452eab94881f94f8adfc893200cc8a559a085108cc2866e5bc737309d3d895c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"452eab94881f94f8adfc893200cc8a559a085108cc2866e5bc737309d3d895c5","unstructured":"no","targets":["method_input:create_user#/methods/create_user/args/additionalProperties"]},
"group#c1579eeec54b90d2acb52a407be6f87d4691e0e95c6dcbbf354ba1b87bb23120":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_68","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c1579eeec54b90d2acb52a407be6f87d4691e0e95c6dcbbf354ba1b87bb23120","unstructured":"unresolved","targets":["method_input:create_user#/methods/create_user/args/properties/account_type"]},
"group#dcdfaf9eb303c05e37cc8cdf95c8fdd458c46ced23dd13130f58b1e146962632":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"dcdfaf9eb303c05e37cc8cdf95c8fdd458c46ced23dd13130f58b1e146962632","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/real_name"]},
"group#4d2b9277978febf32c6a426bc266a272eb8aebc4245d7a992255120af16f0276":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d2b9277978febf32c6a426bc266a272eb8aebc4245d7a992255120af16f0276","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/username"]},
"group#20610e4bfe3b85147fc21280232fef3f8933c59cc7dbf93cec595970b5d1f9f4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"20610e4bfe3b85147fc21280232fef3f8933c59cc7dbf93cec595970b5d1f9f4","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns"]},
"group#90444ab675657dff4551acbb38e6840eac91869c5011b416d7cf3d17b876b0c6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"90444ab675657dff4551acbb38e6840eac91869c5011b416d7cf3d17b876b0c6","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord","method_result:list_users#/methods/list_users/returns/$defs/UserRecord","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord"]},
"group#486a243b60c30b3a82c38ded08ffd441ac319ea3aa5a47830900ce80f874df4f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"486a243b60c30b3a82c38ded08ffd441ac319ea3aa5a47830900ce80f874df4f","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/additionalProperties","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/additionalProperties","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/additionalProperties"]},
"group#eaddd1509c30a8b25d513d6576e388aa2083d4cd8fa0f8fb7a11734d5894f1b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eaddd1509c30a8b25d513d6576e388aa2083d4cd8fa0f8fb7a11734d5894f1b3","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/additionalProperties"]},
"group#e88d4c09f531964551cfeb0bf42abd5693d5c40a3b8e19bebbf15d4a0743f625":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e88d4c09f531964551cfeb0bf42abd5693d5c40a3b8e19bebbf15d4a0743f625","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/properties/changed"]},
"group#527f4a671a5f2207b2ddee941dee7367163dca3dcc6533bb8b86bd3bab2594f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"527f4a671a5f2207b2ddee941dee7367163dca3dcc6533bb8b86bd3bab2594f2","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields"]},
"group#7383a70af72b4b91c84a8ec2106be2c2b4a85fa716705e5d0eb8e93e796e19d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7383a70af72b4b91c84a8ec2106be2c2b4a85fa716705e5d0eb8e93e796e19d6","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields/items"]},
"group#0b12d4b2b3fed0a0981c7cae6b5d8bc37717b3aa1c4d9f4543786551aff34eac":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_79","chunk_sha256":"59cf9a46d1d4f11a89eca20027935bd787de7ed759f4c93de2ce11b9a8f19b23","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"0b12d4b2b3fed0a0981c7cae6b5d8bc37717b3aa1c4d9f4543786551aff34eac","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/operation"]},
"group#5f6a4f67fc82076b70a9c4f80c4d9f4c61e87f9891b7d16ae362db3ae760b217":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_59","chunk_sha256":"d3dba4e776b6610647e73781f1f6bd0e86784c5e67c3775978e89c81c3ce5909","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5f6a4f67fc82076b70a9c4f80c4d9f4c61e87f9891b7d16ae362db3ae760b217","unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/properties/user"]},
"group#8ec7457bb9c68a8cfacc9214a2d0c4f1910dc85cd2a9cbd4bf0d9f009d5dc756":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8ec7457bb9c68a8cfacc9214a2d0c4f1910dc85cd2a9cbd4bf0d9f009d5dc756","unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args"]},
"group#28a8abc4c1bb35f9b6797904a28d17adaa6eab52c1f561660c2ba19a2e2c3008":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28a8abc4c1bb35f9b6797904a28d17adaa6eab52c1f561660c2ba19a2e2c3008","unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/additionalProperties"]},
"group#7f431f6ab3656e96e5ba66899a9b6132638c6fb63963270c0319060c4c46a00c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7f431f6ab3656e96e5ba66899a9b6132638c6fb63963270c0319060c4c46a00c","unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/properties/remove_files"]},
"group#a9d8b515c8643201787a9ef4b44e6c8eae493a720a8daccae875d07a45c7fef9":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"a9d8b515c8643201787a9ef4b44e6c8eae493a720a8daccae875d07a45c7fef9","unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args/properties/username"]},
"group#02b1ab9cbaded44e77f524c636b099666b6edf216ae29f5765d7679c0df607cd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"02b1ab9cbaded44e77f524c636b099666b6edf216ae29f5765d7679c0df607cd","unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns"]},
"group#cdbf43c36ed66bacf1208a57033ed3a12e41dc65a10d471bf0a6498d70d10eb0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cdbf43c36ed66bacf1208a57033ed3a12e41dc65a10d471bf0a6498d70d10eb0","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/additionalProperties"]},
"group#9ee9277c7b3454fd508a89963bc55eacb9bb90454a8806d0f10f4b83f4789071":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_be97d09f8f197b590c730942_structured-v3_37","chunk_sha256":"c88c2ecbb2e91449a326d14864234154c40b835cd41b82ed62b4f45350204bc4","source_sha256":"a7a58503ec51a834ddb1a061d11ae9679d14286f145a725890496aa3f1df5244","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/skills/compliance-mapping/examples/EU-GDPR.catalog.json","version_id":"ver_be97d09f8f197b590c730942"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"9ee9277c7b3454fd508a89963bc55eacb9bb90454a8806d0f10f4b83f4789071","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/deleted"]},
"group#b13932dbe9b49ae52e80b8f8e7a5a09820547190201ea1f4d3bd3fd8761dcef8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b13932dbe9b49ae52e80b8f8e7a5a09820547190201ea1f4d3bd3fd8761dcef8","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/provider_completed"]},
"group#ef93fecf1c2649116e39ae898f16dd759df7e02e39e87b1dfbb052d78d00bd7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef93fecf1c2649116e39ae898f16dd759df7e02e39e87b1dfbb052d78d00bd7e","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/remove_files_requested"]},
"group#84671c8be80db58d886977220fd00256833a6079d10c7075c729905a304460a5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"84671c8be80db58d886977220fd00256833a6079d10c7075c729905a304460a5","unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns/properties/uid"]},
"group#246ee91af4aa76bbc44bdf2580f584b9bba8d7a7d3e4a46f38cab9500743136d":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_351","chunk_sha256":"6b8e214800f4dab62d3dc06eef48c1835045a2b1160c69aa9a7224462708aaf8","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"246ee91af4aa76bbc44bdf2580f584b9bba8d7a7d3e4a46f38cab9500743136d","unstructured":"yes","targets":["method_result:delete_user#/methods/delete_user/returns/properties/username"]},
"group#4a400ed0c04fb0948c3e6e0b4cc0fa4474441e5c45d1f01b8aa115b2273b68c5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a400ed0c04fb0948c3e6e0b4cc0fa4474441e5c45d1f01b8aa115b2273b68c5","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args"]},
"group#f50ffc3a6974b43602fda3a7621552a412cea7c8e91c34dad57e724a3c3a45c7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f50ffc3a6974b43602fda3a7621552a412cea7c8e91c34dad57e724a3c3a45c7","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/additionalProperties"]},
"group#e2d27fe96e4e54ba80ba78333fdf5fe6b09f4086015159e888a7009cbd5e8fd9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2d27fe96e4e54ba80ba78333fdf5fe6b09f4086015159e888a7009cbd5e8fd9","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type"]},
"group#b72a51237823d50a8ac8e233d2a24c5d6f445ef062f4663eeba2cb46129da5cd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b72a51237823d50a8ac8e233d2a24c5d6f445ef062f4663eeba2cb46129da5cd","unstructured":"unresolved","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/0"]},
"group#1808945b62f56d524bcf4e30cb0b73552c07addbf045d4945389dab4c10722b9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1808945b62f56d524bcf4e30cb0b73552c07addbf045d4945389dab4c10722b9","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/1"]},
"group#cbd1e9e2e79730769c7d984752f6ac7ab0130fcc8bddd775a118be6a59de7c29":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"cbd1e9e2e79730769c7d984752f6ac7ab0130fcc8bddd775a118be6a59de7c29","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/include_system_accounts"]},
"group#854897a94e8eca42656a0fe8279f1f9ae1f2edd5e6b0674547e2cccca5d377c3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"854897a94e8eca42656a0fe8279f1f9ae1f2edd5e6b0674547e2cccca5d377c3","unstructured":"unresolved","targets":["method_result:list_users#/methods/list_users/returns"]},
"group#5bddec56a8c627660fec03d5cdb6dc045fa57dbfb5637ded161ea21659129350":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bddec56a8c627660fec03d5cdb6dc045fa57dbfb5637ded161ea21659129350","unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/additionalProperties"]},
"group#30fe97949531880dd043d62c7adbec48becee7d90d021040c758208c82a2c26d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30fe97949531880dd043d62c7adbec48becee7d90d021040c758208c82a2c26d","unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/exhaustive"]},
"group#a2b59d50b2e4c356db977d10916dac327b6e3d4901b9f6875472813ac5df4277":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a2b59d50b2e4c356db977d10916dac327b6e3d4901b9f6875472813ac5df4277","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/scope"]},
"group#fd3e6423ffdf8168e2981eb2d6c8afd508edc7df5512d0d973b15c281fc5ae29":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fd3e6423ffdf8168e2981eb2d6c8afd508edc7df5512d0d973b15c281fc5ae29","unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/total"]},
"group#6cd67c3cbe6f52cd25a133280b2ce75d04b0efe2804e6f7162897b4758f4e1b6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_234","chunk_sha256":"f1d64cc6904fd64328cc9d22fbc8c78733cde2e375307c93977a422e77c8eb9d","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"6cd67c3cbe6f52cd25a133280b2ce75d04b0efe2804e6f7162897b4758f4e1b6","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users"]},
"group#64b8c89467b3677c05a0502f29b66ac0e12e31885e8e31b85de959ef91fc5ba4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64b8c89467b3677c05a0502f29b66ac0e12e31885e8e31b85de959ef91fc5ba4","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users/items"]},
"group#932cf3ac612a3b9423a86429a14a30031fb27f807a551111229ba0b518042127":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"932cf3ac612a3b9423a86429a14a30031fb27f807a551111229ba0b518042127","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args"]},
"group#4eb9529be9c540c21f8838241fc7f5cfdb22f5d82162b74131970a96478cec02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4eb9529be9c540c21f8838241fc7f5cfdb22f5d82162b74131970a96478cec02","unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/additionalProperties"]},
"group#60e82f02210370e9fc6215f454f4654a8902fbbb21614af8dae7b6f355f99ec6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60e82f02210370e9fc6215f454f4654a8902fbbb21614af8dae7b6f355f99ec6","unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type"]},
"group#21cb8449ca4d30afc0df7120475a7d2cd137a539f7fc55fc8438d0d2af6bab11":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"21cb8449ca4d30afc0df7120475a7d2cd137a539f7fc55fc8438d0d2af6bab11","unstructured":"unresolved","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/0"]},
"group#38a932c01c86a6e0fc2a20962fce6f28fd95c8417b83ad4ea680e5d861b82215":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38a932c01c86a6e0fc2a20962fce6f28fd95c8417b83ad4ea680e5d861b82215","unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/1"]},
"group#44b3c91f64dcc5c22bf523d5913b242cb1eab72282d3ee375e1acdcc3d6f37fc":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"44b3c91f64dcc5c22bf523d5913b242cb1eab72282d3ee375e1acdcc3d6f37fc","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/real_name"]},
"group#1b4bcc1c11e06b92bb4e9eccc44fc06031112b88f28f521d1c1e887438b192dc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1b4bcc1c11e06b92bb4e9eccc44fc06031112b88f28f521d1c1e887438b192dc","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/shell"]},
"group#0b1cc993584d424099e3fb3ae4593de21c87bc3aa36b6718b3426b8b918264fe":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b1cc993584d424099e3fb3ae4593de21c87bc3aa36b6718b3426b8b918264fe","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/username"]},
"group#6e6ae7bcd8a8a4284ab36ed9c2708e44e9763e7a33c6f41125b2763aafe01dce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e6ae7bcd8a8a4284ab36ed9c2708e44e9763e7a33c6f41125b2763aafe01dce","unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns"]},
"group#61d7b0679fa56d931d670c33d67a8e704fcf960fff5b85c0adf1f161f3b3d541":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61d7b0679fa56d931d670c33d67a8e704fcf960fff5b85c0adf1f161f3b3d541","unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/additionalProperties"]},
"group#7e7f22cf2e563738b1396d1b22756ec7b0d3bcd536b9d5cc5d6329c002f26800":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_787","chunk_sha256":"205a9a44df80dde4bab25ea4b1de0ac2f92ef8949e0f8f6dc5c3e41e470c30bb","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"7e7f22cf2e563738b1396d1b22756ec7b0d3bcd536b9d5cc5d6329c002f26800","unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed"]},
"group#774d7c16f597ab166ca62ddcd680b623c290e088081fe991f8632170bafba0f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"774d7c16f597ab166ca62ddcd680b623c290e088081fe991f8632170bafba0f1","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields"]},
"group#70b52b92fe81c0259056d803436c3c47fa8f6040c3b4ddf3304b9e919b41f4e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"70b52b92fe81c0259056d803436c3c47fa8f6040c3b4ddf3304b9e919b41f4e1","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields/items"]},
"group#5c9bb7bc5a8f7c4e0e914d8076b59ebec5b2b353c0d4d08f4c8cc4786dd123d9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"5c9bb7bc5a8f7c4e0e914d8076b59ebec5b2b353c0d4d08f4c8cc4786dd123d9","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/operation"]},
"group#470e7d6c6a9a260642e46d74cfe4b2d4878d5c7c7cd8ee2a2418646199737a67":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"470e7d6c6a9a260642e46d74cfe4b2d4878d5c7c7cd8ee2a2418646199737a67","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/user"]}
}"####,
    }
}
// End source-owned Jev field context.
