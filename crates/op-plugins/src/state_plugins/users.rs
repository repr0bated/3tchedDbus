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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[1330,340]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b43a96b4dd8985ee125e00b965438903bea2f0afbf4cb62d9bcf51ef6f807ca3","unstructured":"unresolved"} */ pub uid: u64,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"edfb29311bbb903b3cd4d98ee7b7271b1246a438962ac2df23ae01a87908ea28","unstructured":"yes"} */ pub username: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"97f23c1b225ade64b3fd3bac156be198742d8e26ea1aee8c81e655149ad205c5","unstructured":"yes"} */ pub real_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"26df8c05eb3a30438c51e11fc1423ddc3adecb10fd32006dc96b0eae246aa9bf","unstructured":"unresolved"} */ pub account_type: AccountType,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8af11c975a954734fdc48de3c0c8d17891ad6090ee2aa917cb4c10b3b7c5136b","unstructured":"yes"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f1627b1669c8215528e50ed14fd4205478187943df97a9a1162f0ef8d8948534","unstructured":"no"} */ pub system_account: bool,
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
"group#b43a96b4dd8985ee125e00b965438903bea2f0afbf4cb62d9bcf51ef6f807ca3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[1330,340]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b43a96b4dd8985ee125e00b965438903bea2f0afbf4cb62d9bcf51ef6f807ca3","unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/uid","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/uid","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/uid"]},
"group#edfb29311bbb903b3cd4d98ee7b7271b1246a438962ac2df23ae01a87908ea28":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"edfb29311bbb903b3cd4d98ee7b7271b1246a438962ac2df23ae01a87908ea28","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/username","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/username","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/username"]},
"group#97f23c1b225ade64b3fd3bac156be198742d8e26ea1aee8c81e655149ad205c5":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"97f23c1b225ade64b3fd3bac156be198742d8e26ea1aee8c81e655149ad205c5","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/real_name","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/real_name","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/real_name"]},
"group#26df8c05eb3a30438c51e11fc1423ddc3adecb10fd32006dc96b0eae246aa9bf":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"26df8c05eb3a30438c51e11fc1423ddc3adecb10fd32006dc96b0eae246aa9bf","unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/account_type","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/account_type","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/account_type"]},
"group#8af11c975a954734fdc48de3c0c8d17891ad6090ee2aa917cb4c10b3b7c5136b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8af11c975a954734fdc48de3c0c8d17891ad6090ee2aa917cb4c10b3b7c5136b","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/shell","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/shell","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/shell"]},
"group#f1627b1669c8215528e50ed14fd4205478187943df97a9a1162f0ef8d8948534":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f1627b1669c8215528e50ed14fd4205478187943df97a9a1162f0ef8d8948534","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/system_account","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/system_account","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/system_account"]},
"group#fbed412ca2e78e706fa2192587f16b8c3b9d98b1ca61fa1ee8252813389bf99b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,1000],"pii":[360,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fbed412ca2e78e706fa2192587f16b8c3b9d98b1ca61fa1ee8252813389bf99b","unstructured":"yes","targets":["state#/fields/list_scope"]},
"group#a7e7ae902502b562869584177b01fb22272dcde1d9bef44cbac17c69835609b8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7e7ae902502b562869584177b01fb22272dcde1d9bef44cbac17c69835609b8","unstructured":"yes","targets":["state#/fields/provider"]},
"group#632fa7fb7f6241f19a2ba34c8f3274c6e8817b90befca614f75f99d3db658e30":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[1440,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"632fa7fb7f6241f19a2ba34c8f3274c6e8817b90befca614f75f99d3db658e30","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args"]},
"group#8e894cc57b712a3cf55effc97c7f1da52f4396917c1552e6a8c745ab3f07d9e7":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"8e894cc57b712a3cf55effc97c7f1da52f4396917c1552e6a8c745ab3f07d9e7","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/$defs/AccountType","method_input:list_users#/methods/list_users/args/$defs/AccountType","method_input:modify_user#/methods/modify_user/args/$defs/AccountType","method_result:create_user#/methods/create_user/returns/$defs/AccountType","method_result:list_users#/methods/list_users/returns/$defs/AccountType","method_result:modify_user#/methods/modify_user/returns/$defs/AccountType"]},
"group#7c1e918cb1f795998acdab591e4b1cbc34e0b4609049959045a151171d2025ce":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c1e918cb1f795998acdab591e4b1cbc34e0b4609049959045a151171d2025ce","unstructured":"no","targets":["method_input:create_user#/methods/create_user/args/additionalProperties"]},
"group#98e0995167c45fb97a53bb199c985bd2c38e3205eeafa5c01da1d058682288d4":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_68","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"98e0995167c45fb97a53bb199c985bd2c38e3205eeafa5c01da1d058682288d4","unstructured":"unresolved","targets":["method_input:create_user#/methods/create_user/args/properties/account_type"]},
"group#6758b6bf8e012094d4663edd8c01d2996a0406622a9d5c3d5850580e0469753a":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"6758b6bf8e012094d4663edd8c01d2996a0406622a9d5c3d5850580e0469753a","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/real_name"]},
"group#643900fe51c259a0dc16b83e99a7ab2a37b59e82c007c2c261c16467d751af2b":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"643900fe51c259a0dc16b83e99a7ab2a37b59e82c007c2c261c16467d751af2b","unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/username"]},
"group#011d97fe64625ec4ff25a320178212cb849049f616f0e1a8547fa9fd3b08eb7e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[10,990],"pii":[1350,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"011d97fe64625ec4ff25a320178212cb849049f616f0e1a8547fa9fd3b08eb7e","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns"]},
"group#34346bbb728a5d3467327a6ccab0d06413a27d6c5c0c4a2e5c498b3a514d1919":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[10,990],"pii":[1890,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"34346bbb728a5d3467327a6ccab0d06413a27d6c5c0c4a2e5c498b3a514d1919","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord","method_result:list_users#/methods/list_users/returns/$defs/UserRecord","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord"]},
"group#7773b34ca13136fd60dc868c15455a5b38db6bf22b0e79761d0b6be09a83fe29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7773b34ca13136fd60dc868c15455a5b38db6bf22b0e79761d0b6be09a83fe29","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/additionalProperties","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/additionalProperties","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/additionalProperties"]},
"group#a9c0a63a715a6e6f274bbfbd550302092a68066b132d46b35dd4478601383957":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[240,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a9c0a63a715a6e6f274bbfbd550302092a68066b132d46b35dd4478601383957","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/additionalProperties"]},
"group#ff2a81bd0dfb887de0a3ef706d4e859c216ca65b557b6e8c0dea9e6a843f344f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff2a81bd0dfb887de0a3ef706d4e859c216ca65b557b6e8c0dea9e6a843f344f","unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/properties/changed"]},
"group#c8e6bd4a37e29e095d0670787215d4daf81eb971c598236d94d126c8015ad39b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[10,990],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8e6bd4a37e29e095d0670787215d4daf81eb971c598236d94d126c8015ad39b","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields"]},
"group#0aa165700780bf15493afce0f2cf7a951a22df26f2820a0c2e5aa500cf37d107":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"identity_access","ip":[10,990],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0aa165700780bf15493afce0f2cf7a951a22df26f2820a0c2e5aa500cf37d107","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields/items"]},
"group#450693238a5bacd8ec9b65065f7193796fc809d611329cca27252f7c4b4f6e54":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_79","chunk_sha256":"59cf9a46d1d4f11a89eca20027935bd787de7ed759f4c93de2ce11b9a8f19b23","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"450693238a5bacd8ec9b65065f7193796fc809d611329cca27252f7c4b4f6e54","unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/operation"]},
"group#1c5a46c2a74a6cadec2946de09ad5a4be1f8a1e364bf0bf4843babb8e2470451":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_59","chunk_sha256":"d3dba4e776b6610647e73781f1f6bd0e86784c5e67c3775978e89c81c3ce5909","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1c5a46c2a74a6cadec2946de09ad5a4be1f8a1e364bf0bf4843babb8e2470451","unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/properties/user"]},
"group#022cb44636c28ae978f64d9b25608c628a6067c3bd4302aef17af9da1e719b6a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[10,990],"pii":[1030,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"022cb44636c28ae978f64d9b25608c628a6067c3bd4302aef17af9da1e719b6a","unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args"]},
"group#ecfa1e1c5e05ee6eef701b042e97a2a060ceaa8ce69f54f4f41222cdbd656b64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecfa1e1c5e05ee6eef701b042e97a2a060ceaa8ce69f54f4f41222cdbd656b64","unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/additionalProperties"]},
"group#aff054c57800834410f95dabfaa214d2e2c477f7dd41ea684e4f7254db80b6d5":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","decisions":{"direct_pii":[980,2000],"linkable_pii":[980,2000]},"ip":[0,1000],"pii":[40,980]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"action","source_fingerprint":"aff054c57800834410f95dabfaa214d2e2c477f7dd41ea684e4f7254db80b6d5","unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/properties/remove_files"]},
"group#776246b233df26bd4e481db244d96ae96468e102999219023e1e20593976d0df":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"776246b233df26bd4e481db244d96ae96468e102999219023e1e20593976d0df","unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args/properties/username"]},
"group#15e12bb087277de53dad63f316db4a322f1b82e7fc835124dcce4eb0c13fb0e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[10,990],"pii":[1140,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"15e12bb087277de53dad63f316db4a322f1b82e7fc835124dcce4eb0c13fb0e6","unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns"]},
"group#35d8c3f0590b9d43b54ae9bcc8aa7d4974188f072c05fb04b4adab741bc10bf0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35d8c3f0590b9d43b54ae9bcc8aa7d4974188f072c05fb04b4adab741bc10bf0","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/additionalProperties"]},
"group#55a5b6f41c39edb28ac72ffa1792621f85559ba089f7c5350a302e0276aa1fdb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_be97d09f8f197b590c730942_structured-v3_37","chunk_sha256":"c88c2ecbb2e91449a326d14864234154c40b835cd41b82ed62b4f45350204bc4","source_sha256":"a7a58503ec51a834ddb1a061d11ae9679d14286f145a725890496aa3f1df5244","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/skills/compliance-mapping/examples/EU-GDPR.catalog.json","version_id":"ver_be97d09f8f197b590c730942"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":690,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"55a5b6f41c39edb28ac72ffa1792621f85559ba089f7c5350a302e0276aa1fdb","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/deleted"]},
"group#334925de774586fcd1887f06fb67aa6f7d43d2de1027fb3d3229b77929e1693e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"334925de774586fcd1887f06fb67aa6f7d43d2de1027fb3d3229b77929e1693e","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/provider_completed"]},
"group#79c33c257fb13d962ceb5f779abd1dd82968734a7aa177c7c8a4a28bf5300de4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79c33c257fb13d962ceb5f779abd1dd82968734a7aa177c7c8a4a28bf5300de4","unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/remove_files_requested"]},
"group#9e5f2418b2facf55f512031edd34612bf586a6e4a4c3a39080cf62f8e88ea6f0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[1120,340]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9e5f2418b2facf55f512031edd34612bf586a6e4a4c3a39080cf62f8e88ea6f0","unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns/properties/uid"]},
"group#3593d7702f8a14493a30dcfd0eacf25feec8f2eb8be5d70b4c4f768d703506ff":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_351","chunk_sha256":"6b8e214800f4dab62d3dc06eef48c1835045a2b1160c69aa9a7224462708aaf8","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"3593d7702f8a14493a30dcfd0eacf25feec8f2eb8be5d70b4c4f768d703506ff","unstructured":"yes","targets":["method_result:delete_user#/methods/delete_user/returns/properties/username"]},
"group#a2861569e2be230cb240c53f4082542a4aedf87a3853f46c347e0fe45fce9651":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,990],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a2861569e2be230cb240c53f4082542a4aedf87a3853f46c347e0fe45fce9651","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args"]},
"group#9c70760be27292840009a8c81691cc5a190b3497bf681ee3daea20190b959c55":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c70760be27292840009a8c81691cc5a190b3497bf681ee3daea20190b959c55","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/additionalProperties"]},
"group#736f63afe0f422586d853fb97c5dbddc5561203356b9adb28a806942d5fdb26c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"736f63afe0f422586d853fb97c5dbddc5561203356b9adb28a806942d5fdb26c","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type"]},
"group#266e470db40aecef0185b6a72e68c6f582b50980533b88c12405c7e88be603ac":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"266e470db40aecef0185b6a72e68c6f582b50980533b88c12405c7e88be603ac","unstructured":"unresolved","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/0"]},
"group#259a49ac675a5112e66cfd33af9bab55e60623d1c217118faec9a4f9f6fa62f9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"259a49ac675a5112e66cfd33af9bab55e60623d1c217118faec9a4f9f6fa62f9","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/1"]},
"group#a17739e41da6d64d80cfd2513f26384391e09b53b25f43459dd2036f819c104a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a17739e41da6d64d80cfd2513f26384391e09b53b25f43459dd2036f819c104a","unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/include_system_accounts"]},
"group#c3a5c31055e1115111781589e88111f8c5911f0261d80149c9d17b8c681939d9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,990],"pii":[1280,410]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3a5c31055e1115111781589e88111f8c5911f0261d80149c9d17b8c681939d9","unstructured":"unresolved","targets":["method_result:list_users#/methods/list_users/returns"]},
"group#98009a22a9e0e4663c769a8390c6fa3f5eb3bd0c6155f894e33bcf4371c24ccb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98009a22a9e0e4663c769a8390c6fa3f5eb3bd0c6155f894e33bcf4371c24ccb","unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/additionalProperties"]},
"group#64ef71a9f0f1b4db7aa632e899a8af00fa763d8612f252a455ea095f748c26c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"identity_access","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64ef71a9f0f1b4db7aa632e899a8af00fa763d8612f252a455ea095f748c26c4","unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/exhaustive"]},
"group#e343d00f28e5db2975637211e54d9ccc35ca9baa94ac85ad74a312dc060d3cd4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e343d00f28e5db2975637211e54d9ccc35ca9baa94ac85ad74a312dc060d3cd4","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/scope"]},
"group#6c0e962e43f62d1706047535f410bdfd03a04b17e8b3775ff8927099f6d15554":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6c0e962e43f62d1706047535f410bdfd03a04b17e8b3775ff8927099f6d15554","unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/total"]},
"group#98bca9f2d2eedf1695c88324a37990e91164e7f9a650042161d1fcfdbac78d1e":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_234","chunk_sha256":"f1d64cc6904fd64328cc9d22fbc8c78733cde2e375307c93977a422e77c8eb9d","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"98bca9f2d2eedf1695c88324a37990e91164e7f9a650042161d1fcfdbac78d1e","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users"]},
"group#cce1dfd0b529f2820d9e8d9a17166e8bbc103cecce5308e8e643b61eaddca8cf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"identity_access","ip":[10,990],"pii":[1850,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cce1dfd0b529f2820d9e8d9a17166e8bbc103cecce5308e8e643b61eaddca8cf","unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users/items"]},
"group#dbf9a82104340eb4ef3cf5a52755a9cdd84241315bae539e5b6ac4f457507b6a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,990],"pii":[1160,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dbf9a82104340eb4ef3cf5a52755a9cdd84241315bae539e5b6ac4f457507b6a","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args"]},
"group#269353d29a6ca5cb42abf3fddea00a6fe08ddd6177422f0686eb0a76673e0666":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"269353d29a6ca5cb42abf3fddea00a6fe08ddd6177422f0686eb0a76673e0666","unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/additionalProperties"]},
"group#1d580e38237051926d64e92f4adf3d6b4f358e4eb7b24843dd1585bb023a093b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d580e38237051926d64e92f4adf3d6b4f358e4eb7b24843dd1585bb023a093b","unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type"]},
"group#55f75a56ea604d5df1e37c98a0f9ed00cc07bf93f1605c2c17f0db237f5dd084":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"55f75a56ea604d5df1e37c98a0f9ed00cc07bf93f1605c2c17f0db237f5dd084","unstructured":"unresolved","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/0"]},
"group#cc936bd744f758ec5da0313372fa47bc3770bf80529962544ff4a968becc2553":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc936bd744f758ec5da0313372fa47bc3770bf80529962544ff4a968becc2553","unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/1"]},
"group#56dd2659a7713925d8a86cdb047284697693d160ac8b4244238a7e3bcfd3986b":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"56dd2659a7713925d8a86cdb047284697693d160ac8b4244238a7e3bcfd3986b","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/real_name"]},
"group#6ff4b049ac817eec369f919578a5f9f0db81da9d3284d9cf885b8731a1d30f2f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[10,990],"pii":[220,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"6ff4b049ac817eec369f919578a5f9f0db81da9d3284d9cf885b8731a1d30f2f","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/shell"]},
"group#5d9b389af644c76b462898d96eee19ce6f0f8c6bc5a99ee9a9662b39951b00d0":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d9b389af644c76b462898d96eee19ce6f0f8c6bc5a99ee9a9662b39951b00d0","unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/username"]},
"group#dc64f10fb67c07055b6bd009500c7cef0dab57523ef9b80d9b9affd3e5dd1610":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[1110,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dc64f10fb67c07055b6bd009500c7cef0dab57523ef9b80d9b9affd3e5dd1610","unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns"]},
"group#4b327914be35ba92d982a078c5ca779d9e8435096e3b2d6fd80755ca69f66b0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b327914be35ba92d982a078c5ca779d9e8435096e3b2d6fd80755ca69f66b0f","unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/additionalProperties"]},
"group#7e7f22cf2e563738b1396d1b22756ec7b0d3bcd536b9d5cc5d6329c002f26800":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_787","chunk_sha256":"205a9a44df80dde4bab25ea4b1de0ac2f92ef8949e0f8f6dc5c3e41e470c30bb","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"7e7f22cf2e563738b1396d1b22756ec7b0d3bcd536b9d5cc5d6329c002f26800","unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed"]},
"group#4ca4708a3d4192e14cca8e750c9a305cdba8067a3cf01340a4fd116c0f998ce4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"identity_access","ip":[10,990],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ca4708a3d4192e14cca8e750c9a305cdba8067a3cf01340a4fd116c0f998ce4","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields"]},
"group#06ef86079d9631a686d03b469164f2817ad038f864a4632ea9f10cfdace6ef59":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06ef86079d9631a686d03b469164f2817ad038f864a4632ea9f10cfdace6ef59","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields/items"]},
"group#482dd75147b801669b6f028b5a3eee15dd0aa819e2846c8693393ea83c66572b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"482dd75147b801669b6f028b5a3eee15dd0aa819e2846c8693393ea83c66572b","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/operation"]},
"group#e6b863431277239b06ad0e7d5fdf39f50ccb6d9e6b54e3b85b0a974647121024":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[2330,310]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6b863431277239b06ad0e7d5fdf39f50ccb6d9e6b54e3b85b0a974647121024","unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/user"]}
}"####,
    }
}
// End source-owned Jev field context.
