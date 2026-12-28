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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[1330,340]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"289d2226004a44252a5f8556348a005065182519faa8507d646bc759a0200f91","st":[72,980,3],"unstructured":"unresolved","semantic_type_hint":"user_identifier"} */ pub uid: u64,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"b1a48d8cb0651436caa2c0e94c4fedb70ebbed29ba90f6e482d4da36b27bec15","st":[73,960,1],"unstructured":"yes","semantic_type_hint":"username"} */ pub username: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e16caf581aacbd89bd967495062f8b0fe55de29416a504e0792c07096ee1334c","st":[48,880,3],"unstructured":"yes","semantic_type_hint":"person_name"} */ pub real_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3385cbb07cb5a6ba94b8fa6b84fa8bd1ea261f579aa0d0b3b6f4cc4a03def64f","st":[59,870,3],"unstructured":"unresolved","semantic_type_hint":"schema_reference"} */ pub account_type: AccountType,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2640dbbb1d4e72ffad3c5ba15490ed4b8d2369ff07d27615120da36ea541c1e1","st":[22,780,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1ba91743d5270f42d3ed233c29277ae99c108fc1ee8edfe507df03d6abb893c6","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub system_account: bool,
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
"group#289d2226004a44252a5f8556348a005065182519faa8507d646bc759a0200f91":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[1330,340]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"289d2226004a44252a5f8556348a005065182519faa8507d646bc759a0200f91","st":[72,980,3],"unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/uid","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/uid","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/uid"]},
"group#b1a48d8cb0651436caa2c0e94c4fedb70ebbed29ba90f6e482d4da36b27bec15":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"b1a48d8cb0651436caa2c0e94c4fedb70ebbed29ba90f6e482d4da36b27bec15","st":[73,960,1],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/username","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/username","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/username"]},
"group#e16caf581aacbd89bd967495062f8b0fe55de29416a504e0792c07096ee1334c":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"e16caf581aacbd89bd967495062f8b0fe55de29416a504e0792c07096ee1334c","st":[48,880,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/real_name","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/real_name","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/real_name"]},
"group#3385cbb07cb5a6ba94b8fa6b84fa8bd1ea261f579aa0d0b3b6f4cc4a03def64f":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3385cbb07cb5a6ba94b8fa6b84fa8bd1ea261f579aa0d0b3b6f4cc4a03def64f","st":[59,870,3],"unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/account_type","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/account_type","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/account_type"]},
"group#2640dbbb1d4e72ffad3c5ba15490ed4b8d2369ff07d27615120da36ea541c1e1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"2640dbbb1d4e72ffad3c5ba15490ed4b8d2369ff07d27615120da36ea541c1e1","st":[22,780,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/shell","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/shell","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/shell"]},
"group#1ba91743d5270f42d3ed233c29277ae99c108fc1ee8edfe507df03d6abb893c6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1ba91743d5270f42d3ed233c29277ae99c108fc1ee8edfe507df03d6abb893c6","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/system_account","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/system_account","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/system_account"]},
"group#6c9f584b841f7dd03e19ad1ee5a2110d2f23221790a4cd3bd1f4a18623f8a36a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,1000],"pii":[360,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c9f584b841f7dd03e19ad1ee5a2110d2f23221790a4cd3bd1f4a18623f8a36a","st":[66,410,3],"unstructured":"yes","targets":["state#/fields/list_scope"]},
"group#d1b56422062250e05bbace36a676fdd72a9b205934d39822a438672724b0cd5c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1b56422062250e05bbace36a676fdd72a9b205934d39822a438672724b0cd5c","st":[66,260,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#109f1cc24aec23225e49be46f774412c83e30ae28b02a761ed3ec73d8fcb1beb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[1440,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"109f1cc24aec23225e49be46f774412c83e30ae28b02a761ed3ec73d8fcb1beb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args"]},
"group#a5c37f80cbbd901e77d4134405159f2103fa6a5c48040ba6b48964a77968bafd":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"a5c37f80cbbd901e77d4134405159f2103fa6a5c48040ba6b48964a77968bafd","st":[19,510,3],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/$defs/AccountType","method_input:list_users#/methods/list_users/args/$defs/AccountType","method_input:modify_user#/methods/modify_user/args/$defs/AccountType","method_result:create_user#/methods/create_user/returns/$defs/AccountType","method_result:list_users#/methods/list_users/returns/$defs/AccountType","method_result:modify_user#/methods/modify_user/returns/$defs/AccountType"]},
"group#9c5edd8fd842f4b2bfa716a8ef53b9b61afcf2b9360f6a6cc41e7a5b05762310":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c5edd8fd842f4b2bfa716a8ef53b9b61afcf2b9360f6a6cc41e7a5b05762310","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_user#/methods/create_user/args/additionalProperties"]},
"group#31316b14287c59a7ab1f70bd81c333744db6ffe78de080933994296b38b536e9":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_68","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"31316b14287c59a7ab1f70bd81c333744db6ffe78de080933994296b38b536e9","st":[59,580,3],"unstructured":"unresolved","targets":["method_input:create_user#/methods/create_user/args/properties/account_type"]},
"group#298c2e8657b2e83735d14ad1baba096eac60d2e824bdc83c752bd29cfb33391d":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"298c2e8657b2e83735d14ad1baba096eac60d2e824bdc83c752bd29cfb33391d","st":[48,960,3],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/real_name"]},
"group#4ec25aa9016a4811ed5d1bb525d4e347d3f2655e179f2dd39e4ed25f63c75a84":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ec25aa9016a4811ed5d1bb525d4e347d3f2655e179f2dd39e4ed25f63c75a84","st":[73,960,1],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/username"]},
"group#cf9979e2f237ac560515982da79fb5af4706ae1e1f9e800b7deb85d4d850cb6a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[10,990],"pii":[1350,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cf9979e2f237ac560515982da79fb5af4706ae1e1f9e800b7deb85d4d850cb6a","st":[65,1000,2],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns"]},
"group#a6dc59ee0715eae0ac7076ecc1477d67825887dd53298060ab689423c7c9b8a1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[10,990],"pii":[1890,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a6dc59ee0715eae0ac7076ecc1477d67825887dd53298060ab689423c7c9b8a1","st":[65,950,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord","method_result:list_users#/methods/list_users/returns/$defs/UserRecord","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord"]},
"group#0d0870e581fc11d3e6be7197840f5618ad1c440a7c581581ace89c5639c2e0a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d0870e581fc11d3e6be7197840f5618ad1c440a7c581581ace89c5639c2e0a4","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/additionalProperties","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/additionalProperties","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/additionalProperties"]},
"group#e4cef56a490c4a7662d9b9c0203dbfb3fc3b3ac05e6e3839d5190f9591abcdbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[240,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4cef56a490c4a7662d9b9c0203dbfb3fc3b3ac05e6e3839d5190f9591abcdbc","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/additionalProperties"]},
"group#f3116c6348a344f4cf9d27f890020e166cf616eea9e3df521c407da792a08ae6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3116c6348a344f4cf9d27f890020e166cf616eea9e3df521c407da792a08ae6","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/properties/changed"]},
"group#3cb8574f6585067b32761a483a53542bec6f3d54d7fddd1806d38b8e9d599a6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[10,990],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cb8574f6585067b32761a483a53542bec6f3d54d7fddd1806d38b8e9d599a6b","st":[3,1000,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields"]},
"group#83104ca854b98dcb7d143bae5bc86a9c93f27650de303934028b66549298e462":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"identity_access","ip":[10,990],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83104ca854b98dcb7d143bae5bc86a9c93f27650de303934028b66549298e462","st":[66,640,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields/items"]},
"group#0ff58b45cddb6976370d96cef7248f9ec34b904e06707eadcf0d437ac7067d7f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_79","chunk_sha256":"59cf9a46d1d4f11a89eca20027935bd787de7ed759f4c93de2ce11b9a8f19b23","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"0ff58b45cddb6976370d96cef7248f9ec34b904e06707eadcf0d437ac7067d7f","st":[66,400,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/operation"]},
"group#de8a4f3fa575e40bc8f20481832617f984f2d5a60a3e3deeb3cfa82480564288":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_59","chunk_sha256":"d3dba4e776b6610647e73781f1f6bd0e86784c5e67c3775978e89c81c3ce5909","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"de8a4f3fa575e40bc8f20481832617f984f2d5a60a3e3deeb3cfa82480564288","st":[65,920,3],"unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/properties/user"]},
"group#9caa0530c1b2a95db691949e4fd8fd5027a132b8e60398b1926bebe0764dc6c2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[10,990],"pii":[1030,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9caa0530c1b2a95db691949e4fd8fd5027a132b8e60398b1926bebe0764dc6c2","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args"]},
"group#e74f1d65144434cca4215b6a20c07fcefd110ce376320155c03e31b47adc39a6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e74f1d65144434cca4215b6a20c07fcefd110ce376320155c03e31b47adc39a6","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/additionalProperties"]},
"group#525caf480b4acafa2aa27013a5294f5da8aa16cd1f6892450d039b3abb8f4908":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","decisions":{"direct_pii":[980,2000],"linkable_pii":[980,2000]},"ip":[0,1000],"pii":[40,980]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"action","source_fingerprint":"525caf480b4acafa2aa27013a5294f5da8aa16cd1f6892450d039b3abb8f4908","st":[1,1000,3],"unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/properties/remove_files"]},
"group#1dcfb4ce033dde57feda84364f54c45d399a0f52ecbdf083309230e61347184c":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1dcfb4ce033dde57feda84364f54c45d399a0f52ecbdf083309230e61347184c","st":[73,960,1],"unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args/properties/username"]},
"group#95e97e46debd8e6d4a61af58306c08ede37eb99f361279eef6ea3b13badd97b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[10,990],"pii":[1140,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"95e97e46debd8e6d4a61af58306c08ede37eb99f361279eef6ea3b13badd97b4","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns"]},
"group#3409e42822653077552c13bd9efd0c7eb9e17cae75037ae3c47ee1c64cad996b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3409e42822653077552c13bd9efd0c7eb9e17cae75037ae3c47ee1c64cad996b","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/additionalProperties"]},
"group#9ec4817bf193b58764da11d17ac38e61c9aaf6c4b351aa7f9f9624a7cb019e52":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_be97d09f8f197b590c730942_structured-v3_37","chunk_sha256":"c88c2ecbb2e91449a326d14864234154c40b835cd41b82ed62b4f45350204bc4","source_sha256":"a7a58503ec51a834ddb1a061d11ae9679d14286f145a725890496aa3f1df5244","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/skills/compliance-mapping/examples/EU-GDPR.catalog.json","version_id":"ver_be97d09f8f197b590c730942"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":690,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"9ec4817bf193b58764da11d17ac38e61c9aaf6c4b351aa7f9f9624a7cb019e52","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/deleted"]},
"group#aa2716fda3d743feb2eeb73ceb5fc42cea2c85af227ba7e29d4c8065886ea0f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"aa2716fda3d743feb2eeb73ceb5fc42cea2c85af227ba7e29d4c8065886ea0f0","st":[1,990,3],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/provider_completed"]},
"group#7dab1e12a1a35df2ef3943cfbefb8c282c4b07288d3403da011b72ff6ef4c8de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7dab1e12a1a35df2ef3943cfbefb8c282c4b07288d3403da011b72ff6ef4c8de","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/remove_files_requested"]},
"group#4c5fed892a84389880ed9a529b1a17158b274764de26bea590508288942c1aca":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[1120,340]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"4c5fed892a84389880ed9a529b1a17158b274764de26bea590508288942c1aca","st":[72,990,3],"unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns/properties/uid"]},
"group#ced786b6ec59bfed8ffe90380e38de63669a7de9e7df866aef710eee8507a1c9":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_351","chunk_sha256":"6b8e214800f4dab62d3dc06eef48c1835045a2b1160c69aa9a7224462708aaf8","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"ced786b6ec59bfed8ffe90380e38de63669a7de9e7df866aef710eee8507a1c9","st":[73,960,1],"unstructured":"yes","targets":["method_result:delete_user#/methods/delete_user/returns/properties/username"]},
"group#2222cb40b73bbd5dad5235f1357627df629636987226c1a1bee6c94f6a1a78a9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,990],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2222cb40b73bbd5dad5235f1357627df629636987226c1a1bee6c94f6a1a78a9","st":[65,1000,2],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args"]},
"group#b360a073229922b46f8952ee1866557ff72b807cc4ca00cd42946ca9b4426114":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b360a073229922b46f8952ee1866557ff72b807cc4ca00cd42946ca9b4426114","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/additionalProperties"]},
"group#4d93fae5adda95efa6018933456ccf03bfce096157b0d4dca2bdae01cd8b6546":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d93fae5adda95efa6018933456ccf03bfce096157b0d4dca2bdae01cd8b6546","st":[19,560,3],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type"]},
"group#84d2469530c93c3f5747c09c897691788ccd64f3d0f0a71f68af9c5a2d35e578":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84d2469530c93c3f5747c09c897691788ccd64f3d0f0a71f68af9c5a2d35e578","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/0"]},
"group#299f78b0b5b4ff8aea3e225ba1405f93d7644a9d36c2df7f3ace10bebaa14067":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"299f78b0b5b4ff8aea3e225ba1405f93d7644a9d36c2df7f3ace10bebaa14067","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/1"]},
"group#c948e63a6f28afef867ac197bbf04b1df7f739eba795ca85ad70243f661aae10":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"c948e63a6f28afef867ac197bbf04b1df7f739eba795ca85ad70243f661aae10","st":[1,1000,3],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/include_system_accounts"]},
"group#c1a25658a0e72fff74f5e1721810e2f1d91852bee4bf3cd68fcd9c66db666d70":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,990],"pii":[1280,410]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c1a25658a0e72fff74f5e1721810e2f1d91852bee4bf3cd68fcd9c66db666d70","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_users#/methods/list_users/returns"]},
"group#16aff39e01bf2f3c2a1faea8d5c4863f1b3a2ed651f566559dcf67f850829027":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16aff39e01bf2f3c2a1faea8d5c4863f1b3a2ed651f566559dcf67f850829027","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/additionalProperties"]},
"group#38f025d9ab36dbcc4d514ad5d253402c38bf2bca759fe10f9ab3c1c8a1af1496":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"identity_access","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"38f025d9ab36dbcc4d514ad5d253402c38bf2bca759fe10f9ab3c1c8a1af1496","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/exhaustive"]},
"group#6c348c33190f55d700e14aff53905e7e3ca522f15ba6c27fd9136ef0c9cd7d20":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c348c33190f55d700e14aff53905e7e3ca522f15ba6c27fd9136ef0c9cd7d20","st":[66,580,3],"unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/scope"]},
"group#f177ce7ded0a3e143d859f6918959b165818f371df03d862c7fef65d75b1c4ba":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f177ce7ded0a3e143d859f6918959b165818f371df03d862c7fef65d75b1c4ba","st":[8,930,3],"unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/total"]},
"group#e9d9cb97687cc7ed7e0d08d3ffff21768b35dcae018956a5a706df1d36f8eddb":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_234","chunk_sha256":"f1d64cc6904fd64328cc9d22fbc8c78733cde2e375307c93977a422e77c8eb9d","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"e9d9cb97687cc7ed7e0d08d3ffff21768b35dcae018956a5a706df1d36f8eddb","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users"]},
"group#16a96cabc5e99e607c773ca03a635e24f12f1c8b76945cd9c543a4eb64d86e9b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"identity_access","ip":[10,990],"pii":[1850,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16a96cabc5e99e607c773ca03a635e24f12f1c8b76945cd9c543a4eb64d86e9b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users/items"]},
"group#a39ac524200d745b3cef7054d32fc846b2ed3510bc258b5c671d2de10c7b41eb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,990],"pii":[1160,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a39ac524200d745b3cef7054d32fc846b2ed3510bc258b5c671d2de10c7b41eb","st":[65,1000,2],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args"]},
"group#d2e1903338caf0f7500bcf0267e186ebed03f9e82d91a90e8b2e7a718a31eb0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d2e1903338caf0f7500bcf0267e186ebed03f9e82d91a90e8b2e7a718a31eb0c","st":[58,1000,2],"unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/additionalProperties"]},
"group#bae486aec3144a7c82bc5594c3fc6d4ec53eb68f4c05d8384ebb2ae14c8f4625":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bae486aec3144a7c82bc5594c3fc6d4ec53eb68f4c05d8384ebb2ae14c8f4625","st":[19,440,3],"unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type"]},
"group#592b828f498e6d4b90e93a19f75e26e308e6584cbfae4b7e3f5e7f3848c964e1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"592b828f498e6d4b90e93a19f75e26e308e6584cbfae4b7e3f5e7f3848c964e1","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/0"]},
"group#d683674f86d394cb41e8be64b688251e642b2293d663741194250c794a01cd37":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d683674f86d394cb41e8be64b688251e642b2293d663741194250c794a01cd37","st":[40,1000,2],"unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/1"]},
"group#8b81e34b49eb3c94bdf2f2609e7ff1f6a2be0ac017d67814dd4774d71b0d9a46":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8b81e34b49eb3c94bdf2f2609e7ff1f6a2be0ac017d67814dd4774d71b0d9a46","st":[48,950,3],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/real_name"]},
"group#d2887fd6db3aee250bb745de1a8f5281e33ded70b425e46f34658a3d5998ad77":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[10,990],"pii":[220,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d2887fd6db3aee250bb745de1a8f5281e33ded70b425e46f34658a3d5998ad77","st":[22,830,3],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/shell"]},
"group#307471a93e509053e309707471633ec37ede7a2e7fc3cbd4f007514e5d3d82e5":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"307471a93e509053e309707471633ec37ede7a2e7fc3cbd4f007514e5d3d82e5","st":[73,960,1],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/username"]},
"group#d1a877a9403918df34283439a0c3b4003f67b8f9348f3311882d488f4f496d6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[1110,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1a877a9403918df34283439a0c3b4003f67b8f9348f3311882d488f4f496d6b","st":[65,1000,2],"unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns"]},
"group#f3c383397dcdc890c25c2eca189390f13c3f7eaaf94b271c4e6b6b1dc736f911":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f3c383397dcdc890c25c2eca189390f13c3f7eaaf94b271c4e6b6b1dc736f911","st":[58,1000,2],"unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/additionalProperties"]},
"group#a34a6e826c3853be6eeff53ba51b0aad0e5e30318e995470206b8df932d2e42b":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_787","chunk_sha256":"205a9a44df80dde4bab25ea4b1de0ac2f92ef8949e0f8f6dc5c3e41e470c30bb","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"a34a6e826c3853be6eeff53ba51b0aad0e5e30318e995470206b8df932d2e42b","st":[1,1000,3],"unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed"]},
"group#ad374b0bb100b1492a112b5fd01f66e1d9cbd03b11857444c491269a9629c5a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"identity_access","ip":[10,990],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad374b0bb100b1492a112b5fd01f66e1d9cbd03b11857444c491269a9629c5a3","st":[3,980,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields"]},
"group#75b44ec4196a6eaf0490dc0b784062e2030871d89c59facf600a5ea5f7e28606":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75b44ec4196a6eaf0490dc0b784062e2030871d89c59facf600a5ea5f7e28606","st":[66,690,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields/items"]},
"group#814fdf348754f0ca591ad70d026bafce437355bf295c8188c39dfc2b6f61d959":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"814fdf348754f0ca591ad70d026bafce437355bf295c8188c39dfc2b6f61d959","st":[66,460,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/operation"]},
"group#0bd6ebe017090a97037d4bf13b980c556f1d69453d72f5a493e38e65e19874b3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[2330,310]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0bd6ebe017090a97037d4bf13b980c556f1d69453d72f5a493e38e65e19874b3","st":[59,600,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/user"]}
}"####,
    }
}
// End source-owned Jev field context.
