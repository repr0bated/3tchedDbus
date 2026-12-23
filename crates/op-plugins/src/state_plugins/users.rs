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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[1330,340]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0b973536ca6f71380a414a76ac19166fbc2a7029e082f365162c0bd152313a94","st":[72,980,3],"unstructured":"unresolved","semantic_type_hint":"user_identifier"} */ pub uid: u64,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"5cfd3481d39cf9e1d97cb61b0a7d5bc91c619566758c7fa9c171ccba5aee6223","st":[73,960,1],"unstructured":"yes","semantic_type_hint":"username"} */ pub username: String,
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"a1f1daa1d4efcc02e0caa2d80e41a794d232ca7caef333a63c621f4addd1695a","st":[48,880,3],"unstructured":"yes","semantic_type_hint":"person_name"} */ pub real_name: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3f9490cbbc93093902d72d39c75e638af426d257e27dd6b5887480eaa6240fe1","st":[59,870,3],"unstructured":"unresolved","semantic_type_hint":"schema_reference"} */ pub account_type: AccountType,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"176b8351d5c292dd0288c9b959f9b7b7e0ad87d38a52b319da5528e072cb604d","st":[22,780,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ pub shell: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1934ffc9317cdd9af5f7cf5007d3c0f7bc6095d56a6dc1a0f0556f06dd6ec1fe","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub system_account: bool,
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
"group#0b973536ca6f71380a414a76ac19166fbc2a7029e082f365162c0bd152313a94":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[1330,340]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0b973536ca6f71380a414a76ac19166fbc2a7029e082f365162c0bd152313a94","st":[72,980,3],"unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/uid","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/uid","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/uid"]},
"group#5cfd3481d39cf9e1d97cb61b0a7d5bc91c619566758c7fa9c171ccba5aee6223":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_818","chunk_sha256":"1d85c1286769f808c3a5c1e9f987eeebb704028dd0f86dd1d131f9abb19a4a14","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"5cfd3481d39cf9e1d97cb61b0a7d5bc91c619566758c7fa9c171ccba5aee6223","st":[73,960,1],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/username","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/username","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/username"]},
"group#a1f1daa1d4efcc02e0caa2d80e41a794d232ca7caef333a63c621f4addd1695a":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_813","chunk_sha256":"e5fd43cf4f85be63eca496475b921195efa4c69f73807bc103ba272f79f19f95","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"a1f1daa1d4efcc02e0caa2d80e41a794d232ca7caef333a63c621f4addd1695a","st":[48,880,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/real_name","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/real_name","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/real_name"]},
"group#3f9490cbbc93093902d72d39c75e638af426d257e27dd6b5887480eaa6240fe1":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":940,"context":"identity_access","pii":[310,690]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3f9490cbbc93093902d72d39c75e638af426d257e27dd6b5887480eaa6240fe1","st":[59,870,3],"unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/account_type","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/account_type","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/account_type"]},
"group#176b8351d5c292dd0288c9b959f9b7b7e0ad87d38a52b319da5528e072cb604d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[460,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"176b8351d5c292dd0288c9b959f9b7b7e0ad87d38a52b319da5528e072cb604d","st":[22,780,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/shell","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/shell","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/shell"]},
"group#1934ffc9317cdd9af5f7cf5007d3c0f7bc6095d56a6dc1a0f0556f06dd6ec1fe":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_3293d95ea9451e8e3a6ef8d0_structured-v3_3","chunk_sha256":"11d0244473aac1007b28e4dd00e16052a5017729a39aaba13f988a918d276ec5","source_sha256":"51745b9fe5f1da884f37a37bb4f3e1237e299276813b17fa0b888bef1826ebc8","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ac/ac-2.md","version_id":"ver_3293d95ea9451e8e3a6ef8d0"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1934ffc9317cdd9af5f7cf5007d3c0f7bc6095d56a6dc1a0f0556f06dd6ec1fe","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/properties/system_account","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/properties/system_account","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/properties/system_account"]},
"group#7a50df10dd7e6a8c2ed4e3afb5aeb00107ab763351137a1f4f1e3e1ef46d84e7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,1000],"pii":[360,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7a50df10dd7e6a8c2ed4e3afb5aeb00107ab763351137a1f4f1e3e1ef46d84e7","st":[66,410,3],"unstructured":"yes","targets":["state#/fields/list_scope"]},
"group#26c15a269ebbc28d8aa1ded08c608abe6102b90044769c9da6bb31e2494b3101":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[240,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"26c15a269ebbc28d8aa1ded08c608abe6102b90044769c9da6bb31e2494b3101","st":[66,260,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#70abbb91d88c4abcb6398f5e877f3677e91401ee6720c8635295ae8780e18c53":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"identity_access","ip":[10,990],"pii":[1440,480]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"70abbb91d88c4abcb6398f5e877f3677e91401ee6720c8635295ae8780e18c53","st":[65,1000,2],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args"]},
"group#14488f2704faa4b19cbf5b3699160d20072ff9c57078b21829127c93966aec96":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_139","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"14488f2704faa4b19cbf5b3699160d20072ff9c57078b21829127c93966aec96","st":[19,510,3],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/$defs/AccountType","method_input:list_users#/methods/list_users/args/$defs/AccountType","method_input:modify_user#/methods/modify_user/args/$defs/AccountType","method_result:create_user#/methods/create_user/returns/$defs/AccountType","method_result:list_users#/methods/list_users/returns/$defs/AccountType","method_result:modify_user#/methods/modify_user/returns/$defs/AccountType"]},
"group#1a180c9a8011a18521e8223d2a1e2c767c6029d564c8238ccb7223dad807d91d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a180c9a8011a18521e8223d2a1e2c767c6029d564c8238ccb7223dad807d91d","st":[58,1000,2],"unstructured":"no","targets":["method_input:create_user#/methods/create_user/args/additionalProperties"]},
"group#2eb8906e5cf6489654c6bf2bcf625c875a47dcebc3d3190c1a9d74f3c42131d6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_fe7910351279eba25ff49be3_structured-v2_68","chunk_sha256":"f6153c87d1678599194cfc117dda8ec0b2f691642ae1d06312b4a844fea56c5e","source_sha256":"1399db7af250941149d22c3d7070d7e5cc0d52c49a6d71ca17e2ea2f8539b3c3","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline-resolved-profile_catalog.json","version_id":"ver_fe7910351279eba25ff49be3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2eb8906e5cf6489654c6bf2bcf625c875a47dcebc3d3190c1a9d74f3c42131d6","st":[59,580,3],"unstructured":"unresolved","targets":["method_input:create_user#/methods/create_user/args/properties/account_type"]},
"group#82f78f7fcb39e6c67e7d83f878a758f1616bed9d4acb633e0d901e7d1612328b":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"82f78f7fcb39e6c67e7d83f878a758f1616bed9d4acb633e0d901e7d1612328b","st":[48,960,3],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/real_name"]},
"group#59455769dbfec7982ed38e2f2fc2331a58ab7f5f481df2fc9fad7d10c3e935cf":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59455769dbfec7982ed38e2f2fc2331a58ab7f5f481df2fc9fad7d10c3e935cf","st":[73,960,1],"unstructured":"yes","targets":["method_input:create_user#/methods/create_user/args/properties/username"]},
"group#8a9bb796dad80592aa2e3a015e2a642ea3c8f58dfddc91566c9bcad0481716e0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[10,990],"pii":[1350,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a9bb796dad80592aa2e3a015e2a642ea3c8f58dfddc91566c9bcad0481716e0","st":[65,1000,2],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns"]},
"group#35be51c600e0ffe107f3124cc969e995fa699e418c2da2894192117f561e6e77":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[10,990],"pii":[1890,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"35be51c600e0ffe107f3124cc969e995fa699e418c2da2894192117f561e6e77","st":[65,950,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord","method_result:list_users#/methods/list_users/returns/$defs/UserRecord","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord"]},
"group#ee306dce3d730bdbac2665827746d3a6600ddd55de022d1af85d0e96f1443364":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[20,990],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee306dce3d730bdbac2665827746d3a6600ddd55de022d1af85d0e96f1443364","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/$defs/UserRecord/additionalProperties","method_result:list_users#/methods/list_users/returns/$defs/UserRecord/additionalProperties","method_result:modify_user#/methods/modify_user/returns/$defs/UserRecord/additionalProperties"]},
"group#2b9b088b712faffb78e29ea46c4f0e1d635e70e0f0fbb292b3a8953c70b7c488":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[240,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2b9b088b712faffb78e29ea46c4f0e1d635e70e0f0fbb292b3a8953c70b7c488","st":[58,1000,2],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/additionalProperties"]},
"group#49beab532284aa2944fdeee175c28b500ac3e250ddfb37eb1d345fc12656666c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49beab532284aa2944fdeee175c28b500ac3e250ddfb37eb1d345fc12656666c","st":[1,1000,3],"unstructured":"no","targets":["method_result:create_user#/methods/create_user/returns/properties/changed"]},
"group#9fba3a67bab46f5cd59f2d6bbe46936afa27156a71d1de8c869ad0a6ae9fbed9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[10,990],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fba3a67bab46f5cd59f2d6bbe46936afa27156a71d1de8c869ad0a6ae9fbed9","st":[3,1000,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields"]},
"group#dc5534dd692108f26aa2b2b602f4d8edb2c0e09038f3685f08599a9eb7f0cdea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"identity_access","ip":[10,990],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dc5534dd692108f26aa2b2b602f4d8edb2c0e09038f3685f08599a9eb7f0cdea","st":[66,640,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/changed_fields/items"]},
"group#9ee281b7d8937f23d6bd9cee7b5913c5ec832b79aa5f93d499b981fef285782d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_79","chunk_sha256":"59cf9a46d1d4f11a89eca20027935bd787de7ed759f4c93de2ce11b9a8f19b23","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":470,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"9ee281b7d8937f23d6bd9cee7b5913c5ec832b79aa5f93d499b981fef285782d","st":[66,400,3],"unstructured":"yes","targets":["method_result:create_user#/methods/create_user/returns/properties/operation"]},
"group#4a03c5695ae17ae2d24203d206d07d0982e7deb9ee2d324a8acc80d74300ed72":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_59","chunk_sha256":"d3dba4e776b6610647e73781f1f6bd0e86784c5e67c3775978e89c81c3ce5909","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4a03c5695ae17ae2d24203d206d07d0982e7deb9ee2d324a8acc80d74300ed72","st":[65,920,3],"unstructured":"unresolved","targets":["method_result:create_user#/methods/create_user/returns/properties/user"]},
"group#372849b367597ffffb6bbd492483834e91efb624917880ea3020eb1a51c815a3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[10,990],"pii":[1030,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"372849b367597ffffb6bbd492483834e91efb624917880ea3020eb1a51c815a3","st":[65,1000,2],"unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args"]},
"group#ea46e4388ba3d0313af3b1128630762cec54fcc4d3e2c37e32e1e4c6aac389f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea46e4388ba3d0313af3b1128630762cec54fcc4d3e2c37e32e1e4c6aac389f3","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/additionalProperties"]},
"group#a4134df6fc7496a05c2bd5be440c52f2cf99db014af44d18b8b73e7a11827c55":{"direct_pii":"no","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"identity_access","decisions":{"direct_pii":[980,2000],"linkable_pii":[980,2000]},"ip":[0,1000],"pii":[40,980]},"rubric":"field-context-v5-semantic-choice","secret":"unresolved","semantic_role":"action","source_fingerprint":"a4134df6fc7496a05c2bd5be440c52f2cf99db014af44d18b8b73e7a11827c55","st":[1,1000,3],"unstructured":"no","targets":["method_input:delete_user#/methods/delete_user/args/properties/remove_files"]},
"group#82715efce499160c0c6085f30d6063ce27495a374327f3a3434b70aa794e472b":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"82715efce499160c0c6085f30d6063ce27495a374327f3a3434b70aa794e472b","st":[73,960,1],"unstructured":"yes","targets":["method_input:delete_user#/methods/delete_user/args/properties/username"]},
"group#487d7745ae6f7402dce19639ff5b714d929498739f0f5a0604b778237aa704aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"identity_access","ip":[10,990],"pii":[1140,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"487d7745ae6f7402dce19639ff5b714d929498739f0f5a0604b778237aa704aa","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns"]},
"group#18a07568b190f78cc49329cd5f86004a21ace861c0cdb11e25628ccca0ab5572":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"code_schema","ip":[10,990],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"18a07568b190f78cc49329cd5f86004a21ace861c0cdb11e25628ccca0ab5572","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/additionalProperties"]},
"group#801faddccb37468d33db2a7c9daa6934e2725d3624bc1b530dcb1470d6638d95":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_be97d09f8f197b590c730942_structured-v3_37","chunk_sha256":"c88c2ecbb2e91449a326d14864234154c40b835cd41b82ed62b4f45350204bc4","source_sha256":"a7a58503ec51a834ddb1a061d11ae9679d14286f145a725890496aa3f1df5244","source_uri":"https://raw.githubusercontent.com/oscal-compass/agentic-agile-authoring/bc0883cafab6067c25e05b65570c367a464c0e08/skills/compliance-mapping/examples/EU-GDPR.catalog.json","version_id":"ver_be97d09f8f197b590c730942"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":690,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"801faddccb37468d33db2a7c9daa6934e2725d3624bc1b530dcb1470d6638d95","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/deleted"]},
"group#b358d4ed0eba3cc2617d4c5128629fbead753cd57b78a72ee947164b83dda89b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"identity_access","ip":[0,1000],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b358d4ed0eba3cc2617d4c5128629fbead753cd57b78a72ee947164b83dda89b","st":[1,990,3],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/provider_completed"]},
"group#41e5b4f826d614d8c8ed25f999b696e70f43675a83e72c08f45749cac3fb1fca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"identity_access","ip":[0,1000],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41e5b4f826d614d8c8ed25f999b696e70f43675a83e72c08f45749cac3fb1fca","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete_user#/methods/delete_user/returns/properties/remove_files_requested"]},
"group#2b27c3891ab3be799abe4b8952b7030220aa3ccb6e4647b40cd3c2ea389ddbb6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[0,1000],"pii":[1120,340]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"2b27c3891ab3be799abe4b8952b7030220aa3ccb6e4647b40cd3c2ea389ddbb6","st":[72,990,3],"unstructured":"unresolved","targets":["method_result:delete_user#/methods/delete_user/returns/properties/uid"]},
"group#bcc0b542d971abe1950a65c25793b187d441f5c18d58187a271a7532c8bcec97":{"direct_pii":"yes","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_e823fd303d024a79cf4c1bfb_structured-v3_351","chunk_sha256":"6b8e214800f4dab62d3dc06eef48c1835045a2b1160c69aa9a7224462708aaf8","source_sha256":"fd68bad4c1fee98dd1b2511884b585fb1f14265d4c5693d0492a25dd66e73dde","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json","version_id":"ver_e823fd303d024a79cf4c1bfb"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"bcc0b542d971abe1950a65c25793b187d441f5c18d58187a271a7532c8bcec97","st":[73,960,1],"unstructured":"yes","targets":["method_result:delete_user#/methods/delete_user/returns/properties/username"]},
"group#7fccbb4907dc032e2fcd3be8bac83e31d8a371b5b7d1283f89173f48a05304e4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[20,990],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7fccbb4907dc032e2fcd3be8bac83e31d8a371b5b7d1283f89173f48a05304e4","st":[65,1000,2],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args"]},
"group#a7bbc2888c71dd577a8456b86f1e3b7be93fbba7079d56366aa3edea8517f1d2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7bbc2888c71dd577a8456b86f1e3b7be93fbba7079d56366aa3edea8517f1d2","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/additionalProperties"]},
"group#e05b17ad352c8bff3e18b0bc215c8fd60ce1bfc76523b2d897c01086151417c5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"identity_access","ip":[10,990],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e05b17ad352c8bff3e18b0bc215c8fd60ce1bfc76523b2d897c01086151417c5","st":[19,560,3],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type"]},
"group#a86c4cfeed3ddbbdb11c48f5c3ebb9f93f1b124be7dd561ee2bbb9fee071950a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"identity_access","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a86c4cfeed3ddbbdb11c48f5c3ebb9f93f1b124be7dd561ee2bbb9fee071950a","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/0"]},
"group#e0a00f521649a7657d4d2910d6f1260a12125851c31834ee77706a30fe26c3d4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e0a00f521649a7657d4d2910d6f1260a12125851c31834ee77706a30fe26c3d4","st":[40,1000,2],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/account_type/anyOf/1"]},
"group#e09105eb16e7b294d0079385fbaad2bcf906e05af5a0d459df5e160ba03ea33b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[0,1000],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e09105eb16e7b294d0079385fbaad2bcf906e05af5a0d459df5e160ba03ea33b","st":[1,1000,3],"unstructured":"no","targets":["method_input:list_users#/methods/list_users/args/properties/include_system_accounts"]},
"group#eaff4343f24c7fd429ede7fc5470e1e419f8be6727210ff85696fcaf43cb7a68":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[20,990],"pii":[1280,410]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eaff4343f24c7fd429ede7fc5470e1e419f8be6727210ff85696fcaf43cb7a68","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list_users#/methods/list_users/returns"]},
"group#141fa0da5c31c822229e3d0253944398e7b6dc0be0630cba21830dbfe6d7c6ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"141fa0da5c31c822229e3d0253944398e7b6dc0be0630cba21830dbfe6d7c6ac","st":[58,1000,2],"unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/additionalProperties"]},
"group#9c05e47dec880f43c0e5fccca81782f52c98c4621302b07befff1809f97ca317":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"identity_access","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c05e47dec880f43c0e5fccca81782f52c98c4621302b07befff1809f97ca317","st":[1,1000,3],"unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/exhaustive"]},
"group#0f607d412261ec0d2f48726d0d8ed939ebcc46ccff004a572a989c01073c6fd1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[10,990],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f607d412261ec0d2f48726d0d8ed939ebcc46ccff004a572a989c01073c6fd1","st":[66,580,3],"unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/scope"]},
"group#36241076d5734dd681f54441332f40036405d271977298783f6d2cbb4afbf73e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"36241076d5734dd681f54441332f40036405d271977298783f6d2cbb4afbf73e","st":[8,930,3],"unstructured":"no","targets":["method_result:list_users#/methods/list_users/returns/properties/total"]},
"group#317852baed46d49215aa28cbf904ddebe05d4271c055ff88db62e270717ceaca":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_234","chunk_sha256":"f1d64cc6904fd64328cc9d22fbc8c78733cde2e375307c93977a422e77c8eb9d","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":800,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"317852baed46d49215aa28cbf904ddebe05d4271c055ff88db62e270717ceaca","st":[3,990,3],"unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users"]},
"group#daf51819f1347f9487e85d379c747569b40829e0f8882a43ca8e6d1233d7ff26":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"identity_access","ip":[10,990],"pii":[1850,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"daf51819f1347f9487e85d379c747569b40829e0f8882a43ca8e6d1233d7ff26","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_users#/methods/list_users/returns/properties/users/items"]},
"group#1d58b84d11c6b8f8a0045585a20c580c4bf8ee244023227095ad4cef65c1f269":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[10,990],"pii":[1160,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d58b84d11c6b8f8a0045585a20c580c4bf8ee244023227095ad4cef65c1f269","st":[65,1000,2],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args"]},
"group#bb9b5ba38c4dfe80c2fd277365bb18d44e8abc762585e2c0c3d19c456d098502":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb9b5ba38c4dfe80c2fd277365bb18d44e8abc762585e2c0c3d19c456d098502","st":[58,1000,2],"unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/additionalProperties"]},
"group#5d82c05a7f2fc7191bd90e73b9954197b252b2ae4c361c1b0181413e3a74b785":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d82c05a7f2fc7191bd90e73b9954197b252b2ae4c361c1b0181413e3a74b785","st":[19,440,3],"unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type"]},
"group#b6466534fd7e6919a57ef388f00bc38fda54d385f08786d85ac341427f65c625":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6466534fd7e6919a57ef388f00bc38fda54d385f08786d85ac341427f65c625","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/0"]},
"group#7e5685e0322d843e044685a5e7c50824b7f41afaeb91ce4b8f68429d6c02cb96":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7e5685e0322d843e044685a5e7c50824b7f41afaeb91ce4b8f68429d6c02cb96","st":[40,1000,2],"unstructured":"no","targets":["method_input:modify_user#/methods/modify_user/args/properties/account_type/anyOf/1"]},
"group#fc581e548fa81b9eedeb25739c925c746a31e2a1d05f793ffe735cb47d594fc8":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"fc581e548fa81b9eedeb25739c925c746a31e2a1d05f793ffe735cb47d594fc8","st":[48,950,3],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/real_name"]},
"group#22bee5c17e630b63d8da24b8731f8bf0b4c2cf175c9aa06c5c871307a1211199":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[10,990],"pii":[220,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"22bee5c17e630b63d8da24b8731f8bf0b4c2cf175c9aa06c5c871307a1211199","st":[22,830,3],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/shell"]},
"group#6e6dfb0a72ad617b0a077a6dcffd2f003df55c492ab273c8b69e9d544a2c139e":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e6dfb0a72ad617b0a077a6dcffd2f003df55c492ab273c8b69e9d544a2c139e","st":[73,960,1],"unstructured":"yes","targets":["method_input:modify_user#/methods/modify_user/args/properties/username"]},
"group#7f0668c2dbca7a57852e05aba50c10bbec5d9a02a6496d073238dbedc930e12d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[1110,600]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7f0668c2dbca7a57852e05aba50c10bbec5d9a02a6496d073238dbedc930e12d","st":[65,1000,2],"unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns"]},
"group#5995e53cd5fb97525ca55301fefbe14512252136156db21bebb84bb223041bc3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5995e53cd5fb97525ca55301fefbe14512252136156db21bebb84bb223041bc3","st":[58,1000,2],"unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/additionalProperties"]},
"group#f0caac95c2aa11b72205e15d21584ba7f5724064c4caea2cfd44f672b689efa1":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_787","chunk_sha256":"205a9a44df80dde4bab25ea4b1de0ac2f92ef8949e0f8f6dc5c3e41e470c30bb","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"f0caac95c2aa11b72205e15d21584ba7f5724064c4caea2cfd44f672b689efa1","st":[1,1000,3],"unstructured":"no","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed"]},
"group#7916bf23201abc34ee48c1fee35d4aec7302d443f6ea35ccefabfda0607e8e0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"identity_access","ip":[10,990],"pii":[280,720]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7916bf23201abc34ee48c1fee35d4aec7302d443f6ea35ccefabfda0607e8e0b","st":[3,980,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields"]},
"group#83fedd9af2860cfc97854d668635a969066832435e75799633dbd92d86ce0086":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83fedd9af2860cfc97854d668635a969066832435e75799633dbd92d86ce0086","st":[66,690,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/changed_fields/items"]},
"group#7b99ccdb1165fe508e9a03e0908bff354d4a3d6e84bb39bd42411bf5c0339a37":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"workflow_operation","ip":[10,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7b99ccdb1165fe508e9a03e0908bff354d4a3d6e84bb39bd42411bf5c0339a37","st":[66,460,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/operation"]},
"group#80fb6a5db02dbdda8c381644800071b466d14ef0f18c5db6bda9dc3805c1624b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[2330,310]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80fb6a5db02dbdda8c381644800071b466d14ef0f18c5db6bda9dc3805c1624b","st":[59,600,3],"unstructured":"yes","targets":["method_result:modify_user#/methods/modify_user/returns/properties/user"]}
}"####,
    }
}
// End source-owned Jev field context.
