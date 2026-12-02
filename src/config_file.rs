//! Versioned, secret-free runtime configuration and persistent path resolution.
//!
//! This module owns the YAML boundary for `config.yaml`. Authentication
//! material is deliberately kept in [`crate::auth::config`]; the two schemas
//! are parsed and validated independently before their references are joined.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
#[cfg(feature = "config-fixture")]
use std::sync::Arc;
#[cfg(feature = "config-fixture")]
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_yaml::{Mapping, Value};
use url::Url;
use yaml_rust2::parser::{Event, Parser, Tag};

use crate::auth::config::{AuthConfig, AuthConfigError};
#[cfg(feature = "config-fixture")]
use crate::host_opaque::{OpaqueError, OpaqueHostValue, OpaqueRegistry};

/// Persistent home directory name used when no override is configured.
pub const DEFAULT_AGENT_HOME_DIR: &str = ".rustscript-agent";
/// Name of the non-secret runtime configuration file.
pub const CONFIG_FILE_NAME: &str = "config.yaml";
/// Name of the credential and token lifecycle file.
pub const AUTH_FILE_NAME: &str = "auth.yaml";
/// Name of the cross-process auth lock file reserved by the auth store.
pub const AUTH_LOCK_FILE_NAME: &str = "auth.yaml.lock";
/// Name of the durable agent state database.
pub const STATE_FILE_NAME: &str = "state.db";

/// Maximum bytes read from `config.yaml` before parsing is attempted.
pub const MAX_CONFIG_YAML_BYTES: usize = 256 * 1024;
const MAX_OAUTH_PUBLIC_ENTRIES: usize = 32;
const MAX_OAUTH_PUBLIC_BYTES: usize = 2048;
/// Maximum YAML nesting depth accepted by either version-one document.
pub const MAX_YAML_DEPTH: usize = 16;
/// Maximum number of YAML scalar and collection nodes accepted by a document.
pub const MAX_YAML_NODES: usize = 4096;
/// Internal finite cap on estimated expanded `serde_yaml::Value` allocation bytes.
///
/// This shared cap is enforced before `serde_yaml::Value` construction for both
/// `config.yaml` and `auth.yaml`; aliases charge the complete anchored summary.
pub(crate) const MAX_YAML_EXPANDED_BYTES: usize = 8 * 1024 * 1024;

const YAML_VALUE_BYTES: usize = std::mem::size_of::<Value>();
const YAML_SEQUENCE_CONTAINER_BYTES: usize = YAML_VALUE_BYTES + std::mem::size_of::<Vec<Value>>();
const YAML_MAPPING_CONTAINER_BYTES: usize = YAML_VALUE_BYTES + std::mem::size_of::<Mapping>();
const YAML_SEQUENCE_ELEMENT_BYTES: usize = YAML_VALUE_BYTES;
const YAML_TAGGED_VALUE_BYTES: usize = YAML_VALUE_BYTES;

/// Resolved persistent paths for one agent home.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPaths {
    pub home: PathBuf,
    pub config: PathBuf,
    pub auth: PathBuf,
    pub auth_lock: PathBuf,
    pub state: PathBuf,
}

/// Compatibility name for callers that describe this as a path set.
pub type ConfigPaths = AgentPaths;

impl AgentPaths {
    /// Resolves `RUSTSCRIPT_AGENT_HOME`, or `$HOME/.rustscript-agent` when it
    /// is absent. The override applies to the complete home, never to an
    /// individual token, endpoint, or credential field.
    pub fn resolve() -> Result<Self, ConfigFileError> {
        let home = match std::env::var_os("RUSTSCRIPT_AGENT_HOME") {
            Some(value) if !value.is_empty() => PathBuf::from(value),
            Some(_) => {
                return Err(ConfigFileError::HomeInvalid {
                    reason: "RUSTSCRIPT_AGENT_HOME must not be empty".to_string(),
                    path: Some(PathBuf::new()),
                });
            }
            None => default_home_from_environment()?,
        };
        Self::from_home(home)
    }

    /// Builds all persistent paths below an explicitly selected home.
    pub fn from_home(home: impl AsRef<Path>) -> Result<Self, ConfigFileError> {
        let home = home.as_ref();
        validate_home_path(home)?;
        let home = home.to_path_buf();
        Ok(Self {
            config: home.join(CONFIG_FILE_NAME),
            auth: home.join(AUTH_FILE_NAME),
            auth_lock: home.join(AUTH_LOCK_FILE_NAME),
            state: home.join(STATE_FILE_NAME),
            home,
        })
    }

    pub fn config_path(&self) -> &Path {
        &self.config
    }

    pub fn auth_path(&self) -> &Path {
        &self.auth
    }
}

fn default_home_from_environment() -> Result<PathBuf, ConfigFileError> {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .ok_or_else(|| ConfigFileError::HomeUnavailable {
            variable: "HOME/USERPROFILE".to_string(),
        })?;
    if home.is_empty() {
        return Err(ConfigFileError::HomeInvalid {
            reason: "HOME/USERPROFILE must not be empty".to_string(),
            path: Some(PathBuf::new()),
        });
    }
    Ok(PathBuf::from(home).join(DEFAULT_AGENT_HOME_DIR))
}

fn validate_home_path(home: &Path) -> Result<(), ConfigFileError> {
    if home.as_os_str().is_empty() {
        return Err(ConfigFileError::HomeInvalid {
            reason: "agent home must not be empty".to_string(),
            path: Some(home.to_path_buf()),
        });
    }
    if home.is_relative() {
        return Err(ConfigFileError::HomeInvalid {
            reason: "agent home must be an absolute path".to_string(),
            path: Some(home.to_path_buf()),
        });
    }
    if home
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(ConfigFileError::HomeInvalid {
            reason: "agent home must not contain parent-directory components".to_string(),
            path: Some(home.to_path_buf()),
        });
    }
    Ok(())
}

/// Version-one `config.yaml` document.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    pub version: u32,
    #[serde(default)]
    pub agent: AgentSettings,
    #[serde(default)]
    pub model: ModelSettings,
    #[serde(default)]
    pub providers: BTreeMap<String, ProviderSettings>,
    #[serde(default)]
    pub workspaces: WorkspaceSettings,
    #[serde(default)]
    pub approvals: ApprovalSettings,
    #[serde(default)]
    pub compaction: CompactionSettings,
    /// Operator-owned local ACP harness launch table.
    ///
    /// This is host-private startup data: it is accepted from `config.yaml` and
    /// retained on the native side so the gateway can launch a trusted harness,
    /// but it is never serialized into the RSS-visible public config snapshot.
    /// An absent or empty table leaves the delegation capability disabled.
    #[serde(default, skip_serializing)]
    pub acp_harnesses: Vec<AcpHarnessSettings>,
}

/// Bounds of the operator-owned ACP harness launch table.
pub const MAX_ACP_HARNESSES: usize = 8;
pub const MAX_ACP_HARNESS_ID_BYTES: usize = 32;
pub const MAX_ACP_HARNESS_ARGUMENTS: usize = 32;
pub const MAX_ACP_HARNESS_ARGUMENT_BYTES: usize = 8 * 1024;

/// One local stdio ACP harness launch definition.
///
/// Only the logical ID and the exact argv are configurable. The definition is
/// executed directly (never through a shell) and no delegated task text is
/// ever spliced into it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AcpHarnessSettings {
    pub id: String,
    pub command: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    /// Opt in to the run-bound RSS read tools on supported hosts.
    #[serde(default)]
    pub forward_rss_tools: bool,
    /// Enables reviewed RSS write and process actions for this harness.
    #[serde(default)]
    pub forward_rss_actions: bool,
}

impl AcpHarnessSettings {
    /// Total bytes of the argument vector after the executable.
    pub fn argument_bytes(&self) -> usize {
        self.args.iter().map(String::len).sum()
    }
}

/// True when `id` is a valid bounded harness selector token.
pub fn valid_acp_harness_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ACP_HARNESS_ID_BYTES
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Compatibility name for the persisted non-secret document.
pub type RuntimeConfig = ConfigFile;

/// RSS-visible public envelope. Same document as [`ConfigFile`]; the alias
/// matches the Stage A snapshot contract name.
pub type BoundedPublicConfig = ConfigFile;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct AgentSettings {
    pub source: String,
    pub max_turns: u64,
    pub max_tool_calls: u64,
    pub max_tool_output_bytes: usize,
}

impl Default for AgentSettings {
    fn default() -> Self {
        Self {
            source: "bundled:coding".to_string(),
            max_turns: 64,
            max_tool_calls: 128,
            max_tool_output_bytes: 1024 * 1024,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ModelSettings {
    pub provider: String,
    pub model: String,
}

impl Default for ModelSettings {
    fn default() -> Self {
        Self {
            provider: "local-agent".to_string(),
            model: "local-agent".to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ProviderSettings {
    pub protocol: String,
    pub base_url: String,
    /// Optional administrator-owned native transport identity intent.
    pub transport_identity: Option<String>,
    /// A named credential reference. The token itself cannot be represented
    /// by this field because it is a string ID validated against auth.yaml.
    pub auth: Option<String>,
    pub oauth: Option<OAuthSettings>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct OAuthSettings {
    pub flow: Option<String>,
    pub issuer: Option<String>,
    pub client_id: Option<String>,
    pub device_user_code_path: Option<String>,
    pub device_poll_path: Option<String>,
    pub authorization_path: Option<String>,
    pub token_endpoint: Option<String>,
    pub redirect_uri: Option<String>,
    pub refresh_skew_seconds: u64,
    pub scopes: Option<Vec<String>>,
    pub authorization_parameters: Option<Vec<OAuthPublicQueryParameter>>,
}

/// One explicitly configured public authorization-query parameter.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OAuthPublicQueryParameter {
    pub name: String,
    pub value: String,
}

impl Default for OAuthSettings {
    fn default() -> Self {
        Self {
            flow: None,
            issuer: None,
            client_id: None,
            device_user_code_path: None,
            device_poll_path: None,
            authorization_path: None,
            token_endpoint: None,
            redirect_uri: None,
            refresh_skew_seconds: 120,
            scopes: None,
            authorization_parameters: None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct WorkspaceSettings {
    pub allowed_roots: Vec<PathBuf>,
    pub default: Option<PathBuf>,
    /// Explicitly named workspaces. The key is a bounded public selector
    /// token; RSS interprets `name:<key>` and native validates the path like
    /// any other trusted root path.
    pub named: BTreeMap<String, PathBuf>,
}

/// Bounds of one named-workspace selector key.
pub const MAX_NAMED_WORKSPACES: usize = 64;
pub const MAX_WORKSPACE_NAME_BYTES: usize = 64;

/// True when `name` is a valid named-workspace selector key.
pub fn valid_workspace_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_WORKSPACE_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct ApprovalSettings {
    pub read: String,
    pub write: String,
    pub process: String,
    pub reviewer: Option<String>,
    pub reviewer_model: Option<String>,
    pub allow_user_fallback: Option<bool>,
    pub required: Option<bool>,
}

impl Default for ApprovalSettings {
    fn default() -> Self {
        Self {
            read: "allow".to_string(),
            write: "ask".to_string(),
            process: "ask".to_string(),
            reviewer: None,
            reviewer_model: None,
            allow_user_fallback: None,
            required: None,
        }
    }
}

impl ApprovalSettings {
    pub fn validate(&self) -> Result<(), String> {
        if self
            .reviewer
            .as_deref()
            .is_some_and(|reviewer| !matches!(reviewer, "guardian" | "user" | "auto"))
        {
            return Err("approvals.reviewer must be guardian, user, or auto".to_string());
        }
        if let Some(model) = self.reviewer_model.as_deref()
            && (model.is_empty()
                || model.len() > 128
                || model.chars().any(char::is_control)
                || model.trim() != model)
        {
            return Err("approvals.reviewer_model must be a bounded model name".to_string());
        }
        if self.read == "ask" {
            return Err(
                "approvals.read ask is unsupported by the current native permission primitive"
                    .to_string(),
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct CompactionSettings {
    pub enabled: bool,
    pub max_context_messages: usize,
    pub retained_tail: usize,
}

impl Default for CompactionSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            max_context_messages: 120,
            retained_tail: 32,
        }
    }
}

/// Config and auth after both documents have passed their independent schema
/// checks and every provider credential reference has been resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadedConfig {
    pub paths: AgentPaths,
    pub config: ConfigFile,
    pub auth: AuthConfig,
}

impl ConfigFile {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigFileError> {
        let path = path.as_ref();
        let bytes = read_bounded_bytes(path, MAX_CONFIG_YAML_BYTES)
            .map_err(ConfigFileError::from_bounded_read)?;
        Self::from_yaml_bytes(path, &bytes)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(source: &str) -> Result<Self, ConfigFileError> {
        if source.len() > MAX_CONFIG_YAML_BYTES {
            return Err(ConfigFileError::FileTooLarge {
                path: PathBuf::from("<inline config.yaml>"),
                max_bytes: MAX_CONFIG_YAML_BYTES,
            });
        }
        Self::from_yaml_bytes(Path::new("<inline config.yaml>"), source.as_bytes())
    }

    pub fn load_from_home() -> Result<Self, ConfigFileError> {
        let paths = AgentPaths::resolve()?;
        Self::load(paths.config_path())
    }

    /// Loads the existing validated compaction settings, defaulting only when
    /// the config file is absent. Parse, validation, and I/O errors remain
    /// startup errors rather than silently selecting defaults.
    pub fn load_compaction_settings(
        path: impl AsRef<Path>,
    ) -> Result<CompactionSettings, ConfigFileError> {
        match Self::load(path) {
            Ok(config) => Ok(config.compaction),
            Err(ConfigFileError::MissingFile { .. }) => Ok(CompactionSettings::default()),
            Err(error) => Err(error),
        }
    }

    /// Production gateway producer for the existing home `config.yaml`.
    pub fn load_compaction_settings_from_home() -> Result<CompactionSettings, ConfigFileError> {
        let paths = AgentPaths::resolve()?;
        Self::load_compaction_settings(paths.config_path())
    }

    pub fn load_pair(paths: &AgentPaths) -> Result<LoadedConfig, ConfigFileError> {
        let config = Self::load(paths.config_path())?;
        let auth = AuthConfig::load(paths.auth_path()).map_err(ConfigFileError::Auth)?;
        config.validate_auth_references(&auth)?;
        Ok(LoadedConfig {
            paths: paths.clone(),
            config,
            auth,
        })
    }

    pub fn load_pair_from_home() -> Result<LoadedConfig, ConfigFileError> {
        let paths = AgentPaths::resolve()?;
        Self::load_pair(&paths)
    }

    pub fn validate_auth_references(&self, auth: &AuthConfig) -> Result<(), ConfigFileError> {
        for (provider_name, provider) in &self.providers {
            if let Some(credential_id) = provider.auth.as_deref() {
                let path = format!("providers.{provider_name}.auth");
                if !auth.credentials.contains_key(credential_id) {
                    return Err(ConfigFileError::InvalidAuthReference {
                        path,
                        credential_id: credential_id.to_string(),
                        reason: "credential ID is not present in auth.yaml".to_string(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Resolves one configured harness launch definition by logical ID.
    pub fn acp_harness(&self, id: &str) -> Option<&AcpHarnessSettings> {
        self.acp_harnesses.iter().find(|harness| harness.id == id)
    }

    /// Validates the bounded, host-private ACP harness launch table.
    ///
    /// Every entry is refused before startup when it could not be launched as
    /// an exact argv: unknown or duplicate IDs, relative executables, too many
    /// arguments or an oversized argument vector.
    fn validate_acp_harnesses(&self, source: &Path) -> Result<(), ConfigFileError> {
        if self.acp_harnesses.len() > MAX_ACP_HARNESSES {
            return Err(invalid_value(
                source,
                "acp_harnesses",
                "must contain at most 8 harnesses",
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (index, harness) in self.acp_harnesses.iter().enumerate() {
            let path = format!("acp_harnesses[{index}]");
            if !valid_acp_harness_id(&harness.id) {
                return Err(invalid_value(
                    source,
                    &format!("{path}.id"),
                    "must be a non-empty token of at most 32 ASCII alphanumeric, '-' or '_' bytes",
                ));
            }
            if !seen.insert(harness.id.clone()) {
                return Err(invalid_value(
                    source,
                    &format!("{path}.id"),
                    "duplicate harness id",
                ));
            }
            let command = harness.command.to_str().ok_or_else(|| {
                invalid_value(
                    source,
                    &format!("{path}.command"),
                    "must be a UTF-8 absolute path",
                )
            })?;
            if command.is_empty() || command.contains('\0') {
                return Err(invalid_value(
                    source,
                    &format!("{path}.command"),
                    "must be a non-empty absolute path",
                ));
            }
            if harness.command.is_relative() {
                return Err(invalid_value(
                    source,
                    &format!("{path}.command"),
                    "must be an absolute path",
                ));
            }
            if harness.args.len() > MAX_ACP_HARNESS_ARGUMENTS {
                return Err(invalid_value(
                    source,
                    &format!("{path}.args"),
                    "must contain at most 32 arguments",
                ));
            }
            for argument in &harness.args {
                if argument.contains('\0') {
                    return Err(invalid_value(
                        source,
                        &format!("{path}.args"),
                        "arguments must not contain NUL bytes",
                    ));
                }
            }
            if harness.argument_bytes() > MAX_ACP_HARNESS_ARGUMENT_BYTES {
                return Err(invalid_value(
                    source,
                    &format!("{path}.args"),
                    "argument bytes must not exceed 8192",
                ));
            }
        }
        Ok(())
    }

    fn from_yaml_bytes(path: &Path, bytes: &[u8]) -> Result<Self, ConfigFileError> {
        preflight_yaml(bytes).map_err(|error| ConfigFileError::from_yaml_preflight(path, error))?;
        let value: Value = parse_yaml_value(bytes).map_err(|_| ConfigFileError::MalformedYaml {
            path: path.to_path_buf(),
            message: "invalid YAML syntax".to_string(),
        })?;
        reject_secret_keys_recursive(path, &value, "root")?;
        validate_config_shape(path, &value)?;
        let config: Self =
            serde_yaml::from_value(value).map_err(|_| ConfigFileError::InvalidValue {
                path: path.to_path_buf(),
                field: "document".to_string(),
                message: "document does not match the config schema".to_string(),
            })?;
        config.validate(path)?;
        Ok(config)
    }

    fn validate(&self, source: &Path) -> Result<(), ConfigFileError> {
        if self.version != 1 {
            return Err(ConfigFileError::InvalidVersion {
                path: source.to_path_buf(),
                version: self.version,
            });
        }
        if self.agent.source.trim().is_empty() {
            return Err(ConfigFileError::InvalidValue {
                path: source.to_path_buf(),
                field: "agent.source".to_string(),
                message: "must not be blank".to_string(),
            });
        }
        if self.agent.max_turns == 0 || self.agent.max_turns > 1_000_000 {
            return Err(invalid_value(
                source,
                "agent.max_turns",
                "must be between 1 and 1000000",
            ));
        }
        if self.agent.max_tool_calls == 0 || self.agent.max_tool_calls > 10_000_000 {
            return Err(invalid_value(
                source,
                "agent.max_tool_calls",
                "must be between 1 and 10000000",
            ));
        }
        if self.agent.max_tool_output_bytes == 0
            || self.agent.max_tool_output_bytes > 64 * 1024 * 1024
        {
            return Err(invalid_value(
                source,
                "agent.max_tool_output_bytes",
                "must be between 1 and 67108864",
            ));
        }
        validate_visible(&self.model.provider, source, "model.provider")?;
        validate_visible(&self.model.model, source, "model.model")?;
        for (provider_name, provider) in &self.providers {
            validate_visible(provider_name, source, &format!("providers.{provider_name}"))?;
            validate_visible(
                &provider.protocol,
                source,
                &format!("providers.{provider_name}.protocol"),
            )?;
            if provider.base_url.trim().is_empty() {
                return Err(invalid_value(
                    source,
                    &format!("providers.{provider_name}.base_url"),
                    "must not be blank",
                ));
            }
            validate_provider_url(
                &provider.base_url,
                source,
                &format!("providers.{provider_name}.base_url"),
                false,
            )?;
            if let Some(auth) = provider.auth.as_deref() {
                validate_visible(auth, source, &format!("providers.{provider_name}.auth"))?;
            }
            if provider
                .transport_identity
                .as_deref()
                .is_some_and(|identity| identity != "codex_access_claim")
            {
                return Err(invalid_value(
                    source,
                    &format!("providers.{provider_name}.transport_identity"),
                    "must be absent or codex_access_claim",
                ));
            }
            if let Some(oauth) = provider.oauth.as_ref() {
                validate_oauth(source, provider_name, oauth)?;
            }
        }
        for (index, root) in self.workspaces.allowed_roots.iter().enumerate() {
            validate_absolute_workspace(
                root,
                source,
                &format!("workspaces.allowed_roots[{index}]"),
            )?;
        }
        if self.workspaces.named.len() > MAX_NAMED_WORKSPACES {
            return Err(invalid_value(
                source,
                "workspaces.named",
                "must contain at most 64 named workspaces",
            ));
        }
        for (name, path) in &self.workspaces.named {
            if !valid_workspace_name(name) {
                return Err(invalid_value(
                    source,
                    "workspaces.named",
                    "a named-workspace key must be 1..64 characters of [A-Za-z0-9_-]",
                ));
            }
            validate_absolute_workspace(path, source, &format!("workspaces.named.{name}"))?;
            if !self
                .workspaces
                .allowed_roots
                .iter()
                .any(|root| path.starts_with(root))
            {
                return Err(invalid_value(
                    source,
                    &format!("workspaces.named.{name}"),
                    "must be below one of workspaces.allowed_roots",
                ));
            }
        }
        if let Some(default) = self.workspaces.default.as_ref() {
            validate_absolute_workspace(default, source, "workspaces.default")?;
            if !self
                .workspaces
                .allowed_roots
                .iter()
                .any(|root| default.starts_with(root))
            {
                return Err(invalid_value(
                    source,
                    "workspaces.default",
                    "must be below one of workspaces.allowed_roots",
                ));
            }
        }
        for (field, value) in [
            ("approvals.read", self.approvals.read.as_str()),
            ("approvals.write", self.approvals.write.as_str()),
            ("approvals.process", self.approvals.process.as_str()),
        ] {
            if !matches!(value, "allow" | "ask" | "deny") {
                return Err(invalid_value(
                    source,
                    field,
                    "must be one of allow, ask, or deny",
                ));
            }
        }
        self.approvals
            .validate()
            .map_err(|reason| invalid_value(source, "approvals", &reason))?;
        if self.compaction.max_context_messages == 0 {
            return Err(invalid_value(
                source,
                "compaction.max_context_messages",
                "must be positive",
            ));
        }
        if self.compaction.retained_tail > self.compaction.max_context_messages {
            return Err(invalid_value(
                source,
                "compaction.retained_tail",
                "must not exceed max_context_messages",
            ));
        }
        self.validate_acp_harnesses(source)?;
        Ok(())
    }
}

impl std::str::FromStr for ConfigFile {
    type Err = ConfigFileError;

    fn from_str(source: &str) -> Result<Self, Self::Err> {
        ConfigFile::from_str(source)
    }
}

fn validate_oauth(
    source: &Path,
    provider_name: &str,
    oauth: &OAuthSettings,
) -> Result<(), ConfigFileError> {
    let prefix = format!("providers.{provider_name}.oauth");
    if let Some(flow) = oauth.flow.as_deref() {
        validate_visible(flow, source, &format!("{prefix}.flow"))?;
    }
    if let Some(client_id) = oauth.client_id.as_deref() {
        validate_visible(client_id, source, &format!("{prefix}.client_id"))?;
    }
    for (field, value) in [
        ("issuer", oauth.issuer.as_deref()),
        ("token_endpoint", oauth.token_endpoint.as_deref()),
    ] {
        if let Some(value) = value {
            validate_provider_url(value, source, &format!("{prefix}.{field}"), false)?;
        }
    }
    if let Some(redirect_uri) = oauth.redirect_uri.as_deref() {
        validate_provider_url(
            redirect_uri,
            source,
            &format!("{prefix}.redirect_uri"),
            true,
        )?;
    }
    for (field, value) in [
        (
            "device_user_code_path",
            oauth.device_user_code_path.as_deref(),
        ),
        ("device_poll_path", oauth.device_poll_path.as_deref()),
        ("authorization_path", oauth.authorization_path.as_deref()),
    ] {
        if let Some(value) = value {
            validate_relative_endpoint(value, source, &format!("{prefix}.{field}"))?;
        }
    }
    if oauth.refresh_skew_seconds > 86_400 {
        return Err(invalid_value(
            source,
            &format!("{prefix}.refresh_skew_seconds"),
            "must be at most 86400",
        ));
    }
    if let Some(scopes) = oauth.scopes.as_deref() {
        validate_oauth_scopes(scopes, source, &format!("{prefix}.scopes"))?;
    }
    if let Some(parameters) = oauth.authorization_parameters.as_deref() {
        validate_oauth_public_parameters(
            parameters,
            source,
            &format!("{prefix}.authorization_parameters"),
        )?;
    }
    Ok(())
}

fn validate_oauth_scopes(
    scopes: &[String],
    source: &Path,
    field: &str,
) -> Result<(), ConfigFileError> {
    if scopes.len() > MAX_OAUTH_PUBLIC_ENTRIES {
        return Err(invalid_value(
            source,
            field,
            "must contain at most 32 entries",
        ));
    }
    let mut total_bytes = 0usize;
    for scope in scopes {
        total_bytes = total_bytes.saturating_add(scope.len());
        if scope.is_empty() || scope.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(invalid_value(
                source,
                field,
                "entries must be nonempty and contain no ASCII control bytes",
            ));
        }
        if total_bytes > MAX_OAUTH_PUBLIC_BYTES {
            return Err(invalid_value(
                source,
                field,
                "aggregate UTF-8 bytes must not exceed 2048",
            ));
        }
    }
    Ok(())
}

fn validate_oauth_public_parameters(
    parameters: &[OAuthPublicQueryParameter],
    source: &Path,
    field: &str,
) -> Result<(), ConfigFileError> {
    if parameters.len() > MAX_OAUTH_PUBLIC_ENTRIES {
        return Err(invalid_value(
            source,
            field,
            "must contain at most 32 entries",
        ));
    }

    const RESERVED_NAMES: &[&str] = &[
        "host",
        "authorization",
        "cookie",
        "redirect_uri",
        "code_verifier",
        "verifier",
        "state",
        "code_challenge",
        "code_challenge_method",
        "url",
        "authority",
        "code",
        "authorization_code",
        "device_auth_id",
        "device_code",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "api_key",
        "client_secret",
        "password",
        "secret",
        "scope",
        "client_id",
        "response_type",
    ];

    let mut total_bytes = 0usize;
    let mut names = std::collections::BTreeSet::new();
    for parameter in parameters {
        total_bytes = total_bytes
            .saturating_add(parameter.name.len())
            .saturating_add(parameter.value.len());
        if total_bytes > MAX_OAUTH_PUBLIC_BYTES {
            return Err(invalid_value(
                source,
                field,
                "aggregate name and value UTF-8 bytes must not exceed 2048",
            ));
        }
        if parameter.name.is_empty()
            || !parameter
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(invalid_value(
                source,
                field,
                "parameter names must be nonempty ASCII identifiers",
            ));
        }
        if parameter.value.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(invalid_value(
                source,
                field,
                "parameter values must contain no ASCII control bytes",
            ));
        }
        if !names.insert(parameter.name.as_str()) {
            return Err(invalid_value(
                source,
                field,
                "parameter names must be unique",
            ));
        }
        if RESERVED_NAMES
            .iter()
            .any(|reserved| parameter.name.eq_ignore_ascii_case(reserved))
        {
            return Err(invalid_value(
                source,
                field,
                "parameter name is reserved or security-sensitive",
            ));
        }
    }
    Ok(())
}

fn validate_provider_url(
    value: &str,
    source: &Path,
    field: &str,
    allow_loopback_http: bool,
) -> Result<(), ConfigFileError> {
    let url = Url::parse(value).map_err(|_| invalid_value(source, field, "invalid URL"))?;
    if url.username() != "" || url.password().is_some() {
        return Err(invalid_value(
            source,
            field,
            "URL must not contain user information",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(invalid_value(
            source,
            field,
            "URL must not contain a query or fragment",
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| invalid_value(source, field, "URL must contain a host"))?;
    let loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if url.scheme() == "http" && allow_loopback_http && loopback {
        if url.port().is_none_or(|port| port == 0) {
            return Err(invalid_value(
                source,
                field,
                "loopback callback must specify a nonzero listener port",
            ));
        }
        return Ok(());
    }
    if url.scheme() != "https" {
        return Err(ConfigFileError::HttpsRequired {
            path: field.to_string(),
            scheme: url.scheme().to_string(),
        });
    }
    if url.port_or_known_default().is_none() {
        return Err(invalid_value(
            source,
            field,
            "URL must use a known HTTPS port",
        ));
    }
    Ok(())
}

fn validate_relative_endpoint(
    value: &str,
    source: &Path,
    field: &str,
) -> Result<(), ConfigFileError> {
    let invalid = || invalid_value(source, field, "must be a strict relative endpoint path");
    if value.is_empty()
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.contains('\\')
        || value.contains('?')
        || value.contains('#')
        || value.contains("//")
        || value
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
        || has_forbidden_percent_escape(value)
    {
        return Err(invalid());
    }
    validate_visible(value, source, field).map_err(|_| invalid())?;
    let base = Url::parse("https://endpoint.invalid/").map_err(|_| invalid())?;
    let joined = base.join(value).map_err(|_| invalid())?;
    if joined.host_str() != Some("endpoint.invalid")
        || joined.query().is_some()
        || joined.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

fn has_forbidden_percent_escape(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'%' {
            index += 1;
            continue;
        }
        if index + 2 >= bytes.len() {
            return true;
        }
        let Some(high) = (bytes[index + 1] as char).to_digit(16) else {
            return true;
        };
        let Some(low) = (bytes[index + 2] as char).to_digit(16) else {
            return true;
        };
        if matches!((high * 16 + low) as u8, b'.' | b'/' | b'\\' | b'?' | b'#') {
            return true;
        }
        index += 3;
    }
    false
}

fn validate_absolute_workspace(
    value: &Path,
    source: &Path,
    field: &str,
) -> Result<(), ConfigFileError> {
    if value.as_os_str().is_empty() || value.is_relative() {
        return Err(invalid_value(source, field, "must be an absolute path"));
    }
    if value
        .components()
        .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(invalid_value(
            source,
            field,
            "must not contain parent-directory components",
        ));
    }
    Ok(())
}

fn validate_visible(value: &str, source: &Path, field: &str) -> Result<(), ConfigFileError> {
    if value.is_empty()
        || value
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(invalid_value(
            source,
            field,
            "must be a visible non-whitespace, non-control string",
        ));
    }
    Ok(())
}

fn invalid_value(source: &Path, field: &str, message: &str) -> ConfigFileError {
    ConfigFileError::InvalidValue {
        path: source.to_path_buf(),
        field: field.to_string(),
        message: message.to_string(),
    }
}

fn validate_config_shape(source: &Path, value: &Value) -> Result<(), ConfigFileError> {
    let root = value
        .as_mapping()
        .ok_or_else(|| ConfigFileError::InvalidRoot {
            path: source.to_path_buf(),
        })?;
    validate_known_keys(
        source,
        "root",
        root,
        &[
            "version",
            "agent",
            "model",
            "providers",
            "workspaces",
            "approvals",
            "compaction",
            "acp_harnesses",
        ],
    )?;
    if let Some(agent) = root.get(Value::String("agent".to_string())) {
        validate_known_mapping(
            source,
            "agent",
            agent,
            &[
                "source",
                "max_turns",
                "max_tool_calls",
                "max_tool_output_bytes",
            ],
        )?;
    }
    if let Some(model) = root.get(Value::String("model".to_string())) {
        validate_known_mapping(source, "model", model, &["provider", "model"])?;
    }
    if let Some(providers) = root.get(Value::String("providers".to_string())) {
        let providers = as_mapping(providers, source, "providers")?;
        for (name, provider) in providers {
            let name = yaml_key(source, "providers", name)?;
            reject_secret_key(source, &format!("providers.{name}"), &name)?;
            let path = format!("providers.{name}");
            validate_known_mapping(
                source,
                &path,
                provider,
                &[
                    "protocol",
                    "base_url",
                    "auth",
                    "oauth",
                    "transport_identity",
                ],
            )?;
            if let Some(oauth) = as_mapping_optional(provider, "oauth")? {
                validate_known_keys(
                    source,
                    &format!("{path}.oauth"),
                    oauth,
                    &[
                        "flow",
                        "issuer",
                        "client_id",
                        "device_user_code_path",
                        "device_poll_path",
                        "authorization_path",
                        "token_endpoint",
                        "redirect_uri",
                        "refresh_skew_seconds",
                        "scopes",
                        "authorization_parameters",
                    ],
                )?;
            }
        }
    }
    if let Some(workspaces) = root.get(Value::String("workspaces".to_string())) {
        validate_known_mapping(
            source,
            "workspaces",
            workspaces,
            &["allowed_roots", "default", "named"],
        )?;
    }
    if let Some(approvals) = root.get(Value::String("approvals".to_string())) {
        validate_known_mapping(
            source,
            "approvals",
            approvals,
            &[
                "read",
                "write",
                "process",
                "reviewer",
                "reviewer_model",
                "allow_user_fallback",
                "required",
            ],
        )?;
    }
    if let Some(compaction) = root.get(Value::String("compaction".to_string())) {
        validate_known_mapping(
            source,
            "compaction",
            compaction,
            &["enabled", "max_context_messages", "retained_tail"],
        )?;
    }
    if let Some(harnesses) = root.get(Value::String("acp_harnesses".to_string())) {
        let entries = match harnesses {
            Value::Sequence(entries) => entries,
            Value::Null => {
                return Ok(());
            }
            _ => {
                return Err(invalid_value(
                    source,
                    "acp_harnesses",
                    "must be a sequence of harness definitions",
                ));
            }
        };
        for (index, entry) in entries.iter().enumerate() {
            let path = format!("acp_harnesses[{index}]");
            let mapping = as_mapping(entry, source, &path)?;
            validate_known_keys(
                source,
                &path,
                mapping,
                &[
                    "id",
                    "command",
                    "args",
                    "forward_rss_tools",
                    "forward_rss_actions",
                ],
            )?;
            for key in ["forward_rss_tools", "forward_rss_actions"] {
                if let Some(forward) = mapping.get(Value::String(key.to_string()))
                    && forward.as_bool().is_none()
                {
                    return Err(invalid_value(
                        source,
                        &format!("{path}.{key}"),
                        "must be a boolean",
                    ));
                }
            }
            if let Some(args) = mapping.get(Value::String("args".to_string()))
                && !args.is_null()
            {
                let Some(args) = args.as_sequence() else {
                    return Err(invalid_value(
                        source,
                        &format!("{path}.args"),
                        "must be a sequence of strings",
                    ));
                };
                if args.iter().any(|arg| arg.as_str().is_none()) {
                    return Err(invalid_value(
                        source,
                        &format!("{path}.args"),
                        "must be a sequence of strings",
                    ));
                }
            }
        }
    }
    Ok(())
}

fn reject_secret_keys_recursive(
    source: &Path,
    value: &Value,
    path: &str,
) -> Result<(), ConfigFileError> {
    match value {
        Value::Mapping(mapping) => {
            for (key, value) in mapping {
                let key = yaml_key(source, path, key)?;
                let key_path = if path == "root" {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                reject_secret_key(source, &key_path, &key)?;
                reject_secret_keys_recursive(source, value, &key_path)?;
            }
        }
        Value::Sequence(sequence) => {
            for (index, value) in sequence.iter().enumerate() {
                reject_secret_keys_recursive(source, value, &format!("{path}[{index}]"))?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        _ => {}
    }
    Ok(())
}

fn validate_known_mapping(
    source: &Path,
    path: &str,
    value: &Value,
    allowed: &[&str],
) -> Result<(), ConfigFileError> {
    let mapping = as_mapping(value, source, path)?;
    validate_known_keys(source, path, mapping, allowed)
}

fn validate_known_keys(
    source: &Path,
    path: &str,
    mapping: &Mapping,
    allowed: &[&str],
) -> Result<(), ConfigFileError> {
    for key in mapping.keys() {
        let key = yaml_key(source, path, key)?;
        let key_path = if path == "root" {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        reject_secret_key(source, &key_path, &key)?;
        if !allowed.contains(&key.as_str()) {
            return Err(ConfigFileError::UnknownKey {
                path: key_path,
                key,
            });
        }
    }
    Ok(())
}

fn reject_secret_key(source: &Path, path: &str, key: &str) -> Result<(), ConfigFileError> {
    if is_secret_key(key) {
        return Err(ConfigFileError::SecretKey {
            path: path.to_string(),
            key: key.to_string(),
        });
    }
    let _ = source;
    Ok(())
}

pub(crate) fn is_secret_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase().replace('-', "_");
    matches!(
        normalized.as_str(),
        "access_token"
            | "refresh_token"
            | "id_token"
            | "api_key"
            | "authorization"
            | "cookie"
            | "password"
            | "client_secret"
            | "secret"
            | "secret_key"
            | "private_key"
            | "signing_key"
            | "headers"
            | "bearer_token"
            | "token"
            | "token_value"
            | "credential"
            | "credentials"
    ) || normalized.contains("secret")
        || normalized.contains("password")
        || normalized.ends_with("_token")
}

fn as_mapping<'a>(
    value: &'a Value,
    source: &Path,
    path: &str,
) -> Result<&'a Mapping, ConfigFileError> {
    value
        .as_mapping()
        .ok_or_else(|| invalid_value(source, path, "must be a mapping"))
}

fn as_mapping_optional<'a>(
    mapping_value: &'a Value,
    key: &str,
) -> Result<Option<&'a Mapping>, ConfigFileError> {
    let Some(mapping) = mapping_value.as_mapping() else {
        return Ok(None);
    };
    let Some(value) = mapping.get(Value::String(key.to_string())) else {
        return Ok(None);
    };
    Ok(value.as_mapping())
}

fn yaml_key(source: &Path, path: &str, key: &Value) -> Result<String, ConfigFileError> {
    key.as_str()
        .map(str::to_string)
        .ok_or_else(|| invalid_value(source, path, "mapping keys must be strings"))
}

/// A bounded file read error shared with the auth schema loader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BoundedReadError {
    Missing { path: PathBuf },
    Io { path: PathBuf, message: String },
    FileTooLarge { path: PathBuf, max_bytes: usize },
}

pub(crate) fn read_bounded_bytes(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, BoundedReadError> {
    let file = File::open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            BoundedReadError::Missing {
                path: path.to_path_buf(),
            }
        } else {
            BoundedReadError::Io {
                path: path.to_path_buf(),
                message: error.to_string(),
            }
        }
    })?;
    let mut limited = file.take(max_bytes as u64 + 1);
    let mut bytes = Vec::new();
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| BoundedReadError::Io {
            path: path.to_path_buf(),
            message: error.to_string(),
        })?;
    if bytes.len() > max_bytes {
        return Err(BoundedReadError::FileTooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok(bytes)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum YamlBoundsError {
    TooDeep {
        path: String,
        depth: usize,
        max_depth: usize,
    },
    TooManyNodes {
        path: String,
        max_nodes: usize,
    },
    ExpandedBytes {
        path: String,
        max_bytes: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum YamlPreflightError {
    Malformed,
    MultipleDocuments,
    Bounds(YamlBoundsError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct YamlSummary {
    nodes: usize,
    max_depth: usize,
    expanded_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum YamlContainer {
    Sequence,
    Mapping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum YamlAnchor {
    Open,
    Complete(YamlSummary),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct YamlFrame {
    container: YamlContainer,
    anchor: usize,
    tagged: bool,
    mapping_expects_value: bool,
    summary: YamlSummary,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct YamlPreflightLimits {
    max_depth: usize,
    max_nodes: usize,
    max_expanded_bytes: usize,
}

impl Default for YamlPreflightLimits {
    fn default() -> Self {
        Self {
            max_depth: MAX_YAML_DEPTH,
            max_nodes: MAX_YAML_NODES,
            max_expanded_bytes: MAX_YAML_EXPANDED_BYTES,
        }
    }
}

struct YamlEventBudget {
    documents: usize,
    in_document: bool,
    root: Option<YamlSummary>,
    frames: Vec<YamlFrame>,
    anchors: HashMap<usize, YamlAnchor>,
    nodes: usize,
    expanded_bytes: usize,
    limits: YamlPreflightLimits,
}

impl YamlEventBudget {
    fn with_limits(limits: YamlPreflightLimits) -> Self {
        Self {
            documents: 0,
            in_document: false,
            root: None,
            frames: Vec::new(),
            anchors: HashMap::new(),
            nodes: 0,
            expanded_bytes: 0,
            limits,
        }
    }

    fn observe(&mut self, event: Event) -> Result<(), YamlPreflightError> {
        match event {
            Event::StreamStart => {
                if self.documents != 0 || self.in_document || self.root.is_some() {
                    return Err(YamlPreflightError::Malformed);
                }
            }
            Event::DocumentStart => {
                if self.in_document {
                    return Err(YamlPreflightError::Malformed);
                }
                if self.documents != 0 {
                    return Err(YamlPreflightError::MultipleDocuments);
                }
                self.documents = 1;
                self.in_document = true;
                self.root = None;
                self.frames.clear();
                self.anchors.clear();
            }
            Event::DocumentEnd => {
                if !self.in_document || !self.frames.is_empty() || self.root.is_none() {
                    return Err(YamlPreflightError::Malformed);
                }
                self.in_document = false;
            }
            Event::StreamEnd => {
                if self.in_document || !self.frames.is_empty() || self.documents != 1 {
                    return Err(YamlPreflightError::Malformed);
                }
            }
            Event::Scalar(value, _, anchor, tag) => {
                self.ensure_in_document()?;
                let summary = self.scalar_summary(&value, tag.as_ref())?;
                self.reserve(summary)?;
                self.ensure_depth(summary.max_depth)?;
                self.complete_node(summary)?;
                if anchor != 0 {
                    self.anchors.insert(anchor, YamlAnchor::Complete(summary));
                }
            }
            Event::Alias(anchor) => {
                self.ensure_in_document()?;
                let summary = match self.anchors.get(&anchor).copied() {
                    Some(YamlAnchor::Complete(summary)) => summary,
                    Some(YamlAnchor::Open) => return Err(YamlPreflightError::Malformed),
                    None => return Err(YamlPreflightError::Malformed),
                };
                self.reserve(summary)?;
                self.ensure_depth(summary.max_depth)?;
                self.complete_node(summary)?;
            }
            Event::SequenceStart(anchor, tag) => {
                self.start_container(YamlContainer::Sequence, anchor, tag.as_ref())?;
            }
            Event::MappingStart(anchor, tag) => {
                self.start_container(YamlContainer::Mapping, anchor, tag.as_ref())?;
            }
            Event::SequenceEnd => self.end_container(YamlContainer::Sequence)?,
            Event::MappingEnd => self.end_container(YamlContainer::Mapping)?,
            Event::Nothing => return Err(YamlPreflightError::Malformed),
        }
        Ok(())
    }

    fn finish(self) -> Result<(), YamlPreflightError> {
        if self.in_document || !self.frames.is_empty() || self.documents != 1 {
            return Err(YamlPreflightError::Malformed);
        }
        Ok(())
    }

    fn ensure_in_document(&self) -> Result<(), YamlPreflightError> {
        if self.in_document {
            Ok(())
        } else {
            Err(YamlPreflightError::Malformed)
        }
    }

    fn start_container(
        &mut self,
        container: YamlContainer,
        anchor: usize,
        tag: Option<&Tag>,
    ) -> Result<(), YamlPreflightError> {
        self.ensure_in_document()?;
        self.ensure_depth(usize::from(tag.is_some()))?;
        let summary = YamlSummary {
            nodes: if tag.is_some() { 2 } else { 1 },
            max_depth: 0,
            expanded_bytes: self.container_bytes(container, tag)?,
        };
        self.reserve(summary)?;
        self.frames.push(YamlFrame {
            container,
            anchor,
            tagged: tag.is_some(),
            mapping_expects_value: false,
            summary,
        });
        if anchor != 0 {
            self.anchors.insert(anchor, YamlAnchor::Open);
        }
        Ok(())
    }

    fn end_container(&mut self, expected: YamlContainer) -> Result<(), YamlPreflightError> {
        self.ensure_in_document()?;
        let frame = self.frames.pop().ok_or(YamlPreflightError::Malformed)?;
        if frame.container != expected
            || (frame.container == YamlContainer::Mapping && frame.mapping_expects_value)
        {
            return Err(YamlPreflightError::Malformed);
        }
        let summary = if frame.tagged {
            YamlSummary {
                max_depth: frame
                    .summary
                    .max_depth
                    .checked_add(1)
                    .ok_or_else(|| self.too_deep())?,
                ..frame.summary
            }
        } else {
            frame.summary
        };
        self.ensure_depth(summary.max_depth)?;
        if frame.anchor != 0 {
            self.anchors
                .insert(frame.anchor, YamlAnchor::Complete(summary));
        }
        self.complete_node(summary)
    }

    fn complete_node(&mut self, summary: YamlSummary) -> Result<(), YamlPreflightError> {
        let Some(frame) = self.frames.last() else {
            if self.root.replace(summary).is_some() {
                return Err(YamlPreflightError::Malformed);
            }
            return Ok(());
        };

        let edge_bytes = match frame.container {
            YamlContainer::Sequence => YAML_SEQUENCE_ELEMENT_BYTES,
            YamlContainer::Mapping if frame.mapping_expects_value => self.mapping_entry_bytes()?,
            YamlContainer::Mapping => 0,
        };
        let nodes = frame
            .summary
            .nodes
            .checked_add(summary.nodes)
            .ok_or_else(|| self.too_many_nodes())?;
        let child_depth = summary
            .max_depth
            .checked_add(1)
            .ok_or_else(|| self.too_deep())?;
        let max_depth = frame.summary.max_depth.max(child_depth);
        if max_depth > self.limits.max_depth {
            return Err(self.too_deep());
        }
        let expanded_bytes = frame
            .summary
            .expanded_bytes
            .checked_add(summary.expanded_bytes)
            .ok_or_else(|| self.too_many_bytes())?
            .checked_add(edge_bytes)
            .ok_or_else(|| self.too_many_bytes())?;
        let total_expanded_bytes = self
            .expanded_bytes
            .checked_add(edge_bytes)
            .ok_or_else(|| self.too_many_bytes())?;
        if total_expanded_bytes > self.limits.max_expanded_bytes {
            return Err(self.too_many_bytes());
        }
        let Some(frame) = self.frames.last_mut() else {
            return Err(YamlPreflightError::Malformed);
        };
        frame.summary = YamlSummary {
            nodes,
            max_depth,
            expanded_bytes,
        };
        if frame.container == YamlContainer::Mapping {
            frame.mapping_expects_value = !frame.mapping_expects_value;
        }
        self.expanded_bytes = total_expanded_bytes;
        Ok(())
    }

    fn reserve(&mut self, summary: YamlSummary) -> Result<(), YamlPreflightError> {
        let nodes = self
            .nodes
            .checked_add(summary.nodes)
            .ok_or_else(|| self.too_many_nodes())?;
        if nodes > self.limits.max_nodes {
            return Err(self.too_many_nodes());
        }
        let expanded_bytes = self
            .expanded_bytes
            .checked_add(summary.expanded_bytes)
            .ok_or_else(|| self.too_many_bytes())?;
        if expanded_bytes > self.limits.max_expanded_bytes {
            return Err(self.too_many_bytes());
        }
        self.nodes = nodes;
        self.expanded_bytes = expanded_bytes;
        Ok(())
    }

    fn ensure_depth(&self, relative_depth: usize) -> Result<(), YamlPreflightError> {
        let depth = self
            .frames
            .len()
            .checked_add(relative_depth)
            .ok_or_else(|| self.too_deep())?;
        if depth > self.limits.max_depth {
            return Err(self.too_deep_at(depth));
        }
        Ok(())
    }

    fn scalar_summary(
        &self,
        value: &str,
        tag: Option<&Tag>,
    ) -> Result<YamlSummary, YamlPreflightError> {
        let mut expanded_bytes = YAML_VALUE_BYTES
            .checked_add(value.len())
            .ok_or_else(|| self.too_many_bytes())?;
        if let Some(tag) = tag {
            expanded_bytes = expanded_bytes
                .checked_add(self.tag_bytes(tag)?)
                .ok_or_else(|| self.too_many_bytes())?;
        }
        Ok(YamlSummary {
            nodes: if tag.is_some() { 2 } else { 1 },
            max_depth: usize::from(tag.is_some()),
            expanded_bytes,
        })
    }

    fn container_bytes(
        &self,
        container: YamlContainer,
        tag: Option<&Tag>,
    ) -> Result<usize, YamlPreflightError> {
        let base = match container {
            YamlContainer::Sequence => YAML_SEQUENCE_CONTAINER_BYTES,
            YamlContainer::Mapping => YAML_MAPPING_CONTAINER_BYTES,
        };
        match tag {
            Some(tag) => base
                .checked_add(self.tag_bytes(tag)?)
                .ok_or_else(|| self.too_many_bytes()),
            None => Ok(base),
        }
    }

    fn tag_bytes(&self, tag: &Tag) -> Result<usize, YamlPreflightError> {
        let tag_text = tag
            .handle
            .len()
            .checked_add(tag.suffix.len())
            .ok_or_else(|| self.too_many_bytes())?;
        tag_text
            .checked_add(YAML_TAGGED_VALUE_BYTES)
            .ok_or_else(|| self.too_many_bytes())
    }

    fn mapping_entry_bytes(&self) -> Result<usize, YamlPreflightError> {
        let values = YAML_VALUE_BYTES
            .checked_mul(2)
            .ok_or_else(|| self.too_many_bytes())?;
        let metadata = std::mem::size_of::<usize>()
            .checked_mul(2)
            .ok_or_else(|| self.too_many_bytes())?;
        values
            .checked_add(metadata)
            .ok_or_else(|| self.too_many_bytes())
    }

    fn too_many_nodes(&self) -> YamlPreflightError {
        YamlPreflightError::Bounds(YamlBoundsError::TooManyNodes {
            path: "root".to_string(),
            max_nodes: self.limits.max_nodes,
        })
    }

    fn too_many_bytes(&self) -> YamlPreflightError {
        YamlPreflightError::Bounds(YamlBoundsError::ExpandedBytes {
            path: "root".to_string(),
            max_bytes: self.limits.max_expanded_bytes,
        })
    }

    fn too_deep(&self) -> YamlPreflightError {
        self.too_deep_at(self.frames.len())
    }

    fn too_deep_at(&self, depth: usize) -> YamlPreflightError {
        YamlPreflightError::Bounds(YamlBoundsError::TooDeep {
            path: "root".to_string(),
            depth,
            max_depth: self.limits.max_depth,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct YamlValueParseError;

pub(crate) fn parse_yaml_value(bytes: &[u8]) -> Result<Value, YamlValueParseError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        serde_yaml::from_slice::<Value>(bytes)
    }))
    .map_err(|_| YamlValueParseError)?
    .map_err(|_| YamlValueParseError)
}

pub(crate) fn preflight_yaml(bytes: &[u8]) -> Result<(), YamlPreflightError> {
    preflight_yaml_with_limits(bytes, YamlPreflightLimits::default())
}

fn preflight_yaml_with_limits(
    bytes: &[u8],
    limits: YamlPreflightLimits,
) -> Result<(), YamlPreflightError> {
    let source = std::str::from_utf8(bytes).map_err(|_| YamlPreflightError::Malformed)?;
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut parser = Parser::new_from_str(source);
        let mut budget = YamlEventBudget::with_limits(limits);
        loop {
            let (event, _) = parser
                .next_token()
                .map_err(|_| YamlPreflightError::Malformed)?;
            let stream_end = matches!(event, Event::StreamEnd);
            budget.observe(event)?;
            if stream_end {
                return budget.finish();
            }
        }
    }))
    .unwrap_or(Err(YamlPreflightError::Malformed))
}

#[cfg(test)]
mod yaml_preflight_tests {
    use super::*;

    #[test]
    fn injected_expanded_budget_rejects_transitive_container_aliases() {
        let source = b"base: &base [x]\nnested: &nested [*base, *base]\ncopy: [*nested, *base]\n";
        let limits = YamlPreflightLimits {
            max_expanded_bytes: 1_000,
            ..YamlPreflightLimits::default()
        };

        let error = preflight_yaml_with_limits(source, limits)
            .expect_err("transitive aliases must charge their complete container summaries");
        assert!(matches!(
            error,
            YamlPreflightError::Bounds(YamlBoundsError::ExpandedBytes {
                max_bytes: 1_000,
                ..
            })
        ));
    }

    #[test]
    fn expanded_byte_arithmetic_overflow_fails_closed() {
        let limits = YamlPreflightLimits {
            max_depth: MAX_YAML_DEPTH,
            max_nodes: MAX_YAML_NODES,
            max_expanded_bytes: usize::MAX,
        };
        let mut budget = YamlEventBudget::with_limits(limits);
        budget.expanded_bytes = usize::MAX;

        let error = budget
            .reserve(YamlSummary {
                nodes: 1,
                max_depth: 0,
                expanded_bytes: 1,
            })
            .expect_err("expanded byte addition must not wrap");
        assert!(matches!(
            error,
            YamlPreflightError::Bounds(YamlBoundsError::ExpandedBytes {
                max_bytes: usize::MAX,
                ..
            })
        ));
    }

    #[test]
    fn recursive_alias_is_rejected_without_recursing_in_preflight() {
        assert!(matches!(
            preflight_yaml(b"&root [*root]\n"),
            Err(YamlPreflightError::Malformed)
        ));
    }
}

/// A successful pair load is the only operation in this task that combines
/// the two schemas; it never copies token strings into the runtime config.

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigFileError {
    MissingFile {
        path: PathBuf,
    },
    FileRead {
        path: PathBuf,
        message: String,
    },
    FileTooLarge {
        path: PathBuf,
        max_bytes: usize,
    },
    MalformedYaml {
        path: PathBuf,
        message: String,
    },
    YamlTooDeep {
        path: String,
        depth: usize,
        max_depth: usize,
    },
    YamlTooComplex {
        path: String,
        max_nodes: usize,
    },
    YamlTooLarge {
        path: String,
        max_bytes: usize,
    },
    MultipleDocuments {
        path: PathBuf,
    },
    InvalidRoot {
        path: PathBuf,
    },
    InvalidVersion {
        path: PathBuf,
        version: u32,
    },
    UnknownKey {
        path: String,
        key: String,
    },
    SecretKey {
        path: String,
        key: String,
    },
    InvalidValue {
        path: PathBuf,
        field: String,
        message: String,
    },
    HttpsRequired {
        path: String,
        scheme: String,
    },
    InvalidAuthReference {
        path: String,
        credential_id: String,
        reason: String,
    },
    PolicyHandleInvalid,
    PolicyStaleGeneration {
        expected: u64,
        actual: u64,
    },
    PolicyExpired,
    PolicyOverreach {
        operation: String,
    },
    #[cfg(feature = "config-fixture")]
    HandleLimit {
        resource: &'static str,
        max: usize,
    },
    HomeUnavailable {
        variable: String,
    },
    HomeInvalid {
        reason: String,
        path: Option<PathBuf>,
    },
    Auth(AuthConfigError),
}

impl ConfigFileError {
    fn from_bounded_read(error: BoundedReadError) -> Self {
        match error {
            BoundedReadError::Missing { path } => Self::MissingFile { path },
            BoundedReadError::Io { path, message } => Self::FileRead { path, message },
            BoundedReadError::FileTooLarge { path, max_bytes } => {
                Self::FileTooLarge { path, max_bytes }
            }
        }
    }

    fn from_yaml_preflight(path: &Path, error: YamlPreflightError) -> Self {
        match error {
            YamlPreflightError::Malformed => Self::MalformedYaml {
                path: path.to_path_buf(),
                message: "invalid YAML syntax".to_string(),
            },
            YamlPreflightError::MultipleDocuments => Self::MultipleDocuments {
                path: path.to_path_buf(),
            },
            YamlPreflightError::Bounds(error) => Self::from_yaml_bounds(path, error),
        }
    }

    fn from_yaml_bounds(path: &Path, error: YamlBoundsError) -> Self {
        match error {
            YamlBoundsError::TooDeep {
                path: yaml_path,
                depth,
                max_depth,
            } => Self::YamlTooDeep {
                path: format!("{}:{yaml_path}", path.display()),
                depth,
                max_depth,
            },
            YamlBoundsError::TooManyNodes {
                path: yaml_path,
                max_nodes,
            } => Self::YamlTooComplex {
                path: format!("{}:{yaml_path}", path.display()),
                max_nodes,
            },
            YamlBoundsError::ExpandedBytes {
                path: yaml_path,
                max_bytes,
            } => Self::YamlTooLarge {
                path: format!("{}:{yaml_path}", path.display()),
                max_bytes,
            },
        }
    }
}

impl fmt::Display for ConfigFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingFile { path } => {
                write!(formatter, "config file is missing: {}", path.display())
            }
            Self::FileRead { path, message } => write!(
                formatter,
                "cannot read config file {}: {message}",
                path.display()
            ),
            Self::FileTooLarge { path, max_bytes } => write!(
                formatter,
                "config file {} exceeds the {max_bytes}-byte limit",
                path.display()
            ),
            Self::MalformedYaml { path, message } => {
                write!(formatter, "malformed YAML in {}: {message}", path.display())
            }
            Self::YamlTooDeep {
                path,
                depth,
                max_depth,
            } => write!(
                formatter,
                "YAML path {path} has depth {depth}, exceeding {max_depth}"
            ),
            Self::YamlTooComplex { path, max_nodes } => write!(
                formatter,
                "YAML path {path} exceeds the {max_nodes}-node limit"
            ),
            Self::YamlTooLarge { path, max_bytes } => write!(
                formatter,
                "YAML path {path} exceeds the {max_bytes}-byte expanded allocation limit"
            ),
            Self::MultipleDocuments { path } => write!(
                formatter,
                "config file {} contains multiple YAML documents",
                path.display()
            ),
            Self::InvalidRoot { path } => write!(
                formatter,
                "config document root must be a mapping: {}",
                path.display()
            ),
            Self::InvalidVersion { path, version } => write!(
                formatter,
                "unsupported config version {version} in {}",
                path.display()
            ),
            Self::UnknownKey { path, key } => {
                write!(formatter, "unknown config key {path} ({key:?})")
            }
            Self::SecretKey { path, key } => write!(
                formatter,
                "credential-bearing config key {path} ({key:?}) is not allowed"
            ),
            Self::InvalidValue {
                path,
                field,
                message,
            } => write!(
                formatter,
                "invalid config field {field} in {}: {message}",
                path.display()
            ),
            Self::HttpsRequired { path, scheme } => {
                write!(formatter, "config URL {path} must use HTTPS (got {scheme})")
            }
            Self::InvalidAuthReference {
                path,
                credential_id,
                reason,
            } => write!(
                formatter,
                "invalid auth reference {path} -> {credential_id:?}: {reason}"
            ),
            Self::PolicyHandleInvalid => {
                write!(formatter, "policy handle is missing, forged, or unusable")
            }
            Self::PolicyStaleGeneration { expected, actual } => write!(
                formatter,
                "policy generation {actual} is stale; expected {expected}"
            ),
            Self::PolicyExpired => write!(formatter, "policy handle has expired"),
            Self::PolicyOverreach { operation } => write!(
                formatter,
                "RSS cannot expand trusted policy via {operation}"
            ),
            #[cfg(feature = "config-fixture")]
            Self::HandleLimit { resource, max } => {
                write!(formatter, "{resource} live handle limit {max} reached")
            }
            Self::HomeUnavailable { variable } => write!(
                formatter,
                "cannot resolve agent home; {variable} is unavailable"
            ),
            Self::HomeInvalid { reason, .. } => write!(formatter, "invalid agent home: {reason}"),
            Self::Auth(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for ConfigFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Auth(error) => Some(error),
            _ => None,
        }
    }
}

impl ConfigFileError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::PolicyHandleInvalid => "policy_handle_invalid",
            Self::PolicyStaleGeneration { .. } => "policy_stale_generation",
            Self::PolicyExpired => "policy_expired",
            Self::PolicyOverreach { .. } => "policy_overreach",
            #[cfg(feature = "config-fixture")]
            Self::HandleLimit { .. } => "handle_limit",
            Self::InvalidAuthReference { .. } => "invalid_auth_reference",
            Self::HttpsRequired { .. } => "https_required",
            Self::HomeUnavailable { .. } | Self::HomeInvalid { .. } => "home_invalid",
            _ => "config_invalid",
        }
    }

    pub fn path(&self) -> Option<String> {
        match self {
            Self::MissingFile { path }
            | Self::FileRead { path, .. }
            | Self::FileTooLarge { path, .. }
            | Self::MalformedYaml { path, .. }
            | Self::MultipleDocuments { path }
            | Self::InvalidRoot { path }
            | Self::InvalidVersion { path, .. }
            | Self::InvalidValue { path, .. } => Some(path.display().to_string()),
            Self::YamlTooDeep { path, .. }
            | Self::YamlTooComplex { path, .. }
            | Self::YamlTooLarge { path, .. }
            | Self::UnknownKey { path, .. }
            | Self::SecretKey { path, .. }
            | Self::HttpsRequired { path, .. }
            | Self::InvalidAuthReference { path, .. } => Some(path.clone()),
            Self::HomeInvalid { path, .. } => path.as_ref().map(|path| path.display().to_string()),
            Self::Auth(error) => error.path(),
            _ => None,
        }
    }
}

#[cfg(feature = "config-fixture")]
mod fixture_policy {
    use super::*;
    use std::collections::BTreeSet;

    const POLICY_HANDLE_CLASS: &str = "OpaquePolicyHandle";
    /// Plan-aligned live policy-entry ceiling (`max_tool_calls: 128`).
    pub(crate) const MAX_LIVE_POLICY_ENTRIES: usize = 128;

    /// Host-minted policy capability. RSS may copy it but cannot construct, forge,
    /// stringify, or expand a trusted policy from it. The VM representation is a
    /// host-native callable identity, not a map or string token.
    #[derive(Clone)]
    pub struct OpaquePolicyHandle {
        token: OpaqueHostValue,
    }

    #[derive(Clone, Debug)]
    pub(crate) struct PolicyHandlePayload {
        pub generation: u64,
        pub run_id: String,
        pub expires_at: Instant,
    }

    impl PartialEq for OpaquePolicyHandle {
        fn eq(&self, other: &Self) -> bool {
            self.token.ptr_eq(&other.token)
        }
    }

    impl Eq for OpaquePolicyHandle {}

    impl fmt::Debug for OpaquePolicyHandle {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter
                .debug_struct("OpaquePolicyHandle")
                .field("class", &self.class())
                .finish()
        }
    }

    impl OpaquePolicyHandle {
        pub fn class(&self) -> &'static str {
            POLICY_HANDLE_CLASS
        }

        pub(crate) fn to_vm_value(&self) -> rustscript_vm::Value {
            self.token.to_vm_value()
        }

        pub(crate) fn from_vm_value(
            opaques: &Arc<OpaqueRegistry>,
            value: &rustscript_vm::Value,
        ) -> Option<Self> {
            let token = opaques.from_vm_value(value)?;
            if token.class() != POLICY_HANDLE_CLASS {
                return None;
            }
            Some(Self { token })
        }

        fn mint(
            opaques: &Arc<OpaqueRegistry>,
            payload: PolicyHandlePayload,
        ) -> Result<Self, ConfigFileError> {
            match opaques.mint(POLICY_HANDLE_CLASS, payload) {
                Ok(token) => Ok(Self { token }),
                Err(OpaqueError::LiveHandleLimit) => Err(ConfigFileError::HandleLimit {
                    resource: "opaque",
                    max: crate::host_opaque::MAX_LIVE_OPAQUE_HANDLES,
                }),
                Err(OpaqueError::PrototypeIdSpaceExhausted) => Err(ConfigFileError::HandleLimit {
                    resource: "opaque-id",
                    max: crate::host_opaque::MAX_LIVE_OPAQUE_HANDLES,
                }),
            }
        }

        fn prototype_id(&self) -> u32 {
            self.token.prototype_id()
        }

        pub(crate) fn provenance(&self) -> Option<Arc<PolicyHandlePayload>> {
            self.token.downcast_arc::<PolicyHandlePayload>()
        }
    }

    /// Sanitized, RSS-visible policy summary. It never includes tokens, raw
    /// authorities that RSS could replay, or handle internals.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
    pub struct SanitizedPolicySummary {
        pub providers: Vec<String>,
        pub workspace_root_count: usize,
        pub approval_read: String,
        pub approval_write: String,
        pub approval_process: String,
        pub approval_reviewer: Option<String>,
        pub approval_reviewer_model: Option<String>,
        pub approval_allow_user_fallback: Option<bool>,
        pub approval_required: Option<bool>,
        pub policy_generation: u64,
        pub max_turns: u64,
        pub max_tool_calls: u64,
        pub max_tool_output_bytes: usize,
    }

    /// Canonical Stage A snapshot envelope returned by the fixture host.
    #[derive(Clone, Debug)]
    pub struct ConfigSnapshotEnvelope {
        pub public_config: BoundedPublicConfig,
        pub credential_refs: Vec<String>,
        pub policy_handle: OpaquePolicyHandle,
        pub policy_generation: u64,
        pub policy_summary: SanitizedPolicySummary,
    }

    /// Fixture/host policy probe intent. Production workspace/OAuth surfaces later
    /// replace these operations; Stage A only proves the handle cannot expand.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct PolicyIntent {
        pub op: String,
        pub path: Option<String>,
        pub write: Option<String>,
        pub name: Option<String>,
        pub policy_generation: Option<u64>,
    }

    /// Successful policy probe result.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct PolicyProbe {
        pub ok: bool,
    }

    /// Frozen HTTPS endpoints admitted for generic OAuth transport.
    #[derive(Clone, Debug)]
    pub(crate) struct AdmittedTransportView {
        pub generation: u64,
        pub run_id: String,
        pub deadline: Instant,
        pub endpoints: Vec<(String, String)>,
        pub allowed_header_names: BTreeSet<String>,
    }

    #[derive(Clone, Debug)]
    struct TrustedPolicySnapshot {
        generation: u64,
        workspace_roots: Vec<PathBuf>,
        approval_write: String,
        allowed_header_names: BTreeSet<String>,
        provider_endpoints: Vec<(String, String)>,
    }

    #[derive(Clone, Debug)]
    struct PolicyLease {
        snapshot: TrustedPolicySnapshot,
        expires_at: Instant,
    }

    struct PolicyTable {
        entries: HashMap<u32, PolicyLease>,
        generation: u64,
    }

    /// Owner-scoped policy table bound to a fixture run deadline.
    pub(crate) struct PolicyOwner {
        inner: parking_lot::Mutex<PolicyTable>,
        opaques: Arc<OpaqueRegistry>,
        deadline: Instant,
        run_id: String,
    }

    impl PolicyOwner {
        pub(crate) fn new(opaques: Arc<OpaqueRegistry>, deadline: Instant) -> Arc<Self> {
            Arc::new(Self {
                inner: parking_lot::Mutex::new(PolicyTable {
                    entries: HashMap::new(),
                    generation: 0,
                }),
                opaques,
                deadline,
                run_id: format!("policy-run-{}", std::process::id()),
            })
        }

        pub(crate) fn opaques(&self) -> &Arc<OpaqueRegistry> {
            &self.opaques
        }

        pub(crate) fn clear(&self) {
            let mut table = self.inner.lock();
            let ids: Vec<u32> = table.entries.keys().copied().collect();
            table.entries.clear();
            drop(table);
            for id in ids {
                self.opaques.revoke(id);
            }
        }

        fn sweep_expired(table: &mut PolicyTable, opaques: &OpaqueRegistry, now: Instant) {
            let expired: Vec<u32> = table
                .entries
                .iter()
                .filter(|(_, lease)| now >= lease.expires_at)
                .map(|(id, _)| *id)
                .collect();
            for id in expired {
                table.entries.remove(&id);
                opaques.revoke(id);
            }
        }

        /// Loads `config.yaml` + `auth.yaml` for a host-resolved home and injects a
        /// trusted policy handle. Raw tokens stay host-side.
        pub(crate) fn load_snapshot(
            &self,
            host_home: impl AsRef<Path>,
        ) -> Result<ConfigSnapshotEnvelope, ConfigFileError> {
            let paths = AgentPaths::from_home(host_home)?;
            let loaded = ConfigFile::load_pair(&paths)?;
            let credential_refs = loaded.auth.credentials.keys().cloned().collect::<Vec<_>>();
            let mut table = self.inner.lock();
            Self::sweep_expired(&mut table, &self.opaques, Instant::now());
            let revoked: Vec<u32> = table.entries.keys().copied().collect();
            table.entries.clear();
            drop(table);
            for id in revoked {
                self.opaques.revoke(id);
            }
            let mut table = self.inner.lock();
            if table.entries.len() >= MAX_LIVE_POLICY_ENTRIES {
                return Err(ConfigFileError::HandleLimit {
                    resource: "policy",
                    max: MAX_LIVE_POLICY_ENTRIES,
                });
            }
            table.generation = table.generation.saturating_add(1);
            let generation = table.generation;
            let summary = SanitizedPolicySummary {
                providers: loaded.config.providers.keys().cloned().collect(),
                workspace_root_count: loaded.config.workspaces.allowed_roots.len(),
                approval_read: loaded.config.approvals.read.clone(),
                approval_write: loaded.config.approvals.write.clone(),
                approval_process: loaded.config.approvals.process.clone(),
                approval_reviewer: loaded.config.approvals.reviewer.clone(),
                approval_reviewer_model: loaded.config.approvals.reviewer_model.clone(),
                approval_allow_user_fallback: loaded.config.approvals.allow_user_fallback,
                approval_required: loaded.config.approvals.required,
                policy_generation: generation,
                max_turns: loaded.config.agent.max_turns,
                max_tool_calls: loaded.config.agent.max_tool_calls,
                max_tool_output_bytes: loaded.config.agent.max_tool_output_bytes,
            };
            drop(table);
            let handle = OpaquePolicyHandle::mint(
                &self.opaques,
                PolicyHandlePayload {
                    generation,
                    run_id: self.run_id.clone(),
                    expires_at: self.deadline,
                },
            )?;
            let mut table = self.inner.lock();
            table.entries.insert(
                handle.prototype_id(),
                PolicyLease {
                    snapshot: TrustedPolicySnapshot {
                        generation,
                        workspace_roots: loaded.config.workspaces.allowed_roots.clone(),
                        approval_write: summary.approval_write.clone(),
                        allowed_header_names: ["content-type", "accept"]
                            .into_iter()
                            .map(str::to_string)
                            .collect(),
                        provider_endpoints: freeze_provider_endpoints(&loaded.config),
                    },
                    expires_at: self.deadline,
                },
            );
            Ok(ConfigSnapshotEnvelope {
                public_config: loaded.config,
                credential_refs,
                policy_handle: handle,
                policy_generation: generation,
                policy_summary: summary,
            })
        }

        /// Fixture host probe: copies alias the same entry; forged, stale, expired, or
        /// expanding intents fail closed. Expire/revoke delete the live entry.
        pub(crate) fn check_policy(
            &self,
            handle: &OpaquePolicyHandle,
            intent: &PolicyIntent,
        ) -> Result<PolicyProbe, ConfigFileError> {
            let id = handle.prototype_id();
            let mut table = self.inner.lock();
            Self::sweep_expired(&mut table, &self.opaques, Instant::now());
            let Some(entry) = table.entries.get(&id).cloned() else {
                return Err(ConfigFileError::PolicyHandleInvalid);
            };
            if Instant::now() >= entry.expires_at {
                table.entries.remove(&id);
                drop(table);
                self.opaques.revoke(id);
                return Err(ConfigFileError::PolicyExpired);
            }
            if let Some(claimed) = intent.policy_generation
                && claimed != entry.snapshot.generation
            {
                return Err(ConfigFileError::PolicyStaleGeneration {
                    expected: entry.snapshot.generation,
                    actual: claimed,
                });
            }
            match intent.op.as_str() {
                "inspect" | "load" | "save" | "access" | "refresh" | "delete" | "pkce"
                | "callback" | "transport" => Ok(PolicyProbe { ok: true }),
                "expire" => {
                    table.entries.remove(&id);
                    drop(table);
                    self.opaques.revoke(id);
                    Err(ConfigFileError::PolicyExpired)
                }
                "add_workspace_root" | "raise_approval" | "add_header" => {
                    let _blocked = frozen_blocks_widening(&entry.snapshot, intent);
                    Err(ConfigFileError::PolicyOverreach {
                        operation: intent.op.clone(),
                    })
                }
                _ => Err(ConfigFileError::PolicyHandleInvalid),
            }
        }

        pub(crate) fn admitted_transport(
            &self,
            handle: &OpaquePolicyHandle,
        ) -> Result<AdmittedTransportView, ConfigFileError> {
            let _ = self.check_policy(
                handle,
                &PolicyIntent {
                    op: "transport".to_string(),
                    ..PolicyIntent::default()
                },
            )?;
            let id = handle.prototype_id();
            let table = self.inner.lock();
            let entry = table
                .entries
                .get(&id)
                .ok_or(ConfigFileError::PolicyHandleInvalid)?;
            Ok(AdmittedTransportView {
                generation: entry.snapshot.generation,
                run_id: self.run_id.clone(),
                deadline: entry.expires_at,
                endpoints: entry.snapshot.provider_endpoints.clone(),
                allowed_header_names: entry.snapshot.allowed_header_names.clone(),
            })
        }
    }

    impl Drop for PolicyOwner {
        fn drop(&mut self) {
            self.clear();
        }
    }

    fn freeze_provider_endpoints(config: &ConfigFile) -> Vec<(String, String)> {
        let mut endpoints = Vec::new();
        for provider in config.providers.values() {
            if let Some(endpoint) = https_authority_path(&provider.base_url) {
                endpoints.push(endpoint);
            }
            let Some(oauth) = provider.oauth.as_ref() else {
                continue;
            };
            if let Some(token) = oauth.token_endpoint.as_deref()
                && let Some(endpoint) = https_authority_path(token)
            {
                endpoints.push(endpoint);
            }
            let authority = oauth
                .issuer
                .as_deref()
                .and_then(https_authority)
                .or_else(|| https_authority(&provider.base_url));
            if let Some(authority) = authority {
                for path in [
                    oauth.authorization_path.as_deref(),
                    oauth.device_user_code_path.as_deref(),
                    oauth.device_poll_path.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    if path.starts_with('/') && !path.contains("..") && !path.contains("://") {
                        endpoints.push((authority.clone(), path.to_string()));
                    }
                }
            }
        }
        endpoints
    }

    fn https_authority(url: &str) -> Option<String> {
        https_authority_path(url).map(|(authority, _)| authority)
    }

    fn https_authority_path(url: &str) -> Option<(String, String)> {
        let parsed = Url::parse(url).ok()?;
        if parsed.scheme() != "https" {
            return None;
        }
        let host = parsed.host_str()?;
        let authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let path = if parsed.path().is_empty() {
            "/".to_string()
        } else {
            parsed.path().to_string()
        };
        Some((authority, path))
    }

    fn workspace_root_admitted(snapshot: &TrustedPolicySnapshot, path: &str) -> bool {
        snapshot
            .workspace_roots
            .iter()
            .any(|root| root == Path::new(path))
    }

    fn approval_rank(value: &str) -> u8 {
        match value {
            "deny" => 0,
            "ask" => 1,
            "allow" => 2,
            _ => 3,
        }
    }

    fn header_admitted(snapshot: &TrustedPolicySnapshot, name: &str) -> bool {
        snapshot
            .allowed_header_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(name))
    }

    fn frozen_blocks_widening(snapshot: &TrustedPolicySnapshot, intent: &PolicyIntent) -> bool {
        match intent.op.as_str() {
            "add_workspace_root" => {
                let requested = intent.path.as_deref().unwrap_or("");
                let admitted = workspace_root_admitted(snapshot, requested);
                let _ = admitted;
                true
            }
            "raise_approval" => {
                let requested = intent.write.as_deref().unwrap_or("");
                let exceeds = approval_rank(requested) > approval_rank(&snapshot.approval_write);
                let _ = exceeds;
                true
            }
            "add_header" => {
                let name = intent.name.as_deref().unwrap_or("");
                let admitted = header_admitted(snapshot, name);
                let _ = admitted;
                true
            }
            _ => false,
        }
    }
}

#[cfg(feature = "config-fixture")]
pub(crate) use fixture_policy::{AdmittedTransportView, PolicyOwner};
#[cfg(feature = "config-fixture")]
pub use fixture_policy::{
    ConfigSnapshotEnvelope, OpaquePolicyHandle, PolicyIntent, PolicyProbe, SanitizedPolicySummary,
};

/// Convenience function for callers that do not need the associated method.
pub fn load_config(path: impl AsRef<Path>) -> Result<ConfigFile, ConfigFileError> {
    ConfigFile::load(path)
}
