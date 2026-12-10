use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::Value;

/// Version of the effect-free executor contract included in registry identity.
const MAX_POLICY_ERROR_BYTES: usize = 128;

/// The public, provider-facing description of one RSS registry tool.
///
/// This type intentionally contains no executor or operating-system state. It
/// is the stable descriptor admitted from the RSS registry and used by
/// provider adapters and domain contracts.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    pub toolset: String,
    pub risk_class: String,
    pub schema: Value,
}

impl ToolDescriptor {
    /// Builds a descriptor using the same field order as its serialized
    /// contract: name, description, toolset, risk class, and schema.
    pub fn new(
        name: impl Into<String>,
        description: impl Into<String>,
        toolset: impl Into<String>,
        risk_class: impl Into<String>,
        schema: Value,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            toolset: toolset.into(),
            risk_class: risk_class.into(),
            schema,
        }
    }
}

/// Gateway-owned opt-in descriptor. The default RSS registry does not include it.
pub(crate) fn acp_delegation_descriptor() -> ToolDescriptor {
    ToolDescriptor::new(
        crate::service::acp_session_pins::DELEGATION_TOOL_NAME,
        "Delegate a specific task to an operator-configured ACP harness. Each call requires human approval. Later calls to the same harness in this session continue its bound external session.",
        Toolset::PROCESS,
        "execute",
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["harness_id", "task"],
            "properties": {
                "harness_id": {"type": "string", "minLength": 1},
                "task": {"type": "string", "minLength": 1, "maxLength": 8192}
            }
        }),
    )
}

/// Host-provided plugin evolution control tools. Off by default: no
/// descriptor is registered until the trusted host installs the capability,
/// so a disabled deployment neither advertises nor resolves them.
pub(crate) fn plugin_stage_descriptor() -> ToolDescriptor {
    ToolDescriptor::new(
        crate::service::plugin_evolution::PLUGIN_STAGE_TOOL,
        "Stage a workspace plugin package for human approval. Captures a frozen candidate and creates a pending human approval; nothing is published.",
        Toolset::PLUGIN_EVOLUTION,
        "execute",
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["package_id", "version"],
            "properties": {
                "package_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                "version": { "type": "string", "minLength": 1, "maxLength": 32 }
            }
        }),
    )
}

pub(crate) fn plugin_activate_descriptor() -> ToolDescriptor {
    ToolDescriptor::new(
        crate::service::plugin_evolution::PLUGIN_ACTIVATE_TOOL,
        "Publish a staged plugin candidate after its exact human approval. Waits for the approval decision and publishes only the approved candidate.",
        Toolset::PLUGIN_EVOLUTION,
        "execute",
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["approval_id"],
            "properties": {
                "approval_id": { "type": "string", "minLength": 1, "maxLength": 512 }
            }
        }),
    )
}

/// Read-only status of the bound deployment space: current generation and
/// tools, plus a bounded history window whose entries say whether each
/// historical activation can still be rolled back to and why not.
pub(crate) fn plugin_status_descriptor() -> ToolDescriptor {
    ToolDescriptor::new(
        crate::service::plugin_evolution::PLUGIN_STATUS_TOOL,
        "Report the current plugin generation, its extension tools, and bounded rollback history with per-target rollbackable reasons. Read-only; publishes nothing.",
        Toolset::PLUGIN_EVOLUTION,
        "execute",
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": [],
            "properties": {}
        }),
    )
}

/// Human-approved disablement of one extension tool, published as a new
/// generation that keeps every other extension and the builtin dispatcher.
pub(crate) fn plugin_disable_descriptor() -> ToolDescriptor {
    ToolDescriptor::new(
        crate::service::plugin_evolution::PLUGIN_DISABLE_TOOL,
        "Disable one plugin extension tool by name after exact human approval. Publishes a new generation without that tool; other extensions and builtin tools remain.",
        Toolset::PLUGIN_EVOLUTION,
        "execute",
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["tool_name"],
            "properties": {
                "tool_name": { "type": "string", "minLength": 1, "maxLength": 128 }
            }
        }),
    )
}

/// Human-approved rollback to one committed historical activation,
/// published as a new generation matching that activation's graph.
pub(crate) fn plugin_rollback_descriptor() -> ToolDescriptor {
    ToolDescriptor::new(
        crate::service::plugin_evolution::PLUGIN_ROLLBACK_TOOL,
        "Roll back to a committed historical plugin activation by its activation id after exact human approval. Publishes a new generation matching that activation; existing runs keep their pins.",
        Toolset::PLUGIN_EVOLUTION,
        "execute",
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["activation_id"],
            "properties": {
                "activation_id": { "type": "string", "minLength": 1, "maxLength": 128 }
            }
        }),
    )
}

/// The only toolsets enabled by the RSS registry policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Toolset {
    Coding,
    Process,
    PluginEvolution,
}

impl Toolset {
    pub const CODING: &'static str = "coding";
    pub const PROCESS: &'static str = "process";
    pub const PLUGIN_EVOLUTION: &'static str = "plugin_evolution";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Coding => Self::CODING,
            Self::Process => Self::PROCESS,
            Self::PluginEvolution => Self::PLUGIN_EVOLUTION,
        }
    }
}

impl std::fmt::Display for Toolset {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<&str> for Toolset {
    type Error = UnsupportedToolset;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            Self::CODING => Ok(Self::Coding),
            Self::PROCESS => Ok(Self::Process),
            Self::PLUGIN_EVOLUTION => Ok(Self::PluginEvolution),
            _ => Err(UnsupportedToolset {
                value: bounded_policy_value(value),
            }),
        }
    }
}

impl TryFrom<String> for Toolset {
    type Error = UnsupportedToolset;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl From<Toolset> for String {
    fn from(value: Toolset) -> Self {
        value.as_str().to_string()
    }
}

/// A toolset that is not part of the RSS registry policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsupportedToolset {
    pub value: String,
}

impl std::fmt::Display for UnsupportedToolset {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "unsupported toolset ({} bytes)",
            self.value.len()
        )
    }
}

impl std::error::Error for UnsupportedToolset {}

/// Risk labels carried by the initial descriptors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    Read,
    Write,
    Execute,
}

/// A risk label that is not part of the registry policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsupportedRiskClass {
    pub value: String,
}

impl std::fmt::Display for UnsupportedRiskClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "unsupported risk class ({} bytes)",
            self.value.len()
        )
    }
}

impl std::error::Error for UnsupportedRiskClass {}

impl RiskClass {
    pub const READ: &'static str = "read";
    pub const WRITE: &'static str = "write";
    pub const EXECUTE: &'static str = "execute";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => Self::READ,
            Self::Write => Self::WRITE,
            Self::Execute => Self::EXECUTE,
        }
    }

    pub fn parse(value: &str) -> Result<Self, UnsupportedRiskClass> {
        Self::try_from(value)
    }
}

impl std::fmt::Display for RiskClass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl TryFrom<&str> for RiskClass {
    type Error = UnsupportedRiskClass;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            Self::READ => Ok(Self::Read),
            Self::WRITE => Ok(Self::Write),
            Self::EXECUTE => Ok(Self::Execute),
            _ => Err(UnsupportedRiskClass {
                value: bounded_policy_value(value),
            }),
        }
    }
}

impl TryFrom<String> for RiskClass {
    type Error = UnsupportedRiskClass;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.as_str())
    }
}

impl From<RiskClass> for String {
    fn from(value: RiskClass) -> Self {
        value.as_str().to_string()
    }
}

impl<'de> Deserialize<'de> for RiskClass {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::try_from(value.as_str()).map_err(D::Error::custom)
    }
}

fn bounded_policy_value(value: &str) -> String {
    if value.len() <= MAX_POLICY_ERROR_BYTES {
        return value.to_string();
    }
    let mut end = MAX_POLICY_ERROR_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}
