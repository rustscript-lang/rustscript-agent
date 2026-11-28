//! Provider-free MCP tool-provider boundary.
//!
//! This module owns the standalone RSS tool executor and the exact mapping
//! from the admitted RustScript tool registry to MCP tools and results. It
//! never constructs the gateway `AgentService`, loads provider credentials,
//! invokes a provider adapter/credential host, or compiles
//! `rss/agent/main.rss`. A provider call that becomes reachable in its frozen
//! runners fails closed with a canonical `provider_disabled` error.
//!
//! A later MCP stdio service drives [`executor::McpToolExecutor`] through
//! [`catalog`] and [`result`]; the capability policy in the executor remains
//! authoritative, while MCP annotations are presentation hints only.

pub mod catalog;
pub mod executor;
pub mod result;
pub mod server;

use crate::tool_schema::{RiskClass, ToolDescriptor, Toolset};

/// The six public tools admitted by the current coding profile.
pub const CODING_TOOL_NAMES: &[&str] = &[
    "read_file",
    "search_files",
    "write_file",
    "patch",
    "terminal",
    "process",
];

/// The read-only profile admits exactly these two read-risk tools.
pub const READ_ONLY_TOOL_NAMES: &[&str] = &["read_file", "search_files"];

/// The tool exposure profile selected by the standalone tool server.
///
/// This is policy at the MCP boundary, not authorization inside RSS: the
/// executor rejects a tool that the selected profile does not admit before
/// any lifecycle prepare or effect, and the existing workspace/process
/// capability bounds stay in force for every admitted tool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToolProfile {
    Coding,
    ReadOnly,
}

impl ToolProfile {
    pub const CODING: &'static str = "coding";
    pub const READ_ONLY: &'static str = "read-only";

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Coding => Self::CODING,
            Self::ReadOnly => Self::READ_ONLY,
        }
    }

    /// Name-level admission, independent of descriptor validation.
    pub fn admits_name(self, name: &str) -> bool {
        match self {
            Self::Coding => CODING_TOOL_NAMES.contains(&name),
            Self::ReadOnly => READ_ONLY_TOOL_NAMES.contains(&name),
        }
    }

    /// Risk-level admission. The read-only profile admits only `read`.
    pub const fn admits_risk(self, risk: RiskClass) -> bool {
        matches!(self, Self::Coding) || matches!(risk, RiskClass::Read)
    }

    /// Full admission check for an already validated registry descriptor.
    ///
    /// Unknown risk/toolset values fail closed: they are never admitted even
    /// when their name happens to be in the profile allowlist.
    pub fn admits_descriptor(self, descriptor: &ToolDescriptor) -> bool {
        if !self.admits_name(&descriptor.name) {
            return false;
        }
        let Ok(risk) = RiskClass::try_from(descriptor.risk_class.as_str()) else {
            return false;
        };
        if !self.admits_risk(risk) {
            return false;
        }
        Toolset::try_from(descriptor.toolset.as_str()).is_ok()
    }
}

impl std::fmt::Display for ToolProfile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}
