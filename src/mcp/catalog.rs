//! Exact registry-to-MCP tool mapping.
//!
//! The admitted [`ToolRegistrySnapshot`] is the only schema source. Mapping
//! reads each [`ToolDescriptor`] directly and never declares a second copy of
//! a tool schema. Tool annotations and `_meta` risk/toolset values are
//! presentation hints only; the executor's profile and capability policy stay
//! authoritative.

use std::sync::Arc;

use rmcp::model::{JsonObject, MetaObject, Tool, ToolAnnotations};
use serde_json::{Map, json};

use super::ToolProfile;
use crate::registry::ToolRegistrySnapshot;
use crate::tool_schema::{RiskClass, ToolDescriptor, Toolset};

/// `_meta` key carrying the admitted RustScript risk class.
pub const RISK_META_KEY: &str = "org.rustscript/risk_class";
/// `_meta` key carrying the admitted RustScript toolset.
pub const TOOLSET_META_KEY: &str = "org.rustscript/toolset";

/// Typed catalog export failure. These are mapping failures, not tool-call
/// failures: a value that the registry policy cannot represent is never
/// exported to MCP.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum McpCatalogError {
    UnsupportedRiskClass { name: String, value: String },
    UnsupportedToolset { name: String, value: String },
    ObjectSchemaRequired { name: String },
    ProfileViolation { name: String, risk_class: String },
}

impl std::fmt::Display for McpCatalogError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedRiskClass { name, value } => {
                write!(
                    formatter,
                    "tool {name} uses unsupported risk class {value:?}"
                )
            }
            Self::UnsupportedToolset { name, value } => {
                write!(formatter, "tool {name} uses unsupported toolset {value:?}")
            }
            Self::ObjectSchemaRequired { name } => {
                write!(formatter, "tool {name} input schema must be an object")
            }
            Self::ProfileViolation { name, risk_class } => write!(
                formatter,
                "tool {name} ({risk_class}) cannot be exported by the selected profile"
            ),
        }
    }
}

impl std::error::Error for McpCatalogError {}

/// Maps an admitted registry snapshot for one profile.
///
/// Order is the deterministic registry order; read-only filtering only drops
/// descriptors the profile does not admit.
pub fn catalog_from_registry(
    snapshot: &ToolRegistrySnapshot,
    profile: ToolProfile,
) -> Result<Vec<Tool>, McpCatalogError> {
    catalog_from_descriptors(snapshot.descriptors(), profile)
}

/// Maps descriptors for one profile. Used by the registry path and by focused
/// policy tests; both resolve to the same exact descriptor-to-tool function.
pub fn catalog_from_descriptors(
    descriptors: &[ToolDescriptor],
    profile: ToolProfile,
) -> Result<Vec<Tool>, McpCatalogError> {
    let mut tools = Vec::new();
    for descriptor in descriptors {
        if !profile.admits_name(&descriptor.name) {
            continue;
        }
        let tool = tool_from_descriptor(descriptor)?;
        let risk = RiskClass::try_from(descriptor.risk_class.as_str())
            .expect("tool_from_descriptor validated the risk class");
        if !profile.admits_risk(risk) {
            return Err(McpCatalogError::ProfileViolation {
                name: descriptor.name.clone(),
                risk_class: descriptor.risk_class.clone(),
            });
        }
        tools.push(tool);
    }
    Ok(tools)
}

/// Converts one admitted descriptor to an MCP tool.
///
/// The name, description, and input schema are copied exactly from the
/// descriptor. Annotations and risk/toolset metadata are derived hints.
pub fn tool_from_descriptor(descriptor: &ToolDescriptor) -> Result<Tool, McpCatalogError> {
    let risk = RiskClass::try_from(descriptor.risk_class.as_str()).map_err(|_| {
        McpCatalogError::UnsupportedRiskClass {
            name: descriptor.name.clone(),
            value: descriptor.risk_class.clone(),
        }
    })?;
    Toolset::try_from(descriptor.toolset.as_str()).map_err(|_| {
        McpCatalogError::UnsupportedToolset {
            name: descriptor.name.clone(),
            value: descriptor.toolset.clone(),
        }
    })?;
    let schema: JsonObject = descriptor.schema.as_object().cloned().ok_or_else(|| {
        McpCatalogError::ObjectSchemaRequired {
            name: descriptor.name.clone(),
        }
    })?;

    let mut meta = Map::new();
    meta.insert(RISK_META_KEY.to_string(), json!(descriptor.risk_class));
    meta.insert(TOOLSET_META_KEY.to_string(), json!(descriptor.toolset));

    Ok(Tool::new(
        descriptor.name.clone(),
        descriptor.description.clone(),
        Arc::new(schema),
    )
    .with_annotations(annotations_for(risk))
    .with_meta(MetaObject(meta)))
}

fn annotations_for(risk: RiskClass) -> ToolAnnotations {
    match risk {
        RiskClass::Read => ToolAnnotations::new()
            .read_only(true)
            .destructive(false)
            .idempotent(true)
            .open_world(false),
        RiskClass::Write => ToolAnnotations::new()
            .read_only(false)
            .destructive(true)
            .idempotent(false)
            .open_world(false),
        RiskClass::Execute => ToolAnnotations::new()
            .read_only(false)
            .destructive(true)
            .idempotent(false)
            .open_world(true),
    }
}
