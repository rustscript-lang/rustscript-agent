//! Bounded pure-tool descriptor captured with the package bytes.
//!
//! `tool.yaml` is part of the immutable artifact. The lock publishes that
//! captured descriptor; a later workspace edit cannot change a sealed graph.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::error::{PluginError, PluginErrorKind};
use super::store::InstalledPackage;

pub(crate) const MAX_EXTENSIONS: usize = 8;
const MAX_DESCRIPTION_BYTES: usize = 512;
const MAX_PROPERTIES: usize = 16;

const RESERVED_NAMES: &[&str] = &[
    "read_file",
    "search_files",
    "write_file",
    "patch",
    "terminal",
    "process",
    "delegate_acp",
    "plugin_stage",
    "plugin_activate",
    "plugin_status",
    "plugin_disable",
    "plugin_rollback",
];

/// Canonical JSON of a closed object schema. Equality is the captured text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtensionParameters(String);

impl ExtensionParameters {
    pub(crate) fn canonical(&self) -> &str {
        &self.0
    }

    pub(crate) fn value(&self) -> Value {
        serde_json::from_str(self.canonical()).unwrap_or(Value::Null)
    }
}

impl serde::Serialize for ExtensionParameters {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.value().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for ExtensionParameters {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let canonical =
            crate::json_canonical::to_canonical_string(&value).map_err(serde::de::Error::custom)?;
        Ok(Self(canonical))
    }
}

pub(crate) fn validate_pure_extension(
    package: &InstalledPackage,
) -> Result<(String, String, ExtensionParameters), PluginError> {
    let invalid = |detail: &str| {
        PluginError::new(
            PluginErrorKind::ContractIncompatible,
            format!("pure_extension_rejected {detail}"),
        )
    };
    let manifest = &package.manifest;
    if manifest.kind != "tool"
        || manifest.contract != "agent.tool/v1"
        || manifest.entry.export != "run"
        || manifest.state.is_some()
        || !manifest.dependencies.is_empty()
        || !manifest.capabilities.is_empty()
        || package.trust == super::PackageTrust::EmbeddingOwnedBuiltin
    {
        return Err(invalid("manifest"));
    }
    let entry = manifest
        .effects
        .entries
        .get(&manifest.entry.export)
        .ok_or_else(|| invalid("effects"))?;
    if !entry.direct.is_empty() || !entry.delegated.is_empty() {
        return Err(invalid("effects"));
    }
    let allowed = ["tool.yaml".to_string(), manifest.entry.path.clone()];
    if package.sources.len() != allowed.len()
        || allowed
            .iter()
            .any(|path| !package.sources.contains_key(path))
    {
        return Err(invalid("sources"));
    }
    let source = std::str::from_utf8(
        package
            .sources
            .get(&manifest.entry.path)
            .ok_or_else(|| invalid("entry"))?,
    )
    .map_err(|_| invalid("entry"))?;
    if !source_is_pure(source) {
        return Err(invalid("host"));
    }
    let tool = std::str::from_utf8(
        package
            .sources
            .get("tool.yaml")
            .ok_or_else(|| invalid("tool.yaml"))?,
    )
    .map_err(|_| invalid("tool.yaml"))?;
    parse_tool_yaml(tool)
}

pub(crate) fn source_is_pure(source: &str) -> bool {
    let forbidden = [
        "agent::",
        "cap::",
        "fs::",
        "process::",
        "http::",
        "host.",
        "stream::",
    ];
    !forbidden.iter().any(|token| source.contains(token))
}

pub(crate) fn import_is_pure(name: &str) -> bool {
    name.starts_with("json::") || name.starts_with("bytes::")
}

pub(crate) fn name_is_reserved(name: &str) -> bool {
    RESERVED_NAMES.contains(&name)
}

fn parse_tool_yaml(text: &str) -> Result<(String, String, ExtensionParameters), PluginError> {
    let invalid = || PluginError::new(PluginErrorKind::ContractIncompatible, "tool.yaml");
    let value = super::yaml::strict_yaml_to_json(text).map_err(|_| invalid())?;
    // Production structural contract. Unknown keys are rejected, not dropped.
    super::schema::validate_extension_tool(&value).map_err(|_| invalid())?;
    let object = value.as_object().ok_or_else(invalid)?;
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let description = object
        .get("description")
        .and_then(Value::as_str)
        .ok_or_else(invalid)?;
    let parameters = object.get("parameters").ok_or_else(invalid)?;
    if !extension_name(name) || name_is_reserved(name) {
        return Err(invalid());
    }
    if description.is_empty()
        || description.len() > MAX_DESCRIPTION_BYTES
        || description.chars().any(|ch| ch.is_control())
    {
        return Err(invalid());
    }
    let parameters = bounded_object_schema(parameters).ok_or_else(invalid)?;
    let canonical =
        crate::json_canonical::to_canonical_string(&parameters).map_err(|_| invalid())?;
    Ok((
        name.to_string(),
        description.to_string(),
        ExtensionParameters(canonical),
    ))
}

fn extension_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn bounded_object_schema(value: &Value) -> Option<Value> {
    let object = value.as_object()?;
    if object.get("type")?.as_str()? != "object" {
        return None;
    }
    if object.get("additionalProperties")?.as_bool()? {
        return None;
    }
    let properties = object.get("properties")?.as_object()?;
    if properties.is_empty() || properties.len() > MAX_PROPERTIES {
        return None;
    }
    let mut closed = Map::new();
    for (name, property) in properties {
        if !extension_name(name) {
            return None;
        }
        let property = property.as_object()?;
        if property.len() != 1
            || property
                .get("type")?
                .as_str()
                .is_none_or(|kind| !matches!(kind, "string" | "integer" | "number" | "boolean"))
        {
            return None;
        }
        closed.insert(name.clone(), property.get("type").cloned()?);
    }
    let required = object.get("required")?.as_array()?;
    if required.len() > properties.len() {
        return None;
    }
    let mut seen = BTreeSet::new();
    for item in required {
        let name = item.as_str()?;
        if !properties.contains_key(name) || !seen.insert(name) {
            return None;
        }
    }
    let mut schema = Map::new();
    schema.insert("type".into(), Value::String("object".into()));
    schema.insert("additionalProperties".into(), Value::Bool(false));
    let properties = closed
        .into_iter()
        .map(|(name, kind)| {
            let mut property = Map::new();
            property.insert("type".into(), Value::String(kind.as_str()?.to_string()));
            Some((name, Value::Object(property)))
        })
        .collect::<Option<Map<String, Value>>>()?;
    schema.insert("properties".into(), Value::Object(properties));
    schema.insert("required".into(), Value::Array(required.clone()));
    Some(Value::Object(schema))
}

pub(crate) fn arguments_match(parameters: &ExtensionParameters, arguments: &Value) -> bool {
    let schema = parameters.value();
    let Some(properties) = schema.get("properties").and_then(Value::as_object) else {
        return false;
    };
    let Some(object) = arguments.as_object() else {
        return false;
    };
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if object.keys().any(|name| !properties.contains_key(name)) {
        return false;
    }
    for item in &required {
        let Some(name) = item.as_str() else {
            return false;
        };
        let Some(value) = object.get(name) else {
            return false;
        };
        if !value_matches_property(properties, name, value) {
            return false;
        }
    }
    for (name, value) in object {
        if required.iter().any(|item| item.as_str() == Some(name)) {
            continue;
        }
        if !value_matches_property(properties, name, value) {
            return false;
        }
    }
    true
}

fn value_matches_property(
    properties: &serde_json::Map<String, Value>,
    name: &str,
    value: &Value,
) -> bool {
    let Some(kind) = properties
        .get(name)
        .and_then(|property| property.get("type"))
        .and_then(Value::as_str)
    else {
        return false;
    };
    match kind {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some(),
        "number" => value.is_number(),
        _ => false,
    }
}
