//! Canonical [`ToolResult`] to MCP result conversion.
//!
//! Conversion is lossless over the current canonical result fields: text,
//! structured data, `is_error`, truncation, and artifact references. MCP has
//! no dedicated truncation or artifact field, so both are retained as
//! namespaced `_meta` values while the typed error code is retained alongside
//! the human-readable error text. These values are presentation data; the
//! executor's capability policy remains authoritative.

use rmcp::model::{CallToolResult, ContentBlock, MetaObject};
use serde_json::{Map, json};

use crate::tool_result::ToolResult;

/// `_meta` key recording the canonical truncation flag.
pub const TRUNCATED_META_KEY: &str = "org.rustscript/truncated";
/// `_meta` key retaining the canonical artifact reference list.
pub const ARTIFACTS_META_KEY: &str = "org.rustscript/artifacts";
/// `_meta` key retaining the canonical error code when present.
pub const ERROR_CODE_META_KEY: &str = "org.rustscript/error_code";

/// Converts one canonical tool result to an MCP tool result.
pub fn to_call_tool_result(result: &ToolResult) -> CallToolResult {
    let mut content = Vec::new();
    if !result.content.is_empty() {
        content.push(ContentBlock::text(result.content.clone()));
    }
    if let Some(error) = &result.error {
        let text = match (error.code.is_empty(), error.message.is_empty()) {
            (true, true) => String::new(),
            (false, true) => error.code.clone(),
            (true, false) => error.message.clone(),
            (false, false) => format!("{}: {}", error.code, error.message),
        };
        if !text.is_empty() {
            content.push(ContentBlock::text(text));
        }
    }

    let mut converted = if result.ok {
        CallToolResult::success(content)
    } else {
        CallToolResult::error(content)
    };
    converted.structured_content = Some(result.data.clone());

    let mut meta = Map::new();
    meta.insert(TRUNCATED_META_KEY.to_string(), json!(result.truncated));
    meta.insert(ARTIFACTS_META_KEY.to_string(), json!(result.artifacts));
    if let Some(error) = &result.error
        && !error.code.is_empty()
    {
        meta.insert(ERROR_CODE_META_KEY.to_string(), json!(error.code));
    }
    converted.meta = Some(MetaObject(meta));
    converted
}
