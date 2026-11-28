use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Maximum UTF-8 bytes accepted in one owner label.
pub const MAX_OWNER_LABEL_BYTES: usize = 128;

/// Validated owner identity shared by artifact and process contracts.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ToolOwner {
    profile: String,
    session: String,
    run: String,
}

impl ToolOwner {
    /// Parse a profile/session/run triple with the shared owner contract.
    pub fn new(
        profile: impl Into<String>,
        session: impl Into<String>,
        run: impl Into<String>,
    ) -> Result<Self, String> {
        Ok(Self {
            profile: validate_owner_label(profile.into(), "profile")?,
            session: validate_owner_label(session.into(), "session")?,
            run: validate_owner_label(run.into(), "run")?,
        })
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    pub fn run(&self) -> &str {
        &self.run
    }
}

pub(crate) fn validate_owner_label(value: String, name: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    if value.contains('\0') {
        return Err(format!("{name} is invalid"));
    }
    if value.len() > MAX_OWNER_LABEL_BYTES {
        return Err(format!("{name} exceeds the configured bound"));
    }
    Ok(value)
}

/// Common bounded envelope returned by tool execution.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolResult {
    pub ok: bool,
    pub content: String,
    pub data: Value,
    pub error: Option<ToolError>,
    pub truncated: bool,
    pub artifacts: Vec<String>,
    /// Set when a durable canonical result was replayed without an effect.
    #[serde(skip)]
    pub(crate) replayed: bool,
}

/// Typed failure carried in [`ToolResult::error`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolError {
    pub code: String,
    /// Presentation text. Compact receipts may omit it; the
    /// canonical code remains authoritative. An omitted message stays omitted
    /// when the typed result is serialized again, so a compact durable receipt
    /// cannot grow past its configured byte bound on replay.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// JSON-encoded size of one string's contribution inside a JSON string,
/// including escaping and excluding the surrounding quotes.
fn json_string_contribution(text: &str) -> usize {
    serde_json::to_vec(text)
        .map(|encoded| encoded.len().saturating_sub(2))
        .unwrap_or(usize::MAX)
}

/// Truncate `text` to at most `limit` JSON-encoded bytes, on a character
/// boundary.
fn truncate_json_bytes(text: &str, limit: usize) -> String {
    let mut used = 0usize;
    let mut end = 0usize;
    for (index, character) in text.char_indices() {
        let contribution = json_string_contribution(&character.to_string());
        if used.saturating_add(contribution) > limit {
            break;
        }
        used += contribution;
        end = index + character.len_utf8();
    }
    text[..end].to_string()
}

impl ToolResult {
    pub fn success(content: impl Into<String>, data: Value) -> Self {
        Self {
            ok: true,
            content: content.into(),
            data,
            error: None,
            truncated: false,
            artifacts: Vec::new(),
            replayed: false,
        }
    }

    pub fn failure(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            ok: false,
            content: String::new(),
            data: Value::Object(serde_json::Map::new()),
            error: Some(ToolError {
                code: code.into(),
                message: message.into(),
            }),
            truncated: false,
            artifacts: Vec::new(),
            replayed: false,
        }
    }

    pub fn failure_with(
        code: impl Into<String>,
        message: impl Into<String>,
        content: impl Into<String>,
        data: Value,
        truncated: bool,
    ) -> Self {
        Self {
            ok: false,
            content: content.into(),
            data,
            error: Some(ToolError {
                code: code.into(),
                message: message.into(),
            }),
            truncated,
            artifacts: Vec::new(),
            replayed: false,
        }
    }

    /// Exact fully serialized UTF-8 byte length of this typed result.
    pub fn encoded_len(&self) -> usize {
        serde_json::to_vec(self)
            .map(|encoded| encoded.len())
            .unwrap_or(usize::MAX)
    }

    /// Compact a native settlement receipt, without changing its error code
    /// or dropping terminal facts or the primary artifact identity.
    /// If even the compact receipt exceeds the budget, settlement must reject
    /// it as too large rather than commit a receipt that misstates the effect.
    pub fn compact_to_bytes(&self, cap: usize) -> Self {
        if self.encoded_len() <= cap {
            return self.clone();
        }
        let mut compact = self.clone();
        compact.truncated = true;
        compact.content.clear();
        compact.artifacts.truncate(1);
        if let Some(error) = compact.error.as_mut() {
            error.message = truncate_json_bytes(&error.message, 96);
        }
        if compact.encoded_len() <= cap {
            return compact;
        }
        if let Some(error) = compact.error.as_mut() {
            error.message.clear();
        }
        if compact.encoded_len() <= cap {
            return compact;
        }

        // The ledger keeps the complete native evidence. If the full data
        // won't fit, project once without losing the effect's disposition or
        // a process's terminal facts. An unknown shape still has to pass the
        // caller's size check; never turn it into an empty success receipt.
        if let Some(data) = self.data.as_object() {
            let keys: &[&str] = match data.get("effect").and_then(Value::as_str) {
                Some("artifact_store") => &["effect", "artifact", "len"],
                Some("atomic_write") => &[
                    "effect",
                    "publication",
                    "len",
                    "hash",
                    "durable",
                    "staging_cleaned",
                    "temp_completed",
                ],
                Some("process_spawn") => &[
                    "effect",
                    "pid",
                    "background",
                    "status",
                    "process_state",
                    "exit_code",
                    "signal",
                ],
                _ => &["status", "process_state", "exit_code", "signal"],
            };
            let projected: serde_json::Map<_, _> = keys
                .iter()
                .filter_map(|&key| data.get(key).map(|value| (key.to_owned(), value.clone())))
                .collect();
            if !projected.is_empty() {
                compact.data = Value::Object(projected);
            }
        }
        compact
    }
}
