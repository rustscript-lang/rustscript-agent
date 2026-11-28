//! Generic capability types. Public tool names are opaque metadata.

use std::path::PathBuf;
use std::time::Instant;

use serde_json::Value;

/// Validated profile/session/run identity bound to a lifecycle engine.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CapabilityOwner {
    profile: String,
    session: String,
    run: String,
}

impl CapabilityOwner {
    /// Parse a profile/session/run triple.
    pub fn new(
        profile: impl Into<String>,
        session: impl Into<String>,
        run: impl Into<String>,
    ) -> Result<Self, String> {
        Ok(Self {
            profile: validate_label(profile.into(), "profile")?,
            session: validate_label(session.into(), "session")?,
            run: validate_label(run.into(), "run")?,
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

    pub fn key(&self) -> String {
        format!("{}/{}/{}", self.profile, self.session, self.run)
    }

    pub fn with_run(&self, run_id: &str) -> String {
        format!("{}/{}/{}", self.profile, self.session, run_id)
    }
}

fn validate_label(value: String, name: &str) -> Result<String, String> {
    if value.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    if value.contains('\0') {
        return Err(format!("{name} is invalid"));
    }
    if value.len() > 128 {
        return Err(format!("{name} exceeds the configured bound"));
    }
    Ok(value)
}

/// Native capability risk ceiling. Ordering is the approval lattice.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CapabilityRisk {
    Read,
    Write,
    Execute,
}

impl CapabilityRisk {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Execute => "execute",
        }
    }

    pub fn parse(value: &str) -> Result<Self, LifecycleError> {
        match value {
            "read" => Ok(Self::Read),
            "write" => Ok(Self::Write),
            "execute" => Ok(Self::Execute),
            _ => Err(LifecycleError::InvalidMetadata(
                "unsupported risk class".to_string(),
            )),
        }
    }
}

/// RSS-supplied prepare metadata. `tool_name` is opaque.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrepareMetadata {
    pub run_id: String,
    pub call_id: String,
    pub tool_name: String,
    pub argument_digest: String,
    pub registry_identity: String,
    pub risk_class: CapabilityRisk,
    pub summary: String,
}

/// Durable started record committed before a token is issued.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableStarted {
    pub run_id: String,
    pub call_id: String,
    pub tool_name: String,
    pub argument_digest: String,
    pub registry_identity: String,
    pub risk_class: CapabilityRisk,
    pub summary: String,
    pub generation: u64,
}

/// Successful prepare result.
#[derive(Clone, Debug, PartialEq)]
pub enum PrepareOutcome {
    Execute {
        execution_token: String,
        deadline_ms: u64,
    },
    Replay {
        result: Value,
    },
}

/// Successful commit result.
#[derive(Clone, Debug, PartialEq)]
pub struct CommitOutcome {
    pub envelope: Value,
}

/// Run/tool-call ceilings applied by prepare/commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LifecycleLimits {
    pub max_tool_calls: u64,
    pub max_output_bytes: usize,
    pub max_summary_bytes: usize,
}

/// Typed lifecycle failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    OwnerMismatch {
        expected: String,
        actual: String,
    },
    InactiveRun,
    MissingParent,
    ApprovalDenied {
        reason: String,
    },
    ApprovalCeiling {
        requested: CapabilityRisk,
        ceiling: CapabilityRisk,
    },
    DeadlineElapsed,
    Cancelled,
    DuplicateClose,
    TokenUnknown,
    LimitExceeded,
    PluginGraphRevoked,
    PluginGraphPinRequired,
    StartedCommitFailed(String),
    ResultCommitFailed(String),
    ResultTooLarge,
    /// A guest `tool_commit` was refused because a publisher still owns the
    /// call. The token stays open; the owner settles the native receipt once
    /// the publisher finishes.
    CommitRetained,
    Interrupted,
    RegistryMismatch,
    InvalidMetadata(String),
    UnresolvedCall,
}

impl LifecycleError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::OwnerMismatch { .. } => "owner_mismatch",
            Self::InactiveRun => "inactive_run",
            Self::MissingParent => "missing_parent",
            Self::ApprovalDenied { .. } => "approval_denied",
            Self::ApprovalCeiling { .. } => "approval_ceiling",
            Self::DeadlineElapsed => "deadline_elapsed",
            Self::Cancelled => "cancelled",
            Self::DuplicateClose => "duplicate_close",
            Self::TokenUnknown => "token_unknown",
            Self::LimitExceeded => "max_tool_calls",
            Self::PluginGraphRevoked => "plugin_graph_revoked",
            Self::PluginGraphPinRequired => "plugin_graph_pin_required",
            Self::StartedCommitFailed(_) => "started_commit_failed",
            Self::ResultCommitFailed(_) => "result_commit_failed",
            Self::ResultTooLarge => "result_too_large",
            Self::CommitRetained => "commit_retained",
            Self::Interrupted => "interrupted",
            Self::RegistryMismatch => "registry_mismatch",
            Self::InvalidMetadata(_) => "invalid_metadata",
            Self::UnresolvedCall => "unresolved_call",
        }
    }

    /// Human-readable message without host filesystem paths.
    pub fn message(&self) -> String {
        match self {
            Self::OwnerMismatch { expected, actual } => {
                format!("owner mismatch: expected {expected}, got {actual}")
            }
            Self::InactiveRun => "run is not active".to_string(),
            Self::MissingParent => "durable assistant parent is missing".to_string(),
            Self::ApprovalDenied { reason } => reason.clone(),
            Self::ApprovalCeiling { requested, ceiling } => format!(
                "requested risk {} exceeds approved ceiling {}",
                requested.as_str(),
                ceiling.as_str()
            ),
            Self::DeadlineElapsed => "deadline elapsed".to_string(),
            Self::Cancelled => "run was cancelled".to_string(),
            Self::DuplicateClose => "execution token is already closed".to_string(),
            Self::TokenUnknown => "execution token is unknown".to_string(),
            Self::LimitExceeded => "max_tool_calls exceeded".to_string(),
            Self::PluginGraphRevoked => "plugin graph is revoked".to_string(),
            Self::PluginGraphPinRequired => "tool graph pin is required".to_string(),
            Self::StartedCommitFailed(message) | Self::ResultCommitFailed(message) => {
                message.clone()
            }
            Self::ResultTooLarge => "tool result exceeds output budget".to_string(),
            Self::CommitRetained => {
                "guest commit retained until the in-flight publisher settles".to_string()
            }
            Self::Interrupted => "execution was interrupted".to_string(),
            Self::RegistryMismatch => {
                "registry identity does not match frozen snapshot".to_string()
            }
            Self::InvalidMetadata(message) => message.clone(),
            Self::UnresolvedCall => {
                "an unresolved execution token already exists for this call".to_string()
            }
        }
    }
}

/// Typed failure from a generic capability primitive.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityError {
    code: String,
    message: String,
}

impl CapabilityError {
    /// Builds a capability error with a stable machine-readable code.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl From<LifecycleError> for CapabilityError {
    fn from(error: LifecycleError) -> Self {
        Self::new(error.code(), error.message())
    }
}

/// Frozen claims bound to one unforgeable execution token.
#[derive(Clone, Debug)]
pub struct TokenClaims {
    pub owner: CapabilityOwner,
    pub call_id: String,
    pub tool_name: String,
    pub argument_digest: String,
    pub registry_identity: String,
    pub risk_ceiling: CapabilityRisk,
    pub output_budget: usize,
    pub generation: u64,
    pub deadline: Instant,
    pub deadline_ms: u64,
    pub workspace: PathBuf,
}
