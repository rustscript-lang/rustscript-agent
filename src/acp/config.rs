//! Bounded configuration for `rustscript-agent acp proxy`.
//!
//! The harness command is launched as an exact argument vector. There is no
//! shell, no command string parsing, and no environment mutation: the harness
//! keeps the environment it was started with by the user.

use std::path::{Path, PathBuf};

/// Maximum number of harness arguments after the executable.
pub const MAX_HARNESS_ARGUMENTS: usize = 128;
/// Maximum bytes in one harness argument.
pub const MAX_HARNESS_ARGUMENT_BYTES: usize = 8 * 1024;
/// Maximum aggregate bytes across the executable and all arguments.
pub const MAX_HARNESS_ARGV_BYTES: usize = 64 * 1024;

/// A validated downstream harness invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpProxyConfig {
    command: PathBuf,
    arguments: Vec<String>,
    read_only: bool,
}

/// Why a harness invocation was refused before any process was launched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpConfigError {
    /// The executable name or an argument was empty or contained a NUL.
    InvalidHarnessCommand,
    /// More than [`MAX_HARNESS_ARGUMENTS`] arguments were supplied.
    TooManyHarnessArguments,
    /// One argument exceeded [`MAX_HARNESS_ARGUMENT_BYTES`].
    HarnessArgumentTooLarge,
    /// The executable plus arguments exceeded [`MAX_HARNESS_ARGV_BYTES`].
    HarnessArgumentVectorTooLarge,
}

impl AcpConfigError {
    /// Stable diagnostic code; never contains peer-provided text.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidHarnessCommand => "acp_harness_command_invalid",
            Self::TooManyHarnessArguments => "acp_harness_arguments_too_many",
            Self::HarnessArgumentTooLarge => "acp_harness_argument_too_large",
            Self::HarnessArgumentVectorTooLarge => "acp_harness_argv_too_large",
        }
    }
}

impl std::fmt::Display for AcpConfigError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AcpConfigError {}

impl AcpProxyConfig {
    /// Validate one exact harness argument vector.
    ///
    /// `read_only` selects the profile of the injected RustScript MCP server
    /// without changing the harness invocation.
    pub fn new(
        command: PathBuf,
        arguments: Vec<String>,
        read_only: bool,
    ) -> Result<Self, AcpConfigError> {
        let command_text = command
            .to_str()
            .ok_or(AcpConfigError::InvalidHarnessCommand)?;
        if command_text.is_empty() || command_text.contains('\0') {
            return Err(AcpConfigError::InvalidHarnessCommand);
        }
        if arguments.len() > MAX_HARNESS_ARGUMENTS {
            return Err(AcpConfigError::TooManyHarnessArguments);
        }
        let mut total = command_text.len();
        for argument in &arguments {
            if argument.contains('\0') {
                return Err(AcpConfigError::InvalidHarnessCommand);
            }
            if argument.len() > MAX_HARNESS_ARGUMENT_BYTES {
                return Err(AcpConfigError::HarnessArgumentTooLarge);
            }
            total = total.saturating_add(argument.len());
        }
        if total > MAX_HARNESS_ARGV_BYTES {
            return Err(AcpConfigError::HarnessArgumentVectorTooLarge);
        }
        Ok(Self {
            command,
            arguments,
            read_only,
        })
    }

    /// The exact executable to launch.
    pub fn command(&self) -> &Path {
        &self.command
    }

    /// The exact argument vector after the executable.
    pub fn arguments(&self) -> &[String] {
        &self.arguments
    }

    /// Whether injected RustScript tools use the read-only profile.
    pub fn read_only(&self) -> bool {
        self.read_only
    }
}
