use std::error::Error;
use std::ffi::OsString;
use std::fmt::{Display, Formatter};
use std::path::PathBuf;
use std::time::Duration;

use rustscript_vm::Value;

use crate::AgentPaths;
use crate::acp::AcpProxyConfig;
use crate::auth::host::{AuthHost, ConfigPathHost};
use crate::mcp::ToolProfile;
use crate::mcp::executor::McpToolExecutorConfig;
use crate::runtime::{AuthCommandInput, AuthEntryError, AuthEntryRunner, RunCancellation};

const MAX_STATUS_BYTES: usize = 256 * 1024;
const MAX_ERROR_BYTES: usize = 2048;

#[derive(Debug, PartialEq, Eq)]
pub enum CliInvocation {
    Help,
    Run {
        script: PathBuf,
        allowed_hosts: Vec<String>,
    },
    Auth(AuthCommandInput),
    ConfigPath(AuthCommandInput),
    ToolsServe(ToolsServeOptions),
    AcpProxy(AcpProxyConfig),
}

/// Parsed `tools serve --stdio` invocation.
///
/// Every bound is optional; an omitted bound keeps the standalone executor's
/// own default. The workspace is validated for shape here (absolute, bounded,
/// NUL-free) and for existence by the tool server before it starts serving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolsServeOptions {
    pub workspace: PathBuf,
    pub profile: ToolProfile,
    pub max_tool_calls: Option<u64>,
    pub max_output_bytes: Option<usize>,
    pub call_timeout: Option<Duration>,
    pub server_lifetime: Option<Duration>,
    pub max_processes: Option<usize>,
    pub max_processes_per_owner: Option<usize>,
    pub process_cleanup_timeout: Option<Duration>,
}

impl ToolsServeOptions {
    /// Builds the executor configuration, leaving defaults in place for every
    /// omitted bound.
    pub fn executor_config(&self) -> McpToolExecutorConfig {
        let mut config =
            McpToolExecutorConfig::new(self.workspace.clone()).with_profile(self.profile);
        if let Some(max_tool_calls) = self.max_tool_calls {
            config = config.with_max_tool_calls(max_tool_calls);
        }
        if let Some(max_output_bytes) = self.max_output_bytes {
            config = config.with_max_output_bytes(max_output_bytes);
        }
        if let Some(call_timeout) = self.call_timeout {
            config = config.with_call_timeout(call_timeout);
        }
        if let Some(server_lifetime) = self.server_lifetime {
            config = config.with_server_lifetime(server_lifetime);
        }
        if let Some(max_processes) = self.max_processes {
            config = config.with_max_processes(max_processes);
        }
        if let Some(max_processes_per_owner) = self.max_processes_per_owner {
            config = config.with_max_processes_per_owner(max_processes_per_owner);
        }
        if let Some(process_cleanup_timeout) = self.process_cleanup_timeout {
            config = config.with_process_cleanup_timeout(process_cleanup_timeout);
        }
        config
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    InvalidArguments,
    InvalidWorkspace,
    InvalidHome,
    OutputInvalid,
    OutputTooLarge,
}

impl CliError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArguments => "cli_arguments_invalid",
            Self::InvalidWorkspace => "cli_workspace_invalid",
            Self::InvalidHome => "cli_home_invalid",
            Self::OutputInvalid => "cli_output_invalid",
            Self::OutputTooLarge => "cli_output_too_large",
        }
    }
}

impl Display for CliError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for CliError {}

#[derive(Debug, PartialEq, Eq)]
pub struct CliOutput {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

pub fn resolve_cli_paths() -> Result<AgentPaths, CliError> {
    AgentPaths::resolve().map_err(|_| CliError::InvalidHome)
}

pub fn execute_auth_cli<F>(
    runner: &AuthEntryRunner,
    input: AuthCommandInput,
    cancellation: &RunCancellation,
    build_host: F,
) -> CliOutput
where
    F: FnOnce(RunCancellation) -> Result<AuthHost, String>,
{
    cli_result_output(runner.run_with_host_factory(input, cancellation, build_host))
}

pub fn execute_config_path_cli<F>(
    runner: &AuthEntryRunner,
    input: AuthCommandInput,
    cancellation: &RunCancellation,
    build_host: F,
) -> CliOutput
where
    F: FnOnce(RunCancellation) -> Result<ConfigPathHost, String>,
{
    cli_result_output(runner.run_with_path_host_factory(input, cancellation, build_host))
}

fn cli_result_output(result: Result<Value, AuthEntryError>) -> CliOutput {
    match result {
        Ok(value) => render_result(&value).unwrap_or_else(output_error),
        Err(error) => {
            let exit_code = match &error {
                AuthEntryError::Cancelled(crate::CancellationReason::Deadline) => 124,
                AuthEntryError::Cancelled(_) => 130,
                _ => 1,
            };
            CliOutput {
                exit_code,
                stdout: String::new(),
                stderr: format!("{}\n", error.code()),
            }
        }
    }
}

fn render_result(value: &Value) -> Result<CliOutput, CliError> {
    let Some(Value::Bool(ok)) = value_field(value, "ok") else {
        return Err(CliError::OutputInvalid);
    };
    let Some(Value::String(status)) = value_field(value, "status") else {
        return Err(CliError::OutputInvalid);
    };
    let error = match value_field(value, "error") {
        Some(Value::String(error)) if !error.is_empty() => Some(error.to_string()),
        Some(Value::String(_)) | Some(Value::Null) | None if !ok => {
            Some("command_failed".to_owned())
        }
        Some(Value::String(_)) | Some(Value::Null) | None => None,
        _ => return Err(CliError::OutputInvalid),
    };

    if status.len() > MAX_STATUS_BYTES || unsafe_report_control(status) {
        return Err(if status.len() > MAX_STATUS_BYTES {
            CliError::OutputTooLarge
        } else {
            CliError::OutputInvalid
        });
    }
    let mut stdout = status.to_string();
    if !stdout.is_empty() && !stdout.ends_with('\n') {
        stdout.push('\n');
    }
    if stdout.len() > MAX_STATUS_BYTES {
        return Err(CliError::OutputTooLarge);
    }

    let mut stderr = String::new();
    if let Some(error) = error {
        if error.len() > MAX_ERROR_BYTES {
            return Err(CliError::OutputTooLarge);
        }
        if error.chars().any(char::is_control) {
            return Err(CliError::OutputInvalid);
        }
        stderr.push_str(&error);
        stderr.push('\n');
        if stderr.len() > MAX_ERROR_BYTES {
            return Err(CliError::OutputTooLarge);
        }
    }

    Ok(CliOutput {
        exit_code: if *ok { 0 } else { 1 },
        stdout,
        stderr,
    })
}

fn output_error(error: CliError) -> CliOutput {
    CliOutput {
        exit_code: 1,
        stdout: String::new(),
        stderr: format!("{}\n", error.code()),
    }
}

fn value_field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Map(fields) = value else {
        return None;
    };
    fields.iter().find_map(|(key, value)| match key {
        Value::String(key) if key.as_ref() == name => Some(value),
        _ => None,
    })
}

fn unsafe_report_control(value: &str) -> bool {
    value.chars().any(|character| {
        (character <= '\u{001f}' && character != '\n' && character != '\t')
            || character == '\u{007f}'
    })
}

pub fn cli_usage() -> &'static str {
    "Usage:\n  rustscript-agent --script PATH --allow-host HOST [--allow-host HOST ...]\n  rustscript-agent run --script PATH --allow-host HOST [--allow-host HOST ...]\n  rustscript-agent auth login PROVIDER\n  rustscript-agent auth status [PROVIDER]\n  rustscript-agent auth logout ID\n  rustscript-agent config path\n  rustscript-agent config check\n  rustscript-agent tools serve --stdio --workspace PATH [--profile coding|read-only] [--read-only] [--max-tool-calls N] [--max-output-bytes N] [--call-timeout-ms N] [--server-lifetime-ms N] [--max-processes N] [--max-processes-per-owner N] [--process-cleanup-timeout-ms N]\n  rustscript-agent acp proxy [--read-only] -- HARNESS [ARG ...]\n    --read-only selects the read-only profile for injected RustScript tools."
}

pub fn parse_cli_args(args: impl IntoIterator<Item = OsString>) -> Result<CliInvocation, CliError> {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.is_empty() {
        return Err(CliError::InvalidArguments);
    }

    match args[0].to_str() {
        Some("run") => parse_run(&args[1..]),
        Some("auth") => parse_auth(&args[1..]),
        Some("config") => parse_config(&args[1..]),
        Some("tools") => parse_tools(&args[1..]),
        Some("acp") => parse_acp(&args[1..]),
        _ => parse_run(&args),
    }
}

fn parse_run(args: &[OsString]) -> Result<CliInvocation, CliError> {
    let mut script = None;
    let mut allowed_hosts = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].to_str() {
            Some("--help" | "-h") => return Ok(CliInvocation::Help),
            Some("--script") => {
                let value = args.get(index + 1).ok_or(CliError::InvalidArguments)?;
                if value.is_empty() {
                    return Err(CliError::InvalidArguments);
                }
                script = Some(PathBuf::from(value));
                index += 2;
            }
            Some("--allow-host") => {
                let value = args.get(index + 1).ok_or(CliError::InvalidArguments)?;
                let host = value.to_str().ok_or(CliError::InvalidArguments)?;
                if host.is_empty() {
                    return Err(CliError::InvalidArguments);
                }
                allowed_hosts.push(host.to_owned());
                index += 2;
            }
            _ => return Err(CliError::InvalidArguments),
        }
    }
    let script = script
        .filter(|path: &PathBuf| !path.as_os_str().is_empty())
        .ok_or(CliError::InvalidArguments)?;
    if allowed_hosts.is_empty() {
        return Err(CliError::InvalidArguments);
    }
    Ok(CliInvocation::Run {
        script,
        allowed_hosts,
    })
}

fn parse_tools(args: &[OsString]) -> Result<CliInvocation, CliError> {
    match args.first().and_then(|value| value.to_str()) {
        Some("--help" | "-h") if args.len() == 1 => Ok(CliInvocation::Help),
        Some("serve") => parse_tools_serve(&args[1..]),
        _ => Err(CliError::InvalidArguments),
    }
}

fn parse_tools_serve(args: &[OsString]) -> Result<CliInvocation, CliError> {
    let mut stdio = false;
    let mut workspace = None;
    let mut profile = None;
    let mut max_tool_calls = None;
    let mut max_output_bytes = None;
    let mut call_timeout = None;
    let mut server_lifetime = None;
    let mut max_processes = None;
    let mut max_processes_per_owner = None;
    let mut process_cleanup_timeout = None;

    let mut index = 0;
    while index < args.len() {
        let flag = args[index].to_str().ok_or(CliError::InvalidArguments)?;
        match flag {
            "--help" | "-h" => return Ok(CliInvocation::Help),
            "--stdio" => {
                if stdio {
                    return Err(CliError::InvalidArguments);
                }
                stdio = true;
                index += 1;
            }
            "--workspace" => {
                let value = args.get(index + 1).ok_or(CliError::InvalidArguments)?;
                if workspace.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                workspace = Some(validated_workspace(value)?);
                index += 2;
            }
            "--profile" => {
                if profile.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                let value = args.get(index + 1).ok_or(CliError::InvalidArguments)?;
                profile = Some(match value.to_str() {
                    Some(ToolProfile::CODING) => ToolProfile::Coding,
                    Some(ToolProfile::READ_ONLY) => ToolProfile::ReadOnly,
                    _ => return Err(CliError::InvalidArguments),
                });
                index += 2;
            }
            "--read-only" => {
                if profile.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                profile = Some(ToolProfile::ReadOnly);
                index += 1;
            }
            "--max-tool-calls" => {
                if max_tool_calls.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                max_tool_calls = Some(bounded_count(&mut index, args)?);
            }
            "--max-output-bytes" => {
                if max_output_bytes.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                max_output_bytes = Some(bounded_size(&mut index, args)?);
            }
            "--call-timeout-ms" => {
                if call_timeout.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                call_timeout = Some(milliseconds(&mut index, args)?);
            }
            "--server-lifetime-ms" => {
                if server_lifetime.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                server_lifetime = Some(milliseconds(&mut index, args)?);
            }
            "--max-processes" => {
                if max_processes.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                max_processes = Some(bounded_size(&mut index, args)?);
            }
            "--max-processes-per-owner" => {
                if max_processes_per_owner.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                max_processes_per_owner = Some(bounded_size(&mut index, args)?);
            }
            "--process-cleanup-timeout-ms" => {
                if process_cleanup_timeout.is_some() {
                    return Err(CliError::InvalidArguments);
                }
                process_cleanup_timeout = Some(milliseconds(&mut index, args)?);
            }
            _ => return Err(CliError::InvalidArguments),
        }
    }

    if !stdio {
        return Err(CliError::InvalidArguments);
    }
    Ok(CliInvocation::ToolsServe(ToolsServeOptions {
        workspace: workspace.ok_or(CliError::InvalidArguments)?,
        profile: profile.unwrap_or(ToolProfile::Coding),
        max_tool_calls,
        max_output_bytes,
        call_timeout,
        server_lifetime,
        max_processes,
        max_processes_per_owner,
        process_cleanup_timeout,
    }))
}

fn parse_acp(args: &[OsString]) -> Result<CliInvocation, CliError> {
    match args.first().and_then(|value| value.to_str()) {
        Some("--help" | "-h") if args.len() == 1 => Ok(CliInvocation::Help),
        Some("proxy") => parse_acp_proxy(&args[1..]),
        _ => Err(CliError::InvalidArguments),
    }
}

fn parse_acp_proxy(args: &[OsString]) -> Result<CliInvocation, CliError> {
    let mut read_only = false;
    let mut index = 0;
    loop {
        let argument = args.get(index).ok_or(CliError::InvalidArguments)?;
        match argument.to_str() {
            Some("--") => {
                index += 1;
                break;
            }
            Some("--help" | "-h") => return Ok(CliInvocation::Help),
            Some("--read-only") => {
                if read_only {
                    return Err(CliError::InvalidArguments);
                }
                read_only = true;
                index += 1;
            }
            _ => return Err(CliError::InvalidArguments),
        }
    }

    let mut harness = args[index..].iter();
    let command = harness.next().ok_or(CliError::InvalidArguments)?;
    if command.is_empty() {
        return Err(CliError::InvalidArguments);
    }
    let mut arguments = Vec::new();
    for argument in harness {
        let text = argument.to_str().ok_or(CliError::InvalidArguments)?;
        arguments.push(text.to_owned());
    }

    // The shape is validated by the ACP configuration boundary so the public
    // parser and any future internal caller share the same bounds.
    let config = AcpProxyConfig::new(PathBuf::from(command), arguments, read_only)
        .map_err(|_| CliError::InvalidArguments)?;
    Ok(CliInvocation::AcpProxy(config))
}

fn validated_workspace(value: &OsString) -> Result<PathBuf, CliError> {
    if value.is_empty() {
        return Err(CliError::InvalidWorkspace);
    }
    let path = PathBuf::from(value);
    if path.to_string_lossy().contains('\0') || !path.is_absolute() {
        return Err(CliError::InvalidWorkspace);
    }
    Ok(path)
}

fn bounded_count(index: &mut usize, args: &[OsString]) -> Result<u64, CliError> {
    let value = args.get(*index + 1).ok_or(CliError::InvalidArguments)?;
    let text = value.to_str().ok_or(CliError::InvalidArguments)?;
    let parsed = text
        .parse::<u64>()
        .map_err(|_| CliError::InvalidArguments)?;
    if parsed == 0 {
        return Err(CliError::InvalidArguments);
    }
    *index += 2;
    Ok(parsed)
}

fn bounded_size(index: &mut usize, args: &[OsString]) -> Result<usize, CliError> {
    usize::try_from(bounded_count(index, args)?).map_err(|_| CliError::InvalidArguments)
}

fn milliseconds(index: &mut usize, args: &[OsString]) -> Result<Duration, CliError> {
    Ok(Duration::from_millis(bounded_count(index, args)?))
}

fn parse_auth(args: &[OsString]) -> Result<CliInvocation, CliError> {
    let operation = args.first().and_then(|value| value.to_str());
    let input = match operation {
        Some("login") if args.len() == 2 => AuthCommandInput {
            operation: "auth.login".to_owned(),
            provider: Some(required_selector(&args[1])?),
            credential_id: None,
        },
        Some("status") if args.len() == 1 || args.len() == 2 => AuthCommandInput {
            operation: "auth.status".to_owned(),
            provider: args.get(1).map(required_selector).transpose()?,
            credential_id: None,
        },
        Some("logout") if args.len() == 2 => AuthCommandInput {
            operation: "auth.logout".to_owned(),
            provider: None,
            credential_id: Some(required_selector(&args[1])?),
        },
        _ => return Err(CliError::InvalidArguments),
    };
    Ok(CliInvocation::Auth(input))
}

fn parse_config(args: &[OsString]) -> Result<CliInvocation, CliError> {
    match args {
        [command] if command.to_str() == Some("path") => {
            Ok(CliInvocation::ConfigPath(AuthCommandInput {
                operation: "config.path".to_owned(),
                provider: None,
                credential_id: None,
            }))
        }
        [command] if command.to_str() == Some("check") => {
            Ok(CliInvocation::Auth(AuthCommandInput {
                operation: "config.check".to_owned(),
                provider: None,
                credential_id: None,
            }))
        }
        _ => Err(CliError::InvalidArguments),
    }
}

fn required_selector(value: &OsString) -> Result<String, CliError> {
    let selector = value.to_str().ok_or(CliError::InvalidArguments)?;
    if !valid_selector(selector) {
        return Err(CliError::InvalidArguments);
    }
    Ok(selector.to_owned())
}

fn valid_selector(value: &str) -> bool {
    !value.is_empty() && value.len() <= 2048 && !value.chars().any(char::is_control)
}
