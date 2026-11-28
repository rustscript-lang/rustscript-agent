//! Exact `tools serve --stdio` CLI parser contract.
//!
//! The parser is the only place where a tool-server invocation is admitted:
//! every rejected shape must fail before the executor or transport exists.

use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use rustscript_agent::cli::{
    CliError, CliInvocation, ToolsServeOptions, cli_usage, parse_cli_args,
};
use rustscript_agent::mcp::ToolProfile;

fn parse(values: &[&str]) -> Result<CliInvocation, CliError> {
    parse_cli_args(values.iter().map(OsString::from))
}

fn options(values: &[&str]) -> ToolsServeOptions {
    match parse(values) {
        Ok(CliInvocation::ToolsServe(options)) => options,
        other => panic!("expected a tools serve invocation, got {other:?}"),
    }
}

#[test]
fn tools_serve_stdio_parses_with_executor_defaults() {
    let parsed = options(&["tools", "serve", "--stdio", "--workspace", "/tmp/workspace"]);

    assert_eq!(parsed.workspace, PathBuf::from("/tmp/workspace"));
    assert_eq!(parsed.profile, ToolProfile::Coding);
    assert_eq!(parsed.max_tool_calls, None);
    assert_eq!(parsed.max_output_bytes, None);
    assert_eq!(parsed.call_timeout, None);
    assert_eq!(parsed.server_lifetime, None);
    assert_eq!(parsed.max_processes, None);
    assert_eq!(parsed.max_processes_per_owner, None);
    assert_eq!(parsed.process_cleanup_timeout, None);

    let config = parsed.executor_config();
    assert_eq!(config.workspace_root, PathBuf::from("/tmp/workspace"));
    assert_eq!(config.profile, ToolProfile::Coding);
    assert_eq!(
        config.max_tool_calls,
        rustscript_agent::mcp::executor::DEFAULT_MAX_TOOL_CALLS
    );
    assert_eq!(
        config.call_timeout,
        rustscript_agent::mcp::executor::DEFAULT_CALL_TIMEOUT
    );
    assert_eq!(
        config.server_lifetime,
        rustscript_agent::mcp::executor::DEFAULT_SERVER_LIFETIME
    );
}

#[test]
fn tools_serve_accepts_both_profile_spellings() {
    let read_only_flag = options(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        "/tmp/workspace",
        "--read-only",
    ]);
    assert_eq!(read_only_flag.profile, ToolProfile::ReadOnly);

    let read_only_profile = options(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        "/tmp/workspace",
        "--profile",
        "read-only",
    ]);
    assert_eq!(read_only_profile.profile, ToolProfile::ReadOnly);

    let coding = options(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        "/tmp/workspace",
        "--profile",
        "coding",
    ]);
    assert_eq!(coding.profile, ToolProfile::Coding);
}

#[test]
fn tools_serve_bounds_map_to_the_executor_configuration() {
    let parsed = options(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        "/tmp/workspace",
        "--max-tool-calls",
        "17",
        "--max-output-bytes",
        "8192",
        "--call-timeout-ms",
        "1500",
        "--server-lifetime-ms",
        "2000",
        "--max-processes",
        "4",
        "--max-processes-per-owner",
        "2",
        "--process-cleanup-timeout-ms",
        "2500",
    ]);

    let config = parsed.executor_config();
    assert_eq!(config.max_tool_calls, 17);
    assert_eq!(config.max_output_bytes, 8192);
    assert_eq!(config.call_timeout, Duration::from_millis(1500));
    assert_eq!(config.server_lifetime, Duration::from_millis(2000));
    assert_eq!(config.max_processes, 4);
    assert_eq!(config.max_processes_per_owner, 2);
    assert_eq!(config.process_cleanup_timeout, Duration::from_millis(2500));
}

#[test]
fn tools_serve_rejects_unknown_flags_and_transports() {
    for argv in [
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--socket",
        ],
        vec!["tools", "serve", "--http", "--workspace", "/tmp/workspace"],
        vec!["tools", "serve", "--workspace", "/tmp/workspace"],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "trailing",
        ],
    ] {
        assert_eq!(
            parse(&argv),
            Err(CliError::InvalidArguments),
            "argv={argv:?}"
        );
    }
}

#[test]
fn tools_serve_rejects_duplicate_mode_flags() {
    for argv in [
        vec![
            "tools",
            "serve",
            "--stdio",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--read-only",
            "--profile",
            "read-only",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--profile",
            "coding",
            "--profile",
            "coding",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--max-tool-calls",
            "5",
            "--max-tool-calls",
            "6",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--call-timeout-ms",
            "100",
            "--call-timeout-ms",
            "200",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--process-cleanup-timeout-ms",
            "100",
            "--process-cleanup-timeout-ms",
            "200",
        ],
    ] {
        assert_eq!(
            parse(&argv),
            Err(CliError::InvalidArguments),
            "argv={argv:?}"
        );
    }
}

#[test]
fn tools_serve_rejects_a_relative_or_empty_workspace_before_serving() {
    let relative = parse(&[
        "tools",
        "serve",
        "--stdio",
        "--workspace",
        "relative/workspace",
    ])
    .expect_err("relative workspace must be rejected");
    assert_eq!(relative, CliError::InvalidWorkspace);
    assert_eq!(relative.code(), "cli_workspace_invalid");

    let empty = parse(&["tools", "serve", "--stdio", "--workspace", ""])
        .expect_err("empty workspace must be rejected");
    assert_eq!(empty, CliError::InvalidWorkspace);

    let missing = parse(&["tools", "serve", "--stdio", "--workspace"])
        .expect_err("missing workspace value must be rejected");
    assert_eq!(missing, CliError::InvalidArguments);
}

#[test]
fn tools_serve_rejects_zero_and_non_numeric_bounds() {
    for argv in [
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--max-tool-calls",
            "0",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--max-output-bytes",
            "0",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--call-timeout-ms",
            "soon",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--server-lifetime-ms",
            "-1",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--max-processes",
            "0",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--max-processes-per-owner",
            "1.5",
        ],
        vec![
            "tools",
            "serve",
            "--stdio",
            "--workspace",
            "/tmp/workspace",
            "--process-cleanup-timeout-ms",
            "0",
        ],
    ] {
        assert_eq!(
            parse(&argv),
            Err(CliError::InvalidArguments),
            "argv={argv:?}"
        );
    }
}

#[test]
fn tools_serve_help_is_available_at_both_levels() {
    assert_eq!(parse(&["tools", "--help"]), Ok(CliInvocation::Help));
    assert_eq!(
        parse(&["tools", "serve", "--help"]),
        Ok(CliInvocation::Help)
    );
    assert!(cli_usage().contains("tools serve --stdio --workspace"));
}

#[test]
fn legacy_run_auth_and_config_shapes_are_unchanged() {
    assert_eq!(
        parse(&["auth", "status"]),
        Ok(CliInvocation::Auth(
            rustscript_agent::runtime::AuthCommandInput {
                operation: "auth.status".to_owned(),
                provider: None,
                credential_id: None,
            }
        ))
    );
    assert!(matches!(
        parse(&["--script", "main.rss", "--allow-host", "fixture.invalid"]),
        Ok(CliInvocation::Run { .. })
    ));
    assert!(matches!(
        parse(&["config", "path"]),
        Ok(CliInvocation::ConfigPath(_))
    ));
}
