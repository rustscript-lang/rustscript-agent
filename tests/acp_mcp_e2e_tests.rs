//! Exercise the packaged proxy and the MCP server the harness starts from ACP.
//! Linux procfs verifies exact parentage and reaping, including the live tool.
#![cfg(target_os = "linux")]

#[path = "fixtures/acp/build.rs"]
mod fixture_build;

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

const BINARY: &str = env!("CARGO_BIN_EXE_rustscript-agent");
// Debug startup compiles bundled RSS, as in the packaged MCP stdio tests.
const SETUP: Duration = Duration::from_secs(90);
const TURN: Duration = Duration::from_secs(90);
// Match the transport tests: the proxy's five seconds plus scheduling allowance.
const SHUTDOWN: Duration = Duration::from_millis(5500);

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        let root = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = root.join(format!("acp-mcp-e2e-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).expect("create isolated test root");
        Self(path.canonicalize().unwrap())
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

async fn send(input: &mut ChildStdin, id: u32, method: &str, params: Value) -> io::Result<()> {
    let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    input.write_all(format!("{message}\n").as_bytes()).await
}

async fn receive(output: &mut Lines<BufReader<ChildStdout>>) -> io::Result<Value> {
    let line = output
        .next_line()
        .await?
        .ok_or_else(|| io::Error::other("unexpected ACP EOF"))?;
    let message: Value = serde_json::from_str(&line)?;
    if message["jsonrpc"] != "2.0" {
        return Err(io::Error::other(format!("not ACP JSON-RPC: {message}")));
    }
    Ok(message)
}

async fn setup(
    input: &mut ChildStdin,
    output: &mut Lines<BufReader<ChildStdout>>,
    workspace: &Path,
) -> io::Result<String> {
    send(input, 11, "initialize", json!({"protocolVersion": 1})).await?;
    let init = receive(output).await?;
    if init["id"] != 11
        || init["result"]["protocolVersion"] != 1
        || init["result"]["agentInfo"]["name"] != "fake-acp-harness"
    {
        return Err(io::Error::other(format!(
            "unexpected ACP initialize: {init}"
        )));
    }
    send(
        input,
        12,
        "session/new",
        json!({"cwd": workspace, "mcpServers": []}),
    )
    .await?;
    let session = receive(output).await?;
    if session["id"] != 12 {
        return Err(io::Error::other(format!(
            "uncorrelated session response: {session}"
        )));
    }
    session["result"]["sessionId"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| {
            io::Error::other(format!(
                "session/new did not open the injected MCP server: {session}"
            ))
        })
}

async fn prompt(
    input: &mut ChildStdin,
    output: &mut Lines<BufReader<ChildStdout>>,
    session: &str,
) -> io::Result<Vec<Value>> {
    send(
        input,
        13,
        "session/prompt",
        json!({
            "sessionId": session,
            "prompt": [{"type": "text", "text": "Run the fixture tool turn."}]
        }),
    )
    .await?;
    let mut messages = Vec::new();
    // Bound unexpected traffic as well as total time. The scripted turn emits
    // seven notifications and one result; allow room to report duplicates.
    for _ in 0..16 {
        let message = receive(output).await?;
        let response = message.get("id").is_some();
        messages.push(message);
        if response {
            return Ok(messages);
        }
    }
    Err(io::Error::other(format!(
        "no prompt result after {messages:?}"
    )))
}

fn events(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse harness event log"))
        .collect()
}

fn event<'a>(events: &'a [Value], name: &str) -> &'a Value {
    let matches: Vec<_> = events
        .iter()
        .filter(|entry| entry["event"] == name)
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected one {name} event, got {events:?}"
    );
    &matches[0]["data"]
}

#[derive(Debug)]
struct Process {
    pid: u64,
    parent: u64,
    start: u64,
    state: String,
}

impl Process {
    fn read(pid: u64) -> Option<Self> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // After (comm), the state starts at field 3; PPID is field 4 and
        // starttime is field 22. Include starttime to distinguish PID reuse.
        let fields: Vec<_> = stat.rsplit_once(") ")?.1.split_whitespace().collect();
        Some(Self {
            pid,
            parent: fields.get(1)?.parse().ok()?,
            start: fields.get(19)?.parse().ok()?,
            state: fields.first()?.to_string(),
        })
    }

    fn gone(&self) -> bool {
        Self::read(self.pid).is_none_or(|process| process.start != self.start)
    }
}

fn has_fixture_environment(pid: u64, home: &Path) -> io::Result<bool> {
    let environment = fs::read(format!("/proc/{pid}/environ"))?;
    let mut saw_home = false;
    for entry in environment
        .split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        if let Some(value) = entry.strip_prefix(b"HOME=") {
            saw_home = value == home.as_os_str().as_encoded_bytes();
        } else if ![
            b"TMPDIR=".as_slice(),
            b"TMP=",
            b"TEMP=",
            b"FAKE_ACP_MODE=",
            b"FAKE_ACP_RECORD=",
        ]
        .iter()
        .any(|prefix| entry.starts_with(prefix))
        {
            return Ok(false);
        }
    }
    Ok(saw_home)
}

#[tokio::test]
async fn packaged_proxy_relays_harness_owned_mcp_tool_turn() {
    let root = Root::new();
    let workspace = root.0.join("session workspace");
    let home = root.0.join("empty-home");
    let scratch = root.0.join("runtime");
    let launch_cwd = root.0.join("launch cwd");
    for directory in [&workspace, &home, &scratch, &launch_cwd] {
        fs::create_dir(directory).unwrap();
    }
    let seed = format!(
        "seed from {}\n",
        root.0.file_name().unwrap().to_string_lossy()
    );
    fs::write(workspace.join("seed.txt"), &seed).unwrap();
    let canary = root.0.join("outside.txt");
    fs::write(&canary, "outside canary\n").unwrap();
    let harness = root.0.join("fake_agent");
    fixture_build::compile_fake_agent(&harness);
    let record = root.0.join("events.jsonl");
    let stderr = root.0.join("proxy.stderr");
    let binary = Path::new(BINARY)
        .canonicalize()
        .expect("canonical packaged executable");
    let mut proxy = Command::new(&binary)
        .args(["acp", "proxy", "--"])
        .arg(&harness)
        .current_dir(&launch_cwd)
        // Neither RustScript nor the harness inherits provider credentials or
        // configuration. The provider-disabled runner itself is exercised by
        // the separate mcp_provider_isolation_tests target.
        .env_clear()
        .env("HOME", &home)
        .envs(["TMPDIR", "TMP", "TEMP"].map(|key| {
            (
                key,
                std::env::var_os(key).unwrap_or_else(|| scratch.as_os_str().to_owned()),
            )
        }))
        .env("FAKE_ACP_MODE", "own_mcp")
        .env("FAKE_ACP_RECORD", &record)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(File::create(&stderr).unwrap())
        .kill_on_drop(true)
        .spawn()
        .expect("launch packaged ACP proxy");
    let proxy_pid = u64::from(proxy.id().unwrap());
    let mut input = proxy.stdin.take().unwrap();
    let mut output = BufReader::new(proxy.stdout.take().unwrap()).lines();

    // Close the real ACP input and wait even if a protocol phase fails.
    let turn = async {
        let session = timeout(SETUP, setup(&mut input, &mut output, &workspace)).await??;
        let messages = timeout(TURN, prompt(&mut input, &mut output, &session)).await??;
        Ok::<_, Box<dyn std::error::Error>>((session, messages))
    }
    .await;
    let live = events(&record);
    let snapshot = |name, key: &str| {
        live.iter()
            .find(|entry| entry["event"] == name)
            .and_then(|entry| entry["data"][key].as_u64())
            .and_then(Process::read)
    };
    let harness_process = snapshot("start", "pid");
    let mcp_process = snapshot("mcp_started", "pid");
    let tool_process = snapshot("terminal_ready", "pid");
    let mcp_exe = mcp_process
        .as_ref()
        .map(|process| fs::read_link(format!("/proc/{}/exe", process.pid)));
    let mcp_argv = mcp_process
        .as_ref()
        .map(|process| fs::read(format!("/proc/{}/cmdline", process.pid)));
    let environments = [
        Some(proxy_pid),
        harness_process.as_ref().map(|p| p.pid),
        mcp_process.as_ref().map(|p| p.pid),
    ]
    .map(|pid| pid.map(|pid| has_fixture_environment(pid, &home)));
    drop(input);
    let shutdown = timeout(SHUTDOWN, async {
        tokio::try_join!(proxy.wait(), async {
            let mut lines = Vec::new();
            while let Some(line) = output.next_line().await? {
                lines.push(line);
            }
            Ok(lines)
        })
    })
    .await;
    let diagnostic = fs::read_to_string(stderr).unwrap_or_default();
    let mcp_diagnostic =
        fs::read_to_string(record.with_extension("mcp.stderr")).unwrap_or_default();
    let recorded = events(&record);
    let (session, messages) = turn.unwrap_or_else(|error| {
        panic!("ACP flow: {error}\nevents={recorded:?}\nproxy stderr={diagnostic}\nMCP stderr={mcp_diagnostic}")
    });
    let (status, trailing) = shutdown
        .expect("ACP shutdown exceeded its deadline")
        .expect("wait for ACP EOF and exit");
    assert!(
        status.success(),
        "proxy status={status}; stderr={diagnostic}"
    );
    assert!(
        trailing.is_empty(),
        "duplicate or unexpected ACP output before EOF: {trailing:?}"
    );
    assert!(
        !recorded.iter().any(|entry| entry["event"] == "mcp_error"),
        "MCP errors: {recorded:?}"
    );

    let declaration = json!({
        "name": "rustscript-tools", "command": binary,
        "args": ["tools", "serve", "--stdio", "--workspace", workspace], "env": []
    });
    assert_eq!(
        event(&recorded, "session/new")["params"]["mcpServers"],
        json!([declaration])
    );
    assert_eq!(event(&recorded, "mcp_started")["declaration"], declaration);
    let init = event(&recorded, "mcp_initialize");
    assert_eq!(init["serverInfo"]["name"], "rustscript-agent-tools");
    assert_eq!(init["protocolVersion"], "2025-06-18");
    assert_eq!(init["capabilities"], json!({"tools": {}}));
    assert_eq!(
        event(&recorded, "mcp_catalog"),
        &json!([
            "read_file",
            "search_files",
            "write_file",
            "patch",
            "terminal",
            "process"
        ])
    );
    assert_eq!(event(&recorded, "outside_write")["isError"], true);
    assert_eq!(
        event(&recorded, "outside_write")["_meta"]["org.rustscript/error_code"],
        "path_denied"
    );
    assert_eq!(fs::read_to_string(&canary).unwrap(), "outside canary\n");
    assert!(fs::read_dir(&launch_cwd).unwrap().next().is_none());
    assert!(fs::read_dir(&home).unwrap().next().is_none());
    assert_eq!(
        fs::read_to_string(workspace.join("acp-note.txt")).unwrap(),
        "written by the owning harness\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("seed.txt")).unwrap(),
        seed
    );
    let terminal = event(&recorded, "terminal_ready");
    assert_eq!(terminal["text"], "written by the owning harness\n");

    let mut expected = Vec::new();
    let update = |update: Value| {
        json!({"jsonrpc": "2.0", "method": "session/update", "params": {
            "sessionId": session, "update": update
        }})
    };
    for (tool, kind, text) in [
        ("write_file", "edit", None),
        ("read_file", "read", Some(seed.as_str())),
        (
            "terminal",
            "execute",
            Some("written by the owning harness\n"),
        ),
    ] {
        expected.push(update(
            json!({"sessionUpdate": "tool_call", "toolCallId": tool,
            "title": tool, "kind": kind, "status": "in_progress"}),
        ));
        let mut done =
            json!({"sessionUpdate": "tool_call_update", "toolCallId": tool, "status": "completed"});
        if let Some(text) = text {
            done["content"] =
                json!([{"type": "content", "content": {"type": "text", "text": text}}]);
        }
        expected.push(update(done));
    }
    expected.push(update(
        json!({"sessionUpdate": "agent_message_chunk", "content": {
            "type": "text", "text": "Fake harness completed its tool turn."
        }}),
    ));
    expected.push(json!({"jsonrpc": "2.0", "id": 13, "result": {"stopReason": "end_turn"}}));
    assert_eq!(
        messages, expected,
        "ACP update order, content, and correlation"
    );

    let harness_process = harness_process.expect("live harness before ACP EOF");
    let mcp_process = mcp_process.expect("live MCP server before ACP EOF");
    let tool_process = tool_process.expect("live tool before ACP EOF");
    assert_eq!(harness_process.parent, proxy_pid);
    assert_eq!(mcp_process.parent, harness_process.pid);
    assert_eq!(tool_process.parent, mcp_process.pid);
    for (name, isolated) in ["proxy", "harness", "MCP server"]
        .into_iter()
        .zip(environments)
    {
        assert!(
            isolated
                .expect("live process")
                .expect("read child environment"),
            "{name} must use only the fixture environment and its empty home"
        );
    }
    assert_eq!(mcp_exe.unwrap().unwrap(), binary);
    let argv = mcp_argv.unwrap().unwrap();
    assert_eq!(
        argv.split(|&byte| byte == 0).collect::<Vec<_>>(),
        [
            binary.as_os_str().as_encoded_bytes(),
            b"tools",
            b"serve",
            b"--stdio",
            b"--workspace",
            workspace.as_os_str().as_encoded_bytes(),
            b"",
        ]
    );
    event(&recorded, "stdin_eof");
    assert_eq!(
        event(&recorded, "mcp_exit"),
        &json!({"pid": mcp_process.pid, "code": 0})
    );
    assert!(
        mcp_diagnostic.contains("quit=closed cleanup=clean retained=0"),
        "MCP stderr={mcp_diagnostic}"
    );
    for process in [&harness_process, &mcp_process, &tool_process] {
        assert!(
            !matches!(process.state.as_str(), "Z" | "X"),
            "not live before ACP EOF: {process:?}"
        );
        assert!(process.gone(), "owned process was not reaped: {process:?}");
    }
}
