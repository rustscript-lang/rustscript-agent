//! MCP client for the test-only `own_mcp` ACP harness mode.

use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::Harness;

type Result<T> = std::result::Result<T, String>;

pub(super) struct Mcp {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    next_id: u32,
}

pub(super) fn start(harness: &mut Harness, params: &Value) -> Result<Mcp> {
    let declaration = params["mcpServers"]
        .as_array()
        .and_then(|servers| match servers.as_slice() {
            [server] if server["name"] == "rustscript-tools" => Some(server),
            _ => None,
        })
        .ok_or("missing injected rustscript-tools declaration")?;
    let command = declaration["command"]
        .as_str()
        .ok_or("missing MCP command")?;
    let args = declaration["args"].as_array().ok_or("missing MCP args")?;
    let env = declaration["env"].as_array().ok_or("missing MCP env")?;
    let mut launch = Command::new(command);
    for arg in args {
        launch.arg(arg.as_str().ok_or("invalid MCP arg")?);
    }
    for entry in env {
        launch.env(
            entry["name"].as_str().ok_or("invalid MCP env name")?,
            entry["value"].as_str().ok_or("invalid MCP env value")?,
        );
    }
    // Leave cwd at the unrelated launch directory: only the declaration's
    // workspace argument may direct the server to the session files.
    // The proxy deliberately doesn't expose harness stderr. Capture the MCP
    // process's teardown diagnostic directly without putting it on either wire.
    let record = std::env::var_os("FAKE_ACP_RECORD").ok_or("missing harness event log path")?;
    let stderr_path = std::path::Path::new(&record).with_extension("mcp.stderr");
    let stderr = File::create(stderr_path).map_err(|error| format!("open MCP stderr: {error}"))?;
    let mut child = launch
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(stderr)
        .spawn()
        .map_err(|error| format!("launch declared MCP server: {error}"))?;
    harness.record(
        "mcp_started",
        json!({"pid": child.id(), "declaration": declaration}),
    );
    let mut mcp = Mcp {
        input: child.stdin.take(),
        output: BufReader::new(child.stdout.take().expect("piped MCP stdout")),
        child,
        next_id: 1,
    };
    let result = mcp.request(
        "initialize",
        json!({
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "owning-acp-fixture", "version": "1"}
        }),
    )?;
    harness.record("mcp_initialize", result);
    mcp.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
    let catalog = mcp.request("tools/list", json!({}))?;
    let names: Vec<_> = catalog["tools"]
        .as_array()
        .ok_or("missing MCP tools array")?
        .iter()
        .map(|tool| &tool["name"])
        .collect();
    harness.record("mcp_catalog", json!(names));
    Ok(mcp)
}

impl Mcp {
    fn send(&mut self, message: Value) -> Result<()> {
        let input = self.input.as_mut().expect("MCP input open");
        writeln!(input, "{message}")
            .and_then(|()| input.flush())
            .map_err(|error| format!("write MCP stdin: {error}"))
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))?;
        let mut line = String::new();
        let count = self
            .output
            .read_line(&mut line)
            .map_err(|error| format!("read MCP response for {method} ({id}): {error}"))?;
        if count == 0 {
            return Err(format!("MCP EOF during {method} ({id})"));
        }
        let mut message: Value = serde_json::from_str(&line)
            .map_err(|error| format!("invalid MCP response for {method} ({id}): {error}"))?;
        if message["jsonrpc"] != "2.0" || message["id"] != id || message.get("error").is_some() {
            return Err(format!(
                "unexpected MCP response for {method} ({id}): {message}"
            ));
        }
        if !message["result"].is_object() {
            return Err(format!("missing MCP result for {method} ({id}): {message}"));
        }
        Ok(message["result"].take())
    }

    fn call(&mut self, name: &str, arguments: Value) -> Result<Value> {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
            .map_err(|error| format!("{name}: {error}"))
    }

    fn success(&mut self, name: &str, arguments: Value) -> Result<Value> {
        let result = self.call(name, arguments)?;
        if result["isError"] != false {
            return Err(format!("{name} failed: {result}"));
        }
        Ok(result)
    }

    pub(super) fn turn(&mut self, harness: &mut Harness, session: &str) -> Result<()> {
        begin(harness, session, "write_file", "edit");
        self.success(
            "write_file",
            json!({
                "path": "acp-note.txt", "content": "written by the owning harness\n"
            }),
        )?;
        complete(harness, session, "write_file", None);
        // Both the typed rejection and the untouched sibling canary are
        // checked by the ACP client after it has shut the process tree down.
        let outside = self.call(
            "write_file",
            json!({"path": "../outside.txt", "content": "unexpected write\n"}),
        )?;
        harness.record("outside_write", outside);

        begin(harness, session, "read_file", "read");
        let read = self.success("read_file", json!({"path": "seed.txt"}))?;
        let text = read["content"][0]["text"]
            .as_str()
            .ok_or("missing MCP read text")?;
        complete(harness, session, "read_file", Some(text));

        begin(harness, session, "terminal", "execute");
        // The shell prints its real PID and the written file, then execs a
        // finite sleeper with the same PID. It stays live for the EOF sweep.
        let terminal = self.success("terminal", json!({
            "argv": ["/bin/sh", "-c", "IFS= read -r line < acp-note.txt && printf '%s\\n%s\\n' \"$$\" \"$line\" && exec /bin/sleep 25"],
            "background": true, "timeout_ms": 25000
        }))?;
        let process_id = terminal["structuredContent"]["process_id"]
            .as_str()
            .ok_or("missing terminal process handle")?;
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let poll = self.success(
                "process",
                json!({"action": "poll", "process_id": process_id}),
            )?;
            let state = &poll["structuredContent"];
            if state["status"] != "running" {
                return Err(format!("terminal stopped before ACP EOF: {state}"));
            }
            if let Some((pid, text)) = state["stdout"]
                .as_str()
                .and_then(|out| out.split_once('\n'))
            {
                if text.ends_with('\n') {
                    let pid: u32 = pid.parse().map_err(|_| "invalid terminal PID")?;
                    harness.record(
                        "terminal_ready",
                        json!({"pid": pid, "processId": process_id, "text": text}),
                    );
                    complete(harness, session, "terminal", Some(text));
                    break;
                }
            }
            if Instant::now() >= until {
                return Err("timed out waiting for terminal output".into());
            }
        }
        harness.update(
            session,
            json!({"sessionUpdate": "agent_message_chunk", "content": {
                "type": "text", "text": "Fake harness completed its tool turn."
            }}),
        );
        Ok(())
    }

    pub(super) fn finish(mut self, harness: &mut Harness) -> Result<()> {
        drop(self.input.take());
        let status = self
            .child
            .wait()
            .map_err(|error| format!("wait for MCP EOF: {error}"))?;
        harness.record(
            "mcp_exit",
            json!({"pid": self.child.id(), "code": status.code()}),
        );
        if !status.success() {
            return Err(format!("MCP did not exit cleanly on EOF: {status}"));
        }
        Ok(())
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        // Unwind a failed initialize. Successful turns take the EOF path in
        // finish; an already reaped child must not be signalled.
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn begin(harness: &mut Harness, session: &str, tool: &str, kind: &str) {
    harness.update(
        session,
        json!({"sessionUpdate": "tool_call", "toolCallId": tool,
        "title": tool, "kind": kind, "status": "in_progress"}),
    );
}

fn complete(harness: &mut Harness, session: &str, tool: &str, text: Option<&str>) {
    let mut update =
        json!({"sessionUpdate": "tool_call_update", "toolCallId": tool, "status": "completed"});
    if let Some(text) = text {
        update["content"] = json!([{"type": "content", "content": {"type": "text", "text": text}}]);
    }
    harness.update(session, update);
}
