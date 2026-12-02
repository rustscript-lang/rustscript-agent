# ACP mode: use an external harness with RustScript tools

RustScript Agent acts as the **ACP proxy and MCP tool provider**. Your editor
speaks Agent Client Protocol (ACP) to the proxy, and the external harness
calls RustScript tools over Model Context Protocol (MCP). The harness owns the
LLM API calls, credentials, model selection, reasoning loop, permissions, and
any usage charges. No RustScript Agent provider login is required in this
mode. Use the harness's own authentication flow; keep credentials out of the
launch arguments and editor configuration.

## Launch from an editor

Configure an ACP client to launch `rustscript-agent acp proxy`. Put proxy
options before `--` and the harness executable and arguments after it. The
proxy launches the harness directly, without a shell. If your editor cannot
find either executable on its `PATH`, use its absolute path instead.

**Gemini CLI:** [Gemini CLI's ACP guide](https://geminicli.com/docs/cli/acp-mode/)
documents `gemini --acp`. Configure the command as follows:

```sh
rustscript-agent acp proxy --read-only -- gemini --acp
```

For an editor with separate executable and argument fields, use the values
below. The field names in your editor may differ.

```json
{
  "command": "rustscript-agent",
  "args": ["acp", "proxy", "--read-only", "--", "gemini", "--acp"]
}
```

**Claude Agent SDK adapter:** Install the executable using the
[Claude Agent ACP adapter instructions](https://github.com/agentclientprotocol/claude-agent-acp).
The [official package manifest](https://github.com/agentclientprotocol/claude-agent-acp/blob/main/package.json)
lists the package `@agentclientprotocol/claude-agent-acp` and the executable
`claude-agent-acp`. Launch the adapter, not the interactive `claude` command:

```sh
rustscript-agent acp proxy --read-only -- claude-agent-acp
```

These are launch syntax examples, not results from authenticated end-to-end
compatibility tests. Use the harness's supported version and check its MCP and
permission settings if RustScript tools do not appear.

## Compatibility and session setup

The initial release supports **ACP v1 over local stdio** on both sides of the
proxy. ACP v2, remote ACP transports, and native MCP-over-ACP are out of scope.
The harness needs to accept and launch stdio MCP servers declared during ACP
session setup. A working ACP handshake alone does not establish tool support.

The session's `cwd` must be an absolute path to an existing local directory.
It defines the RustScript tool workspace, regardless of where the editor
launched the proxy. The proxy resolves it to a canonical path for the MCP
server and leaves the original `cwd` in the forwarded ACP request.

On `session/new`, the proxy appends one `rustscript-tools` MCP declaration to
`mcpServers`, preserving the caller's existing declarations in order. It does
likewise on `session/load` and `session/resume` only when the harness advertises
the corresponding capability. A caller declaration named `rustscript-tools`
conflicts with the injected server and is rejected. The declaration uses the
running RustScript Agent executable with `tools serve --stdio --workspace` and
the canonical path. You do not need to configure a second binary or add the
same server manually. The harness controls when it starts and stops the MCP
process; an appended declaration does not guarantee a distinct process.

```text
ACP client/editor <-- ACP v1 stdio --> rustscript-agent acp proxy
                                               |
                                          ACP v1 stdio
                                               |
                                               v
                                      External harness <---> LLM API
                                               |
                                            MCP stdio
                                               |
                                               v
                                    rustscript-agent tools serve
                                               |
                                               v
                                     RSS registry + capability hosts
```

```text
Editor -> Proxy -> Harness: initialize and negotiate ACP v1
Editor -> Proxy:            session/new with cwd and mcpServers
Proxy  -> Harness:          session/new with rustscript-tools appended
Harness -> Tool server:     start tools serve; MCP initialize and tools/list
Editor -> Proxy -> Harness: session/prompt
Harness <-> LLM API:        inference and tool selection
Harness <-> Tool server:    tools/call and tool result, when selected
Harness -> Proxy -> Editor: session updates and prompt result
```

## Tool access and lifecycle

- **Read-only (`--read-only`):** RustScript advertises only `read_file` and
  `search_files` and rejects writes and process calls before execution. Files
  read by the tools can still become part of the context that the harness
  sends to its model.
- **Coding (default):** RustScript also exposes `write_file`, `patch`,
  `terminal`, and `process`. These tools can change workspace files and start
  commands with the local user's privileges. Use coding mode only with a
  trusted harness and a workspace you intend it to modify. The RustScript
  capability bounds are not an OS sandbox for commands.

The flag only applies to injected RustScript tools. It does not restrict the
harness, its built-in tools, or other MCP servers, and it does not make the
session offline. Review the harness's own permission settings before using
it. This mode does not use the RustScript gateway's provider loop, durable
approvals, or replay.

The proxy owns its direct harness child. Client EOF or a termination signal
initiates bounded shutdown: the proxy attempts to cancel active sessions and
terminates its child if needed. This is not a guarantee about arbitrary
harness grandchildren or other processes started outside RustScript's control.
Keep protocol frames on stdout and diagnostics on stderr for both the ACP and
MCP stdio connections.

## Delegation from a gateway run

This page describes the editor-facing direction: an ACP client starts the
proxy, and the harness calls RustScript's tools. The reverse direction is a
separate, opt-in feature: a normal bundled coding Gateway run can
hand one task to a configured local harness with `delegate_acp`, keep its own
main session and model, and resume the same external ACP session on later
calls. That path sends `mcpServers: []`, exposes no RustScript tools to the
harness, and owns its own approval and durable session pin. It does not change
this proxy, its tool profile, or the MCP six-tool list. See
[ACP delegation](acp-delegation.md) for its configuration, recovery, and
permission rules.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| No ACP handshake or `acp_harness_unavailable` | Check the executable path and enter the harness's ACP mode explicitly. A normal interactive CLI or a v2-only peer is not an ACP v1 stdio agent. |
| MCP declaration rejected or RustScript tools missing | Use `mcpServers: []` in `session/new` or `session/load` if there are no caller servers. `invalid_mcp_servers` means the list is missing or malformed for that method; `mcp_server_name_conflict` means a caller entry is already named `rustscript-tools`. Check that the harness accepts session-supplied stdio MCP servers and that its policy permits starting the injected executable. |
| `invalid_workspace` | Set the editor's session `cwd` to a resolvable absolute directory on the machine running the proxy. Changing the proxy's launch directory does not fix an invalid session `cwd`. |
| Write or process tool absent or denied | With `--read-only`, the RustScript server does not offer those tools and refuses explicit calls. Change the proxy launch profile and reconnect only if you intend to allow writes or execution. A denial from the harness itself must be handled through the harness's permissions. |
| `acp_harness_exited` or the connection drops | Check the harness for startup, authentication, or runtime failures using its own diagnostics. The proxy reports a fixed error code, not the harness's stderr output. Reconnect from the client after resolving the issue. |
| JSON-RPC parse error or startup banner in the stream | Ensure the client, harness, and any launcher keep banners and debug messages off protocol stdout. Do not merge stderr into stdout. |

See the [configuration reference](configuration.md) for the direct MCP launch
syntax and tool-server diagnostics.
