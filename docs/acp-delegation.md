# ACP delegation: hand one task to an external harness

This page describes `delegate_acp`, the **opt-in** way for a running RustScript
Agent gateway run to hand one explicit task to a locally launched external
Agent Client Protocol (ACP) v1 harness. The RSS main loop keeps the main
session, the main model, its tools, run state, approvals, and the final answer.
The external harness answers only the task it was given, using its own model,
account, quota, and permission policy.

This is the opposite direction from [ACP mode](acp-mode.md). There, an editor
drives RustScript Agent as an **ACP proxy** and the external harness calls
RustScript's six MCP tools. Here, RustScript is the ACP **client** and the
external program is the agent. The two paths are independent: enabling
delegation changes neither the proxy's tool profile nor the MCP tool list.

> **Availability.** This opt-in feature is in the current development tree;
> it is separate from the published v0.1.0 and v0.2.0 release contracts.

Scope: Linux only, ACP v1 over local stdio, one prompt per delegation, no
remote transport, no ACP v2, no nested delegation, and no parallel fan-out.
The single-run CLI (`rustscript-agent --script …`) does not expose the tool;
only an opted-in Gateway run using the bundled coding harness and a durable
store does. The `process: deny` policy still refuses a new delegation; `allow`
does not replace the explicit human approval.

## What each side owns

| Area | RustScript gateway run | External ACP harness |
| --- | --- | --- |
| Main conversation, system prompt, history | Owns | Never receives the parent history |
| Model, account, credential, quota | Owns for the main loop | Owns; RustScript does not receive or proxy them |
| Task text | Sends one task per delegation | Receives only that task |
| Tool approvals | Requires a user approval for every delegation | Uses its own permission policy |
| Workspace | Supplies the admitted, canonical run workspace as `cwd` | Uses that directory with the privileges of its launch identity |
| Result | Treats the returned text as an untrusted tool result | Returns one prompt result and text updates |

RustScript talks to the harness only over ACP v1 stdio: it writes ACP requests
to the child's stdin and reads ACP responses and notifications from stdout.
It does not read, parse, or copy the harness's own configuration, credentials,
or session files. Those stay with the harness.

## Enable delegation

Delegation is off by default. Configure it in the agent home's existing
`config.yaml`; no new command-line flag, environment variable, or file is
introduced.

```yaml
version: 1
agent:
  source: bundled:coding
acp_harnesses:
  - id: opencode
    command: /opt/bin/opencode
    args: [acp]
```

- The top-level `acp_harnesses` list is optional. An absent or empty list
  registers no `delegate_acp` tool; the default tool table and every existing
  caller stay exactly as they are.
- `id` is a logical name chosen by the operator. It is not the program name,
  not a model, and not a credential. IDs must be unique.
- `command` must be an absolute path to an executable. `args` is an optional
  list of at most 32 literal strings with at most 8 KiB in total. The process
  is executed directly, never through a shell, and the task text is never
  inserted into `argv`.
- At most 8 entries are accepted. Repeated IDs, relative paths, and entries
  over the size bounds are configuration errors.
- `forward_rss_tools: true` optionally offers the RSS read tools for this
  harness on Linux. It defaults to `false`. Set it before the first delegation
  for a binding; changing it changes the pin identity. Use a new harness ID
  to start a separate binding rather than migrating the old session.
- The table carries no account, model, timeout, or storage setting for the
  harness, and no secret.
- The table is used by the native launcher only. The public configuration
  snapshot and RSS keep their original fields; command and arguments are not
  projected into them.

The tool is visible only to a normal gateway run that opted in. MCP tool
servers, child harnesses, and custom guests cannot obtain it through this
entry, so a delegated program has no recursive delegation path.

## Tool contract

Input, with no additional fields:
```json
{"harness_id": "opencode", "task": "Check the test coverage of this change"}
```

Each delegation is a separate call and needs its own approval. A later round
is not a follow-up message: it is a new input whose `task` contains only the
new work, for example:
```json
{"harness_id": "opencode", "task": "Add the missing assertions you recommended"}
```

`task` is non-empty UTF-8 text of at most 8 KiB. The model cannot choose an
executable, `argv`, environment, `cwd`, MCP server list, or timeout. The
working directory is the run's already admitted, canonical workspace, and its
bounds are re-checked immediately before launch.

The result is a named structure with a closed status:
```json
{
  "harness_id": "opencode",
  "status": "completed",
  "text": "...",
  "stop_reason": "end_turn",
  "truncated": false
}
```

| `status` | Meaning |
| --- | --- |
| `completed` | The harness returned `end_turn` and RustScript's own process cleanup finished |
| `busy` | Another delegation already owns this session binding; nothing was started or queued |
| `denied` | The approval was refused, cancelled, expired, or no longer valid; no process was started |
| `timeout` | The single absolute deadline expired |
| `cancelled` | The harness reported a cancelled turn, or the parent run was cancelled |
| `failed` | Any other typed stop reason, a protocol failure, or an unexpected exit |
| `indeterminate` | Restart or teardown left no trustworthy settlement; never treated as retryable |

Text is collected only from ordered `agent_message_chunk` updates of the
current turn. Thinking, tool arguments, and other update kinds are ignored.
At most 32 KiB of text is returned, further bounded by the run's tool-output
allowance; overflow is cut on a UTF-8 boundary and flagged with `truncated`.
`completed` is used only when the turn ended with `end_turn` **and** the
process RustScript owns has been cleaned up. Diagnostics are static codes; raw
frames, stderr, launch arguments, and credentials are never echoed.

The text enters the main loop as an ordinary untrusted tool result. It has no
system-instruction authority and cannot approve anything.

## Approvals

Every delegation, including a resumed one, requires an explicit **user**
approval. Guardian's automatic allow rules cannot satisfy it.

The approval preview shows the harness ID, the workspace, the task text, and
whether the call creates or continues an external session, plus a statement of
the external program's permissions. When no adequate preview can be produced,
the call is refused.

An approval binds the run and call identity, the configuration snapshot, the
workspace, the input, and either the current pin revision or the expectation
that a session will be created. These are re-validated before launch; a change
means a new approval, which by itself does not unlock a binding that has
already become pending or unusable. A refusal, cancellation, duplicate
decision, or stale approval starts no process, and an unregistered ID or an
unauthorized workspace starts none either.

## Session binding, resume, and restart

The first successful delegation for a `(principal, RSS main session ID, harness
ID)` triple performs `initialize`, then `session/new`, stores the returned
external session ID, and sends the task. Later delegations for the same triple
reuse the stored binding: `initialize`, then a restore method naming the same
ID, then the new task.

Each prompt contains only this call's task. Earlier delegated subtasks and the
parent session's history are not copied into it; the only context the harness
sees is its own stored session history. A durable call identity and its
prepared state are recorded before the process is spawned, so a delegation is
never accounted as read-only or rollbackable, and an external side effect is
not atomic with the local transaction.

### Two rounds in one RSS session

Suppose the user keeps one RSS conversation open, asks for a first task,
approves that call, and later asks for a follow-up and approves the second
call. They see two approval prompts in the same conversation, not one approval
covering both. Round 2 resumes the stored external session, so the harness
remembers round 1, but the prompt for round 2 contains only the new request.

| | Round 1 | Round 2 |
| --- | --- | --- |
| RSS main session | The conversation stays open | Same session and main model; its history is not sent to the harness |
| Harness | The configured `opencode` entry | Same entry, same stored external session |
| Call | A new `delegate_acp` call | A separate new `delegate_acp` call |
| Approval | The user approves round 1 | The user approves round 2 again; the round-1 decision is not reused |
| Task sent | The first task only | The second task only; round 1 is not resent or replayed |
| ACP session step | `initialize`, `session/new`, then the prompt | `initialize`, then `session/resume` (or `session/load`) with the stored external session ID, then the prompt |
| Context available | The harness's own new session | The harness's own history from round 1, not the RSS history |

The external session ID is internal state: it is kept in the durable binding
and is not shown to the main model or repeated in the tool result. Approving
round 2 authorizes that call only. It does not re-approve round 1, resend the
first task, or append anything from the parent conversation. If round 2 relies
on a fact from round 1, the harness recalls it from its own session history; if
that history is unavailable, the call ends with a restore error instead of
quietly starting a new session.

- The binding is durable and keyed by that triple; the key itself never
  changes. It records the canonical workspace and its authorization identity,
  the identity of RustScript's own launch definition (`command`, `args`), the
  external session ID, and a CAS revision. A different workspace or launch
  definition is refused before any ACP request: it neither silently reuses the
  old binding nor creates a second binding for the same triple.
- A binding is *pending* when a crash left its call without a trustworthy
  settlement and the stored state cannot prove that the external session is
  safe to continue. A pending binding refuses every later delegation on its
  triple; a new approval does not clear, replace, or unlock it, and this
  version has no operator command that dispositions it.
- At most 8 bindings exist per main session. Deleting the RSS session removes
  the local mapping; it does not promise to delete history inside the harness.
- Capabilities are re-read on every handshake. If the agent advertises
  `agentCapabilities.sessionCapabilities.resume`, RustScript uses
  `session/resume`. If it advertises only `agentCapabilities.loadSession: true`,
  RustScript uses `session/load`. If it advertises neither, the call fails with
  `acp_session_restore_unsupported` and no `session/new` is sent.
- `session/load` replays history during the restore step. That replay is
  consumed only to complete the restore and is never appended to this call's
  result. The new task is the only prompt sent.
- A failed restore on an existing binding (missing session, refusal, vanished
  capability) is a typed error. RustScript does not fall back to `session/new`
  and does not retry with the other method. Starting an explicit new RSS main
  session is how a user begins a different external session.
- Only one delegation at a time may own a binding. A second call is reported
  as `busy` immediately; there is no background queue and no second child
  session.

### Restart and recovery, in order

| Situation | What happens |
| --- | --- |
| Gateway restarts between delegations, with no unsettled call | The durable binding survives. The next approved delegation performs `initialize`, then `session/resume` (or `session/load`) with the same external ID, then the new task. |
| Normal teardown after a settled call | The child process and stdio may close after every call; the external session stays with the harness and the binding stays usable. |
| Gateway restarts or a call crashes with no settled result | The call is `indeterminate`. The binding is left pending unless the external ID was already stored and no prompt-send intent had been written (crash point 2 below). RustScript does not start a process, resend the prompt, rebuild the session, or touch the harness-side session. A pending binding refuses every later delegation on its triple; the only way to continue is a new RSS main session, whose new triple starts a new external session. This version has no operator command that dispositions or unlocks a pending binding, and approving a new call is not one: a new approval neither dispositions, replaces, nor unlocks it. |
| Crash point 1: `session/new` may have run, before the external ID is stored | The external session may exist with no local ID. The binding stays pending: RustScript does not send `session/new` again, does not adopt or guess an ID, and does not replay the prompt. A new approval does not unlock it; the user can continue only by starting a new RSS main session, which begins a new external session. |
| Crash point 2: after the external ID is stored, before the prompt-send intent is written | The original call is settled as interrupted under the ordinary call rules, and the binding stays usable. A later, separately approved call performs `initialize`, then `session/resume` (or `session/load`) with that same external ID, and sends only its own new task. |
| Crash point 3: after the prompt-send intent is written, before settlement | The prompt may have reached the harness, so the binding stays pending. RustScript does not resend or replay the prompt, does not rebuild or resume the session automatically, and a new approval does not unlock it. Only an explicit new RSS main session sets the old context aside. |
| The harness exits, loses the session, or refuses the restore | A typed restore error is returned; no new session is created implicitly. |
| The workspace or the local launch definition changed | The key stays `(principal, RSS main session, harness ID)`, so this is the same binding with a different stored workspace or launch identity. The call is refused before any process starts: zero ACP requests are sent, including no `initialize`, no external session is created, and the stored binding is neither migrated nor replaced. Approving again under the new workspace or launch definition does not replace or unlock it; the old binding stays unusable and its harness-side session is untouched. To delegate from the new workspace, the user starts a new RSS main session. |
| The same binding is called concurrently | `busy` for the later call; nothing is queued. |
| The user starts an explicit new RSS main session | A new triple gets a new external session; the previous binding and the harness's history are untouched. This explicit step is the only way to set aside a pending or otherwise unusable binding: the user accepts that the old context is not carried over, and RustScript does not describe the new session as a resume. |

Retrying a delegated task is always a new, separately approved call. Neither a
`timeout` nor a failed restore is retried automatically, and resuming a
session is never the same operation as replaying a prompt. Of the three crash
points above, two leave the binding pending: `session/new` may have run with no
stored ID, or the prompt may have been sent with no settlement. Only when the
ID is stored and no prompt-send intent was written is the interrupted call
settled, after which a separately approved call may resume the same external
ID. A pending binding is not cleared, unlocked, or replaced by a new approval,
and this version exposes no separate operator command that dispositions or
unlocks it. If the user chooses to abandon the old external context, they start
a new RSS main session deliberately; RustScript never presents that as
automatic recovery and never carries the old harness history into the new
session.

## Limits and cleanup

- One prompt per delegation. One delegation per run at a time, and at most 4
  live delegated processes across the service; excess calls are refused rather
  than queued.
- One absolute deadline per call of `min(120 s, remaining run deadline)`.
  Cancellation does not wait for the model or for new messages.
- A separate absolute budget of at most 5 s is used for cleanup. An in-flight
  prompt is cancelled with `session/cancel`; a normally finished turn closes
  stdio directly without asking the harness to close or delete the session.
  The dedicated process group is terminated if needed and the direct child is
  reaped.
- Frames are bounded at 1 MiB each. The pending queue holds at most 64
  messages and 4 MiB, and overflow terminates the call instead of waiting for
  the consumer. Capacity is released only after verifiable teardown; if
  teardown cannot be confirmed, the call is indeterminate and the capacity
  stays held.
- Each delegation counts as one tool call for the run's existing budget.

## Permissions: what RustScript does and does not constrain

On the ACP connection RustScript declares no filesystem and no terminal
capability. It refuses direct `fs/*` and `terminal/*` requests and answers
`session/request_permission` with the protocol's cancel outcome: the request
itself does not authenticate whether a named tool is native or MCP. A display
name, kind, or claimed prefix never confers authority. Main-session approvals
are not forwarded to the harness.

By default each session setup sends `mcpServers: []`. With
`forward_rss_tools: true` and a parent run whose sealed read policy is `allow`,
Gateway can include one stdio declaration in `session/new`, `session/resume`, or
`session/load`. The relay connects only to a short-lived local Unix endpoint;
actual `read_file` and `search_files` calls use the retained parent workspace
and registry, consume the parent's call budget, and stop with the delegation.
Read policies of `ask` or `deny` do not expose the read tools.

Set `forward_rss_actions: true` on a Linux harness to independently opt in to
`write_file`, `patch`, `terminal`, and `process`. This defaults to false and
changes the launch identity bound to the external session pin; existing
read-only pins do not silently gain action authority. The Gateway registers
an exact action under its parent run before entering the normal RSS tool
approval and effect path. The delegation approval does not approve the
individual operation. An `allow` action policy permits the action, `deny`
keeps it out of the catalog, and `ask` is offered only with the sealed `user`
reviewer. Neither a second model nor a standalone tool executor reviews or
executes these actions. The `process` tool only accepts handles from this
turn; Gateway reclaims those records using the parent run's process table.
Managed-workspace and nested runs do not use this relay.

The delegated transport is tested with a synthetic ACP peer. It does not
establish compatibility with a particular real harness.

Those are bounds on the ACP connection, not an operating-system sandbox. The
external program still has every local and network permission of the identity
that launched it, including its own built-in tools, its own MCP servers, and
any child processes it starts. RustScript does not promise OS isolation,
automatic rollback of external writes, or coverage of descendants that leave
the process group. Configure only harnesses you trust, and prefer an
operator-launched wrapper with limited privileges. Empty `mcpServers` does not
disable the harness's built-in tools.

## Where the third party's state lives

The harness owns its own configuration, authentication, model choice, and
session storage. RustScript does not inspect or copy those files, does not pass
gateway credentials into the child, and does not perform ACP login on its
behalf. Use the harness's own login flow, keeping secrets out of `args` and out
of the editor or gateway configuration.

If the operator changes which account or storage a launch command resolves to,
that is a different external program identity: register it under a new harness
ID instead of reusing the old binding. A new ID is a different binding key, not
a way around an old one: the old binding is not replaced, migrated, or
unlocked, and the harness-side session behind it is left untouched. RustScript
cannot detect the change itself, because it never reads third-party files.

## Relationship to ACP proxy mode and the MCP six tools

| | ACP proxy (`acp proxy`) | Delegation (`delegate_acp`) |
| --- | --- | --- |
| Who starts the conversation | Editor or ACP client | RSS gateway run |
| Who is the ACP client | The editor | RustScript |
| Who owns the model loop | External harness | RSS for the main loop, harness for the delegated task |
| RustScript tools exposed | Six MCP tools (`read_file`, `search_files`, `write_file`, `patch`, `terminal`, `process`), optionally read-only | None by default; optional `read_file` and `search_files` |
| Session storage | Harness only | Durable pin in the gateway; history stays in the harness |
| Approvals | Harness's own policy | RustScript user approval for every call |
| Effect of enabling | Unchanged | Opt-in only; default table unchanged |

The proxy's launch syntax, tool profile, and troubleshooting behavior are
unchanged by this feature. See [ACP mode](acp-mode.md) for the editor-facing
path.

## Protocol pre-verification for this candidate

Before any RustScript integration, the ACP v1 restore contract was checked
against a pinned external harness, **OpenCode 1.19.6**, with a scripted
loopback model and a standalone ACP client:

- Round 1 in one controlled process: `initialize`, then `session/new`, then one
  prompt. The turn ended with `end_turn` and the scripted answer.
- Round 2 in a second process with a shared isolated home:
  `initialize`, then `session/resume` naming the **same external session ID**,
  then one different prompt. That turn also ended with `end_turn`.
- The model request for round 2 contained the earlier turn (the first task and
  its answer) while the round-2 prompt itself did not contain the phrase; the
  round-2 answer reproduced that phrase, so the answer depended on the carried
  context rather than on the second prompt.
- Both harness processes exited on client EOF with status 0. The harness ran
  with a disposable config and storage under a temporary home, with the
  provider pointed at a stdio-local scripted server, inside an isolated
  network namespace whose loopback was up and which had no default route.
  No real account, credential, project content, or network inference was used,
  and the external session ID is kept private in this record.

This is transport and restore evidence for the pinned harness. It is **not**
acceptance of the RustScript gateway path: approvals, durable pins, call
settlement, quotas, crash points, and the end-to-end RSS tool result still need
the integration tests described in the implementation plan.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `delegate_acp` is absent | `acp_harnesses` is missing or empty, or the run did not opt in. The tool never appears in the default registry. |
| Start-up fails after adding the table | Check for duplicate IDs, a non-absolute `command`, more than 8 entries, more than 32 arguments, or more than 8 KiB of arguments. |
| `denied` and no process started | The approval was refused, cancelled, expired, or its snapshot changed. Ask again with a current preview. |
| `busy` | Another delegation owns the same binding. Wait for it to settle; there is no queue. |
| `acp_session_restore_unsupported` | The harness advertises neither the `resume` session capability nor `loadSession`. Delegation cannot restore a session on it; start a new RSS main session if a fresh session is acceptable. |
| A restore fails after a restart | The external session may be gone or the capability may have changed. RustScript will not create a new session silently; start a new main session deliberately. |
| `indeterminate` after a crash | Only the previous call's result is unsettled; that result does not by itself decide the binding's state. If the external ID was already stored and no prompt-send intent had been written, the binding stays usable: a later, separately approved call resumes that same external session and sends only its own new task. Otherwise the binding is pending and refuses every later delegation on its triple. Do not assume the prompt ran or did not run; RustScript does not resend or replay it. This version has no operator command that dispositions or unlocks a pending binding, and a new approval does not unlock, replace, or resume it. To abandon the old context, start a new RSS main session explicitly; RustScript never presents that as automatic recovery. |
| `timeout` or `cancelled` | The absolute deadline or the parent run's cancellation ended the turn. RustScript performs bounded cleanup and does not resend the prompt. |
| The harness cannot find its own configuration or login | Configure it through its own files and login flow under the launch identity. RustScript does not pass gateway credentials or third-party configuration. |
