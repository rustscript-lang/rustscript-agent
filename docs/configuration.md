# rustscript-agent configuration reference

This document is the canonical configuration reference for this revision of
`rustscript-agent`. It lists **only** inputs that exist in this
revision: environment variables read by binaries or test code, every native
`AgentGatewayConfig` field, and the capability-policy defaults the gateway
passes through to the `pd-vm` core. Reserved-but-unimplemented configuration
is called out explicitly in [Reserved configuration](#reserved-configuration)
and must not be treated as real.

A drift guard (`tests/cases/docs_consistency_tests.rs`) compares this document
against `src/` in both directions: a variable accounted for in source but
missing here, or one documented here without a corresponding source entry,
fails the test suite.

## Configuration sources

| Source | Owns | Read by |
| --- | --- | --- |
| [Gateway environment variables](#environment-variables-gateway-binary) | gateway process settings | `rustscript-agent-gateway` binary (`src/bin/rustscript-agent-gateway.rs`) |
| [MCP tool server environment](#mcp-tool-server-environment) | stderr tracing and internal readiness/diagnostic inputs | `rustscript-agent tools serve` |
| Agent home (`RUSTSCRIPT_AGENT_HOME`) | library config/auth path resolver, always-attached gateway provider operator auth home, and optional gateway workspace host (only when explicitly set) | library path resolver and gateway home wiring |
| Runner CLI arguments (`--script`, `--allow-host`) | one script run | `rustscript-agent` binary (`src/bin/rustscript-agent.rs`) |
| [ACP and MCP CLI arguments](acp-mode.md) | harness launch and RustScript tool profile or workspace | `rustscript-agent acp proxy` and `rustscript-agent tools serve` |
| Native `AgentGatewayConfig` fields | embedding code | library API; the gateway binary maps a fixed subset from environment variables |

RSS programs never read ambient configuration: all bounds reach the VM
through validated native configuration (`AgentConfig`/`HttpConfig`/
`SqlitePolicy`), and the storage program receives its per-command limits
through the typed command envelope.

Persistent `config.yaml` / `auth.yaml` reach RSS through a host-native
`config::load_snapshot(host_home)` bridge. **Both** the production auth host
module (`auth_host_module`, registered on `agent_host_catalog` and exercised by
the provider path) and the Stage A fixture host register that bridge. The
fixture host additionally exposes `config::check_policy` and binds `HostHome`
before RSS runs, so it is the surface used by `tests/cases/config_auth_rss_tests.rs`;
in both cases RSS cannot supply or override the filesystem path. The generic
loader keeps bounded YAML, HTTPS-or-loopback URL syntax, secret-key rejection,
and credential-ID reference integrity. Provider-name authority mapping,
provider defaults, OAuth field interpretation, and local-agent special cases
are RSS policy: an unknown provider name is not rejected merely because it is
unknown, and explicit custom HTTPS providers remain configurable. The snapshot
exposed to RSS is `BoundedPublicConfig`, opaque credential IDs, a sanitized
policy summary, and a host-native `OpaquePolicyHandle` that is not a map or
string token. Raw tokens never cross into RSS, events, logs, or durable output.
Typed config/auth errors carry a path-qualified `path` field (filesystem or
YAML field path), never the full Display prose.

A loader sample of both documents (an empty-credential config/auth pair decoded
by the bounded loaders) ships under [docs/examples/](examples/).

## Environment variables

### Environment variables (gateway binary)

The gateway reads the agent-home override, managed-workspace settings,
plugin-control settings, and the gateway variables listed in the table below.

### Agent home (library bootstrap and gateway workspace host)

`RUSTSCRIPT_AGENT_HOME` selects the complete agent home. The gateway reads it
and, when explicitly set, passes the path to `with_workspace_home` to
configure its workspace host; the resolved home is always attached as the
provider operator auth home. The host resolves `config.yaml`, `auth.yaml`, and
`auth.yaml.lock` below that home. The gateway binary loads `ConfigFile` from
the resolved home and forwards `config_present` plus the loaded
`config_source` (`config.agent.source`) to the RSS source policy, which owns
every decision: a present config is authoritative, and a present-but-invalid
config source fails closed with no env fallback; a missing config falls back
to `RUSTSCRIPT_AGENT_SOURCE`, then the deprecated `RUSTSCRIPT_AGENT_SCRIPT`,
then the bundled coding entry. The same loaded document supplies the gateway's
default `model.provider`/`model.model` and registers each configured provider's
public `protocol`, `base_url`, and optional named `auth` credential ID as a
`ProviderProfile` before the listener binds. A missing document keeps the
built-in `local-agent` defaults; an invalid provider profile fails startup.
The operator provider factory uses headless native HTTPS and never opens a
browser or a callback listener; the workspace host still receives no OAuth
transport.

The gateway rejects a blank value. When the workspace host resolves the home,
`AgentPaths` requires a non-empty absolute path with no parent-directory
components. The library path resolver uses the same override for the complete
home; if it is unset, that resolver uses `$HOME/.rustscript-agent` (or
`$USERPROFILE/.rustscript-agent` on Windows). The resolved home also defines
the library's `state.db` path, but the gateway's SQLite selection remains
separate: `RUSTSCRIPT_AGENT_STATE_DB` chooses the gateway state file and an
unset value keeps gateway state in memory.

### Managed workspace (primary-only)

`RUSTSCRIPT_AGENT_MANAGED_WORKSPACE` is an OS filesystem path, read only by
`rustscript-agent-gateway` and passed to `ManagedWorkspaceConfig::for_workspace`.
It has **no deprecated alias** and is not a boolean flag. Unset means
`managed_workspace = None` (direct mode). When set, it must name an existing,
non-root directory using a non-empty absolute UTF-8 path with no NUL or
parent-directory components; invalid configuration fails startup.

Managed mode requires `RUSTSCRIPT_AGENT_STATE_DB` to name an **absolute,
persistent database**; in-memory state is rejected. The runtime derives its
private object root as `<database-parent>/.<database-filename>.effects`.
The source must not overlap the database, that object root, or the sibling
`.<database-filename>.tool-packages` directory in either direction.

The setting alone grants no workspace authority. Import and queries require a
current Native workspace grant admitting the configured source through
`workspaces.allowed_roots`. For the gateway binary, explicitly set
`RUSTSCRIPT_AGENT_HOME` to enable the workspace host, with loadable config/auth
files in a private, process-owned agent home (Unix mode `0700`). A managed run's
admitted canonical workspace must match the configured source. Embeddings
supply this authority through `with_workspace_home` or their trusted workspace
host factory.

`RUSTSCRIPT_AGENT_MANAGED_COMPLETION_POLICY` selects the trusted host
completion policy for managed runs: `staged` (default) or `required`. It may
only be set to `required` together with a managed workspace; any other value
fails startup. This policy affects only the run terminal step: `required`
commits the run's branch publication in the same durable transaction as
`run.completed`. It grants no workspace permission and does not replace the
explicit publish management endpoint or its bearer/token policy.

The source is imported as a seed; managed filesystem mutations use private
working trees without writing changes back to the source. This mechanism
covers managed synchronous local filesystem effects, not OS permission
isolation or rollback of external effects. Tree quotas and retained-object
limits are described with the native field below.

### Host plugin control (primary-only)

The gateway reads these primary-only variables directly; they have no
`PD_EDGE_AGENT_*` aliases. They configure the host plugin-control binding,
not ordinary run-token authority.

- `RUSTSCRIPT_AGENT_PLUGIN_SOURCE_ROOT`: filesystem path for the controlled
  plugin source root passed to the host binding. Default: unset. If it is
  unset, this binding is skipped and the other three settings below are not
  read by that binding.
- `RUSTSCRIPT_AGENT_PLUGIN_DEPLOYMENT_SPACE`: deployment-space string passed
  to the host plugin control. There is no default; it is required when the
  source root is set. A missing or non-UTF-8 value fails startup. A database
  binds to exactly one deployment space on first plugin activation: a later
  start or activation under another space fails with
  `plugin_deployment_space_mismatch` and writes nothing, and the database
  keeps its original binding. A restored database copy therefore works only
  under the space it was bound to (see [Deployment](deployment.md)).
- `RUSTSCRIPT_AGENT_PLUGIN_PUBLISHER_DIR`: optional directory of accepted
  publisher verification keys. Default: unset, so no keys are loaded from a
  directory. Each entry's filename is the publisher ID and its file contents
  must be a raw 32-byte verification key, not a hexadecimal or PEM encoding.
  An unavailable directory, unreadable entry, invalid filename, or wrong key
  length fails startup. No filename extension is stripped.
- `RUSTSCRIPT_AGENT_PLUGIN_UNSIGNED_DEV`: optional filesystem path forwarded
  as `InstallAuthorization::unsigned_dev_space`. Default: unset (`None`).
  This is a development-space path, not a boolean flag; setting it does not
  bypass the install, trust, or effect-policy checks.
- `RUSTSCRIPT_AGENT_PLUGIN_EVOLUTION`: optional host opt-in (`1` enables).
  Default: unset, so no plugin evolution control tool is registered. When
  set to `1` after the plugin-control binding above, the bundled coding
  gateway installs the control tools (`plugin_stage`, `plugin_activate`,
  `plugin_status`, `plugin_disable`, `plugin_rollback`); candidates still
  publish only through the exact human approval and the shared activation
  transaction. `plugin_disable` and `plugin_rollback` stage their candidate
  and publish it in the same call after approval, as a new generation; the
  rollback target is re-verified and re-prepared from committed history, so
  no manual prepare step is required after a restart. A service manager
  that inherits this variable from its environment exposes the plugin
  control plane to every run it serves, so production deployments must
  manage it explicitly rather than inheriting it ambiently.

### Gateway variables and deprecated aliases

Every gateway `RUSTSCRIPT_AGENT_*` variable in the table has a deprecated
prototype alias `PD_EDGE_AGENT_*`. When the primary variable is unset, the
legacy name is read and a deprecation warning is printed to stderr; the
primary name always wins. The aliases are scheduled for removal before v1 —
do not rely on them.

| Variable | Deprecated alias | Type | Default | Bounds / notes |
| --- | --- | --- | --- | --- |
| `RUSTSCRIPT_AGENT_GATEWAY_ADDR` | `PD_EDGE_AGENT_GATEWAY_ADDR` | string (`SocketAddr`) | `127.0.0.1:8090` | Bind address. An unparsable value fails startup. |
| `RUSTSCRIPT_AGENT_BEARER_TOKEN` | `PD_EDGE_AGENT_BEARER_TOKEN` | string (secret) | unset | Required unless `RUSTSCRIPT_AGENT_ALLOW_ANONYMOUS=1`. A blank value is rejected. Compared in constant time against the token carried in the `Authorization: Bearer ***` header. Treat as a secret; see [Secrets](#secrets-and-provider-credentials). |
| `RUSTSCRIPT_AGENT_ALLOW_ANONYMOUS` | `PD_EDGE_AGENT_ALLOW_ANONYMOUS` | flag | unset | Only the exact value `1` enables anonymous access. Local testing only. |
| `RUSTSCRIPT_AGENT_ALLOW_HOSTS` | `PD_EDGE_AGENT_ALLOW_HOSTS` | comma-separated list | empty (deny all) | Every HTTP(S)/WS(S) destination host must be allowlisted. Empty list denies all hosts. |
| `RUSTSCRIPT_AGENT_ALLOW_SCHEMES` | `PD_EDGE_AGENT_ALLOW_SCHEMES` | comma-separated list | `https,wss` | Replaces the default scheme set when set. |
| `RUSTSCRIPT_AGENT_ALLOW_PORTS` | `PD_EDGE_AGENT_ALLOW_PORTS` | comma-separated list of `u16` | empty (deny all) | When set it must contain at least one valid port and no empty entries; otherwise startup fails. Empty list denies all ports — with the default configuration no request can be made, so production deployments must list the ports scripts may reach (for example `443`). |
| `RUSTSCRIPT_AGENT_ALLOW_PRIVATE_IPS` | `PD_EDGE_AGENT_ALLOW_PRIVATE_IPS` | flag | unset (`false`) | Only the exact value `1` allows destinations on private/loopback IP ranges. |
| `RUSTSCRIPT_AGENT_SOURCE` | `PD_EDGE_AGENT_SOURCE` | string token | unset (bundled coding default) | **Authoritative** RSS agent-source selection when `config.yaml` is absent, read by `rustscript-agent-gateway`. A present config is authoritative instead, including fail-closed rejection of an invalid config source. The bundled RSS policy `rss/agent/source_policy.rss` owns every decision: `bundled:coding` selects the immutable bundled coding entry, and a `file:` prefix with an **absolute** path selects that entry file (a relative `file:` path is rejected). A present-but-invalid or unsupported token is a static startup failure (`invalid_agent_source` / `unsupported_agent_source`) with no bundled or legacy fallback, and it fails before the listener binds. Values are never trimmed, normalized, or reparsed in Rust — non-UTF-8 bytes are admitted to the policy as a present non-string so the policy classifies them. |
| `RUSTSCRIPT_AGENT_SCRIPT` | `PD_EDGE_AGENT_SCRIPT` | filesystem path (legacy) | unset | **Deprecated** legacy entry-file path, read only when `config.yaml` is absent and `RUSTSCRIPT_AGENT_SOURCE` is unset. A bare absolute path migrates to a `file:` source and raises the migration indicator (published as `deprecated_override` on `/health/detailed`); it is not a source string. When config is absent and neither variable is set, the RSS policy selects the bundled coding entry. Trees over 1 MiB per file (`MAX_AGENT_SOURCE_BYTES`) or that fail to compile reject startup. |
| `RUSTSCRIPT_AGENT_STATE_DB` | `PD_EDGE_AGENT_STATE_DB` | filesystem path | unset (in-memory) | SQLite state file (sessions, messages, runs, events, jobs, approvals, compactions). Without it the gateway runs in-memory only and state is lost on restart. See `docs/deployment.md`. |
| Rate limiting (A7) |
| `RUSTSCRIPT_AGENT_RATE_LIMIT_ENABLED` | `PD_EDGE_AGENT_RATE_LIMIT_ENABLED` | flag | `0` (disabled) | Only the exact values `0`/`1` are accepted; anything else fails startup. When enabled, every API request consumes one per-peer-IP token and verified requests additionally consume one per-account token. |
| `RUSTSCRIPT_AGENT_RATE_LIMIT_IP_BURST` | `PD_EDGE_AGENT_RATE_LIMIT_IP_BURST` | integer `u32` | `60` | Tokens available per window for one peer IP. Must be positive and at most 1 000 000. |
| `RUSTSCRIPT_AGENT_RATE_LIMIT_ACCOUNT_BURST` | `PD_EDGE_AGENT_RATE_LIMIT_ACCOUNT_BURST` | integer `u32` | `120` | Tokens available per window for one verified bearer account. Must be positive and at most 1 000 000. |
| `RUSTSCRIPT_AGENT_RATE_LIMIT_WINDOW_MS` | `PD_EDGE_AGENT_RATE_LIMIT_WINDOW_MS` | integer milliseconds | `60000` | Refill window shared by both dimensions. Must be positive and at most 86 400 000 ms (24 h). |
| `RUSTSCRIPT_AGENT_RATE_LIMIT_MAX_BUCKETS` | `PD_EDGE_AGENT_RATE_LIMIT_MAX_BUCKETS` | integer `usize` | `10000` | Upper bound on tracked buckets (per-IP and per-account combined); at the bound the stalest bucket is evicted, so memory is bounded. |
| `RUSTSCRIPT_AGENT_CLIENT_DISCONNECT_POLICY` | `PD_EDGE_AGENT_CLIENT_DISCONNECT_POLICY` | enum | `keep-running` | `keep-running`: the run survives every subscriber disconnect and events stay replayable by cursor. `cancel-on-disconnect`: the run is cancelled with the typed `client_disconnect` reason when the LAST subscriber disconnects while it is still active. Unknown spellings fail startup. |
| Telegram adapter (A8) |
| `RUSTSCRIPT_AGENT_TELEGRAM_BOT_TOKEN` | `PD_EDGE_AGENT_TELEGRAM_BOT_TOKEN` | string (secret) | unset (adapter disabled) | Bot API token. When set, the Telegram poller starts alongside the API server; a blank value fails startup. Never logged; see [Secrets](#secrets-and-provider-credentials). |
| `RUSTSCRIPT_AGENT_TELEGRAM_API_BASE` | `PD_EDGE_AGENT_TELEGRAM_API_BASE` | URL | `https://api.telegram.org` | Bot API base. Must be a bare origin: `https` only (an `http` base is rejected unless the host is localhost AND `RUSTSCRIPT_AGENT_TELEGRAM_ALLOW_INSECURE_LOCALHOST=1`), no credentials, query, fragment, or path. |
| `RUSTSCRIPT_AGENT_TELEGRAM_ALLOW_INSECURE_LOCALHOST` | `PD_EDGE_AGENT_TELEGRAM_ALLOW_INSECURE_LOCALHOST` | flag | unset (`false`) | Only the exact value `1` allows an `http` api_base for a localhost host (test fixtures and local development; the token must never travel in cleartext). |
| `RUSTSCRIPT_AGENT_TELEGRAM_DROP_PENDING_UPDATES` | `PD_EDGE_AGENT_TELEGRAM_DROP_PENDING_UPDATES` | flag | `1` (drop) | Safe first-boot default: updates queued while the bot was offline are drained and dropped before polling starts (fail-closed). Only the exact value `0` keeps them for processing. |
| `RUSTSCRIPT_AGENT_TELEGRAM_ALLOWED_ACCOUNTS` | `PD_EDGE_AGENT_TELEGRAM_ALLOWED_ACCOUNTS` | comma-separated list | empty (deny all) | Allowed bot account usernames (case-insensitive). Empty list denies every account. |
| `RUSTSCRIPT_AGENT_TELEGRAM_ALLOWED_CHATS` | `PD_EDGE_AGENT_TELEGRAM_ALLOWED_CHATS` | comma-separated list of `i64` | empty (deny all) | Allowed chat ids (negative ids are groups/supergroups). Empty list denies all chats; a non-integer entry fails startup. |
| `RUSTSCRIPT_AGENT_TELEGRAM_ALLOWED_USERS` | `PD_EDGE_AGENT_TELEGRAM_ALLOWED_USERS` | comma-separated list of `i64` | empty (deny all) | Allowed sender user ids. Empty list denies all users; a non-integer entry fails startup. |
| `RUSTSCRIPT_AGENT_TELEGRAM_POLL_TIMEOUT_SECS` | `PD_EDGE_AGENT_TELEGRAM_POLL_TIMEOUT_SECS` | integer seconds | `30` | `getUpdates` long-poll timeout. A non-integer value fails startup. |

Gateway startup example (authoritative source):

```bash
RUSTSCRIPT_AGENT_GATEWAY_ADDR=127.0.0.1:8090 \
RUSTSCRIPT_AGENT_BEARER_TOKEN=[REDACTED] \
RUSTSCRIPT_AGENT_ALLOW_HOSTS=api.example.com \
RUSTSCRIPT_AGENT_ALLOW_PORTS=443 \
RUSTSCRIPT_AGENT_SOURCE=bundled:coding \
RUSTSCRIPT_AGENT_STATE_DB=/var/lib/rustscript-agent/state.db \
cargo run --release --bin rustscript-agent-gateway
```

### Test scratch inputs

`RUSTSCRIPT_AGENT_TEST_TMP` is an **internal test input, not a production
setting**: it is read only by `#[cfg(test)]` code and test fixtures in this
repository to select a writable scratch directory, no binary reads it, and it
has no effect on a packaged gateway. It is listed here so the drift guard's
canonical section accounts for every `RUSTSCRIPT_AGENT_*` token in `src/`; it is
never renamed or skipped to satisfy that guard.

`RUSTSCRIPT_AGENT_TEST_TMPDIR` is also an **internal test input, not a production
setting**. The workspace Telegram unit fixture requires this input to select
isolated test scratch storage. It is confined to `#[cfg(test)]` code and does
not configure a packaged gateway.

### MCP tool server environment

`RUSTSCRIPT_AGENT_TOOLS_TRACE` enables tool-server tracing on stderr when
present (even if empty). When unset, the tracing threshold is `WARN`. Raw
MCP payload logging stays disabled. This variable has no gateway alias.

The tool server also reads two internal test inputs in default builds:
`RUSTSCRIPT_AGENT_TEST_READY_MARKER` enables a readiness marker on stderr, and
`RUSTSCRIPT_AGENT_TEST_READY_FILE` requests a file-based readiness signal.
Leave both unset in normal use.

`RUSTSCRIPT_AGENT_TEST_DIAGNOSTIC_FLOOD` exercises the tool server's stderr
diagnostic path in test or `workspace-io-fault` builds only.

### Shared capability test hooks

The process and execution-gate inputs below belong to the shared capability
code, not to gateway or MCP configuration. They are available only in test or
`workspace-io-fault` builds on platforms that compile the corresponding code
paths. They are not deployment settings:

- Process launch: `RUSTSCRIPT_AGENT_TEST_SPAWN_PARK_FILE`,
  `RUSTSCRIPT_AGENT_TEST_SPAWN_RELEASE_FILE`,
  `RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_PARK_FILE`,
  `RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RECORD_RELEASE_FILE`,
  `RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RELEASE_PARK_FILE`, and
  `RUSTSCRIPT_AGENT_TEST_SPAWN_BEFORE_RELEASE_RELEASE_FILE`.
- Execution gate: `RUSTSCRIPT_AGENT_TEST_GATE_FORCE_AMBIGUOUS`,
  `RUSTSCRIPT_AGENT_TEST_GATE_RELEASE_FAILURE_MARKER`,
  `RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_PARK_FILE`, and
  `RUSTSCRIPT_AGENT_TEST_GATE_AFTER_RELEASE_RELEASE_FILE`.
- Process cleanup: `RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_PARK_FILE`,
  `RUSTSCRIPT_AGENT_TEST_OWNED_CLEANUP_RELEASE_FILE`,
  `RUSTSCRIPT_AGENT_TEST_RETAINED_ATTEMPT_MARKER`,
  `RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_PARK_FILE`,
  `RUSTSCRIPT_AGENT_TEST_RETAINED_DECISION_RELEASE_FILE`,
  `RUSTSCRIPT_AGENT_TEST_SWEEP_MARKER`,
  `RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_PARK_FILE`, and
  `RUSTSCRIPT_AGENT_TEST_SWEEP_REAP_RELEASE_FILE`.

## ACP proxy and MCP tool server

```text
rustscript-agent acp proxy [--read-only] -- HARNESS [ARG ...]
rustscript-agent tools serve --stdio --workspace ABSOLUTE_PATH [--read-only]
```

The proxy passes the harness executable and arguments directly, without a
shell. The ACP client's session `cwd` determines the workspace for injected
RustScript tools. `--workspace` is for direct MCP launches; the proxy fills it
in automatically. The default coding profile permits writes and process
execution. `--read-only` limits the RustScript MCP server to file reads and
searches; it does not limit the harness or its other tools.

ACP mode does not need a RustScript Agent provider login or the gateway's
provider settings. Configure authentication, model selection, and permissions
in the external harness. See [ACP mode](acp-mode.md) for editor launch examples,
compatibility, and troubleshooting.

## ACP delegation harnesses (`config.yaml`)

The current development tree accepts this optional table in the existing
agent-home `config.yaml`. A non-empty table enables the `delegate_acp` tool
for the bundled coding Gateway with a durable store. It introduces no new
file, flag, or environment variable and does not change the default catalog,
the ACP proxy, or the MCP six-tool list.

```yaml
version: 1
agent:
  source: bundled:coding
acp_harnesses:
  - id: opencode
    command: /opt/bin/opencode
    args: [acp]
```

| Field | Type | Required | Notes |
| --- | --- | --- | --- |
| `acp_harnesses` | list, absent or empty by default | no | Local stdio harnesses eligible for `delegate_acp`. Empty or absent registers no delegation tool. |
| `id` | string | yes | Unique logical ID shown in the tool input and approval preview; not a model or credential. |
| `command` | absolute path | yes | Executable started directly, without a shell. |
| `args` | list of strings | no | At most 32 literal arguments, 8 KiB in total. The task text is never inserted here. |

At most 8 entries are accepted. Duplicate IDs, a relative `command`, more than
32 arguments, or more than 8 KiB of arguments are configuration errors. The
table carries no account, model, timeout, or storage setting for the harness
and no secret; the program's own configuration and credentials stay its own.
Only the native launcher reads the table. The public configuration snapshot
and RSS keep their original fields and do not receive `command` or `args`.

Delegation itself is opt-in per run and off by default. See
[ACP delegation](acp-delegation.md) for the tool input and result, approval
requirements, durable session pin and resume rules, restart behavior, and the
operating-system permissions that remain with a trusted local harness.

## CLI arguments (runner binary)

In single-run mode, `rustscript-agent` compiles one script and drives its
exported `run(context)` to completion with no gateway.

| Argument | Type | Default | Notes |
| --- | --- | --- | --- |
| `--script PATH` | path | required | RSS source file (≤ 1 MiB). |
| `--allow-host HOST` | string, repeatable | required | Host allowlist entry; at least one is required. Hosts are lowercased. |
| `--help` / `-h` | flag | — | Prints usage. |

The runner enforces the same deny-by-default HTTP policy as the gateway:
with only hosts allowlisted, script HTTP requests still need the port
allowlist (see above), which the runner currently does not expose — requests
over non-listed ports fail inside the VM.

## Native `AgentGatewayConfig` fields (library API)

`AgentGatewayConfig` (`src/config.rs`) is validated before use:
`AgentGatewayState::new`/`with_*` reject any configuration with a zero
lifecycle bound. The gateway binary exposes only the environment variables
above; every other field is set by embedding code.

| Field | Type | Default | Validation |
| --- | --- | --- | --- |
| `model` | `String` | `"local-agent"` | — |
| `provider` | `Option<String>` | `Some("local-agent")` | — |
| `agent_name` | `String` | `"local-rss-agent"` | Reported by `/health/detailed`. |
| `bearer_token` | `Option<String>` | `None` | Blank tokens rejected by the binary. |
| `max_body_bytes` | `usize` | 4 MiB | Must be positive. HTTP request body limit (`DefaultBodyLimit`). |
| `max_concurrent_runs` | `usize` | 8 | Must be positive. Admission limit; excess admissions answer `429 run_limit_reached`. |
| `run_timeout` | `Duration` | 900 s | Must be positive. Per-run wall-clock deadline; expiry cancels with `Deadline` and answers `504 agent_timeout` on the legacy chat path. |
| `event_channel_capacity` | `usize` | 64 | Must be positive. Bounded per-run event channel. |
| `broadcast_capacity` | `usize` | 64 | Must be positive. SSE broadcast channel capacity. |
| `max_events_per_run` | `usize` | 240 | Must be positive. Retained event history bound per run. |
| `max_event_bytes` | `usize` | 32 KiB | Must be positive. Per-event payload bound. |
| `terminal_run_ttl` | `Duration` | 60 s | Must be positive. Retention of terminal run handles before release. |
| `cancellation_grace` | `Duration` | 5 s | Must be positive. Bounded wait after a deadline before the worker is abandoned. |
| `janitor_interval` | `Duration` | 5 s | Must be positive. Terminal-commit retry / pending-terminal cadence. |
| `terminal_commit_retry_window` | `Duration` | 300 s | Must be positive. Bounded window during which a failed terminal commit is retried. |
| `terminal_persist_retries` | `usize` | 3 | —. Additional immediate retries before a terminal is parked as pending. |
| `terminal_persist_retry_delay` | `Duration` | 25 ms | Must be positive. Backoff between immediate terminal-persist retries. |
| `rate_limit` | `RateLimitConfig` | disabled; `ip_burst = 60`, `account_burst = 120`, `window = 60 s`, `max_buckets = 10 000` | Validated by `RateLimitConfig::validate` (bursts ≤ 1 000 000, window ≤ 86 400 s, buckets ≤ 1 000 000). Bounded in-memory token buckets keyed by peer IP and verified bearer account; see `RUSTSCRIPT_AGENT_RATE_LIMIT_*` above. |
| `client_disconnect_policy` | `ClientDisconnectPolicy` | `keep-running` | `keep-running` (default) or `cancel-on-disconnect`; see `RUSTSCRIPT_AGENT_CLIENT_DISCONNECT_POLICY` above. |
| `sse_keepalive_interval` | `Duration` | 10 s | Must be positive. SSE keep-alive interval; also the upper bound on client-disconnect detection (the next keep-alive write fails, the SSE body is dropped, and the subscriber drop guard fires). |
| `telegram` | `Option<TelegramConfig>` | `None` (disabled) | When present, the gateway starts the Telegram poller alongside the API server on the same service/store. Validated by `TelegramConfig::validate` (non-blank token, bare-origin https api_base, positive bounds, allowlists may stay empty — deny-by-default). See the `RUSTSCRIPT_AGENT_TELEGRAM_*` variables and `docs/deployment.md`. |
| `http` | `HttpConfig` | core defaults (below) | Validated by the core (`HttpConfig::validate`). |
| `sqlite` | `SqlitePolicy` | core defaults, `max_statements = 1024` | — |
| `approvals` | `ApprovalSettings` | `read = "allow"`, `write = "ask"`, `process = "ask"`; reviewer/model/fallback/required overrides unset (`None`) | Validated by `ApprovalSettings::validate`: `reviewer` must be `guardian`, `user`, or `auto` when set; `reviewer_model` must be non-empty, at most 128 characters, with no control characters or surrounding whitespace; `read = "ask"` is unsupported. Gateway `apply_loaded_config` copies this block. An unset reviewer stays Guardian for API and other ingress; Telegram admission seals `auto` only when the loaded reviewer is unset. An explicit `guardian`, `user`, or `auto` is kept on every ingress. `auto` asks Guardian first: allow executes, an explicit deny is refused, and a valid `needs_user` becomes one `human_pending` row for the original run. |
| `fuel` | `Option<u64>` | `Some(10_000_000)` | VM fuel budget; `None` disables the fuel cap. |
| `managed_workspace` | `Option<ManagedWorkspaceConfig>` | `None` (direct mode) | Trusted native startup opt-in for persistent synchronous managed effects. `ManagedWorkspaceConfig::for_workspace(source_root)` supplies default quotas and validates the source; `AgentGatewayConfig::validate` revalidates it. Gateway construction requires an absolute persistent database, and the runtime rejects a root source or overlap with persistent state. Import and queries still require current Native workspace authority; see the primary-only environment setting above. |
| `managed_completion_policy` | `ManagedCompletionPolicy` | `staged` | `staged` (default) may commit `run.completed` while the branch stays staged; `required` commits the run's branch publication in the same durable transaction as `run.completed` and is rejected unless `managed_workspace` is set. Captured at admission from trusted host configuration; affects only the run terminal step and grants no workspace authority. |

`ManagedWorkspaceConfig` contains `source_root: PathBuf`, `quota: ResourceQuota`,
and `retention: ManagedRetentionLimits`. `for_workspace` defaults to at most
1 000 000 tree entries, 64 MiB per tree, and depth 32. Native embeddings may
choose smaller positive bounds through `ResourceQuota::new`; these defaults
are also its hard ceilings. Retention defaults to 128 objects and 512 MiB;
both bounds must be positive and cannot exceed those ceilings. Retained
evidence is not evicted to admit a call. These are native configuration
fields, not additional environment variables or `config.yaml` settings.

`RateLimitConfig` bounds: `enabled` (master switch), `ip_burst`, `account_burst`,
`window`, `max_buckets`. `TelegramConfig` bounds: `bot_token` (redacted in
every Debug/log surface), `api_base`, `allow_insecure_localhost`, `poll_timeout`,
`poll_interval`, `max_429_retries`, `max_429_backoff`, `max_5xx_retries`,
`max_edit_interval`, `max_response_body_bytes`, `new_wait_timeout`,
`drop_pending_updates`, `unauthorized_failure_bound`, `dedup_capacity`,
`allowed_accounts`, `allowed_chats`, `allowed_users`.

## HTTP capability policy (core `HttpConfig` defaults)

The gateway passes `HttpConfig` through to the `pd-vm` HTTP host unchanged.
Defaults come from the pinned core revision; the policy is deny-by-default:
**hosts and ports must both be allowlisted before any request can be made.**

| Field | Default |
| --- | --- |
| `allowed_schemes` | `https`, `wss` |
| `allowed_hosts` | empty (deny all) |
| `allowed_ports` | empty (deny all) |
| `max_redirects` | 5 |
| `max_request_body_bytes` | 1 MiB |
| `max_response_body_bytes` | 8 MiB |
| `connect_timeout` | 10 s |
| `request_timeout` | 30 s |
| `allow_private_ips` | `false` |
| `max_stream_item_bytes` | 1 MiB |
| `max_stream_total_bytes` | 64 MiB |
| `max_sse_line_bytes` | 64 KiB |
| `max_websocket_frame_bytes` | 1 MiB |
| `max_websocket_send_bytes` | 1 MiB |
| `max_stream_duration` | 5 min |
| `stream_idle_timeout` | 30 s |
| `websocket_close_timeout` | 5 s |

## SQLite policy (core `SqlitePolicy` defaults)

| Field | Default |
| --- | --- |
| `database_root` | `None` (the gateway storage worker sets it to the state DB's parent directory) |
| `allow_unsafe_sql` | `false` |
| `limits.max_connections` | 16 (the gateway storage worker opens 1) |
| `limits.max_statements` | 128 (the gateway default config raises this to 1024; the storage worker runs 64) |
| `limits.max_rows` | 1 000 |
| `limits.max_columns` | 128 |
| `limits.max_result_bytes` | 4 MiB |
| `limits.max_statement_bytes` | 1 MiB |
| `limits.max_parameters` | 128 |
| `limits.max_parameter_bytes` | 1 MiB |
| `limits.max_pending_operations` | 32 |
| `limits.max_transaction_ms` | 5 000 |
| `limits.busy_timeout_ms` | 5 000 |

The storage worker (`src/gateway/store.rs`) runs every command through the
RSS storage program (`rss/storage/main.rss`) on a dedicated thread with a
single connection and these per-command limits: `busy_timeout_ms = 5000`,
`max_connections = 1`, `max_statements = 64`, `max_transaction_ms = 5000`,
plus the configured `max_events_per_run` / `max_rows` / `max_result_bytes`
page bounds.

## RSS source and run bounds

| Constant | Value | Notes |
| --- | --- | --- |
| `MAX_AGENT_SOURCE_BYTES` | 1 MiB | Agent sources (and the storage program) over this bound are rejected at load/compile time. |
| `RUN_EPOCH_DEADLINE_TICKS` | 1 000 000 000 | Epoch budget granted to one cancellable run; the cancellation watcher jumps the epoch past it. |
| `RUN_EPOCH_CHECK_INTERVAL` | 1 000 | Interpreter operations between epoch checks on cancellable runs. |

## Coding tools and serial loop

The library `AgentService` worker compiles bundled `rss/agent/main.rss` and
drives a **serial** RSS `tools::dispatch` loop over the generic capability
host (`agent::provider_call`, filesystem/process/artifact adapters). This is
not an OpenAI-compatible inference path.

Built-in RSS registry tools, in registry order:

| Name | Toolset | Risk | Notes |
| --- | --- | --- | --- |
| `read_file` | coding | read | Bounded workspace file read. |
| `search_files` | coding | read | Bounded workspace search. |
| `write_file` | coding | write | Write complete workspace file contents. |
| `patch` | coding | write | Minimal unique-string replacement. |
| `terminal` | process | execute | Direct `argv` execution; no shell command string. |
| `process` | process | execute | Background/control sibling of `terminal`. |

Parallel tool calls are rejected (`unsupported_parallel`). Subagents and A6
parallel fan-out are out of scope.

## Workspace guidance, priority, and budgets

Admission freezes one coding system prompt from the run workspace. Root-level
guidance files are read in this priority, highest first: `AGENTS.md`,
`CLAUDE.md`, `.cursorrules`. Default `CodingPromptBudgets` are 16 KiB total
prompt, 8 KiB combined guidance, and 4 KiB per guidance file. Each admitted
file is length-prefixed as untrusted content so project bytes cannot forge
later contract sections. The frozen prompt is reused as the sole system
message on every subsequent provider request for that run.

## Provider profiles

`ProviderProfile` is a validated, secret-safe snapshot retained on
`AgentService`. Built-in names map protocol labels only (`local-agent` →
`local-agent`, `openai` / `openai-compatible` → `openai-chat-completions`).
Options are request-shaping controls (`profile`, `protocol`,
`reasoning_effort`, `base_url`, sampling numbers). Credential-bearing keys,
headers, and unsafe URLs are rejected rather than redacted. Profiles do not
grant network access; HTTP remains deny-by-default unless hosts **and** ports
are allowlisted.

## Run limits, deadline, and cancellation

`RunLimits` (`max_turns`, `max_tool_calls`, `max_tool_output_bytes`,
`workspace_root`) are captured at admission. `workspace_root` must be an
absolute existing directory and is canonicalized. `AgentGatewayConfig.run_timeout`
is the per-run wall-clock deadline; it is not reset per provider or tool
call. `stop` requests cooperative cancellation once: the provider call, RSS
run, and native process/terminal children share the run token.
`cancellation_grace` bounds how long the worker waits after a deadline before
the thread is abandoned. Client-disconnect policy is independent
(`keep-running` by default).

## Durable replay

`DurableProviderHost` is the production provider seam. Before each fresh inner
call it commits a sanitized `model.requested` boundary (`retry_safe` plus a
`sha256:` fingerprint; never `request`/`messages`/`prompt`/`provider_options`/
`api_key`/`headers`/`body`). Completed canonical provider steps
(`model.completed` plus the assistant message) replay on restart without an
inner call or a second `turns` increment. Pending retry-safe requests retry the
same logical turn and do not synthesize an assistant/tool parent. Pending
requests that are not retry-safe, lack a fingerprint, leak secret keys, or
already have a later tool effect fail closed (`interrupted_provider`) with no
provider or tool effect.

RSS dispatch is durable-first. Assistant `tool_call` parents and user
`tool_result` messages carry `parent_message_id` and monotonic `ordinal`
values. A missing or name-mismatched parent fails closed (`missing_tool_parent`)
and does not run the executor. Replaying an already durable `ToolResult` does
not re-account metrics.

Exactly-once delivery to an external receiver is impossible: event delivery is
at-least-once. Durable replay guarantees the agent does not duplicate tool
effects or provider-step rows; subscribers may observe the same durable event
more than once.

## Coding metrics

Five saturating coding-agent counters are recorded without prompts, paths, or
raw outputs:

| Metric | Prometheus name | Counted when |
| --- | --- | --- |
| `model_calls` | `agent_model_calls_total` | Each actual `AgentProviderHost::call` |
| `tool_calls` | `agent_tool_calls_total` | Each freshly executed or failed tool dispatch |
| `tool_failures` | `agent_tool_failures_total` | Canonical `ToolResult.ok == false` |
| `turns` | `agent_turns_total` | Successful `ok: true` provider envelopes |
| `truncations` | `agent_truncations_total` | Typed `truncated` on a model envelope or tool result |

## Security confinement

Coding file tools and `terminal`/`process` are confined to the admitted
`workspace_root`. `terminal` executes `argv` directly; a `command` shell
string is rejected (`invalid_argv`). Default HTTP policy denies all hosts and
ports. The coding loop E2E uses `ScriptedProvider` as model transport and the
`local-agent` profile so it cannot fall through to an OpenAI-compatible
network adapter.

## Local coding-agent E2E

The main real coding workflow is covered by:

```bash
cargo test --test coding_agent_e2e_tests
```

Stop-during-terminal cancellation and bounded output-limit overflow are
covered by:

```bash
cargo test --test coding_agent_edge_e2e_tests
```

The main suite generates a temporary git workspace, drives the production
`AgentService` worker and bundled RSS loop, and asserts a real `read_file` →
`patch` → `terminal` argv test run. The edge suite asserts stop-during-terminal
child cleanup, exact tool lifecycle, durable parent/name/ordinal chaining,
truncated overflow artifacts, that reopening a completed run is a no-op, and
pending provider-turn restart: retry-safe replay/retry, completed-step replay
fidelity, unsafe fail-closed, and no duplicate tool effect or metric count.

## Secrets and provider credentials

- `RUSTSCRIPT_AGENT_BEARER_TOKEN` and `RUSTSCRIPT_AGENT_TELEGRAM_BOT_TOKEN`
  are gateway environment secrets. Provider credentials are stored separately
  in the private `<home>/auth.yaml` file, not in `config.yaml`: each stored
  credential has private secret slots: one for its access-token value and, when
  present, one for its optional refresh-token value.
  The presence of a refresh slot in the schema does not establish that every
  provider flow can refresh credentials.
- Canonical `kind: api-key` may set `expires_at_ms: 0`. That literal means the
  API key has no credential expiry and stays usable until it is revoked or
  replaced. A positive `expires_at_ms` on an API key remains an explicit
  expiry. OAuth and every other kind, including the legacy `api_key` spelling,
  still require a positive token expiry; `0` is rejected there and does not
  mean until revoked. One-shot access handles, request deadlines, and
  generation revocation still apply to a non-expiring API key. Do not set a
  daily expiry on an operator API key unless that expiry is intentional.
- Trusted Native operators clear one stored canonical API key's credential
  expiry with `AuthStore::clear_api_key_expiry_if_generation`. The call is
  metadata-only. It requires the fresh stored generation, changes a positive
  `expires_at_ms` to explicit `0`, and advances generation by one. Explicit
  `0` means that API key has no credential expiry until it is revoked or
  replaced. A matching record that is already `0` returns the current metadata
  and does not rewrite. This method is not an RSS or HTTP entry.
- The in-memory/public `AuthConfig` and RSS-facing snapshot are sanitized
  projections. They expose credential metadata, opaque credential IDs, and the
  `has_refresh_token` presence flag; raw access/refresh secret values remain in
  the native auth store and are not exposed to RSS, events, logs, or durable
  output. Provider entries in `config.yaml` refer to credential IDs rather
  than embedding those secret values.
- Keep `auth.yaml` and its backups restricted like other credentials. On Unix,
  the AuthStore requires the auth file to be a regular file owned by the
  process's effective user, with exactly one link and mode exactly `0600`.
  See [deployment.md](deployment.md) for the offline auth backup and restore
  procedure.
- The binaries never echo gateway environment secrets: the bearer token is
  compared in constant time and the Telegram token is redacted in every
  Debug/log surface. Store environment secrets in a restricted environment
  file or secret manager (see `docs/deployment.md`).

## Reserved configuration

The following configuration does **not** exist in this revision. It is
listed only to reserve the namespace and to make the roadmap explicit; no
binary reads these names and setting them has no effect.

- **A6 parallel tools / subagents (排除)** remains out of scope for the bundled
  gateway run loop and defines no configuration. The gateway uses the
  `approvals` settings above and durable approval records; an external ACP
  harness uses its own permission policy.
- A job **scheduler** is not implemented: job CRUD/pause/resume/latest-output
  routes exist, but scheduled execution defines no configuration.
