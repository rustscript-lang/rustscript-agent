# Changelog

All notable changes to `rustscript-agent` source releases are documented here.

## [0.3.0]

### Shipped capabilities

- Opt-in Agent plugin self-evolution: `plugin_stage`, `plugin_activate`,
  `plugin_status`, `plugin_disable` and `plugin_rollback` stage a pure RSS
  package from the run workspace and publish it only behind a durable human
  approval bound to that run, session and deployment space.
- A `tool_extensions` graph mode pins the builtin dispatcher with ordered
  extension bindings so model tool schemas and routing come from one snapshot,
  and an in-flight run keeps its original pin across a cut.
- Disable removes one tool and keeps the rest; rollback publishes a new
  generation from a chosen activation, including the builtin baseline.
- Extension calls run on an owned worker with typed cancellation settlement and
  one atomic result commit; RustScript Core stays untouched at the pinned
  revision.
- The gateway store migrates to schema v7 and binds a database to one
  deployment space on first spaced activation.

See the [v0.3.0 release notes](docs/releases/v0.3.0.md) for the control-plane,
graph, cancellation, deployment-space and payload-bound details.

### Current limits

The `v0.3.0` release remains source-only on package registries: no
`rustscript-agent` crates.io package is published, and this release does not
claim that RustScript Core crates are published. Its GitHub Release attaches
`rustscript-agent-v0.3.0-x86_64-unknown-linux-gnu.tar.gz` with both Linux
x86_64 GNU binaries and production assets. The archive is built from tagged
source and the committed lockfile. Locked builds use RustScript Core Git revision
`11c9ee908a29365bd02573311f56e9308eb7dbe6`.

- Confined read/list filesystem inspection requires Unix. Confined mutation and publication currently require Linux because atomic publication uses Linux `renameat2`. On other Unix targets, confined mutation paths return `unsupported_platform`; non-Unix confined filesystem paths remain unsupported. This platform boundary does not classify unrelated runtime or gateway components as platform-limited.

## [0.2.0]

### Shipped capabilities

- `rustscript-agent acp proxy` connects editors to external ACP v1 harnesses
  over local stdio and declares the workspace MCP server for supported sessions.
- `rustscript-agent tools serve --stdio` runs the workspace MCP server without
  starting the provider loop. See the [v0.2.0 release notes](docs/releases/v0.2.0.md)
  for compatibility and permission boundaries.

### Current limits

The `v0.2.0` release remains source-only on package registries: no
`rustscript-agent` crates.io package is published, and this release does not
claim that RustScript Core crates are published. Its GitHub Release attaches
`rustscript-agent-v0.2.0-x86_64-unknown-linux-gnu.tar.gz` with both Linux
x86_64 GNU binaries and production assets. The archive is built from tagged
source and the committed lockfile. Locked builds use RustScript Core Git revision
`11c9ee908a29365bd02573311f56e9308eb7dbe6`.

- Confined read/list filesystem inspection requires Unix. Confined mutation and publication currently require Linux because atomic publication uses Linux `renameat2`. On other Unix targets, confined mutation paths return `unsupported_platform`; non-Unix confined filesystem paths remain unsupported. This platform boundary does not classify unrelated runtime or gateway components as platform-limited.

## [0.1.0] - 2026-11-26

The v0.1.0 GitHub source release is the first release of the standalone
RustScript agent runtime.

### Shipped capabilities

- Script-owned agent policy: the bundled RustScript corpus implements the coding loop, provider dispatch, tool routing, Guardian review, and compaction decisions behind typed native host contracts.
- Two source-built binaries: the synchronous `rustscript-agent` runner and the `rustscript-agent-gateway` HTTP/Telegram service.
- Atomic run admission and a durable SQLite lifecycle for sessions, messages, runs, events, approvals, compactions, plugin graph pins, managed effects, and restart repair.
- Serial coding tools for file inspection, file mutation, and bounded process execution, with fail-closed capability checks plus Guardian or user approval.
- Managed workspace checkpoint, restore, branch, publication, and effect-query flows, together with versioned plugin graph capture, activation, rollback, and state handling.
- Buffered and streaming OpenAI Chat source paths, an access-only Codex Responses source path, durable SSE delivery, and a Telegram adapter with bounded retries and approval controls.

### Current limits

The `v0.1.0` release remains source-only on package registries: no
`rustscript-agent` crates.io package is published, and this release does not
claim that RustScript Core crates are published. Its GitHub Release attaches
`rustscript-agent-v0.1.0-x86_64-unknown-linux-gnu.tar.gz` with both Linux
x86_64 GNU binaries and production assets. Those assets contain all 82 required
production RSS files plus the approved production schemas and examples. The
archive is built from the tagged
agent commit and committed lockfile; Cargo fetches pinned RustScript Core Git
revision `11c9ee908a29365bd02573311f56e9308eb7dbe6`.

- Confined read/list filesystem inspection requires Unix. Confined mutation and publication currently require Linux because atomic publication uses Linux `renameat2`. On other Unix targets, confined mutation paths return `unsupported_platform`; non-Unix confined filesystem paths remain unsupported. This platform boundary does not classify unrelated runtime or gateway components as platform-limited.
- Scheduled durable job execution is not implemented. Job record CRUD does not schedule or execute jobs.
- Tool calls are serial. Parallel tool dispatch and subagent fan-out are not implemented.
- The generic custom Responses adapter and Anthropic Messages adapter remain typed `not_implemented` paths. Provider coverage is uneven, and final composed-candidate/live-provider acceptance remains open.
- The gateway has no native TLS listener, catches `SIGINT` but not `SIGTERM`, and provides application-level confinement rather than an OS sandbox.
