# Status and maturity

This matrix describes the current source checkout. For v0.2.0, the delivery
channel is a GitHub source release and one Linux x86_64 GNU binary bundle. It
does not claim a crates.io package, published RustScript Core crates,
live-provider availability, or final composed-candidate acceptance. The
project is pre-v1, and absent routes or adapters are listed explicitly.

## Runtime and gateway

| Area | Status |
| --- | --- |
| Single-run runner (`rustscript-agent --script … --allow-host …`) | Implemented for synchronous script execution. HTTP remains deny-by-default; the runner exposes host allowlisting but no port flag. |
| Gateway sessions, messages, run admission, SSE events, stop, compaction, and subagent interrupt compatibility | Implemented. The current router is summarized in [API](api.md). |
| Durable SQLite sessions/messages/runs/events/jobs/approvals/compactions/idempotency | Implemented with RSS storage commands, bounded loading, migrations, and restart recovery. In-memory mode remains available and loses state on restart. |
| Atomic admission snapshot | Implemented: one permit/deadline spans preparation; relevant state is revalidated before durable commit and in-memory publication. |
| Terminal reliability | Implemented with durable-before-live publication, bounded terminal retries, observable `terminal_pending`, and restart repair. External event delivery remains at-least-once. |
| API hardening | Implemented: body bounds, optional bounded per-IP/per-account rate limiting, constant-time bearer comparison, and configurable last-subscriber disconnect policy. Rate limiting is disabled by default. |
| Observability | Implemented: bounded metrics registry, `GET /metrics` protected when bearer authentication is configured and exposed in supported anonymous mode, detailed health, and terminal tracing events. The binaries currently install no tracing subscriber, so stderr remains the packaged log surface. |
| Telegram gateway | Implemented: native rustls Bot API transport, deny-by-default account/chat/user allowlists, durable delivery cursors, bounded retries, first-boot drain, approvals, and bounded shutdown drain. |
| TLS listener | Not implemented. The gateway serves HTTP; terminate TLS at a reverse proxy. |
| Graceful signals | `SIGINT` is handled. `SIGTERM` is not caught; the documented systemd unit uses `KillSignal=SIGINT`. |

## Agent policy and providers

| Area | Status |
| --- | --- |
| Bundled RSS coding loop | Implemented through `rss/agent/main.rss`, with frozen coding prompt, provider turns, serial tool continuation, and durable compaction policy. |
| Gateway entry selection | A present `config.yaml` `agent.source` is authoritative. A missing config falls back to `RUSTSCRIPT_AGENT_SOURCE`, then deprecated `RUSTSCRIPT_AGENT_SCRIPT`, then `bundled:coding`; invalid present config fails closed. |
| Legacy chat completion path (`/api/sessions/{id}/chat`) | Legacy-constructor-only; production gateway selection via `RUSTSCRIPT_AGENT_SOURCE`, legacy `RUSTSCRIPT_AGENT_SCRIPT`, or bundled `bundled:coding` returns `501 agent_source_not_configured`. Normal coded-agent runs use `POST /v1/runs`. |
| `config::load_snapshot` bridge | Implemented in the production auth host and fixture host. Bounded config/auth loading, sanitized public config, opaque credential IDs, and native secret custody are present. |
| OpenAI Chat Completions (`openai`, `openai_chat`, or default) | Buffered and streaming source paths exist through opaque native credential transport. This is source status, not live-provider validation. |
| Codex Responses (`openai-codex` / `codex-responses`) | Access-only source path is present. Full refresh/lifecycle support is not claimed. |
| Generic custom Responses adapter | Not implemented; explicit selection returns typed `not_implemented` and sends no request. |
| Anthropic Messages | Not implemented; the adapter remains a typed `not_implemented` stub. |
| Package-level end-to-end config/auth/provider acceptance | Open. Final composed-candidate acceptance and remote delivery remain open. |

## Tools, approvals, and authority

| Area | Status |
| --- | --- |
| Built-in coding tools | Implemented for `read_file`, `search_files`, `write_file`, `patch`, `terminal`, and `process`, dispatched serially through RSS. |
| Filesystem/process confinement | Confined read/list filesystem inspection requires Unix. Confined mutation and publication currently require Linux because atomic publication uses Linux `renameat2`. On other Unix targets, confined mutation paths return `unsupported_platform`; non-Unix confined filesystem paths remain unsupported. This platform boundary does not classify unrelated runtime or gateway components as platform-limited. Process execution uses direct `argv`, output bounds, cancellation, and owned-child cleanup. This is application confinement, not an OS sandbox. |
| Guardian review | Implemented in RSS with validated `allow`, `deny`, and `needs_user` outcomes and fail-closed malformed/unavailable handling. |
| Human approvals | Implemented with durable pending rows, HTTP and Telegram resolution, owner checks, expiry, one-time decisions, and one terminal tool result. |
| Managed workspace effects | Implemented for synchronous filesystem/process tool flows using private immutable trees, prepared receipts, durable commit/readback, conflict handling, and explicit publication. External process effects are recorded as outside-tree and are not rolled back. |
| Checkpoint, restore, branch, publish, and effect queries | Implemented behind authenticated native workspace authority and persistent state. Submitted-unknown outcomes remain fenced for reconciliation. |
| Parallel tool calls | Not implemented; rejected as `unsupported_parallel`. |
| Parallel subagents/fan-out | Not implemented and excluded from the current milestone. The interrupt compatibility route only cancels a run handle by ID. |
| General-purpose harness beyond the implemented tool approval/pinned-tool paths | Excluded from the current product claim. |
| ACP delegation from a gateway run (`delegate_acp`) | Development feature, off by default. The bundled coding Gateway can opt in via `acp_harnesses` with a durable store. Each new call requires explicit human approval; the same external session can be restored after a Gateway restart. The ACP proxy and MCP tool list are unchanged. See [ACP delegation](acp-delegation.md). |

## Plugin graphs and state

| Area | Status |
| --- | --- |
| Plugin package install and graph resolution | Implemented for trusted host-controlled source roots, bounded manifests/schemas, immutable captures, publisher authorization, and closed graph locks. |
| Prepare, activate, inspect, and rollback routes | Implemented behind bearer verification plus host-side plugin-control authorization. A bearer alone does not grant install authority. |
| Agent plugin self-evolution (`plugin_stage` / `plugin_activate` / `plugin_status` / `plugin_disable` / `plugin_rollback`) | Off by default; the trusted host opts in with `RUSTSCRIPT_AGENT_PLUGIN_EVOLUTION=1`. Staging freezes a workspace candidate behind a durable human approval, and publication reuses the activation transaction with a request-keyed receipt. Disable and rollback publish new generations through the same approval and transaction path; rollback re-verifies and re-prepares the committed historical graph (generation 0 is the built-in dispatcher-only baseline) and never rewrites old runs. `plugin_status` is read-only and marks history entries that are no longer rollbackable with the reason. Emergency graph revocation remains the operator control plane: it refuses new admissions against the revoked graph and is not a substitute for rollback. |
| Admission graph pin | Implemented: the native admission transaction captures graph ID, activation generation, package refs, callable, registry identity, workspace, and durable ref. Caller JSON cannot mint the execution binding. |
| Hot activation | Implemented for new admissions. Existing runs retain their original graph; replay uses the original pin instead of the current activation. |
| Revocation and missing artifacts | Fail closed with typed graph/pin/artifact errors. Historical builtin captures can remain retained without becoming executable defaults. |
| Revocation vs rollback | Emergency revocation is the operator control: it tombstones one graph, so new admissions against that graph fail closed with `plugin_graph_revoked` while runs already admitted keep their pinned semantics. Rollback is not a revocation: it publishes a new generation from a chosen historical activation (graph identity equal to the target, history not rewritten, existing runs keep their pins) and does not tombstone the graph it replaces. |
| Deployment-space binding and migration | A database binds to one deployment space on first plugin activation. The v6-to-v7 migration backfills that space onto old activation and history rows on first bind; a later start or activation under a different space fails with `plugin_deployment_space_mismatch` and writes nothing, so the original binding survives. Before any bind, a store may read its own legacy empty-space activation history; once bound, every history read must carry the bound space (an empty or foreign space is refused and writes nothing). |
| Rollbackability of history | A history entry stays rollbackable only while its graph lock and package artifacts remain available, the graph is not revoked, and the stored graph remains compatible with the live host. Once any of those is lost, `plugin_status` reports the entry as not rollbackable with the typed reason, and a rollback to it refuses without moving the pointer. |
| First-version `tool_extensions` | Limited to non-managed workspaces. A managed workspace keeps the existing ToolOnly activation; a `tool_extensions` selection is refused and does not change the activation pointer. |
| Plugin state roots and migrations | Implemented for declared supported state/topology paths with revisioned roots, writer fences, checkpoints, and bounded collection. Unsupported topology/state combinations are rejected. |

## Jobs, release, and exclusions

The `v0.2.0` release remains source-only on package registries: no
`rustscript-agent` crates.io package is published, and this release does not
claim that RustScript Core crates are published. Its GitHub Release attaches
`rustscript-agent-v0.2.0-x86_64-unknown-linux-gnu.tar.gz` with both Linux
x86_64 GNU binaries and production assets. The tagged agent commit and
committed lockfile fetch `pd-vm` and `pd-host-function` from pinned RustScript
Core revision `11c9ee908a29365bd02573311f56e9308eb7dbe6`.

| Area | Status |
| --- | --- |
| Job records | CRUD, pause/resume, and latest-output routes are implemented. |
| Scheduled/durable job execution | **Not implemented.** There is no scheduler and no `POST /api/jobs/{id}/run` route. |
| GitHub source release | See the [v0.2.0 release notes](releases/v0.2.0.md). The Linux bundle described above is available after the tag workflow succeeds. |
| Full CI | Configured for format, clippy with warnings denied, and `cargo test --locked --all-features --all-targets` on Rust 1.99. See [Development](development.md). |

The detailed configuration surface is canonical in [Configuration](configuration.md), operational constraints in [Deployment](deployment.md), and ownership/replay invariants in [Architecture](architecture.md).
