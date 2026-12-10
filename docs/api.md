# HTTP API

The production router is defined in [`src/gateway/api_server.rs`](../src/gateway/api_server.rs). This reference lists only routes registered there; request and response details remain governed by the typed handlers and tests.

## Common behavior

- The configured request-body limit applies to the complete router.
- When bearer authentication is configured, send `Authorization: Bearer ***` on every route. Optional rate limiting runs first per peer IP and then per verified account.
- Anonymous mode can expose ordinary routes, but managed-workspace maintenance, run-effect queries, and plugin control still require configured authentication. Plugin control additionally requires trusted host-side control configuration.
- Handler-generated errors use `{"error":{"code":"...","message":"..."}}`, with route-specific status codes. Framework rejections, including JSON extractor failures and router-wide body-limit rejections, may use Axum's native response format until they are normalized.
- Mutating session/job handlers and run admission commit durable state before publishing it in memory.

See [Configuration](configuration.md) for authentication, body, rate, and lifecycle bounds.

## Health and discovery

| Method | Path | Semantics |
| --- | --- | --- |
| `GET` | `/health/detailed` | Liveness plus active-run and pending-terminal gauges; includes bounded source metadata when available. |
| `GET` | `/metrics` | Prometheus text from the bounded in-memory registry; no storage query. |
| `GET` | `/v1/models` | Returns the configured model/provider identity. |

## Sessions

| Method | Path | Semantics |
| --- | --- | --- |
| `GET`, `POST` | `/api/sessions` | List or create sessions. Listing supports bounded pagination and source/search filters. |
| `GET`, `PATCH`, `DELETE` | `/api/sessions/{session_id}` | Read, update title/end reason, or delete a session. |
| `GET` | `/api/sessions/{session_id}/messages` | Return the session's canonical message history. |
| `POST` | `/v1/sessions/{session_id}/workspace` | Bind a validated workspace; rejected while the session has an active run. |
| `POST` | `/v1/sessions/{session_id}/compact` | Run the durable compaction lifecycle for the session. |
| `POST` | `/api/sessions/{session_id}/chat` | Legacy synchronous chat path. Source-selected production gateway constructors leave it unconfigured and return `501 agent_source_not_configured`; normal coded-agent execution uses `POST /v1/runs`. |

## Runs, events, effects, and approvals

| Method | Path | Semantics |
| --- | --- | --- |
| `POST` | `/v1/runs` | Atomically admit a run and return `202`. Optional `Idempotency-Key` replay returns the original run; reuse with different canonical input returns a conflict. |
| `GET` | `/v1/runs/{run_id}/events` | SSE replay followed by live events. `after_seq` resumes after a cursor; a cursor older than retained history returns `409 event_cursor_too_old`. |
| `POST` | `/v1/runs/{run_id}/stop` | Request cooperative cancellation. The durable run stays `running` until one terminal transition commits. |
| `GET` | `/v1/runs/{run_id}/effects` | Authenticated, read-only, cursor-paginated managed-effect summaries. It accepts `after_effect_id` and a bounded `limit`. |
| `GET` | `/v1/runs/{run_id}/approvals` | List pending approvals for an active run; requires bearer authentication. |
| `POST` | `/v1/runs/{run_id}/approvals/{approval_id}` | Resolve one pending approval with `{"decision":"approved"}` or `{"decision":"denied"}`. Resolution is owner-bound and one-time. |

Run admission freezes provider/tool/workspace/graph state before returning. A fresh admission starts one worker; an idempotent replay does not start another. Events and messages are durable before SSE broadcast. Delivery is at-least-once, so clients should deduplicate by durable event identity and resume by sequence.

## Managed workspaces

These routes require persistent managed-workspace configuration and authenticated native authority. The path workspace ID must equal the typed body workspace ID.

| Method | Path | Semantics |
| --- | --- | --- |
| `POST` | `/v1/workspaces/{workspace_id}/checkpoints` | Freeze a checkpoint; returns `201`, or `202` when submission succeeded but the final receipt is unknown. |
| `POST` | `/v1/workspaces/{workspace_id}/restore` | Restore a checkpoint and atomically admit a new run; returns `202` and starts the restored worker. |
| `POST` | `/v1/workspaces/{workspace_id}/branches` | Create a branch from authorized managed state; returns `201`. |
| `POST` | `/v1/workspaces/{workspace_id}/publish` | Publish a managed branch; returns `200`, or `202` for a submitted-unknown outcome. |

The typed request/receipt families and failure mapping are implemented in [`src/gateway/workspaces.rs`](../src/gateway/workspaces.rs).

## Plugin graphs

Plugin routes require a verified bearer plus trusted host-side `InstallAuthorization`; request JSON cannot supply install authority.

| Method | Path | Semantics |
| --- | --- | --- |
| `POST` | `/v1/plugins/install` | Validate and install an immutable plugin package capture. |
| `POST` | `/v1/plugin-graphs/resolve` | Resolve installed packages into a closed graph lock. |
| `POST` | `/v1/plugin-graphs/{graph_id}/prepare` | Compile and validate the stored graph without activating it. |
| `GET` | `/v1/plugin-graphs/{graph_id}` | Read the stored graph/control view. |
| `POST` | `/v1/plugin-activations` | Activate a prepared graph through the generationed control store. |
| `POST` | `/v1/plugin-activations/{activation_id}/rollback` | Roll back through activation history with conflict checks. The target is re-verified and re-prepared from committed history (no prior manual prepare needed); generation 0 is the built-in dispatcher-only baseline. Publishes a new generation; existing runs keep their pins. |

Handlers and authorization are in [`src/gateway/plugins.rs`](../src/gateway/plugins.rs); durable locks, refs, activation generations, history, retention, and revocation are in [`src/plugins/control_store.rs`](../src/plugins/control_store.rs).

The first version of `tool_extensions` is limited to non-managed workspaces. An existing managed ToolOnly activation still admits and runs. Selecting a `tool_extensions` graph for a managed workspace is refused, and that refusal does not replace the activation pointer.

The agent plugin self-evolution control plane appears only when the trusted host opts in (see [Configuration](configuration.md)). When enabled, a run may call five control tools — `plugin_stage`, `plugin_activate`, `plugin_status`, `plugin_disable`, and `plugin_rollback`. These are tool calls inside a run, not HTTP routes. Staging never accepts file paths, package artifacts, graph ids, or permissions from the model: the server captures the workspace package named by package id and version, freezes the candidate, and computes the durable approval binding itself (run, session, deployment space, expected and target generations, artifact and graph identities, and expiry). The approval preview names the tool, package and version, the change scope (added, removed, and changed tools), the candidate artifact, and the target generation.

Publication is entered through the approval routes listed under [Runs, events, effects, and approvals](#runs-events-effects-and-approvals): `GET /v1/runs/{run_id}/approvals` lists the pending approval with its preview, and `POST /v1/runs/{run_id}/approvals/{approval_id}` resolves it exactly once with `{"decision":"approved"}` or `{"decision":"denied"}` and no other fields. Resolution is owner-bound and bound to that run and session; an approval presented from another run in the same session is refused. A denied or expired approval publishes nothing and records no publication receipt.

If a `plugin_activate` call returns an unknown outcome — for example when the acknowledgement is lost after the commit — retry the same call with the same approval in the same run. The retry uses the same canonical request key, reads the durable receipt, and returns the original result without creating a second generation. A live activation pointer that happens to equal the target generation is not by itself proof that this submission committed; check the receipt returned by the activation call (or its idempotent replay) instead.

`plugin_disable` and `plugin_rollback` stage their candidate and publish it in the same call after approval, as a new generation. Disabling one tool keeps every other extension and the builtin dispatcher; disabling the last extension returns to the builtin ToolOnly graph. Rolling back publishes a new generation whose graph identity equals the chosen historical activation (named by the activation id reported in plugin status and history), re-verifies and re-prepares that committed graph, and rewrites neither history nor existing runs: old runs keep their pins, generation 0 is the builtin baseline, and a target whose artifacts are missing, revoked, or incompatible is refused without moving the pointer. `plugin_status` is read-only; for each recent history entry it reports whether the entry is still rollbackable and, when it is not, the typed reason. Emergency graph revocation is a separate operator control: it tombstones a graph so new admissions against it fail closed, and it neither publishes a rollback generation nor rewrites history.

## Jobs and subagent compatibility

| Method | Path | Semantics |
| --- | --- | --- |
| `GET`, `POST` | `/api/jobs` | List or create durable job records. |
| `GET`, `PATCH`, `DELETE` | `/api/jobs/{job_id}` | Read, update, or delete a job record. |
| `GET` | `/api/jobs/{job_id}/output/latest` | Return the stored latest output, if any. |
| `POST` | `/api/jobs/{job_id}/pause` | Set the job record disabled. |
| `POST` | `/api/jobs/{job_id}/resume` | Set the job record enabled. |
| `POST` | `/api/subagents/{subagent_id}/interrupt` | Route an interrupt to the run handle with that ID. |

Job CRUD does not schedule or execute jobs. There is no `/api/jobs/{job_id}/run` route. Parallel tool dispatch and subagent fan-out are not implemented; see [Status](status.md).
