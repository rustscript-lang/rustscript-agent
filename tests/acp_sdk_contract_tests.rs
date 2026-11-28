//! Compile-time and value-level contract for the official ACP v1 and MCP SDKs.
//!
//! These tests make no network calls. They pin the API surface the ACP proxy and
//! MCP tool server are built on, so a dependency upgrade that changes the proxy
//! process boundary, the stdio declaration shape, or the MCP server handler
//! contract fails here first.
//!
//! The SDK's stable `Proxy`/`Conductor` roles require the schema's
//! `unstable_proxy_chains` types. `agent-client-protocol` 5.x force-enables
//! that schema feature internally; it is an upstream prerequisite, not a
//! project opt-in and not a user-facing proxy-chain contract. All other
//! unstable, HTTP/auth, and rmcp client surfaces stay unselected.

use std::path::Path;
use std::sync::Arc;

use agent_client_protocol::schema::ProtocolVersion;
use agent_client_protocol::v1::schema::{
    AgentCapabilities, LoadSessionRequest, LoadSessionResponse, McpServer, McpServerStdio,
    NewSessionRequest, NewSessionResponse, ResumeSessionRequest, ResumeSessionResponse,
    SessionCapabilities, SessionResumeCapabilities,
};
use agent_client_protocol::{
    AcpAgent, AcpAgentConfig, Agent, Client, Conductor, ConnectTo, JsonRpcMessage, JsonRpcRequest,
    JsonRpcResponse, Proxy, UntypedMessage,
};
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, ServiceExt};
use serde_json::{Map, Value, json};

/// An agent component serves a client.
fn assert_connects_to_client<C: ConnectTo<Client>>(_value: &C) {}

/// A client component connects to an agent.
fn assert_connects_to_agent<C: ConnectTo<Agent>>(_value: &C) {}

/// A proxy component connects to a conductor.
fn assert_connects_to_conductor<C: ConnectTo<Conductor>>(_value: &C) {}

/// The two halves of the proxy process path type-check together: the proxy
/// connects to a conductor while the spawned downstream agent serves a client.
/// This is compile-only; it never opens a transport or spawns a process.
fn assert_proxy_process_composition<P, A>(_proxy: &P, _agent: &A)
where
    P: ConnectTo<Conductor>,
    A: ConnectTo<Client>,
{
}

/// Every `ServerHandler` is a servable MCP server.
fn assert_servable<S: ServiceExt<rmcp::RoleServer>>() {}

/// An absolute Linux CI workspace path. These tests never create or touch it.
const TEST_WORKSPACE: &str = "/home/runner/work/rustscript-agent/workspace";

/// Compile-time proof that a request type owns the expected typed response.
fn assert_request_owns_response<Req, Resp>()
where
    Req: JsonRpcRequest<Response = Resp>,
    Resp: JsonRpcResponse,
{
}

/// The one stdio declaration exercised inside each session request envelope.
///
/// The explicit empty environment list is deliberate: Task 7 must not copy the
/// parent environment into the injected server declaration.
fn stdio_tools_server() -> McpServer {
    McpServer::Stdio(
        McpServerStdio::new("rustscript-tools", "/opt/rustscript/bin/rustscript-agent")
            .args(vec![
                "tools".to_owned(),
                "serve".to_owned(),
                "--stdio".to_owned(),
            ])
            .env(Vec::new()),
    )
}

/// Non-secret request metadata with a nested object, so `_meta` round-tripping
/// is checked as data rather than only as a present-or-absent key.
fn request_meta(trace: &str) -> Map<String, Value> {
    let mut meta = Map::new();
    meta.insert(
        "caller".to_owned(),
        json!({
            "trace": trace,
            "keep": {"nested": true}
        }),
    );
    meta
}

/// A caller session payload with a benign unknown top-level key and an unknown
/// extension on every MCP declaration. This is intentionally the raw untyped
/// shape accepted at the proxy's untyped session boundary.
fn caller_session_params(method: &str) -> Value {
    let mut params = json!({
        "cwd": TEST_WORKSPACE,
        "mcpServers": [
            {
                "name": "caller-http-tools",
                "type": "http",
                "url": "http://127.0.0.1:8765/mcp",
                "headers": [],
                "_meta": {"caller": {"keep": "http-declaration-meta"}},
                "x-declaration-extension": {"mode": "read-only", "revision": 7}
            },
            {
                "name": "caller-stdio-tools",
                "command": "/opt/caller/bin/mcp-stdio-after",
                "args": ["--stdio"],
                "env": [{"name": "CALLER_FLAG", "value": "kept"}],
                "x-declaration-extension": {"mode": "read-only", "revision": 7}
            }
        ],
        "_meta": {"caller": {"request": "keep-me"}},
        "x-caller-trace": {"id": "trace-001", "hops": [1, 2, 3]}
    });
    if method != "session/new" {
        params["sessionId"] = json!("session-existing-01");
    }
    params
}

/// Parse through the pinned typed SDK type and re-encode through its public
/// `JsonRpcMessage` API, producing exactly what a typed round trip would send.
fn typed_reencode<R: JsonRpcMessage>(method: &str, params: &Value) -> Value {
    let request = R::parse_message(method, params).expect("parse typed session request");
    request
        .to_untyped_message()
        .expect("re-encode typed session request")
        .into_parts()
        .1
}

#[derive(Clone, Default)]
struct ContractServer;

impl ServerHandler for ContractServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("contract")
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        Ok(rmcp::model::ListToolsResult::with_all_items(Vec::new()))
    }

    async fn call_tool(
        &self,
        _request: rmcp::model::CallToolRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        Ok(CallToolResult::success(vec![ContentBlock::text("ok")]).into())
    }
}

#[test]
fn stable_v1_roles_and_process_transport_are_available() {
    // `LATEST` only exists while draft v2 is disabled, so this assertion is a
    // compile-time guard against enabling `unstable_protocol_v2`.
    assert_eq!(ProtocolVersion::LATEST, ProtocolVersion::V1);
    assert_eq!(ProtocolVersion::LATEST.as_u16(), 1);

    let agent = AcpAgent::new(AcpAgentConfig::new("/bin/true").args(["--acp", "--verbose"]));
    assert_eq!(agent.config().command(), Path::new("/bin/true"));
    assert_eq!(agent.config().arguments(), ["--acp", "--verbose"]);
    assert!(agent.config().environment().is_empty());

    assert_connects_to_client(&Agent.v1());
    assert_connects_to_agent(&Client.v1());
    // The stable Proxy/Conductor process path is the required proxy role.
    // Its schema proxy-chain types are force-enabled inside the SDK, which is
    // the only accepted unstable schema prerequisite; this project selects no
    // unstable ACP feature itself.
    assert_connects_to_conductor(&Proxy.v1());
    assert_connects_to_client(&agent);
    assert_proxy_process_composition(&Proxy.v1(), &agent);
}

/// Returns the one-line dependency declaration for `name` in Cargo.toml.
fn dependency_declaration<'a>(manifest: &'a str, name: &str) -> &'a str {
    let prefix = format!("{name} =");
    manifest
        .lines()
        .find(|line| line.trim_start().starts_with(&prefix))
        .unwrap_or_else(|| panic!("missing {name} dependency declaration"))
}

#[test]
fn direct_dependency_features_stay_on_the_stable_v1_server_boundary() {
    let manifest = include_str!("../Cargo.toml");

    let acp = dependency_declaration(manifest, "agent-client-protocol");
    assert!(acp.contains("default-features = false"));
    assert!(acp.contains(r#"features = ["process", "stdio"]"#));
    for forbidden in [
        "unstable_protocol_v2",
        "unstable_mcp_over_acp",
        "unstable_auth_status",
        "unstable_llm_providers",
    ] {
        assert!(
            !acp.contains(forbidden),
            "ACP feature `{forbidden}` must stay off"
        );
    }

    let rmcp = dependency_declaration(manifest, "rmcp");
    assert!(rmcp.contains("default-features = false"));
    assert!(rmcp.contains(r#"features = ["server", "macros", "transport-io"]"#));
    for forbidden in ["client", "http", "reqwest", "oauth"] {
        assert!(
            !rmcp.contains(forbidden),
            "rmcp feature `{forbidden}` must stay off"
        );
    }
}

#[test]
fn stdio_mcp_declaration_matches_the_stable_v1_wire_shape() {
    let server = McpServer::Stdio(
        McpServerStdio::new("rustscript-tools", "/opt/bin/rustscript-agent")
            .args(vec![
                "tools".to_owned(),
                "serve".to_owned(),
                "--stdio".to_owned(),
            ])
            .env(Vec::new()),
    );
    let value = serde_json::to_value(&server).expect("serialize stdio server");
    // Stable v1 serializes stdio declarations untagged; the tagged form is
    // accepted on input, which keeps this compatible with other ACP peers.
    assert_eq!(
        value,
        serde_json::json!({
            "name": "rustscript-tools",
            "command": "/opt/bin/rustscript-agent",
            "args": ["tools", "serve", "--stdio"],
            "env": [],
        })
    );

    let untagged: McpServer = serde_json::from_value(value.clone()).expect("parse untagged");
    assert_eq!(untagged, server);

    let mut tagged = value;
    tagged["type"] = serde_json::json!("stdio");
    let tagged: McpServer = serde_json::from_value(tagged).expect("parse tagged");
    assert_eq!(tagged, server);
}

#[test]
fn rmcp_server_handler_contract_advertises_tools_servable_over_stdio() {
    let server = Arc::new(ContractServer);
    let info = server.get_info();
    assert!(info.capabilities.tools.is_some());
    assert_eq!(info.instructions.as_deref(), Some("contract"));

    assert_servable::<ContractServer>();
    // The stdio transport constructor is the boundary the binary uses.
    let (_stdin, _stdout) = rmcp::transport::stdio();
}

#[test]
fn typed_v1_session_requests_own_the_stable_new_load_and_resume_envelopes() {
    // The response associated types are part of the typed owning request
    // contract, not just the request payload structs.
    assert_request_owns_response::<NewSessionRequest, NewSessionResponse>();
    assert_request_owns_response::<LoadSessionRequest, LoadSessionResponse>();
    assert_request_owns_response::<ResumeSessionRequest, ResumeSessionResponse>();

    // Exact method selection is a public trait property of the typed request.
    assert!(NewSessionRequest::matches_method("session/new"));
    assert!(LoadSessionRequest::matches_method("session/load"));
    assert!(ResumeSessionRequest::matches_method("session/resume"));
    assert!(!NewSessionRequest::matches_method("session/load"));
    assert!(!LoadSessionRequest::matches_method("session/new"));
    assert!(!ResumeSessionRequest::matches_method("session/load"));

    // A near-miss method must not parse as any of the three typed requests.
    assert!(NewSessionRequest::parse_message("session/load", &json!({})).is_err());
    assert!(LoadSessionRequest::parse_message("session/resume", &json!({})).is_err());
    assert!(ResumeSessionRequest::parse_message("session/new", &json!({})).is_err());

    let new_request = NewSessionRequest::new(TEST_WORKSPACE)
        .mcp_servers(vec![stdio_tools_server()])
        .meta(request_meta("new-trace"));
    assert_eq!(new_request.method(), "session/new");
    let new_message = new_request
        .to_untyped_message()
        .expect("encode session/new request");
    assert_eq!(new_message.method(), "session/new");
    assert_eq!(
        new_message.params(),
        &json!({
            "cwd": TEST_WORKSPACE,
            "mcpServers": [{
                "name": "rustscript-tools",
                "command": "/opt/rustscript/bin/rustscript-agent",
                "args": ["tools", "serve", "--stdio"],
                "env": []
            }],
            "_meta": {
                "caller": {"trace": "new-trace", "keep": {"nested": true}}
            }
        })
    );
    assert!(new_message.params().get("sessionId").is_none());

    let parsed_new = NewSessionRequest::parse_message(new_message.method(), new_message.params())
        .expect("parse typed session/new request");
    assert_eq!(parsed_new.cwd.as_path(), Path::new(TEST_WORKSPACE));
    assert_eq!(parsed_new.mcp_servers, vec![stdio_tools_server()]);
    assert_eq!(parsed_new.meta.as_ref(), Some(&request_meta("new-trace")));

    let load_request = LoadSessionRequest::new("session-load-01", TEST_WORKSPACE)
        .mcp_servers(vec![stdio_tools_server()])
        .meta(request_meta("load-trace"));
    assert_eq!(load_request.method(), "session/load");
    let load_message = load_request
        .to_untyped_message()
        .expect("encode session/load request");
    assert_eq!(load_message.method(), "session/load");
    assert_eq!(
        load_message.params(),
        &json!({
            "mcpServers": [{
                "name": "rustscript-tools",
                "command": "/opt/rustscript/bin/rustscript-agent",
                "args": ["tools", "serve", "--stdio"],
                "env": []
            }],
            "cwd": TEST_WORKSPACE,
            "sessionId": "session-load-01",
            "_meta": {
                "caller": {"trace": "load-trace", "keep": {"nested": true}}
            }
        })
    );

    let resume_request = ResumeSessionRequest::new("session-resume-01", TEST_WORKSPACE)
        .mcp_servers(vec![stdio_tools_server()])
        .meta(request_meta("resume-trace"));
    assert_eq!(resume_request.method(), "session/resume");
    let resume_message = resume_request
        .to_untyped_message()
        .expect("encode session/resume request");
    assert_eq!(resume_message.method(), "session/resume");
    assert_eq!(
        resume_message.params(),
        &json!({
            "sessionId": "session-resume-01",
            "cwd": TEST_WORKSPACE,
            "mcpServers": [{
                "name": "rustscript-tools",
                "command": "/opt/rustscript/bin/rustscript-agent",
                "args": ["tools", "serve", "--stdio"],
                "env": []
            }],
            "_meta": {
                "caller": {"trace": "resume-trace", "keep": {"nested": true}}
            }
        })
    );

    let parsed_load =
        LoadSessionRequest::parse_message(load_message.method(), load_message.params())
            .expect("parse typed session/load request");
    let parsed_resume =
        ResumeSessionRequest::parse_message(resume_message.method(), resume_message.params())
            .expect("parse typed session/resume request");
    assert_eq!(parsed_load.session_id.to_string(), "session-load-01");
    assert_eq!(parsed_resume.session_id.to_string(), "session-resume-01");
    assert_eq!(parsed_load.cwd, parsed_resume.cwd);
    assert_eq!(parsed_load.cwd.as_path(), Path::new(TEST_WORKSPACE));
}

#[test]
fn stable_v1_session_capabilities_expose_load_and_resume_independently() {
    // `loadSession` is the top-level capability for session/load; `resume` is
    // the stable per-session capability for session/resume. Both compile
    // without any unstable feature.
    let capabilities = AgentCapabilities::new()
        .load_session(true)
        .session_capabilities(SessionCapabilities::new().resume(SessionResumeCapabilities::new()));
    assert!(capabilities.load_session);
    assert!(capabilities.session_capabilities.resume.is_some());

    let value = serde_json::to_value(&capabilities).expect("encode agent capabilities");
    assert_eq!(value["loadSession"], json!(true));
    assert_eq!(value["sessionCapabilities"], json!({"resume": {}}));

    let decoded: AgentCapabilities =
        serde_json::from_value(value).expect("decode agent capabilities");
    assert!(decoded.load_session);
    assert!(decoded.session_capabilities.resume.is_some());
}

#[test]
fn session_requests_round_trip_untyped_payloads_and_typed_v1_fields() {
    type TypedRoundtrip = fn(&str, &Value) -> Value;
    let cases: [(&str, TypedRoundtrip); 3] = [
        ("session/new", typed_reencode::<NewSessionRequest>),
        ("session/load", typed_reencode::<LoadSessionRequest>),
        ("session/resume", typed_reencode::<ResumeSessionRequest>),
    ];

    for (method, typed_roundtrip) in cases {
        let source = caller_session_params(method);
        let boundary: UntypedMessage = serde_json::from_value(json!({
            "method": method,
            "params": source.clone(),
        }))
        .expect("decode untyped session request");
        assert_eq!(boundary.method(), method);
        assert_eq!(
            boundary.params(),
            &source,
            "untyped boundary must preserve the caller payload verbatim for {method}"
        );

        let typed = typed_roundtrip(method, &source);
        assert_eq!(typed["cwd"], source["cwd"]);
        assert_eq!(typed.get("sessionId"), source.get("sessionId"));
        let original_servers = source["mcpServers"].as_array().expect("fixture mcpServers");
        assert_eq!(
            typed["mcpServers"]
                .as_array()
                .expect("typed mcpServers")
                .len(),
            original_servers.len()
        );
        for (index, original) in original_servers.iter().enumerate() {
            for key in [
                "name", "type", "url", "headers", "command", "args", "env", "_meta",
            ] {
                if let Some(expected) = original.get(key) {
                    assert_eq!(
                        typed["mcpServers"][index].get(key),
                        Some(expected),
                        "known key `{key}` changed in typed re-encoding of {method}"
                    );
                }
            }
        }
        assert_eq!(
            typed["_meta"], source["_meta"],
            "declared request _meta must survive typed re-encoding of {method}"
        );
    }
}
