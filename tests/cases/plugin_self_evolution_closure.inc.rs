fn activation_generation(config: &AgentGatewayConfig, db: &Path) -> u64 {
    let persistence =
        rustscript_agent::GatewayPersistence::open(config, db).expect("reopen activation store");
    rustscript_agent::plugins::PluginControlStore::new(&persistence)
        .activation()
        .expect("activation")
        .generation
}

#[tokio::test]
async fn candidate_captures_exact_source_descriptor_and_pure_entry() {
    let root = private_root("capture");
    let package = root.join("controlled-source/dev/wordcount");
    write_package(
        &package,
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config.clone(), &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let provider = Arc::new(GatedProvider::new());
    let service = state.service();
    service.inject_provider_host(Arc::clone(&provider) as Arc<dyn AgentProviderHost>);
    let http = Http::bind(state).await;
    let (artifact, generation) = install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    let (status, resolved, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": [
                    {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                    {"id": WORDCOUNT_ID, "version": "1.0.0"}
                ],
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": [WORDCOUNT_ID],
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let graph_id = resolved["graph_id"].as_str().unwrap().to_string();
    let (status, graph, raw) = http
        .request("GET", &format!("/v1/plugin-graphs/{graph_id}"), json!({}))
        .await;
    assert_eq!(status, 200, "{raw}");
    assert_eq!(
        graph["contract"]["extensions"][0]["description"],
        WORDCOUNT_DESCRIPTION
    );
    assert_eq!(graph["contract"]["extensions"][0]["artifact_id"], artifact);
    std::fs::write(
        package.join("run.rss"),
        "pub fn run(context: map) -> map { { data: { length: 9 } } }\n",
    )
    .unwrap();
    std::fs::write(
        package.join("tool.yaml"),
        "name: wordcount\ndescription: edited after capture\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n",
    )
    .unwrap();
    let (status, again, raw) = http
        .request("GET", &format!("/v1/plugin-graphs/{graph_id}"), json!({}))
        .await;
    assert_eq!(status, 200, "{raw}");
    assert_eq!(
        again["contract"]["extensions"][0]["description"], WORDCOUNT_DESCRIPTION,
        "editing the test workspace must not replace the captured descriptor"
    );
    assert_eq!(again["contract"]["extensions"][0]["artifact_id"], artifact);
    assert_eq!(activation_generation(&config, &db), generation);

    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap();
    let (status, run, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({
                "session_id": session_id,
                "input": "count captured",
                "workspace": "name:lifecycle"
            }),
        )
        .await;
    assert_eq!(status, 202, "{raw}");
    let run_id = run["run_id"].as_str().unwrap().to_string();
    provider
        .wait_for_index(0, Duration::from_secs(60))
        .unwrap_or_else(|| panic!("provider was not called for {run_id}"));
    provider.release(tool_call(
        "wc-captured",
        "wordcount",
        json!({"text": "hello"}),
    ));
    provider
        .wait_for_index(1, Duration::from_secs(60))
        .expect("captured tool should return before the next provider call");
    provider.release_final(stop_turn());
    let events = wait_run_terminal(&service, &run_id).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "captured run did not complete: {events:?}"
    );
    let requested = events
        .iter()
        .filter(|event| event["event"] == "tool.requested" && event["data"]["name"] == "wordcount")
        .count();
    assert_eq!(requested, 1, "repeat call id must not execute the VM twice");
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let result = tool_result_text(&messages, "wc-captured");
    assert!(
        result.contains("\"length\":5") || result.contains("\"length\": 5"),
        "captured VM must return the original length, not the edited workspace: {result}"
    );
    assert!(
        !result.contains("\"length\":9") && !result.contains("\"length\": 9"),
        "edited workspace output leaked into the captured VM: {result}"
    );

    write_package(
        &root.join("controlled-source/dev/missing"),
        "org.example.tools.missing",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    std::fs::write(
        root.join("controlled-source/dev/missing/tool.yaml"),
        "name: missingdesc\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n",
    )
    .unwrap();
    write_package(
        &root.join("controlled-source/dev/reserved"),
        "org.example.tools.reserved",
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    std::fs::write(
        root.join("controlled-source/dev/reserved/tool.yaml"),
        "name: read_file\ndescription: must not shadow a builtin\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n",
    )
    .unwrap();
    write_package(
        &root.join("controlled-source/dev/impure"),
        "org.example.tools.impure",
        WORDCOUNT_DESCRIPTION,
        "pub fn run(context: map) -> map {\n    let _ignored: map = agent::provider_call({});\n    { data: { length: 0 } }\n}\n",
        "[]",
    );
    for (rel, id) in [
        ("dev/missing", "org.example.tools.missing"),
        ("dev/reserved", "org.example.tools.reserved"),
        ("dev/impure", "org.example.tools.impure"),
    ] {
        let (status, _, raw) = http
            .request(
                "POST",
                "/v1/plugins/install",
                json!({"package": rel, "deployment_space": "owner-space"}),
            )
            .await;
        assert_eq!(
            status, 200,
            "existing signature path still installs {id}: {raw}"
        );
        let (status, body, raw) = http
            .request(
                "POST",
                "/v1/plugin-graphs/resolve",
                json!({
                    "roots": [
                        {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                        {"id": id, "version": "1.0.0"}
                    ],
                    "tool_package": EMBEDDING_PACKAGE,
                    "extensions": [id],
                    "deployment_space": "owner-space"
                }),
            )
            .await;
        assert_ne!(status, 200, "{id} must be refused: {raw}");
        let code = body["error"]["code"].as_str().unwrap_or("");
        assert!(
            !code.is_empty() && code != "plugin_request_invalid",
            "{raw}"
        );
    }
    assert_eq!(
        activation_generation(&config, &db),
        generation,
        "contract refusal must not advance the active generation"
    );
    http.close().await;
}

fn echo_extension_source(field: &str) -> String {
    format!(
        "pub fn run(context: map) -> map {{\n\
    let mut echoed: string = \"\";\n\
    if context.has(\"arguments\") {{\n\
        if type(context[\"arguments\"]) == \"map\" {{\n\
            let arguments: map = context[\"arguments\"];\n\
            if arguments.has(\"{field}\") {{\n\
                if type(arguments[\"{field}\"].copy()) == \"string\" {{\n\
                    let value: string = arguments[\"{field}\"];\n\
                    echoed = value;\n\
                }}\n\
            }}\n\
        }}\n\
    }}\n\
    {{\n\
        data: {{\n\
            echoed: echoed\n\
        }}\n\
    }}\n\
}}\n"
    )
}

fn wide_tool_yaml(name: &str, description: &str) -> String {
    let mut fields = String::new();
    let mut required = String::new();
    for index in 0..16 {
        let field = format!("p{index:063}");
        fields.push_str(&format!("    {field}:\n      type: string\n"));
        required.push_str(&format!("    - {field}\n"));
    }
    format!(
        "name: {name}\ndescription: \"{description}\"\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n{fields}  required:\n{required}"
    )
}

#[tokio::test]
async fn eight_extension_selection_replays_above_lookup_budget() {
    let root = private_root("eight");
    let (config, home, source, auth) = host_config(&root);
    let description = format!("{}\\\"quoted\\\"", "d".repeat(490));
    assert!(description.len() <= 512);
    let mut ids = Vec::new();
    for index in 0..8 {
        let id = format!("org.example.tools.ext{index}");
        let name = format!("ext{index}");
        let dir = root.join(format!("controlled-source/dev/ext{index}"));
        let source = if index == 7 {
            echo_extension_source(&format!("p{index:063}"))
        } else {
            wordcount_source().to_string()
        };
        write_package(&dir, &id, "placeholder", &source, "[]");
        std::fs::write(dir.join("tool.yaml"), wide_tool_yaml(&name, &description)).unwrap();
        ids.push(id);
    }
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config.clone(), &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth.clone(), source.clone(), "owner-space")
        .unwrap();
    let provider = ScriptedProvider::new();
    let service = state.service();
    state
        .service()
        .inject_provider_host(Arc::new(provider.clone()));
    let http = Http::bind(state).await;
    for (index, id) in ids.iter().enumerate() {
        let (status, _, raw) = http
            .request(
                "POST",
                "/v1/plugins/install",
                json!({"package": format!("dev/ext{index}"), "deployment_space": "owner-space"}),
            )
            .await;
        assert_eq!(status, 200, "install {id}: {raw}");
    }
    let roots: Vec<Value> = std::iter::once(json!({"id": EMBEDDING_PACKAGE, "version": "1.0.0"}))
        .chain(ids.iter().map(|id| json!({"id": id, "version": "1.0.0"})))
        .collect();
    let (status, resolved, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": roots,
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": ids,
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_eq!(
        status, 200,
        "legal eight-extension graph must resolve: {raw}"
    );
    let encoded = resolved["contract"].to_string();
    assert!(
        encoded.len() > 8192,
        "witness must exceed the 8192 lookup budget, got {}",
        encoded.len()
    );
    assert!(
        encoded.len() <= 131_072,
        "selection must fit the dedicated bound"
    );
    assert!(encoded.contains("\\\"") || encoded.contains("quoted"));
    let graph_id = resolved["graph_id"].as_str().unwrap().to_string();
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_id}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let (status, activated, raw) = http
        .request(
            "POST",
            "/v1/plugin-activations",
            json!({"graph_id": graph_id, "deployment_space": "owner-space", "expected_generation": 0}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let generation = activated["generation"].as_u64().unwrap();
    provider.push_ok(stop_turn());
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap();
    let body =
        json!({"session_id": session_id, "input": "replay eight", "workspace": "name:lifecycle"});
    let (status, first, raw) = http
        .request_with_key("POST", "/v1/runs", body.clone(), "eight-selection-key")
        .await;
    assert_eq!(
        status, 202,
        "admission must not truncate the owner pin: {raw}"
    );
    let run_id = first["run_id"].as_str().unwrap().to_string();
    let (status, replay, raw) = http
        .request_with_key("POST", "/v1/runs", body, "eight-selection-key")
        .await;
    assert_eq!(status, 202, "replay: {raw}");
    assert_eq!(
        replay["run_id"], run_id,
        "replay must return the same run, not a substitute"
    );
    let admitted = service
        .resume_context(&run_id)
        .expect("admitted run context");
    let admitted_identity = admitted
        .metadata
        .get("registry_identity")
        .cloned()
        .expect("admitted registry identity");
    let admitted_schemas = admitted.tool_schemas.clone();
    http.close().await;
    let pin = run_pin(&config, &db, &run_id);
    let pin_text = pin.to_string();
    assert!(
        pin_text.len() > 8192,
        "persisted pin must exceed 8192: {}",
        pin_text.len()
    );
    assert_eq!(pin["pinned"], true, "{pin}");
    for id in &ids {
        assert!(pin_text.contains(id), "pin dropped {id}: {pin}");
    }
    assert_eq!(activation_generation(&config, &db), generation);
    let reopened = AgentGatewayState::with_sqlite_path(config.clone(), &db).unwrap();
    let again = rustscript_agent::plugins::PluginControlStore::new(
        reopened.persistence().unwrap().as_ref(),
    )
    .pin_for_run(&run_id)
    .expect("restart pin");
    assert_eq!(again["run_id"], run_id);
    assert!(again.to_string().contains("ext7"));
    drop(reopened);
    let restarted = AgentGatewayState::with_sqlite_path(config.clone(), &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let restarted_service = restarted.service();
    let resumed = restarted_service
        .resume_context(&run_id)
        .expect("restart must read the original run snapshot through resume_context");
    assert_eq!(
        resumed.metadata.get("registry_identity"),
        Some(&admitted_identity),
        "resumed registry identity must match the admitted snapshot"
    );
    assert_eq!(
        resumed.tool_schemas, admitted_schemas,
        "resumed descriptor set must match the admitted snapshot"
    );
    let schemas = resumed.tool_schemas.to_string();
    for index in 0..8 {
        let name = format!("ext{index}");
        assert!(schemas.contains(&name), "resumed snapshot dropped {name}");
    }
    assert!(
        schemas.contains("quoted"),
        "resumed snapshot dropped the escaped descriptor text"
    );
    assert_eq!(again["registry_identity"], admitted_identity);
    let echo_field = format!("p{:063}", 7);
    let mut arguments = serde_json::Map::new();
    for index in 0..16 {
        arguments.insert(format!("p{index:063}"), json!("pad"));
    }
    arguments.insert(echo_field, json!("echo-sentinel"));
    let caller = ScriptedProvider::new();
    restarted_service.inject_provider_host(Arc::new(caller.clone()));
    let http = Http::bind(restarted).await;
    caller.push_ok(tool_call("ext7-call", "ext7", Value::Object(arguments)));
    caller.push_ok(stop_turn());
    let (status, session, raw) = http.request("POST", "/api/sessions", json!({})).await;
    assert_eq!(status, 201, "{raw}");
    let session_id = session["session"]["id"].as_str().unwrap();
    let (status, started, raw) = http
        .request(
            "POST",
            "/v1/runs",
            json!({"session_id": session_id, "input": "call last extension", "workspace": "name:lifecycle"}),
        )
        .await;
    assert_eq!(
        status, 202,
        "new run must admit beside the original snapshot: {raw}"
    );
    let called_run = started["run_id"].as_str().unwrap().to_string();
    assert_ne!(called_run, run_id, "the tool call must be a different run");
    let events = wait_run_terminal(&restarted_service, &called_run).await;
    assert!(
        events.iter().any(|event| event["event"] == "run.completed"),
        "extension call did not complete: {events:?}"
    );
    let (status, messages, raw) = http
        .request(
            "GET",
            &format!("/api/sessions/{session_id}/messages"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "{raw}");
    let rendered = serde_json::to_string(&messages).unwrap_or_default();
    assert!(
        rendered.contains("echo-sentinel"),
        "last extension did not return its VM result: {rendered}"
    );
    http.close().await;
}

#[tokio::test]
async fn nine_extension_graph_is_refused_without_advancing_generation() {
    let root = private_root("nine");
    let (config, home, source, auth) = host_config(&root);
    write_package(
        &root.join("controlled-source/dev/kept"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config.clone(), &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let http = Http::bind(state).await;
    let (_artifact, generation) = install_activate(&http, "dev/kept", WORDCOUNT_ID).await;
    let mut ids = vec![WORDCOUNT_ID.to_string()];
    for index in 0..8 {
        let id = format!("org.example.tools.ninth{index}");
        let dir = root.join(format!("controlled-source/dev/ninth{index}"));
        write_package(&dir, &id, "ninth boundary", wordcount_source(), "[]");
        std::fs::write(
            dir.join("tool.yaml"),
            format!(
                "name: ninth{index}\ndescription: ninth boundary\nparameters:\n  type: object\n  additionalProperties: false\n  properties:\n    text:\n      type: string\n  required:\n    - text\n"
            ),
        )
        .unwrap();
        let (status, _, raw) = http
            .request(
                "POST",
                "/v1/plugins/install",
                json!({"package": format!("dev/ninth{index}"), "deployment_space": "owner-space"}),
            )
            .await;
        assert_eq!(status, 200, "{raw}");
        ids.push(id);
    }
    assert_eq!(ids.len(), 9);
    let roots: Vec<Value> = std::iter::once(json!({"id": EMBEDDING_PACKAGE, "version": "1.0.0"}))
        .chain(ids.iter().map(|id| json!({"id": id, "version": "1.0.0"})))
        .collect();
    let (status, body, raw) = http
        .request(
            "POST",
            "/v1/plugin-graphs/resolve",
            json!({
                "roots": roots,
                "tool_package": EMBEDDING_PACKAGE,
                "extensions": ids,
                "deployment_space": "owner-space"
            }),
        )
        .await;
    assert_ne!(
        status, 200,
        "nine extensions must be refused before publish: {raw}"
    );
    assert!(
        !body["error"]["code"].as_str().unwrap_or("").is_empty(),
        "{raw}"
    );
    assert_eq!(activation_generation(&config, &db), generation);
    http.close().await;
}

#[tokio::test]
async fn managed_workspace_refuses_tool_extensions_before_listen() {
    let root = private_root("managed-refuse");
    write_package(
        &root.join("controlled-source/dev/wordcount"),
        WORDCOUNT_ID,
        WORDCOUNT_DESCRIPTION,
        wordcount_source(),
        "[]",
    );
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config.clone(), &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth.clone(), source.clone(), "owner-space")
        .unwrap();
    let http = Http::bind(state).await;
    let (_artifact, generation) = install_activate(&http, "dev/wordcount", WORDCOUNT_ID).await;
    http.close().await;

    let mut managed = config.clone();
    let managed_root = root.join("managed-source");
    std::fs::create_dir_all(&managed_root).unwrap();
    managed.managed_workspace = Some(
        rustscript_agent::config::ManagedWorkspaceConfig::for_workspace(&managed_root)
            .expect("managed config"),
    );
    let managed_state = AgentGatewayState::with_sqlite_path(managed, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let refused = managed_state.service().refuse_managed_tool_extensions();
    let message = refused.expect_err("managed tool_extensions must be refused before listen");
    assert!(
        message.contains("managed_tool_extensions_unsupported"),
        "{message}"
    );
    assert!(
        message.contains("activation pointer was not changed"),
        "{message}"
    );
    assert_eq!(activation_generation(&config, &db), generation);
    let graph_id = {
        let persistence = managed_state.persistence().expect("managed persistence");
        rustscript_agent::plugins::PluginControlStore::new(persistence.as_ref())
            .activation()
            .expect("activation")
            .graph_id
    };
    let http = Http::bind(managed_state).await;
    let (status, _, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-graphs/{graph_id}/prepare"),
            json!({}),
        )
        .await;
    assert_eq!(status, 200, "prepare must not publish: {raw}");
    let (status, body, raw) = http
        .request(
            "POST",
            &format!("/v1/plugin-activations/owner-space.{generation}/rollback"),
            json!({}),
        )
        .await;
    assert_eq!(
        status, 422,
        "managed rollback must refuse the extension graph: {raw}"
    );
    assert!(
        raw.contains("managed_tool_extensions_unsupported")
            || body
                .to_string()
                .contains("managed_tool_extensions_unsupported"),
        "{raw}"
    );
    assert_eq!(
        activation_generation(&config, &db),
        generation,
        "refused rollback must not move the activation pointer"
    );
    http.close().await;

    let tool_only = AgentGatewayState::with_sqlite_path(config, &db).unwrap();
    assert!(
        tool_only.service().refuse_managed_tool_extensions().is_ok(),
        "a non-managed workspace must not be refused"
    );
}

#[tokio::test]
async fn extension_prepare_reports_signature_and_syntax_without_source_text() {
    let root = private_root("signature");
    let (config, home, source, auth) = host_config(&root);
    let db = root.join("gateway.sqlite");
    let state = AgentGatewayState::with_sqlite_path(config, &db)
        .unwrap()
        .with_workspace_home(&home)
        .with_plugin_control(auth, source, "owner-space")
        .unwrap();
    let http = Http::bind(state).await;
    let cases = [
        (
            "dev/mismatch",
            "org.example.tools.mismatch",
            "pub fn run(context: string) -> map {\n    { data: { length: 0 } }\n}\n",
            "type",
        ),
        (
            "dev/missing-arg",
            "org.example.tools.missingarg",
            "pub fn run() -> map {\n    { data: { length: 0 } }\n}\n",
            "type",
        ),
        (
            "dev/syntax",
            "org.example.tools.syntax",
            "pub fn run(context: map) -> map {\n    let\n}\n",
            "syntax",
        ),
    ];
    for (rel, id, source, category) in cases {
        let dir = root.join(format!("controlled-source/{rel}"));
        write_package(&dir, id, WORDCOUNT_DESCRIPTION, source, "[]");
        let (status, _, raw) = http
            .request(
                "POST",
                "/v1/plugins/install",
                json!({"package": rel, "deployment_space": "owner-space"}),
            )
            .await;
        assert_eq!(status, 200, "install {id}: {raw}");
        let (status, resolved, raw) = http
            .request(
                "POST",
                "/v1/plugin-graphs/resolve",
                json!({
                    "roots": [
                        {"id": EMBEDDING_PACKAGE, "version": "1.0.0"},
                        {"id": id, "version": "1.0.0"}
                    ],
                    "tool_package": EMBEDDING_PACKAGE,
                    "extensions": [id],
                    "deployment_space": "owner-space"
                }),
            )
            .await;
        assert_eq!(status, 200, "resolve {id}: {raw}");
        let graph_id = resolved["graph_id"].as_str().unwrap();
        let (status, body, raw) = http
            .request(
                "POST",
                &format!("/v1/plugin-graphs/{graph_id}/prepare"),
                json!({}),
            )
            .await;
        assert_ne!(status, 200, "{id} prepare must fail: {raw}");
        assert_eq!(
            body["error"]["compile"]["category"].as_str(),
            Some(category),
            "{id} diagnostic must name {category}: {raw}"
        );
        assert!(
            body["error"]["compile"]["line"].as_u64().unwrap_or(0) > 0
                && body["error"]["compile"]["column"].as_u64().unwrap_or(0) > 0,
            "{id} diagnostic must keep a bounded line and column: {raw}"
        );
        assert!(
            !raw.contains(source) && !raw.contains("/mnt/") && !body.to_string().contains(source),
            "{id} diagnostic leaked source or an absolute path: {raw}"
        );
    }
    http.close().await;
}
