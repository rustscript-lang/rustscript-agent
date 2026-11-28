//! Canonical provider JSON byte contracts.
//!
//! `agent-client-protocol` transitively enables `serde_json/preserve_order`,
//! which changed legacy map serialization from recursively sorted keys to
//! insertion order. These tests pin the provider-facing boundaries back to the
//! pre-ACP bytes: the ChatGPT body builder, the Responses input assembly, and
//! the embedded tool-result JSON text. They run the real production RSS modules
//! through the restricted runner, so a regression in either the host
//! canonicalization primitive or its guest call sites fails here.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustscript_agent::runtime::{
    AgentConfig, AgentRunner, RunCancellation, RunDeliveryError, RunEventSink,
};
use rustscript_vm::Value;
use serde_json::{Value as JsonValue, json};

struct Fixture {
    runner: AgentRunner,
    _sources: Sources,
}

struct Sources(PathBuf);

impl Drop for Sources {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct NoEvents;

impl RunEventSink for NoEvents {
    fn deliver(&mut self, value: Value) -> Result<(), RunDeliveryError> {
        panic!("pure provider body builder unexpectedly emitted an event: {value:?}");
    }
}

fn copy_modules(repo: &Path, root: &Path, modules: &[&str]) {
    std::fs::create_dir_all(root.join("llm")).expect("create module root");
    for name in modules {
        std::fs::copy(repo.join("rss/llm").join(name), root.join("llm").join(name))
            .unwrap_or_else(|error| panic!("copy production module {name}: {error}"));
    }
}

fn fixture(entry_fixture: &str, modules: &[&str]) -> Fixture {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = std::env::temp_dir().join(format!(
        "provider-json-canonical-{}-{}",
        entry_fixture,
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&root).expect("create fixture root");
    let entry = root.join("entry.rss");
    std::fs::copy(
        repo.join("tests/fixtures/providers").join(entry_fixture),
        &entry,
    )
    .expect("copy fixture entry");
    copy_modules(&repo, &root, modules);
    let runner = AgentRunner::from_file(entry, AgentConfig::default())
        .expect("compile production provider modules");
    Fixture {
        runner,
        _sources: Sources(root),
    }
}

fn invoke(fixture: &Fixture, name: &str, args: &[Value]) -> Value {
    let cancellation = RunCancellation::with_timeout(std::time::Duration::from_secs(20));
    fixture
        .runner
        .run_named_with_context_and_events(
            name,
            Value::Array(Arc::new(args.to_vec())),
            &mut NoEvents,
            &cancellation,
        )
        .unwrap_or_else(|error| panic!("invoke {name}: {error}"))
}

fn invoke_text(fixture: &Fixture, name: &str, args: &[Value]) -> String {
    match invoke(fixture, name, args) {
        Value::String(text) => text.to_string(),
        other => panic!("{name} returned a non-string: {other:?}"),
    }
}

fn request_value(value: JsonValue) -> Value {
    match value {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(value) => Value::Bool(value),
        JsonValue::Number(value) => match value.as_i64() {
            Some(value) => Value::Int(value),
            None => Value::Float(value.as_f64().expect("finite JSON number")),
        },
        JsonValue::String(value) => Value::string(value),
        JsonValue::Array(values) => {
            Value::Array(Arc::new(values.into_iter().map(request_value).collect()))
        }
        JsonValue::Object(entries) => Value::map(
            entries
                .into_iter()
                .map(|(key, value)| (Value::string(key), request_value(value)))
                .collect(),
        ),
    }
}

/// Re-serializes a value with sorted object keys, independently of the
/// production helper, to prove the observed bytes are canonical.
fn sorted(value: &JsonValue) -> String {
    fn project(value: &JsonValue) -> JsonValue {
        match value {
            JsonValue::Object(object) => {
                let mut keys: Vec<&String> = object.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for key in keys {
                    out.insert(key.clone(), project(&object[key]));
                }
                JsonValue::Object(out)
            }
            JsonValue::Array(items) => JsonValue::Array(items.iter().map(project).collect()),
            scalar => scalar.clone(),
        }
    }
    serde_json::to_string(&project(value)).expect("sorted json")
}

fn chat_request() -> JsonValue {
    json!({
        "model": "fixture-model",
        "stream": true,
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "read note.txt"}]},
            {"role": "assistant", "content": [{"type": "tool_call", "tool_call_id": "read-1", "name": "read_file", "arguments_json": "{\"path\":\"note.txt\"}"}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_call_id": "read-1", "content": "", "result": {"z": 1, "a": {"y": 2, "b": 3}}, "truncated": false},
                {"type": "tool_result", "tool_call_id": "bad-1", "is_error": true, "error": {"code": "path_denied", "message": "dot components are not permitted"}, "content": ""}
            ]}
        ],
        "tools": [{
            "name": "read_file",
            "description": "Read bounded text from a workspace file",
            "schema_json": "{\"properties\":{\"path\":{\"type\":\"string\"}},\"additionalProperties\":false,\"required\":[\"path\"],\"type\":\"object\"}"
        }],
        "sampling": {"temperature": 0.5}
    })
}

/// The raw schema text from [`chat_request`]. Its key order is deliberately
/// not sorted (`properties` precedes `additionalProperties`), so a builder that
/// re-encodes the spliced schema cannot reproduce the historical bytes.
const RAW_OPAQUE_SCHEMA: &str = r#"{"properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"],"type":"object"}"#;

/// Exact pre-ACP Chat tool-success feedback text. The outer object is the
/// adapter's manual `content/result/truncated` assembly; the nested result is
/// recursively sorted because it came from native `agent::json_text`.
const CHAT_SUCCESS_FEEDBACK: &str =
    r#"{"content":"","result":{"a":{"b":3,"y":2},"z":1},"truncated":false}"#;

/// Exact pre-ACP Chat tool-error feedback text (sorted by the historical
/// serde projection).
const CHAT_ERROR_FEEDBACK: &str =
    r#"{"content":"","error":"path_denied","message":"dot components are not permitted"}"#;

/// Literal pre-ACP buffered Chat body for [`chat_request`]: generated Chat
/// objects and the user parts array are recursively sorted, while the opaque
/// `schema_json` bytes are spliced verbatim.
const CHAT_BUFFERED_PRE_ACP_BODY: &str = concat!(
    r#"{"messages":[{"content":[{"text":"read note.txt","type":"text"}],"role":"user"},"#,
    r#"{"role":"assistant","tool_calls":[{"function":{"arguments":"{\"path\":\"note.txt\"}","name":"read_file"},"id":"read-1","type":"function"}]},"#,
    r#"{"content":"{\"content\":\"\",\"result\":{\"a\":{\"b\":3,\"y\":2},\"z\":1},\"truncated\":false}","role":"tool","tool_call_id":"read-1"},"#,
    r#"{"content":"{\"content\":\"\",\"error\":\"path_denied\",\"message\":\"dot components are not permitted\"}","role":"tool","tool_call_id":"bad-1"}],"#,
    r#""model":"fixture-model","stream":false,"temperature":0.5,"tools":[{"function":{"description":"Read bounded text from a workspace file","name":"read_file","parameters":"#,
    r#"{"properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"],"type":"object"}},"type":"function"}]}"#,
);

/// Literal pre-ACP streaming Chat body for [`chat_request`]: same generated and
/// opaque bytes as the buffered body plus `stream` and `stream_options`.
const CHAT_STREAM_PRE_ACP_BODY: &str = concat!(
    r#"{"messages":[{"content":[{"text":"read note.txt","type":"text"}],"role":"user"},"#,
    r#"{"role":"assistant","tool_calls":[{"function":{"arguments":"{\"path\":\"note.txt\"}","name":"read_file"},"id":"read-1","type":"function"}]},"#,
    r#"{"content":"{\"content\":\"\",\"result\":{\"a\":{\"b\":3,\"y\":2},\"z\":1},\"truncated\":false}","role":"tool","tool_call_id":"read-1"},"#,
    r#"{"content":"{\"content\":\"\",\"error\":\"path_denied\",\"message\":\"dot components are not permitted\"}","role":"tool","tool_call_id":"bad-1"}],"#,
    r#""model":"fixture-model","stream":true,"stream_options":{"include_usage":true},"temperature":0.5,"tools":[{"function":{"description":"Read bounded text from a workspace file","name":"read_file","parameters":"#,
    r#"{"properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"],"type":"object"}},"type":"function"}]}"#,
);

/// Literal pre-ACP body whose tool schema is generated natively through
/// `agent::json_text` and is therefore recursively sorted before splicing.
const CHAT_NATIVE_SCHEMA_PRE_ACP_BODY: &str = concat!(
    r#"{"messages":[{"content":[{"text":"read note.txt","type":"text"}],"role":"user"},"#,
    r#"{"role":"assistant","tool_calls":[{"function":{"arguments":"{\"path\":\"note.txt\"}","name":"read_file"},"id":"read-1","type":"function"}]},"#,
    r#"{"content":"{\"content\":\"\",\"result\":{\"a\":{\"b\":3,\"y\":2},\"z\":1},\"truncated\":false}","role":"tool","tool_call_id":"read-1"},"#,
    r#"{"content":"{\"content\":\"\",\"error\":\"path_denied\",\"message\":\"dot components are not permitted\"}","role":"tool","tool_call_id":"bad-1"}],"#,
    r#""model":"fixture-model","stream":false,"temperature":0.5,"tools":[{"function":{"description":"native schema","name":"read_file","parameters":"#,
    r#"{"properties":{"path":{"type":"string"}},"required":["path"],"type":"object"}},"type":"function"}]}"#,
);

#[test]
fn chat_public_body_matches_literal_pre_acp_golden_and_preserves_opaque_schema() {
    let modules = ["openai_chat.rss", "types.rss", "tool_descriptor.rss"];
    let first = fixture("chat_body.rss", &modules);
    let second = fixture("chat_body.rss", &modules);
    let request = request_value(chat_request());

    let body = invoke_text(&first, "request_body", std::slice::from_ref(&request));
    let rebuilt = invoke_text(&second, "request_body", &[request]);

    assert_eq!(
        body, rebuilt,
        "two independent compilations must emit byte-identical bodies"
    );
    assert_eq!(
        body, CHAT_BUFFERED_PRE_ACP_BODY,
        "buffered Chat body must equal the literal pre-ACP bytes"
    );
    assert!(
        body.contains(&format!("\"parameters\":{RAW_OPAQUE_SCHEMA}")),
        "opaque schema bytes must be spliced verbatim, including key order: {body}"
    );
    assert!(
        RAW_OPAQUE_SCHEMA.find("\"properties\"")
            < RAW_OPAQUE_SCHEMA.find("\"additionalProperties\""),
        "the golden schema is intentionally not in canonical key order"
    );

    let parsed: JsonValue = serde_json::from_str(&body).expect("chat body json");
    assert_eq!(
        parsed["messages"][2]["content"],
        json!(CHAT_SUCCESS_FEEDBACK),
        "embedded Chat success feedback must be byte-exact"
    );
    assert_eq!(
        parsed["messages"][3]["content"],
        json!(CHAT_ERROR_FEEDBACK),
        "embedded Chat error feedback must be byte-exact"
    );
}

#[test]
fn chat_stream_body_matches_literal_pre_acp_golden() {
    let modules = ["openai_chat.rss", "types.rss", "tool_descriptor.rss"];
    let fixture = fixture("chat_body.rss", &modules);
    let body = invoke_text(&fixture, "stream_body", &[request_value(chat_request())]);
    assert_eq!(
        body, CHAT_STREAM_PRE_ACP_BODY,
        "streaming Chat body must equal the literal pre-ACP bytes"
    );
}

#[test]
fn native_descriptor_schema_matches_literal_pre_acp_canonical_bytes() {
    let modules = ["openai_chat.rss", "types.rss", "tool_descriptor.rss"];
    let fixture = fixture("chat_body.rss", &modules);
    let mut request = chat_request();
    request["tools"] = json!([{
        "name": "read_file",
        "description": "native schema",
        "schema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"]
        }
    }]);

    let body = invoke_text(
        &fixture,
        "native_descriptor_body",
        &[request_value(request)],
    );
    assert_eq!(
        body, CHAT_NATIVE_SCHEMA_PRE_ACP_BODY,
        "native schema objects must retain the pre-ACP sorted bytes"
    );
}

#[test]
fn chat_preserves_opaque_schema_escaping_verbatim() {
    let modules = ["openai_chat.rss", "types.rss", "tool_descriptor.rss"];
    let fixture = fixture("chat_body.rss", &modules);
    // `\u00e9` is authored as an escape. Re-encoding the schema would emit the
    // UTF-8 scalar, so this pins exact opaque bytes rather than just key order.
    let raw = "{\"description\":\"caf\\u00e9\",\"properties\":{\"path\":{\"type\":\"string\"}},\"type\":\"object\"}";
    let mut request = chat_request();
    request["tools"][0]["schema_json"] = json!(raw);

    let body = invoke_text(&fixture, "request_body", &[request_value(request)]);
    assert!(
        body.contains(&format!("\"parameters\":{raw}")),
        "opaque schema escaping must be spliced verbatim: {body}"
    );
    let parsed: JsonValue = serde_json::from_str(&body).expect("chat body json");
    assert_eq!(
        parsed["tools"][0]["function"]["parameters"]["description"],
        json!("caf\u{00e9}")
    );
}

#[test]
fn json_text_matches_literal_pre_acp_mcp_argument_bytes() {
    let modules = ["openai_chat.rss", "types.rss", "tool_descriptor.rss"];
    let fixture = fixture("chat_body.rss", &modules);
    let value = request_value(json!({
        "z": 1,
        "a": {"y": 2, "b": 3},
        "items": [{"q": 4, "p": 5}],
        "order": [3, 1, 2]
    }));

    let text = invoke_text(&fixture, "json_text", &[value]);
    assert_eq!(
        text, r#"{"a":{"b":3,"y":2},"items":[{"p":5,"q":4}],"order":[3,1,2],"z":1}"#,
        "agent::json_text must reproduce the pre-ACP sorted bytes"
    );
    assert!(
        text.contains(r#""order":[3,1,2]"#),
        "array order must not be sorted"
    );
}

#[test]
fn responses_input_items_and_tool_texts_are_canonical() {
    let modules = [
        "openai_responses_codec.rss",
        "types.rss",
        "tool_descriptor.rss",
    ];
    let first = fixture("responses_codec.rss", &modules);
    let second = fixture("responses_codec.rss", &modules);
    let request = request_value(json!({
        "model": "fixture-model",
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "read note.txt"}]},
            {"role": "assistant", "content": [{"type": "tool_call", "tool_call_id": "read-1", "name": "read_file", "arguments_json": "{\"path\":\"note.txt\"}"}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_call_id": "read-1", "content": "", "result": {"z": 1, "a": {"y": 2, "b": 3}}, "truncated": false},
                {"type": "tool_result", "tool_call_id": "bad-1", "is_error": true, "error": {"code": "path_denied", "message": "dot components are not permitted"}, "content": ""}
            ]}
        ],
        "tools": [{
            "name": "read_file",
            "description": "Read bounded text from a workspace file",
            "schema_json": "{\"properties\":{\"path\":{\"type\":\"string\"}},\"additionalProperties\":false,\"required\":[\"path\"],\"type\":\"object\"}"
        }]
    }));

    let body = invoke_text(&first, "stream_body", std::slice::from_ref(&request));
    let rebuilt = invoke_text(&second, "stream_body", &[request]);
    assert_eq!(
        body, rebuilt,
        "two independent compilations must emit byte-identical Responses bodies"
    );
    // The Responses top-level assembly is manual and must stay in that order.
    assert!(
        body.starts_with(r#"{"model":"fixture-model","instructions":"#),
        "Responses top-level key order is a manual wire contract: {body}"
    );

    let parsed: JsonValue = serde_json::from_str(&body).expect("Responses body json");
    let input = parsed["input"].as_array().expect("input array");
    for item in input {
        assert_eq!(
            serde_json::to_string(item).expect("item json"),
            sorted(item),
            "each Responses input item must use sorted object keys: {item}"
        );
    }
    let outputs: Vec<&JsonValue> = input.iter().filter_map(|item| item.get("output")).collect();
    assert_eq!(outputs.len(), 2, "one success and one error output");
    for output in &outputs {
        let text = output.as_str().expect("function_call_output text");
        let parsed: JsonValue = serde_json::from_str(text).expect("tool output json");
        assert_eq!(text, sorted(&parsed), "tool output text must be canonical");
    }
    assert_eq!(
        outputs[0].as_str().expect("success output text"),
        CHAT_SUCCESS_FEEDBACK,
        "embedded Responses success feedback must equal the literal pre-ACP bytes"
    );
    assert_eq!(
        outputs[1].as_str().expect("error output text"),
        CHAT_ERROR_FEEDBACK,
        "embedded Responses error feedback must equal the literal pre-ACP bytes"
    );
}
