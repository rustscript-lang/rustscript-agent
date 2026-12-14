//! Compiler + restricted-VM execution of the pure RSS OpenAI Responses codec.
//!
//! Runs the committed production codec state machine and body builder through
//! the real restricted registry and asserts canonical wire/canonical business
//! results. The records are public, resource-free maps.

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use rustscript_agent::runtime::{
    AgentConfig, AgentRunner, RunCancellation, RunDeliveryError, RunEventSink,
};
use rustscript_vm::Value;
use serde_json::{Value as JsonValue, json};

struct CodecFixture {
    runner: &'static AgentRunner,
}

struct CodecSources(PathBuf);

impl Drop for CodecSources {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn codec_runner() -> &'static AgentRunner {
    static RUNNER: OnceLock<AgentRunner> = OnceLock::new();
    RUNNER.get_or_init(|| {
        let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let sources = CodecSources(
            PathBuf::from(std::env::var("RUSTSCRIPT_AGENT_TEST_TMP").expect("assigned temp"))
                .join(format!("responses-codec-{}", uuid::Uuid::new_v4())),
        );
        std::fs::create_dir_all(sources.0.join("llm")).expect("create codec module root");
        let entry = sources.0.join("codec.rss");
        std::fs::copy(
            repo.join("tests/fixtures/providers/responses_codec.rss"),
            &entry,
        )
        .expect("copy codec entry");
        for name in [
            "openai_responses_codec.rss",
            "types.rss",
            "tool_descriptor.rss",
        ] {
            let module = PathBuf::from("llm").join(name);
            std::fs::copy(repo.join("rss").join(&module), sources.0.join(&module))
                .expect("copy current production codec module");
        }
        let runner = AgentRunner::from_file(&entry, AgentConfig::default())
            .expect("compile production codec fixture against the restricted catalog");
        drop(sources);
        runner
    })
}

fn codec_vm() -> CodecFixture {
    CodecFixture {
        runner: codec_runner(),
    }
}

struct NoEvents;

impl RunEventSink for NoEvents {
    fn deliver(&mut self, value: Value) -> Result<(), RunDeliveryError> {
        panic!("pure codec unexpectedly emitted an event: {value:?}");
    }
}

fn invoke(vm: &mut CodecFixture, name: &str, args: &[Value]) -> Value {
    vm.runner
        .run_named_with_context_and_events(
            name,
            Value::Array(Arc::new(args.to_vec())),
            &mut NoEvents,
            &RunCancellation::new(),
        )
        .expect("RSS invoke")
}

fn json_to_value(value: &JsonValue) -> Value {
    match value {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(value) => Value::Bool(*value),
        JsonValue::Number(value) => {
            if let Some(value) = value.as_i64() {
                Value::Int(value)
            } else {
                Value::Float(value.as_f64().expect("finite JSON number"))
            }
        }
        JsonValue::String(value) => Value::string(value),
        JsonValue::Array(values) => {
            Value::Array(Arc::new(values.iter().map(json_to_value).collect()))
        }
        JsonValue::Object(entries) => Value::map(
            entries
                .iter()
                .map(|(key, value)| (Value::string(key), json_to_value(value)))
                .collect(),
        ),
    }
}

fn value_to_json(value: &Value) -> JsonValue {
    match value {
        Value::Null => JsonValue::Null,
        Value::Int(value) => json!(value),
        Value::Float(value) => serde_json::Number::from_f64(*value)
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        Value::Bool(value) => json!(value),
        Value::String(value) => JsonValue::String(value.to_string()),
        Value::Bytes(value) => JsonValue::String(String::from_utf8_lossy(value).into_owned()),
        Value::Array(values) => JsonValue::Array(values.iter().map(value_to_json).collect()),
        Value::Map(entries) => JsonValue::Object(
            entries
                .iter()
                .map(|(key, value)| {
                    let key = match key {
                        Value::String(key) => key.to_string(),
                        other => value_to_json(other).to_string(),
                    };
                    (key, value_to_json(value))
                })
                .collect(),
        ),
        Value::Callable(_) => JsonValue::String("<callable>".to_string()),
    }
}

fn collect(vm: &mut CodecFixture, chunks: &JsonValue, done: bool) -> JsonValue {
    let chunks = chunks
        .as_array()
        .expect("event array")
        .iter()
        .map(|chunk| Value::string(chunk.to_string()))
        .collect();
    let result = invoke(
        vm,
        "collect",
        &[Value::Array(Arc::new(chunks)), Value::Bool(done)],
    );
    value_to_json(&result)
}

#[test]
fn request_body_carries_instructions_and_stream_store_flags() {
    let mut vm = codec_vm();
    let request = json!({
        "model": "gpt-6.1-sol",
        "messages": [
            {"role": "system", "content": [{"type": "text", "text": "be brief"}]},
            {"role": "user", "content": [{"type": "text", "text": "hello"}]}
        ],
        "sampling": {"temperature": 0.5},
        "max_output_tokens": 128
    });
    let body = invoke(&mut vm, "request_body", &[json_to_value(&request)]);
    let Value::String(body) = body else {
        panic!("request_body must return a string");
    };
    let decoded: JsonValue = serde_json::from_str(&body).expect("decode responses body");
    assert_eq!(decoded["model"], json!("gpt-6.1-sol"), "body: {body}");
    assert_eq!(decoded["instructions"], json!("be brief"), "body: {body}");
    assert_eq!(decoded["stream"], json!(false), "body: {body}");
    assert_eq!(decoded["store"], json!(false), "body: {body}");
    assert_eq!(decoded["input"][0]["type"], json!("message"));
    assert_eq!(decoded["input"][0]["role"], json!("user"));
    assert_eq!(
        decoded["input"][0]["content"][0]["type"],
        json!("input_text")
    );
    assert_eq!(decoded["input"][0]["content"][0]["text"], json!("hello"));
    assert_eq!(decoded["temperature"], json!(0.5));
    assert_eq!(decoded["max_output_tokens"], json!(128));
    assert!(
        decoded.get("tools").is_none(),
        "no tools key when none supplied: {body}"
    );
}

#[test]
fn continuation_input_maps_tool_result_and_function_call() {
    let mut vm = codec_vm();
    let request = json!({
        "model": "gpt-6.1-sol",
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "read it"}]},
            {"role": "assistant", "content": [
                {"type": "text", "text": "ok"},
                {"type": "tool_call", "tool_call_id": "call_1", "name": "read_file", "arguments_json": "{\"path\":\"a\"}"}
            ]},
            {"role": "user", "content": [{"type": "tool_result", "tool_call_id": "call_1", "content": "file body", "is_error": false}]}
        ]
    });
    let body = invoke(&mut vm, "request_body", &[json_to_value(&request)]);
    let Value::String(body) = body else {
        panic!("request_body must return a string");
    };
    let decoded: JsonValue = serde_json::from_str(&body).expect("decode responses body");
    let input = decoded["input"].as_array().expect("input array");
    assert_eq!(input.len(), 4, "body: {body}");
    assert_eq!(input[0]["type"], json!("message"));
    assert_eq!(input[0]["role"], json!("user"));
    assert_eq!(input[1]["type"], json!("message"));
    assert_eq!(input[1]["role"], json!("assistant"));
    assert_eq!(input[1]["content"][0]["type"], json!("output_text"));
    assert_eq!(input[2]["type"], json!("function_call"));
    assert_eq!(input[2]["call_id"], json!("call_1"));
    assert_eq!(input[2]["name"], json!("read_file"));
    assert_eq!(input[2]["arguments"], json!("{\"path\":\"a\"}"));
    assert_eq!(input[3]["type"], json!("function_call_output"));
    assert_eq!(input[3]["call_id"], json!("call_1"));
    assert_eq!(input[3]["output"], json!("file body"));
}

#[test]
fn continuation_output_preserves_process_exit_code_and_data() {
    let mut vm = codec_vm();
    let request = json!({"model":"fixture", "messages":[{"role":"user","content":[{
        "type":"tool_result","tool_call_id":"process-1","content":"invalid argument", "is_error":false,
        "result":{"exit_code":1,"stdout":"","stderr":"invalid argument","status":"exited"}
    }]}]});
    let result = invoke(&mut vm, "request_body", &[json_to_value(&request)]);
    let Value::String(body) = result else {
        panic!("body string")
    };
    let wire: JsonValue = serde_json::from_str(&body).unwrap();
    let output: JsonValue = serde_json::from_str(wire["input"][0]["output"].as_str().unwrap())
        .expect("structured process observation");
    assert_eq!(output["result"]["exit_code"], 1);
    assert_eq!(output["content"], "invalid argument");
}

#[test]
fn tool_schemas_are_emitted_as_flat_function_tools() {
    let mut vm = codec_vm();
    let request = json!({
        "model": "gpt-6.1-sol",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
        "tools": [{"name": "read_file", "description": "reads", "schema_json": "{\"type\":\"object\"}"}],
        "tool_choice": "auto"
    });
    let body = invoke(&mut vm, "request_body", &[json_to_value(&request)]);
    let Value::String(body) = body else {
        panic!("request_body must return a string");
    };
    let decoded: JsonValue = serde_json::from_str(&body).expect("decode responses body");
    assert_eq!(
        decoded["tools"][0]["type"],
        json!("function"),
        "body: {body}"
    );
    assert_eq!(decoded["tools"][0]["name"], json!("read_file"));
    assert_eq!(
        decoded["tools"][0]["parameters"],
        json!({"type": "object"}),
        "schema_json spliced: {body}"
    );
    assert_eq!(decoded["tool_choice"], json!("auto"));
}

#[test]
fn production_descriptor_schema_maps_as_wire_object() {
    let mut vm = codec_vm();
    let request = json!({
        "model": "gpt-6.1-sol",
        "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
        "tools": [{
            "name": "manual_access_noop",
            "description": "non-executable sentinel",
            "schema": {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": false
            }
        }]
    });
    let schema = &request["tools"][0]["schema"];
    let body = invoke(
        &mut vm,
        "native_descriptor_body",
        &[json_to_value(&request)],
    );
    let Value::String(body) = body else {
        panic!("request_body must return a string");
    };
    let decoded: JsonValue = serde_json::from_str(&body).expect("decode Responses body");
    assert_eq!(&decoded["tools"][0]["parameters"], schema);
    assert_eq!(decoded["tools"][0]["parameters"]["type"], "object");
    assert_eq!(decoded["tools"][0]["parameters"]["required"], json!([]));
    assert_eq!(
        decoded["tools"][0]["parameters"]["additionalProperties"],
        false
    );
}

#[test]
fn completed_event_yields_canonical_text_and_usage() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.created", "response": {"id": "resp_1", "status": "in_progress"}},
        {"type": "response.output_text.delta", "output_index": 0, "delta": "Hel"},
        {"type": "response.output_text.delta", "output_index": 0, "delta": "lo"},
        {"type": "response.completed", "response": {
            "id": "resp_1", "object": "response", "status": "completed", "model": "gpt-6.1-sol",
            "output": [{"type": "message", "id": "msg_1", "status": "completed", "role": "assistant",
                        "content": [{"type": "output_text", "text": "Hello world"}]}],
            "usage": {"input_tokens": 7, "output_tokens": 3, "total_tokens": 10}
        }}
    ]);
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    let response = &result["response"];
    assert_eq!(response["text"], json!("Hello world"), "result: {result}");
    assert_eq!(response["stop_reason"], json!("stop"));
    assert_eq!(response["usage"]["input_tokens"], json!(7));
    assert_eq!(response["usage"]["output_tokens"], json!(3));
    assert_eq!(response["usage"]["total_tokens"], json!(10));
    assert_eq!(response["tool_calls"], json!([]));
}

#[test]
fn compact_completed_output_uses_same_stream_sealed_message() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.output_text.delta", "output_index": 0, "delta": "draft"},
        {"type": "response.output_item.done", "output_index": 0, "item": {
            "type": "message", "id": "msg_compact", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "OK"}]
        }},
        {"type": "response.completed", "response": {
            "status": "completed", "output": [],
            "usage": {"input_tokens": 2, "output_tokens": 5, "total_tokens": 7}
        }}
    ]);

    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    assert_eq!(result["response"]["text"], json!("OK"), "result: {result}");
    assert_eq!(result["response"]["usage"]["input_tokens"], json!(2));
    assert_eq!(result["response"]["usage"]["output_tokens"], json!(5));
    assert_eq!(result["response"]["usage"]["total_tokens"], json!(7));
}

#[test]
fn sealed_items_do_not_cross_response_streams() {
    let mut vm = codec_vm();
    let completed = json!([
        {"type": "response.output_item.done", "output_index": 0, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "OK"}]
        }},
        {"type": "response.completed", "response": {"status": "completed", "output": []}}
    ]);
    let first = collect(&mut vm, &completed, true);
    assert_eq!(first["ok"], json!(true));
    assert_eq!(first["response"]["text"], json!("OK"));

    let second = collect(
        &mut vm,
        &json!([{"type": "response.completed", "response": {"status": "completed", "output": []}}]),
        true,
    );
    assert_eq!(second["ok"], json!(false));
    assert_eq!(second["error"]["code"], json!("empty_responses_output"));
    assert_eq!(second["response"], json!({}));
}

#[test]
fn compact_completed_items_follow_validated_output_index_order() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.output_item.done", "output_index": 4, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "B"}]
        }},
        {"type": "response.output_item.done", "output_index": 2, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "A"}]
        }},
        {"type": "response.completed", "response": {
            "status": "completed", "output": [],
            "usage": {"input_tokens": 3, "output_tokens": 4, "total_tokens": 7}
        }}
    ]);

    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    assert_eq!(result["response"]["text"], json!("AB"), "result: {result}");
}

#[test]
fn compact_completed_refusal_item_becomes_exact_visible_text() {
    let mut vm = codec_vm();
    let refusal = "I cannot help with that request.";
    let chunks = json!([
        {"type": "response.output_item.done", "output_index": 0, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "refusal", "refusal": refusal}]
        }},
        {"type": "response.completed", "response": {
            "status": "completed", "output": [],
            "usage": {"input_tokens": 2, "output_tokens": 6, "total_tokens": 8}
        }}
    ]);

    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    assert_eq!(
        result["response"]["text"],
        json!(refusal),
        "result: {result}"
    );
}

#[test]
fn compact_output_rejects_delta_only_and_unsealed_items() {
    let mut vm = codec_vm();
    let cases = [
        json!([
            {"type": "response.output_text.delta", "output_index": 0, "delta": "partial"},
            {"type": "response.completed", "response": {"status": "completed", "output": []}}
        ]),
        json!([
            {"type": "response.output_item.done", "output_index": 0, "item": {
                "type": "message", "status": "in_progress", "role": "assistant",
                "content": [{"type": "output_text", "text": "partial"}]
            }},
            {"type": "response.completed", "response": {"status": "completed", "output": []}}
        ]),
        json!([
            {"type": "response.output_item.done", "item": {
                "type": "message", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text", "text": "unindexed"}]
            }},
            {"type": "response.completed", "response": {"status": "completed", "output": []}}
        ]),
        json!([
            {"type": "response.output_item.done", "output_index": 0, "item": {
                "type": "message", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text"}]
            }},
            {"type": "response.completed", "response": {"status": "completed", "output": []}}
        ]),
        json!([
            {"type": "response.output_item.done", "output_index": 0, "item": {
                "type": "message", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text", "text": "sealed"}]
            }},
            {"type": "response.completed", "response": {"status": "completed", "output": null}}
        ]),
        json!([
            {"type": "response.output_text.delta", "output_index": 0, "delta": "partial"},
            {"type": "response.completed"}
        ]),
        json!([
            {"type": "response.output_item.done", "output_index": 0, "item": {
                "type": "message", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text", "text": "sealed"}]
            }},
            {"type": "response.completed", "response": {"status": "completed"}}
        ]),
        json!([
            {"type": "response.output_item.done", "output_index": 0, "item": {
                "type": "message", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text", "text": "sealed"}]
            }},
            {"type": "response.completed", "response": {"output": []}}
        ]),
    ];

    for chunks in cases {
        let result = collect(&mut vm, &chunks, true);
        assert_eq!(
            result["ok"],
            json!(false),
            "invalid compact completion: {result}"
        );
        assert_eq!(result["error"]["code"], json!("empty_responses_output"));
        assert_eq!(result["response"], json!({}));
    }
}

#[test]
fn compact_output_rejects_conflicting_indices_and_terminal_failures() {
    let mut vm = codec_vm();
    let conflicting = json!([
        {"type": "response.output_item.done", "output_index": 0, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "first"}]
        }},
        {"type": "response.output_item.done", "output_index": 0, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "second"}]
        }},
        {"type": "response.completed", "response": {"status": "completed", "output": []}}
    ]);
    let conflict_result = collect(&mut vm, &conflicting, true);
    assert_eq!(conflict_result["ok"], json!(false));
    assert_eq!(
        conflict_result["error"]["code"],
        json!("empty_responses_output")
    );

    for event_type in ["response.incomplete", "response.failed"] {
        let failed = json!([
            {"type": "response.output_item.done", "output_index": 0, "item": {
                "type": "message", "status": "completed", "role": "assistant",
                "content": [{"type": "output_text", "text": "sealed"}]
            }},
            {"type": event_type}
        ]);
        let result = collect(&mut vm, &failed, true);
        assert_eq!(result["ok"], json!(false));
        assert_eq!(result["response"], json!({}));
        let expected = if event_type == "response.incomplete" {
            "responses_incomplete"
        } else {
            "responses_failed"
        };
        assert_eq!(result["error"]["code"], json!(expected));
    }

    let no_terminal = json!([{
        "type": "response.output_item.done", "output_index": 0, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "sealed"}]
        }
    }]);
    let eof_result = collect(&mut vm, &no_terminal, false);
    assert_eq!(eof_result["ok"], json!(false));
    assert_eq!(
        eof_result["error"]["code"],
        json!("stream_eof_without_response_completed")
    );
    assert_eq!(eof_result["response"], json!({}));
}

#[test]
fn nonempty_explicit_empty_final_stays_authoritative_over_sealed_item() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.output_item.done", "output_index": 0, "item": {
            "type": "message", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": "must not replace final"}]
        }},
        {"type": "response.completed", "response": {
            "status": "completed",
            "output": [{"type": "message", "status": "completed", "role": "assistant",
                        "content": [{"type": "output_text", "text": ""}]}]
        }}
    ]);
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(false));
    assert_eq!(result["error"]["code"], json!("empty_responses_output"));
    assert_eq!(result["response"], json!({}));
}

#[test]
fn completed_event_body_failed_status_never_emits_nonempty_output() {
    let mut vm = codec_vm();
    for (status, expected_code) in [
        ("incomplete", "responses_incomplete"),
        ("failed", "responses_failed"),
    ] {
        let chunks = json!([{
            "type": "response.completed",
            "response": {
                "status": status,
                "output": [{"type": "message", "status": "completed", "role": "assistant",
                            "content": [{"type": "output_text", "text": "must not persist"}]}]
            }
        }]);
        let result = collect(&mut vm, &chunks, true);
        assert_eq!(
            result["ok"],
            json!(false),
            "terminal status {status}: {result}"
        );
        assert_eq!(result["error"]["code"], json!(expected_code));
        assert_eq!(result["response"], json!({}));
    }
}

#[test]
fn completed_empty_assistant_output_fails_closed() {
    let mut vm = codec_vm();
    let chunks = json!([{
        "type": "response.completed",
        "response": {
            "status": "completed",
            "output": [{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": ""}]
            }]
        }
    }]);
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(
        result["ok"],
        json!(false),
        "empty completion must fail closed"
    );
    assert_eq!(result["error"]["code"], json!("empty_responses_output"));
    assert_eq!(result["response"], json!({}));
}

#[test]
fn accumulated_deltas_without_response_object_use_zero_usage() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.output_text.delta", "output_index": 0, "delta": "partial"}
    ]);
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    assert_eq!(result["response"]["text"], json!("partial"));
    assert_eq!(result["response"]["usage"]["total_tokens"], json!(0));
}

#[test]
fn function_call_item_is_mapped_to_canonical_tool_call() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.function_call_arguments.delta", "output_index": 1, "delta": "{\"path\":"},
        {"type": "response.function_call_arguments.delta", "output_index": 1, "delta": "\"README.md\"}"},
        {"type": "response.output_item.done", "output_index": 1, "item": {
            "type": "function_call", "id": "fc_1", "call_id": "call_xy", "name": "read_file",
            "arguments": "{\"path\": \"README.md\"}", "status": "completed"}},
        {"type": "response.completed", "response": {
            "id": "resp_2", "status": "completed",
            "output": [{"type": "function_call", "id": "fc_1", "call_id": "call_xy", "name": "read_file",
                        "arguments": "{\"path\": \"README.md\"}"}],
            "usage": {"input_tokens": 3, "output_tokens": 4, "total_tokens": 7}
        }}
    ]);
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    let calls = &result["response"]["tool_calls"];
    assert_eq!(calls.as_array().map(Vec::len), Some(1), "result: {result}");
    assert_eq!(calls[0]["id"], json!("call_xy"));
    assert_eq!(calls[0]["name"], json!("read_file"));
    assert_eq!(
        serde_json::from_str::<JsonValue>(
            calls[0]["arguments_json"].as_str().expect("argument text")
        )
        .expect("argument object"),
        json!({"path": "README.md"})
    );
    assert_eq!(result["response"]["stop_reason"], json!("tool_calls"));
}

#[test]
fn accumulated_arguments_without_final_done_event_report_canonical_call() {
    // A stream that carries a completed function_call item and terminates via
    // the bare `[DONE]` marker (no `response.completed` object) still reports
    // the accumulated call from the item.
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.output_item.done", "output_index": 0, "item": {
            "type": "function_call", "id": "fc_9", "call_id": "call_9", "name": "search",
            "arguments": "{\"q\":1}"}}
    ]);
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    let calls = &result["response"]["tool_calls"];
    assert_eq!(calls.as_array().map(Vec::len), Some(1), "result: {result}");
    assert_eq!(calls[0]["id"], json!("call_9"));
    assert_eq!(
        serde_json::from_str::<JsonValue>(
            calls[0]["arguments_json"].as_str().expect("argument text")
        )
        .expect("argument object"),
        json!({"q": 1})
    );
}

#[test]
fn response_failed_event_is_terminal_and_static() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.output_text.delta", "output_index": 0, "delta": "x"},
        {"type": "response.failed", "response": {"id": "resp_4", "status": "failed",
            "error": {"code": "server_error", "message": "SECRET_INPUT"}}}
    ]);
    // Even a later DONE must not repair the failed state.
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(false), "result: {result}");
    assert_eq!(result["error"]["code"], json!("responses_failed"));
    assert_eq!(
        result["response"],
        json!({}),
        "no partial success: {result}"
    );
    let message = result["error"]["message"].as_str().unwrap_or_default();
    assert!(
        !message.contains("SECRET_INPUT"),
        "static message must not echo input: {message}"
    );
}

#[test]
fn eof_without_terminal_event_fails_and_never_returns_partial_text() {
    let mut vm = codec_vm();
    let chunks =
        json!([{"type": "response.output_text.delta", "output_index": 0, "delta": "partial"}]);
    let result = collect(&mut vm, &chunks, false);
    assert_eq!(result["ok"], json!(false), "result: {result}");
    assert_eq!(
        result["error"]["code"],
        json!("stream_eof_without_response_completed")
    );
    assert_eq!(result["response"], json!({}), "no partial: {result}");
}

#[test]
fn missing_output_index_on_args_delta_is_malformed() {
    let mut vm = codec_vm();
    let chunks = json!([{"type": "response.function_call_arguments.delta", "delta": "{}"}]);
    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(false), "result: {result}");
    assert_eq!(result["error"]["code"], json!("malformed_payload"));
    let message = result["error"]["message"].as_str().unwrap_or_default();
    assert!(
        !message.contains("{}"),
        "static message must not echo input: {message}"
    );
}

#[test]
fn buffered_body_parses_text_reasoning_and_usage() {
    let mut vm = codec_vm();
    let body = json!({
        "id": "resp_5", "object": "response", "status": "completed", "model": "gpt-6.1-sol",
        "output": [
            {"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "thought"}]},
            {"type": "message", "id": "msg_2", "role": "assistant",
             "content": [{"type": "output_text", "text": "final answer"}]}
        ],
        "usage": {"input_tokens": 11, "output_tokens": 22, "total_tokens": 33},
        "error": null
    });
    let result = invoke(
        &mut vm,
        "parse_body_text",
        &[Value::string(body.to_string())],
    );
    let result = value_to_json(&result);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    assert_eq!(result["response"]["text"], json!("final answer"));
    assert_eq!(result["response"]["reasoning"], json!("thought"));
    assert_eq!(result["response"]["usage"]["total_tokens"], json!(33));
    assert_eq!(result["response"]["stop_reason"], json!("stop"));
}

#[test]
fn buffered_error_body_maps_public_error() {
    let mut vm = codec_vm();
    let text = "{\"error\":{\"message\":\"bad request\",\"type\":\"invalid_request_error\",\"code\":\"bad\"}}";
    let result = invoke(
        &mut vm,
        "parse_error",
        &[Value::string(text), Value::Int(400)],
    );
    let result = value_to_json(&result);
    assert_eq!(result["ok"], json!(false), "result: {result}");
    assert_eq!(result["error"]["status"], json!(400));
    assert_eq!(result["error"]["type"], json!("invalid_request_error"));
    assert_eq!(result["error"]["code"], json!("bad"));
}

#[test]
fn completed_refusal_content_becomes_exact_visible_text() {
    let mut vm = codec_vm();
    let expected = "I cannot help with that request.";
    let chunks = json!([
        {"type": "response.refusal.delta", "delta": "draft refusal"},
        {"type": "response.completed", "response": {
            "status": "completed",
            "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "refusal", "refusal": expected}]}],
            "usage": {"input_tokens": 2, "output_tokens": 6, "total_tokens": 8}
        }}
    ]);

    let result = collect(&mut vm, &chunks, true);
    assert_eq!(
        result["response"]["text"],
        json!(expected),
        "result: {result}"
    );
    assert_eq!(result["ok"], json!(true), "result: {result}");
    assert_eq!(result["response"]["stop_reason"], json!("stop"));
    assert_eq!(result["response"]["tool_calls"], json!([]));
}

#[test]
fn accumulated_refusal_deltas_without_final_body_use_exact_visible_text() {
    let mut vm = codec_vm();
    let chunks = json!([
        {"type": "response.refusal.delta", "delta": "I cannot "},
        {"type": "response.refusal.delta", "delta": "help with that request."}
    ]);

    let result = collect(&mut vm, &chunks, true);
    assert_eq!(result["ok"], json!(true), "result: {result}");
    assert_eq!(
        result["response"]["text"],
        json!("I cannot help with that request."),
        "result: {result}"
    );
    assert_eq!(result["response"]["stop_reason"], json!(""));
    assert_eq!(result["response"]["tool_calls"], json!([]));
}

#[test]
fn empty_refusal_content_and_delta_remain_fail_closed() {
    // Direct regression coverage: empty refusal values do not create visible text.
    let mut vm = codec_vm();
    let completed = json!([{
        "type": "response.completed",
        "response": {
            "status": "completed",
            "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "refusal", "refusal": ""}]}
            ]
        }
    }]);
    let completed_result = collect(&mut vm, &completed, true);
    assert_eq!(completed_result["ok"], json!(false));
    assert_eq!(
        completed_result["error"]["code"],
        json!("empty_responses_output")
    );

    let delta_result = collect(
        &mut vm,
        &json!([{"type": "response.refusal.delta", "delta": ""}]),
        true,
    );
    assert_eq!(delta_result["ok"], json!(false));
    assert_eq!(
        delta_result["error"]["code"],
        json!("empty_responses_output")
    );
}
