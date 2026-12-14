//! Guard the agent-facing HTTP resource boundary, including embedded RSS.

use rustscript_agent::{AgentConfig, AgentRunner, RunError};
use rustscript_vm::Value;

fn assert_rejected(source: &str) -> String {
    match AgentRunner::from_source(source, AgentConfig::default()) {
        Ok(_) => panic!("invalid resource call compiled: {source}"),
        Err(error) => {
            let diagnostic = error.to_string();
            assert!(!diagnostic.is_empty(), "empty compile diagnostic");
            diagnostic
        }
    }
}

fn assert_resource_api_available() {
    static RUNNER: std::sync::OnceLock<AgentRunner> = std::sync::OnceLock::new();
    let _runner = RUNNER.get_or_init(|| {
        AgentRunner::from_source(
            r#"use http;
        pub fn run(input: map) -> int {
            let request = http::request::new("GET", "https://example.com/");
            let response = http::client::request(request);
            http::response::status(&response);
        }"#,
            AgentConfig::default(),
        )
        .expect("core resource API and restricted registry must be available")
    });
}

fn assert_sse_api_available() {
    static RUNNER: std::sync::OnceLock<AgentRunner> = std::sync::OnceLock::new();
    let _runner = RUNNER.get_or_init(|| {
        AgentRunner::from_source(
            r#"use http;
        pub fn run(input: map) -> string {
            let request = http::request::new("GET", "https://example.com/");
            let summary = http::client::sse(request, |event, data, id, retry_ms| true);
            http::sse_summary::outcome(&summary);
        }"#,
            AgentConfig::default(),
        )
        .expect("core SSE callback and summary API must be available")
    });
}

#[test]
fn restricted_registry_admits_only_required_http_and_no_ambient_io() {
    assert_resource_api_available();
    AgentRunner::from_source(
        r#"use http;
        use bytes;
        pub fn run(input: map) -> bool {
            let mut request = http::request::new("GET", "https://example.com/");
            http::request::set_header(&mut request, "accept", "text/plain");
            http::request::set_body_text(&mut request, "hello");
            http::request::set_body_bytes(&mut request, bytes::from_utf8("hello"));
            let response = http::client::request(request);
            let status = http::response::status(&response);
            let url = http::response::url(&response);
            let values = http::response::header_values(&response, "content-type");
            let names = http::response::header_names(&response);
            let body = http::response::body(&response);
            status == 200;
        }"#,
        AgentConfig::default(),
    )
    .expect("all buffered resource APIs must compile");
    AgentRunner::from_source(
        r#"use http;
        fn on_open(status: int, headers: resource<http.headers>, url: string) -> bool {
            let values = http::headers::values(&headers, "content-type");
            let names = http::headers::names(&headers);
            true
        }
        pub fn run(input: map) -> string {
            let request = http::request::new("GET", "https://example.com/");
            let summary = http::client::sse(
                request,
                |event, data, id, retry_ms| true,
                on_open
            );
            let status = http::sse_summary::status(&summary);
            let url = http::sse_summary::url(&summary);
            let headers = http::sse_summary::headers(&summary);
            let values = http::headers::values(&headers, "content-type");
            let names = http::headers::names(&headers);
            let items = http::sse_summary::items(&summary);
            let received = http::sse_summary::bytes_received(&summary);
            let sent = http::sse_summary::bytes_sent(&summary);
            http::sse_summary::outcome(&summary);
        }"#,
        AgentConfig::default(),
    )
    .expect("all SSE resource APIs must compile");
    let ungranted = AgentRunner::from_source(
        r#"use io;
        pub fn run(input: map) -> bool {
            io::exists("/");
        }"#,
        AgentConfig::default(),
    )
    .expect("compile before capability binding");
    let error = ungranted
        .run_with_context(Value::map(vec![]))
        .expect_err("ungranted IO import must fail during VM binding");
    assert!(matches!(error, RunError::Setup(_)), "{error}");
    assert!(
        error
            .to_string()
            .contains("capability profile does not allow builtin 'io_exists'"),
        "{error}"
    );
}

#[test]
fn wrong_resource_key_fails_at_compile_time() {
    assert_resource_api_available();
    assert_rejected(
        r#"use http;
        use sqlite;
        pub fn run(input: map) -> int {
            let db = sqlite::open({ path: ":memory:", mode: "memory" });
            http::response::status(&db);
        }"#,
    );
}

#[test]
fn request_cannot_be_used_after_send() {
    assert_resource_api_available();
    AgentRunner::from_source(
        r#"use http;
        pub fn run(input: map) -> int {
            let mut request = http::request::new("GET", "https://example.com/");
            http::request::set_header(&mut request, "x-test", "late");
            0;
        }"#,
        AgentConfig::default(),
    )
    .expect("the same mutable borrow must compile before the request is sent");
    let diagnostic = assert_rejected(
        r#"use http;
        pub fn run(input: map) -> int {
            let mut request = http::request::new("GET", "https://example.com/");
            let response = http::client::request(request);
            http::request::set_header(&mut request, "x-test", "late");
            0;
        }"#,
    );
    assert!(
        diagnostic.contains("local 'request' was moved earlier"),
        "expected ownership diagnostic, got {diagnostic}"
    );
}

#[test]
fn request_cannot_be_sent_twice() {
    assert_resource_api_available();
    assert_rejected(
        r#"use http;
        pub fn run(input: map) -> int {
            let request = http::request::new("GET", "https://example.com/");
            let first = http::client::request(request);
            let second = http::client::request(request);
            0;
        }"#,
    );
}

#[test]
fn sse_callback_wrong_arity_fails_at_compile_time() {
    assert_sse_api_available();
    assert_rejected(
        r#"use http;
        pub fn run(input: map) -> int {
            let request = http::request::new("GET", "https://example.com/");
            let summary = http::client::sse(request, |data| true);
            0;
        }"#,
    );
}

#[test]
fn sse_callback_non_boolean_result_fails_at_compile_time() {
    assert_sse_api_available();
    assert_rejected(
        r#"use http;
        pub fn run(input: map) -> int {
            let request = http::request::new("GET", "https://example.com/");
            let summary = http::client::sse(request, |event, data, id, retry_ms| { action: "stop" });
            0;
        }"#,
    );
}

#[test]
fn sse_open_callback_non_boolean_result_fails_at_compile_time() {
    assert_sse_api_available();
    assert_rejected(
        r#"use http;
        pub fn run(input: map) -> int {
            let request = http::request::new("GET", "https://example.com/");
            let summary = http::client::sse(
                request,
                |event, data, id, retry_ms| true,
                |status, url, headers| { action: "continue" }
            );
            0;
        }"#,
    );
}
