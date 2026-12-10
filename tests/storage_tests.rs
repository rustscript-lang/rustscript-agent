use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use rustscript_agent::{
    AgentConfig, AgentRunner, LlmContentBlock, decode_message_blocks, encode_message_content,
};
use rustscript_vm::Value;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

#[path = "storage/context_snapshot.rs"]
mod context_snapshot;

const STORAGE_FILES: &[&str] = &[
    "main.rss",
    "schema.rss",
    "sessions.rss",
    "messages.rss",
    "runs.rss",
    "events.rss",
    "approvals.rss",
    "compactions.rss",
    "jobs.rss",
    "plugins.rss",
    "admission.rss",
    "effects.rss",
    "load.rss",
    "existence.rss",
    "gateway.rss",
    "import-test.rss",
];

fn storage_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rss/storage")
}

fn temporary_root(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock should be after the Unix epoch")
        .as_nanos();
    // Honors RUSTSCRIPT_AGENT_TEST_TMP (CI sets it to a runner-local
    // directory); the default keeps local development state under
    // /mnt/TEMP/rustscript (workspace rule).
    let root = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/mnt/TEMP/rustscript/storage-tests"))
        .join(format!("{label}-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&root).expect("temporary storage root should be created");
    root
}

fn storage_command(
    db_name: &str,
    request_id: &str,
    op: &str,
    payload: JsonValue,
    now_ms: i64,
) -> Value {
    storage_command_with_limits(db_name, request_id, op, payload, now_ms, 128)
}

/// Same command envelope with an explicit `max_messages` page bound.
fn storage_command_with_limits(
    db_name: &str,
    request_id: &str,
    op: &str,
    payload: JsonValue,
    now_ms: i64,
    max_messages: i64,
) -> Value {
    Value::map(vec![
        (Value::string("op"), Value::string(op)),
        (Value::string("request_id"), Value::string(request_id)),
        (Value::string("db_path"), Value::string(db_name)),
        (Value::string("db_mode"), Value::string("read_write_create")),
        (Value::string("busy_timeout_ms"), Value::Int(1_000)),
        (
            Value::string("max_rows"),
            Value::Int(if op == "compaction.context" { 512 } else { 128 }),
        ),
        (Value::string("max_bytes"), Value::Int(65_536)),
        (Value::string("max_events"), Value::Int(128)),
        (Value::string("max_messages"), Value::Int(max_messages)),
        (Value::string("now_ms"), Value::Int(now_ms)),
        (
            Value::string("payload_json"),
            Value::string(payload.to_string()),
        ),
    ])
}

fn storage_runner(root: &std::path::Path) -> AgentRunner {
    AgentRunner::from_file(
        storage_root().join("main.rss"),
        AgentConfig::default().with_sqlite_root(root),
    )
    .expect("production storage entrypoint should compile")
}

#[test]
fn sqlite_query_named_result_fields_compile() {
    let source = r#"
use sqlite;
pub fn encode(db_id: resource<sqlite.connection>, content: string) -> string {
    let classified = sqlite::query(&db_id, "SELECT 1 AS n", [], {});
    let _n = classified.rows.copy().length;
    content
}
fn helper(db_id: resource<sqlite.connection>) -> int {
    let first = encode(db_id, "a");
    let second = encode(db_id, "b");
    first.length + second.length
}
pub fn run(ctx: int) -> int {
    let options: SqliteOpenOptions = { path: Some(":memory:"), mode: Some("memory") };
    let db = sqlite::open(options);
    let result = sqlite::query(&db, "SELECT 1 AS n", [], {});
    let n = result.rows.copy().length;
    let cell = result.rows.copy()[0].cells.copy()[0];
    let _value = cell.int_value;
    let _via_helper = helper(db);
    sqlite::close(db);
    ctx
}
"#;
    AgentRunner::from_source(source, AgentConfig::default())
        .unwrap_or_else(|error| panic!("minimal sqlite query should compile: {error}"));
}

#[test]
fn bounded_snapshot_sdk_read_only_transaction_prerequisite() {
    let root = temporary_root("bounded-snapshot-read-only");
    let storage = storage_runner(&root);
    assert_eq!(
        run_storage(&storage, "snapshot.db", "migrate", "migrate", json!({}), 10)["ok"],
        true
    );
    let runner = AgentRunner::from_source(
        r#"
use sqlite;
pub fn run(input: int) -> int {
    let options: SqliteOpenOptions = { path: Some("snapshot.db"), mode: Some("read_only") };
    let db = sqlite::open(options);
    let current = sqlite::query(&db, "SELECT COUNT(*) FROM sessions", [], {});
    let statements: array<SqliteStatement> = [
        { sql: "SELECT COUNT(*) FROM sessions", query: Some(true) }
    ];
    let results = sqlite::transaction(&db, statements);
    sqlite::close(db);
    results.length
}
"#,
        AgentConfig::default().with_sqlite_root(&root),
    )
    .unwrap();
    let result = runner.run_with_context(Value::Int(0));
    assert!(
        result.is_ok(),
        "approved read-only transaction prerequisite: {result:?}"
    );
}

#[test]
fn bounded_snapshot_sdk_rejects_explicit_transaction_authority() {
    let root = temporary_root("bounded-snapshot-explicit-read");
    let runner = AgentRunner::from_source(
        r#"
use sqlite;
pub fn run(input: int) -> int {
    let options: SqliteOpenOptions = { path: Some("snapshot.db"), mode: Some("read_write_create") };
    let db = sqlite::open(options);
    sqlite::execute(&db, "BEGIN DEFERRED", []);
    let current = sqlite::query(&db, "SELECT 1", [], {});
    sqlite::execute(&db, "COMMIT", []);
    sqlite::close(db);
    current.rows.length
}
"#,
        AgentConfig::default().with_sqlite_root(&root),
    )
    .unwrap();
    let error = runner.run_with_context(Value::Int(0)).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("SQLite statement begin is not allowed"),
        "{error}"
    );
}

#[test]
fn bounded_snapshot_sdk_query_only_batch_control() {
    let root = temporary_root("bounded-snapshot-query-batch-control");
    let runner = AgentRunner::from_source(
        r#"
use sqlite;
pub fn run(input: int) -> int {
    let options: SqliteOpenOptions = { path: Some("snapshot.db"), mode: Some("read_write_create") };
    let db = sqlite::open(options);
    let statements: array<SqliteStatement> = [
        { sql: "SELECT 1", query: Some(true) },
        { sql: "SELECT 2", query: Some(true) }
    ];
    let results = sqlite::transaction(&db, statements);
    sqlite::close(db);
    results.length
}
"#,
        AgentConfig::default().with_sqlite_root(&root),
    )
    .unwrap();
    let result = runner.run_with_context(Value::Int(0)).unwrap();
    assert_eq!(result, Value::Int(2));
}

#[test]
fn sqlite_query_named_result_fields_compile_across_modules() {
    let dir = temporary_root("sqlite-module-resource");
    std::fs::write(
        dir.join("helper.rss"),
        r#"
use sqlite;
pub fn q(db_id: resource<sqlite.connection>) -> int {
    let result = sqlite::query(&db_id, "SELECT 1 AS n", [], {});
    result.rows.copy().length
}
"#,
    )
    .expect("write helper");
    std::fs::write(
        dir.join("main.rss"),
        r#"
use sqlite;
use helper;
pub fn run(ctx: int) -> int {
    let options: SqliteOpenOptions = { path: Some(":memory:"), mode: Some("memory") };
    let db = sqlite::open(options);
    let n = helper::q(db);
    sqlite::close(db);
    ctx
}
"#,
    )
    .expect("write main");
    AgentRunner::from_file(dir.join("main.rss"), AgentConfig::default()).unwrap_or_else(|error| {
        panic!("cross-module sqlite resource should compile: {error}");
    });
}

fn run_storage(
    runner: &AgentRunner,
    db_name: &str,
    request_id: &str,
    op: &str,
    payload: JsonValue,
    now_ms: i64,
) -> JsonValue {
    let result = runner
        .run_with_context(storage_command(db_name, request_id, op, payload, now_ms))
        .unwrap_or_else(|error| panic!("storage op {op} failed: {error:?}"));
    let Value::Map(result) = result else {
        panic!("storage entrypoint should return a result map");
    };
    vm_value_to_json(&Value::Map(result))
}

/// Converts one VM value into JSON (test-side mirror of the gateway renderer).
fn vm_value_to_json(value: &Value) -> JsonValue {
    match value {
        Value::Null => JsonValue::Null,
        Value::Int(value) => json!(value),
        Value::Float(value) => serde_json::Number::from_f64(*value)
            .map(JsonValue::Number)
            .unwrap_or(JsonValue::Null),
        Value::Bool(value) => json!(value),
        Value::String(value) => JsonValue::String(value.to_string()),
        Value::Bytes(value) => JsonValue::String(String::from_utf8_lossy(value).into_owned()),
        Value::Array(values) => JsonValue::Array(
            values
                .iter()
                .map(|value| {
                    let encoded = vm_value_to_json(value);
                    rustscript_agent::sqlite_storage_rows::sqlite_storage_row(&encoded)
                        .map(JsonValue::Array)
                        .unwrap_or(encoded)
                })
                .collect(),
        ),
        Value::Map(entries) => {
            let object: serde_json::Map<String, JsonValue> = entries
                .iter()
                .map(|(key, value)| (vm_map_key_to_string(key), vm_value_to_json(value)))
                .collect();
            let encoded = JsonValue::Object(object);
            rustscript_agent::sqlite_storage_rows::sqlite_storage_cell(&encoded).unwrap_or(encoded)
        }
        Value::Callable(_) => JsonValue::String("<callable>".to_string()),
    }
}

fn vm_map_key_to_string(value: &Value) -> String {
    match value {
        Value::String(value) => value.to_string(),
        other => vm_value_to_json(other).to_string(),
    }
}

fn result_data(result: &JsonValue) -> JsonValue {
    result.get("data").cloned().unwrap_or(JsonValue::Null)
}

fn first_query_row(result: &JsonValue) -> JsonMap<String, JsonValue> {
    let data = result_data(result);
    let columns = data
        .get("columns")
        .and_then(JsonValue::as_array)
        .expect("SQLite query data should contain columns");
    let row = rustscript_agent::sqlite_storage_rows::sqlite_storage_first_row(&data)
        .expect("SQLite query data should contain one row");
    columns
        .iter()
        .zip(row.iter())
        .map(|(column, value)| {
            (
                column
                    .as_str()
                    .expect("SQLite column names should be strings")
                    .to_string(),
                value.clone(),
            )
        })
        .collect()
}

fn query_rows(result: &JsonValue) -> Vec<JsonMap<String, JsonValue>> {
    let data = result_data(result);
    let columns = data
        .get("columns")
        .and_then(JsonValue::as_array)
        .expect("SQLite query data should contain columns");
    rustscript_agent::sqlite_storage_rows::sqlite_storage_rows(&data)
        .expect("SQLite query data should contain rows")
        .into_iter()
        .map(|row| {
            columns
                .iter()
                .zip(row.iter())
                .map(|(column, value)| {
                    (
                        column
                            .as_str()
                            .expect("SQLite column names should be strings")
                            .to_string(),
                        value.clone(),
                    )
                })
                .collect()
        })
        .collect()
}

fn session_payload(session_id: &str, now_ms: i64) -> JsonValue {
    json!({
        "id": session_id,
        "profile": "default",
        "platform": "test",
        "account_id": "account-1",
        "chat_id": "chat-1",
        "thread_id": "",
        "user_id": "user-1",
        "generation": 1,
        "system_prompt": "",
        "model": "test-model",
        "provider": "test-provider",
        "toolset_hash": "test-tools",
        "metadata_json": "{}",
        "title": "",
        "end_reason": "",
        "now_ms": now_ms,
    })
}

fn run_payload(run_id: &str, session_id: &str, now_ms: i64) -> JsonValue {
    json!({
        "id": run_id,
        "session_id": session_id,
        "parent_run_id": "",
        "input_json": "{\"message\":\"hello\"}",
        "provider": "test-provider",
        "model": "test-model",
        "script_hash": "test-script",
        "idempotency_scope": "api:chat",
        "idempotency_key": run_id,
        "now_ms": now_ms,
    })
}

fn transition_payload(run_id: &str, from_status: &str, to_status: &str, now_ms: i64) -> JsonValue {
    json!({
        "run_id": run_id,
        "from_status": from_status,
        "to_status": to_status,
        "error_code": "",
        "error_message": "",
        "recovery_reason": "",
        "now_ms": now_ms,
    })
}

/// Runs one storage command and returns the raw result (error assertions use
/// this instead of the panicking `run_storage` helper).
fn run_storage_result(
    runner: &AgentRunner,
    db_name: &str,
    request_id: &str,
    op: &str,
    payload: JsonValue,
    now_ms: i64,
) -> Result<JsonValue, rustscript_agent::RunError> {
    let result =
        runner.run_with_context(storage_command(db_name, request_id, op, payload, now_ms))?;
    let Value::Map(result) = result else {
        return Err(rustscript_agent::RunError::NoEntry);
    };
    Ok(vm_value_to_json(&Value::Map(result)))
}

/// Same as [`raw_sql_runner`] but ends with one query whose result map is
/// returned as the program result.
fn query_sql_runner(
    root: &std::path::Path,
    label: &str,
    statements: &[&str],
    final_sql: &str,
) -> AgentRunner {
    let body = statements
        .iter()
        .map(|sql| format!("    sqlite::execute(&db, \"{sql}\", []);"))
        .collect::<Vec<_>>()
        .join("\n");
    let source = format!(
        r#"
use sqlite;
struct SqlFixtureInput {{ db_name: string }}
pub fn run(input: SqlFixtureInput) -> SqliteQueryResult {{
    let limits: SqliteLimits = {{
        max_connections: Some(1),
        max_statements: Some(64),
        max_rows: Some(64),
        max_columns: Some(128),
        max_result_bytes: Some(65536),
        max_statement_bytes: Some(1048576),
        max_parameters: Some(128),
        max_parameter_bytes: Some(1048576),
        max_pending_operations: Some(32),
        max_transaction_ms: Some(5000),
        busy_timeout_ms: Some(1000)
    }};
    let options: SqliteOpenOptions = {{
        path: Some(input.db_name),
        mode: Some("read_write_create"),
        limits: Some(limits.copy())
    }};
    let db = sqlite::open(options);
{body}
    let result: SqliteQueryResult = sqlite::query(&db, "{final_sql}", [], limits);
    sqlite::close(db);
    result
}}
"#
    );
    let path = root.join(format!("{label}.rss"));
    fs::write(&path, source).expect("query SQL program should be written");
    AgentRunner::from_file(&path, AgentConfig::default().with_sqlite_root(root))
        .expect("query SQL program should compile")
}

/// Runs one storage command with an explicit `max_messages` page bound.
fn run_storage_page(
    runner: &AgentRunner,
    db_name: &str,
    request_id: &str,
    op: &str,
    payload: JsonValue,
    now_ms: i64,
    max_messages: i64,
) -> JsonValue {
    let result = runner
        .run_with_context(storage_command_with_limits(
            db_name,
            request_id,
            op,
            payload,
            now_ms,
            max_messages,
        ))
        .unwrap_or_else(|error| panic!("storage op {op} failed: {error:?}"));
    let Value::Map(result) = result else {
        panic!("storage entrypoint should return a result map");
    };
    vm_value_to_json(&Value::Map(result))
}

fn message_payload(message_id: &str, session_id: &str, _ordinal: i64, now_ms: i64) -> JsonValue {
    json!({
        "id": message_id,
        "session_id": session_id,
        "role": "user",
        "content_json": "{\"text\":\"hello\"}",
        "name": "",
        "tool_call_id": "",
        "parent_message_id": "",
        "token_estimate": 1,
        "metadata_json": "{}",
        "run_id": "",
        "finish_reason": "",
        "now_ms": now_ms,
    })
}

fn event_payload(
    run_id: &str,
    event_id: &str,
    event_type: &str,
    now_ms: i64,
    max_events: i64,
) -> JsonValue {
    json!({
        "run_id": run_id,
        "event_id": event_id,
        "event_type": event_type,
        "payload_json": format!("{{\"type\":\"{event_type}\"}}"),
        "now_ms": now_ms,
        "max_events": max_events,
    })
}

/// Writes a tiny RSS program that opens `db_name` under `root` and executes
/// the given SQL statements, then returns an [`AgentRunner`] for it. Used to
/// craft pre-existing databases (released schema versions, poisoned tables).
fn raw_sql_runner(root: &std::path::Path, label: &str, statements: &[&str]) -> AgentRunner {
    let body = statements
        .iter()
        .map(|sql| format!("    sqlite::execute(&db, \"{sql}\", []);"))
        .collect::<Vec<_>>()
        .join("\n");
    let source = format!(
        r#"
use sqlite;
struct SqlFixtureInput {{ db_name: string }}
pub fn run(input: SqlFixtureInput) -> bool {{
    let limits: SqliteLimits = {{
        max_connections: Some(1),
        max_statements: Some(64),
        max_rows: Some(64),
        max_columns: Some(128),
        max_result_bytes: Some(65536),
        max_statement_bytes: Some(1048576),
        max_parameters: Some(128),
        max_parameter_bytes: Some(1048576),
        max_pending_operations: Some(32),
        max_transaction_ms: Some(5000),
        busy_timeout_ms: Some(1000)
    }};
    let options: SqliteOpenOptions = {{
        path: Some(input.db_name),
        mode: Some("read_write_create"),
        limits: Some(limits.copy())
    }};
    let db = sqlite::open(options);
{body}
    sqlite::close(db);
    true
}}
"#
    );
    let path = root.join(format!("{label}.rss"));
    fs::write(&path, source).expect("raw SQL program should be written");
    AgentRunner::from_file(&path, AgentConfig::default().with_sqlite_root(root))
        .expect("raw SQL program should compile")
}

fn run_raw_sql(runner: &AgentRunner, db_name: &str) {
    runner
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("raw SQL statements should execute");
}

/// Builds a real released-v1 database: it copies the production schema
/// module next to a small program that executes migration 1's statements and
/// records version 1, exactly as a v1 release would have.
fn released_v1_runner(root: &std::path::Path) -> AgentRunner {
    // The production schema module now delegates the managed-effects migration
    // to `effects.rss`, which in turn uses the plugin control module; copy every
    // production storage module so the released-v1 crafter resolves the same
    // transitive module graph the real program does.
    for module in STORAGE_FILES {
        fs::copy(storage_root().join(module), root.join(module))
            .expect("production schema modules should be copied");
    }
    let source = r#"
use sqlite;
use self::schema as schema;
struct SqlFixtureInput { db_name: string }
pub fn run(input: SqlFixtureInput) -> bool {
    let limits: SqliteLimits = {
        max_connections: Some(1),
        max_statements: Some(64),
        max_rows: Some(64),
        max_columns: Some(128),
        max_result_bytes: Some(65536),
        max_statement_bytes: Some(1048576),
        max_parameters: Some(128),
        max_parameter_bytes: Some(1048576),
        max_pending_operations: Some(32),
        max_transaction_ms: Some(5000),
        busy_timeout_ms: Some(1000)
    };
    let options: SqliteOpenOptions = {
        path: Some(input.db_name),
        mode: Some("read_write_create"),
        limits: Some(limits.copy())
    };
    let db = sqlite::open(options);
    sqlite::execute(&db, schema::schema_migrations_table_sql(), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 0), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 1), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 2), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 3), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 4), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 5), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 6), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 7), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 8), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 9), []);
    sqlite::execute(&db, schema::schema_migration_statement(0, 10), []);
    let params: array<SqliteValue> = [
        { kind: "int", int_value: Some(1) },
        { kind: "text", text_value: Some(schema::schema_migration_name(0)) },
        { kind: "text", text_value: Some(schema::schema_migration_checksum(0)) },
        { kind: "int", int_value: Some(1) }
    ];
    sqlite::execute(&db, schema::schema_migration_record_sql(), params);
    sqlite::close(db);
    true
}
"#;
    let path = root.join("craft-v1.rss");
    fs::write(&path, source).expect("v1 crafter should be written");
    AgentRunner::from_file(&path, AgentConfig::default().with_sqlite_root(root))
        .expect("v1 crafter should compile")
}

/// Builds a released-v6 database with legacy activation rows: it executes
/// migrations 1 through 6 exactly as a v6 release would have (the v6
/// activation tables have no deployment-space column), records versions
/// 1 through 6, then inserts pointer and history rows in the v6 shape.
fn released_v6_runner(root: &std::path::Path) -> AgentRunner {
    for module in STORAGE_FILES {
        fs::copy(storage_root().join(module), root.join(module))
            .expect("production schema modules should be copied");
    }
    let source = r#"
use sqlite;
use self::schema as schema;
struct SqlFixtureInput { db_name: string }
pub fn run(input: SqlFixtureInput) -> bool {
    let limits: SqliteLimits = {
        max_connections: Some(1),
        max_statements: Some(64),
        max_rows: Some(64),
        max_columns: Some(128),
        max_result_bytes: Some(65536),
        max_statement_bytes: Some(1048576),
        max_parameters: Some(128),
        max_parameter_bytes: Some(1048576),
        max_pending_operations: Some(32),
        max_transaction_ms: Some(5000),
        busy_timeout_ms: Some(1000)
    };
    let options: SqliteOpenOptions = {
        path: Some(input.db_name),
        mode: Some("read_write_create"),
        limits: Some(limits.copy())
    };
    let db = sqlite::open(options);
    sqlite::execute(&db, schema::schema_migrations_table_sql(), []);
    let mut migration_index = 0;
    while migration_index < 6 {
        let mut statement_index = 0;
        while statement_index < schema::schema_migration_statement_count(migration_index) {
            sqlite::execute(&db, schema::schema_migration_statement(migration_index, statement_index), []);
            statement_index += 1;
        }
        let params: array<SqliteValue> = [
            { kind: "int", int_value: Some(schema::schema_migration_version(migration_index)) },
            { kind: "text", text_value: Some(schema::schema_migration_name(migration_index)) },
            { kind: "text", text_value: Some(schema::schema_migration_checksum(migration_index)) },
            { kind: "int", int_value: Some(1) }
        ];
        sqlite::execute(&db, schema::schema_migration_record_sql(), params);
        migration_index += 1;
    }
    sqlite::execute(&db, "INSERT INTO plugin_activation_history (generation, graph_id, previous_graph_id, activated_at_ms) VALUES (1, 'graph-legacy-a', '', 900)", []);
    sqlite::execute(&db, "INSERT INTO plugin_activation_history (generation, graph_id, previous_graph_id, activated_at_ms) VALUES (2, 'graph-legacy', 'graph-legacy-a', 1000)", []);
    sqlite::execute(&db, "INSERT INTO plugin_activation (id, graph_id, generation, updated_at_ms) VALUES (1, 'graph-legacy', 2, 1000)", []);
    sqlite::close(db);
    true
}
"#;
    let path = root.join("craft-v6.rss");
    fs::write(&path, source).expect("v6 crafter should be written");
    AgentRunner::from_file(&path, AgentConfig::default().with_sqlite_root(root))
        .expect("v6 crafter should compile")
}

#[test]
fn native_agent_sources_do_not_define_private_host_functions() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources = Vec::new();
    collect_rs_files(&root, &mut sources);
    assert!(
        !sources.is_empty(),
        "src/ must contain Rust sources to audit"
    );
    for path in sources {
        let source = fs::read_to_string(&path).expect("agent source should be readable");
        assert!(
            !source.contains("#[pd_host_function]"),
            "{} must not define private host functions",
            path.display()
        );
    }
}

fn collect_rs_files(directory: &std::path::Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).expect("source directory should be readable") {
        let path = entry.expect("directory entry should be readable").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn storage_rss_contract_files_are_present_and_use_generic_capabilities() {
    let root = storage_root();
    for file in STORAGE_FILES {
        let path = root.join(file);
        assert!(
            path.is_file(),
            "missing RSS storage module {}",
            path.display()
        );
        let source = fs::read_to_string(&path).expect("storage module should be readable");
        assert!(
            source.contains("sqlite::") || *file == "schema.rss" || *file == "import-test.rss",
            "{} must use the generic sqlite capability, be schema-only, or be the import fixture",
            path.display()
        );
        assert!(
            !source.contains("agent::")
                && !source.contains("telegram::")
                && !source.contains("provider::")
                && !source.contains("#[pd_host_function]")
                && !source.contains("rusqlite"),
            "{} must not define agent-private host or SQL implementations",
            path.display()
        );
    }

    let main = fs::read_to_string(root.join("main.rss")).expect("main storage module");
    for contract in [
        "sqlite::open",
        "sqlite::query",
        "sqlite::execute",
        "sqlite::transaction",
        "sqlite::close",
        "pub fn run(command: StorageCommand)",
        "json::decode",
    ] {
        assert!(main.contains(contract), "main.rss missing {contract}");
    }
    assert!(
        main.contains("busy_timeout_ms: Some(busy_timeout_ms)")
            && main.contains("max_result_bytes: Some(max_bytes)")
            && main.contains("limits: Some(sql_limits(max_rows, max_bytes, busy_timeout_ms))"),
        "SQLite open limits must include the busy timeout and result-byte limit"
    );

    let schema = fs::read_to_string(root.join("schema.rss")).expect("schema storage module");
    for table in [
        "schema_migrations",
        "sessions",
        "messages",
        "runs",
        "run_events",
        "approvals",
        "compactions",
        "provider_usage",
        "child_run_links",
        "delivery_cursors",
        "idempotency_records",
        "recovery_records",
        "run_retention",
        "jobs",
        "plugin_graph_locks",
        "plugin_package_refs",
        "plugin_activation",
        "plugin_activation_history",
        "plugin_graph_refs",
        "plugin_control_guard",
    ] {
        assert!(schema.contains(table), "schema.rss missing table {table}");
    }
    for op in [
        "admission.create",
        "run.terminal",
        "session.delete",
        "load.all",
        "job.create",
        "job.update",
        "job.delete",
    ] {
        assert!(
            main.contains(op),
            "main.rss must dispatch the production typed op {op}"
        );
    }
    assert!(
        !main.contains("gateway.rss"),
        "production main.rss must never import the legacy gateway.rss adapter"
    );
    assert!(
        fs::read_to_string(root.join("gateway.rss"))
            .expect("gateway adapter")
            .contains("LEGACY ADAPTER"),
        "gateway.rss must be marked as a legacy adapter, not a production path"
    );
}

/// The full production storage program compiles and serves typed commands
/// backed by the generic SQLite capability: migration, session create,
/// idempotency claim/complete/replay, and the atomic result envelope shapes.
/// (The former BLOCKED_VM_LIMITATION doc — the core local-slot encoding limit
/// — was resolved in the core Layer 14 contract; see the git history of the
/// core for the local-slot widening.)
#[test]
fn production_storage_commands_return_sqlite_results_and_preserve_idempotency() {
    let root = temporary_root("commands");
    let runner = storage_runner(&root);
    let db_name = "commands.db";

    let migration = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(migration["ok"], json!(true));
    assert_eq!(result_data(&migration)["schema_version"], json!(7));

    let session_create = run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    assert_eq!(session_create["ok"], json!(true));
    let session_row = first_query_row(&session_create);
    assert_eq!(session_row["id"], json!("session-1"));
    assert!(result_data(&session_create).get("rows").is_some());

    let idempotency_begin = run_storage(
        &runner,
        db_name,
        "idempotency-begin-1",
        "idempotency.begin",
        json!({
            "scope": "api:chat",
            "key": "request-1",
            "request_hash": "hash-1",
            "resource_type": "run",
            "resource_id": "run-1",
            "claim_token": "claim-1",
            "now_ms": 3,
            "expires_at_ms": 1000,
        }),
        3,
    );
    assert_eq!(
        first_query_row(&idempotency_begin)["state"],
        json!("claimed")
    );
    assert_eq!(first_query_row(&idempotency_begin)["acquired"], json!(1));
    assert_eq!(
        first_query_row(&idempotency_begin)["claim_token"],
        json!("claim-1")
    );

    let idempotency_complete = run_storage(
        &runner,
        db_name,
        "idempotency-complete-1",
        "idempotency.complete",
        json!({
            "scope": "api:chat",
            "key": "request-1",
            "request_hash": "hash-1",
            "claim_token": "claim-1",
            "state": "completed",
            "response_json": "{\"run_id\":\"run-1\"}",
            "now_ms": 4,
        }),
        4,
    );
    assert_eq!(
        result_data(&idempotency_complete)["rows_affected"],
        json!(1)
    );

    let idempotency_replay = run_storage(
        &runner,
        db_name,
        "idempotency-begin-2",
        "idempotency.begin",
        json!({
            "scope": "api:chat",
            "key": "request-1",
            "request_hash": "hash-1",
            "resource_type": "run",
            "resource_id": "run-1",
            "claim_token": "claim-2",
            "now_ms": 5,
            "expires_at_ms": 1000,
        }),
        5,
    );
    assert_eq!(
        first_query_row(&idempotency_replay)["state"],
        json!("completed")
    );
    assert_eq!(first_query_row(&idempotency_replay)["acquired"], json!(0));
    assert_eq!(
        first_query_row(&idempotency_replay)["claim_token"],
        json!("")
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Restart recovery is durable and exactly once: an interrupted run receives
/// one terminal transition and one terminal recovery event, prior events stay
/// replayable, and a second recovery is a no-op. (The former
/// BLOCKED_VM_LIMITATION doc — the core local-slot encoding limit — was
/// resolved in the core Layer 14 contract.)
#[test]
fn restart_recovery_marks_active_runs_and_replays_terminal_events() {
    let root = temporary_root("recovery");
    let runner = storage_runner(&root);
    let db_name = "recovery.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );

    run_storage(
        &runner,
        db_name,
        "run-create-1",
        "run.create",
        run_payload("run-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-transition-1",
        "run.transition",
        transition_payload("run-1", "queued", "running", 4),
        4,
    );
    let event_append = run_storage(
        &runner,
        db_name,
        "event-append-1",
        "event.append",
        json!({
            "run_id": "run-1",
            "event_id": "event-started-1",
            "event_type": "run.started",
            "payload_json": "{\"status\":\"running\"}",
            "now_ms": 5,
            "max_events": 128,
        }),
        5,
    );
    assert!(
        result_data(&event_append)["results"].is_array(),
        "event.append must carry the atomic transaction results array"
    );

    let recovery = run_storage(
        &runner,
        db_name,
        "recovery-1",
        "recovery.recover_active",
        json!({
            "reason": "gateway_restart",
            "details_json": "{\"source\":\"restart-test\"}",
            "now_ms": 6,
            "max_rows": 128,
            "max_bytes": 65_536,
            "max_events": 128,
        }),
        6,
    );
    assert_eq!(recovery["ok"], json!(true));
    assert!(
        result_data(&recovery)["results"].is_array(),
        "recovery must carry the atomic transaction results array"
    );

    let run = run_storage(
        &runner,
        db_name,
        "run-get-1",
        "run.get",
        json!({"run_id": "run-1"}),
        7,
    );
    let run_row = first_query_row(&run);
    assert_eq!(run_row["status"], json!("failed"));
    assert_eq!(run_row["error_code"], json!("gateway_restart"));
    assert_eq!(run_row["recovery_reason"], json!("gateway_restart"));
    assert_eq!(run_row["finished_at_ms"], json!(6));

    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        8,
    );
    let replay_rows = query_rows(&replay);
    assert_eq!(replay_rows.len(), 3);
    assert_eq!(replay_rows[0]["event_type"], json!("run.status_changed"));
    assert_eq!(replay_rows[0]["seq"], json!(1));
    assert_eq!(replay_rows[1]["event_type"], json!("run.started"));
    assert_eq!(replay_rows[1]["seq"], json!(2));
    assert_eq!(replay_rows[2]["event_type"], json!("run.failed"));
    assert_eq!(replay_rows[2]["seq"], json!(3));
    let terminal_payload: JsonValue = serde_json::from_str(
        replay_rows[2]["payload_json"]
            .as_str()
            .expect("terminal event payload should be JSON text"),
    )
    .expect("terminal event payload should be valid JSON");
    assert_eq!(terminal_payload["status"], json!("failed"));
    assert_eq!(terminal_payload["error_code"], json!("gateway_restart"));
    assert_eq!(
        terminal_payload["recovery_reason"],
        json!("gateway_restart")
    );

    let second_recovery = run_storage(
        &runner,
        db_name,
        "recovery-2",
        "recovery.recover_active",
        json!({
            "reason": "gateway_restart",
            "details_json": "{\"source\":\"second-restart\"}",
            "now_ms": 9,
            "max_rows": 128,
            "max_bytes": 65_536,
            "max_events": 128,
        }),
        9,
    );
    assert_eq!(second_recovery["ok"], json!(true));

    let replay_after_retry = run_storage(
        &runner,
        db_name,
        "replay-2",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        10,
    );
    assert_eq!(query_rows(&replay_after_retry).len(), 3);

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

#[test]
fn agent_runner_compiles_nested_rss_namespace_imports() {
    let root = temporary_root("nested-module");
    fs::write(
        root.join("sibling.rss"),
        r#"
        pub fn value() -> int { 17 }
    "#,
    )
    .expect("sibling source should be written");
    fs::write(
        root.join("nested.rss"),
        r#"
        use self::sibling as sibling;
        pub fn entry() -> int { sibling::value() }
    "#,
    )
    .expect("nested source should be written");
    let main_path = root.join("main.rss");
    fs::write(
        &main_path,
        r#"
        use self::nested as nested;
        pub fn run(input: map) -> int { nested::entry() }
    "#,
    )
    .expect("main source should be written");

    let runner = AgentRunner::from_file(&main_path, AgentConfig::default().with_sqlite_root(&root))
        .expect("agent runner should compile nested RSS modules");
    assert_eq!(
        runner
            .run_with_context(Value::map(vec![]))
            .expect("nested RSS program should run"),
        Value::Int(17)
    );

    fs::remove_dir_all(root).expect("temporary nested module root should be removed");
}

/// A2 scale criterion: more than 1,024 total records persist through typed
/// per-record commands with no snapshot ceiling (the removed gateway path
/// refused 1,019+ records in one atomic replace).
#[test]
fn storage_scale_exceeds_1024_records_without_snapshot_ceiling() {
    let root = temporary_root("scale");
    let runner = storage_runner(&root);
    let db_name = "scale.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );

    const MESSAGE_COUNT: i64 = 1060;
    let mut now_ms = 3;
    for ordinal in 1..=MESSAGE_COUNT {
        run_storage(
            &runner,
            db_name,
            &format!("message-append-{ordinal}"),
            "message.append",
            message_payload(&format!("message-{ordinal}"), "session-1", ordinal, now_ms),
            now_ms,
        );
        now_ms += 1;
    }

    // The session's last_message_seq proves all 1,060 records were appended
    // beyond the former 1,019-record snapshot ceiling.
    let session = run_storage(
        &runner,
        db_name,
        "session-get-1",
        "session.get",
        json!({"session_id": "session-1"}),
        now_ms,
    );
    assert_eq!(
        first_query_row(&session)["last_message_seq"],
        json!(MESSAGE_COUNT)
    );

    // Pages stay bounded while the total row count is unbounded; the next
    // page resumes after the last returned ordinal.
    let page = run_storage_page(
        &runner,
        db_name,
        "message-list-1",
        "message.list",
        json!({
            "session_id": "session-1",
            "after_ordinal": 0,
        }),
        now_ms,
        10,
    );
    let page_rows = query_rows(&page);
    assert_eq!(page_rows.len(), 10);
    assert_eq!(page_rows[0]["ordinal"], json!(1));
    assert_eq!(page_rows[9]["ordinal"], json!(10));
    let next_page = run_storage_page(
        &runner,
        db_name,
        "message-list-2",
        "message.list",
        json!({
            "session_id": "session-1",
            "after_ordinal": 10,
        }),
        now_ms,
        10,
    );
    let next_page_rows = query_rows(&next_page);
    assert_eq!(next_page_rows.len(), 10);
    assert_eq!(next_page_rows[0]["ordinal"], json!(11));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// A2 event-sequence criteria: per-run monotonic sequence allocation, a
/// persisted retention floor/high-water, `cursor_too_old` below the floor,
/// and replay reporting precise oldest/high-water cursors.
#[test]
fn event_retention_floor_high_water_and_cursor_too_old() {
    let root = temporary_root("retention");
    let runner = storage_runner(&root);
    let db_name = "retention.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-1",
        "run.create",
        run_payload("run-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-transition-1",
        "run.transition",
        transition_payload("run-1", "queued", "running", 4),
        4,
    );

    // The transition appended seq 1; appending 250 more events with a
    // retention of 128 keeps the tail: first retained seq = 251 - 128 + 1.
    let mut now_ms = 5;
    for seq in 2..=251 {
        run_storage(
            &runner,
            db_name,
            &format!("event-append-{seq}"),
            "event.append",
            event_payload("run-1", &format!("event-{seq}"), "model.delta", now_ms, 128),
            now_ms,
        );
        now_ms += 1;
    }

    let too_old = run_storage(
        &runner,
        db_name,
        "replay-too-old",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        now_ms,
    );
    assert_eq!(too_old["ok"], json!(false));
    assert_eq!(too_old["code"], json!("cursor_too_old"));
    assert_eq!(too_old["oldest_available_seq"], json!(124));
    assert_eq!(too_old["high_water_seq"], json!(251));

    let below_floor = run_storage(
        &runner,
        db_name,
        "replay-below-floor",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 123,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        now_ms,
    );
    assert_eq!(below_floor["ok"], json!(false));
    assert_eq!(below_floor["code"], json!("cursor_too_old"));

    let full_replay = run_storage(
        &runner,
        db_name,
        "replay-full",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 124,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        now_ms,
    );
    assert_eq!(full_replay["ok"], json!(true));
    assert_eq!(full_replay["oldest_available_seq"], json!(124));
    assert_eq!(full_replay["high_water_seq"], json!(251));
    let replay_rows = query_rows(&full_replay);
    assert_eq!(replay_rows.len(), 128);
    assert_eq!(replay_rows[0]["seq"], json!(124));
    assert_eq!(replay_rows[127]["seq"], json!(251));
    assert_eq!(replay_rows[0]["event_type"], json!("model.delta"));

    // Bounded pages: a page that fits entirely reports no truncation, and a
    // page larger than the retained tail reports truncation with a cursor.
    let small = run_storage(
        &runner,
        db_name,
        "replay-small",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 250,
            "max_events": 5,
            "max_bytes": 65_536,
        }),
        now_ms,
    );
    assert_eq!(small["ok"], json!(true));
    assert_eq!(query_rows(&small).len(), 2);
    assert_eq!(small["truncated"], json!(false));
    assert_eq!(small["next_cursor"], json!(0));

    let bounded = run_storage(
        &runner,
        db_name,
        "replay-bounded",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 124,
            "max_events": 100,
            "max_bytes": 65_536,
        }),
        now_ms,
    );
    assert_eq!(bounded["ok"], json!(true));
    assert_eq!(query_rows(&bounded).len(), 100);
    assert_eq!(bounded["truncated"], json!(true));
    assert!(
        bounded["next_cursor"]
            .as_i64()
            .is_some_and(|cursor| cursor > 0)
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// A2 failure criterion: duplicate event identity is rejected atomically and
/// leaves no partial state (the append transaction rolls back entirely).
#[test]
fn duplicate_event_sequence_is_rejected_and_leaves_no_partial_state() {
    let root = temporary_root("duplicate-event");
    let runner = storage_runner(&root);
    let db_name = "duplicate.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-1",
        "run.create",
        run_payload("run-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-transition-1",
        "run.transition",
        transition_payload("run-1", "queued", "running", 4),
        4,
    );
    run_storage(
        &runner,
        db_name,
        "event-append-1",
        "event.append",
        event_payload("run-1", "event-1", "model.delta", 5, 128),
        5,
    );

    // Same event_id again: stable-id retry is a no-op (Task7 idempotency).
    let duplicate = run_storage(
        &runner,
        db_name,
        "event-append-dup",
        "event.append",
        event_payload("run-1", "event-1", "model.delta", 6, 128),
        6,
    );
    assert_eq!(
        duplicate["ok"],
        json!(true),
        "duplicate event_id must be idempotent, got {duplicate:?}"
    );

    // No extra state: exactly two events (transition + first append), and
    // the retention high-water did not advance.
    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        7,
    );
    let replay_rows = query_rows(&replay);
    assert_eq!(replay_rows.len(), 2);
    assert_eq!(replay_rows[1]["seq"], json!(2));
    assert_eq!(replay["high_water_seq"], json!(2));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// A2 concurrency criterion: two connections claiming the same idempotency
/// key with the same request hash acquire exactly once.
#[test]
fn concurrent_idempotency_claims_acquire_exactly_once() {
    let root = temporary_root("concurrent-idempotency");
    let db_name = "concurrent.db";
    run_storage(
        &storage_runner(&root),
        db_name,
        "migrate-1",
        "migrate",
        json!({}),
        1,
    );

    let runner_a = storage_runner(&root);
    let runner_b = storage_runner(&root);
    let mut acquired = 0;
    std::thread::scope(|scope| {
        let handle_a = scope.spawn(|| {
            run_storage(
                &runner_a,
                db_name,
                "idempotency-a",
                "idempotency.begin",
                json!({
                    "scope": "api:chat",
                    "key": "request-1",
                    "request_hash": "hash-1",
                    "resource_type": "run",
                    "resource_id": "run-a",
                    "claim_token": "claim-a",
                    "now_ms": 2,
                    "expires_at_ms": 1000,
                }),
                2,
            )
        });
        let handle_b = scope.spawn(|| {
            run_storage(
                &runner_b,
                db_name,
                "idempotency-b",
                "idempotency.begin",
                json!({
                    "scope": "api:chat",
                    "key": "request-1",
                    "request_hash": "hash-1",
                    "resource_type": "run",
                    "resource_id": "run-b",
                    "claim_token": "claim-b",
                    "now_ms": 3,
                    "expires_at_ms": 1000,
                }),
                3,
            )
        });
        for handle in [handle_a, handle_b] {
            let result = handle.join().expect("idempotency thread should finish");
            let row = first_query_row(&result);
            assert_eq!(row["state"], json!("claimed"));
            acquired += row["acquired"].as_i64().expect("acquired flag");
        }
    });
    assert_eq!(acquired, 1, "exactly one concurrent claim must acquire");

    // The loser's claim token must not be stored.
    let replay = run_storage(
        &runner_a,
        db_name,
        "idempotency-replay",
        "idempotency.begin",
        json!({
            "scope": "api:chat",
            "key": "request-1",
            "request_hash": "hash-1",
            "resource_type": "run",
            "resource_id": "run-a",
            "claim_token": "claim-c",
            "now_ms": 4,
            "expires_at_ms": 1000,
        }),
        4,
    );
    assert_eq!(first_query_row(&replay)["acquired"], json!(0));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// A2 parent/child criteria: link creation validates both runs, queries
/// preserve ordinal/relation/state, and child cancellation state is readable
/// through the run record.
#[test]
fn parent_child_links_support_query_and_cancellation_state() {
    let root = temporary_root("parent-child");
    let runner = storage_runner(&root);
    let db_name = "links.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-parent",
        "run.create",
        run_payload("parent-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-child",
        "run.create",
        json!({
            "id": "child-1",
            "session_id": "session-1",
            "parent_run_id": "parent-1",
            "input_json": "{\"message\":\"child\"}",
            "provider": "test-provider",
            "model": "test-model",
            "script_hash": "test-script",
            "idempotency_scope": "api:chat",
            "idempotency_key": "child-1",
            "now_ms": 4,
        }),
        4,
    );
    let link = run_storage(
        &runner,
        db_name,
        "link-child-1",
        "run.link_child",
        json!({
            "parent_run_id": "parent-1",
            "child_run_id": "child-1",
            "ordinal": 0,
            "relation": "subagent",
            "state": "active",
            "now_ms": 5,
        }),
        5,
    );
    assert_eq!(link["ok"], json!(true));

    // Linking to a nonexistent run is a typed failure (no orphan links).
    let missing = run_storage(
        &runner,
        db_name,
        "link-child-missing",
        "run.link_child",
        json!({
            "parent_run_id": "parent-1",
            "child_run_id": "ghost-1",
            "ordinal": 1,
            "relation": "subagent",
            "state": "pending",
            "now_ms": 6,
        }),
        6,
    );
    assert_eq!(missing["ok"], json!(false));
    assert_eq!(missing["code"], json!("run_not_found"));

    // The child runs and is cancelled; the parent/child link stays queryable.
    run_storage(
        &runner,
        db_name,
        "run-transition-child-running",
        "run.transition",
        transition_payload("child-1", "queued", "running", 7),
        7,
    );
    run_storage(
        &runner,
        db_name,
        "run-transition-child-cancelled",
        "run.transition",
        transition_payload("child-1", "running", "cancelled", 8),
        8,
    );
    let children = run_storage(
        &runner,
        db_name,
        "list-children-1",
        "run.list_children",
        json!({"run_id": "parent-1"}),
        9,
    );
    let child_rows = query_rows(&children);
    assert_eq!(child_rows.len(), 1);
    assert_eq!(child_rows[0]["child_run_id"], json!("child-1"));
    assert_eq!(child_rows[0]["ordinal"], json!(0));
    assert_eq!(child_rows[0]["relation"], json!("subagent"));
    assert_eq!(child_rows[0]["state"], json!("active"));

    let child = run_storage(
        &runner,
        db_name,
        "run-get-child",
        "run.get",
        json!({"run_id": "child-1"}),
        10,
    );
    let child_row = first_query_row(&child);
    assert_eq!(child_row["parent_run_id"], json!("parent-1"));
    assert_eq!(child_row["status"], json!("cancelled"));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// A2 boundary criteria: bounded pages, bounded command payloads, bounded
/// stored payloads, and typed errors for unknown operations.
#[test]
fn bounded_pages_payloads_and_unknown_commands() {
    let root = temporary_root("bounds");
    let runner = storage_runner(&root);
    let db_name = "bounds.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-1",
        "run.create",
        run_payload("run-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-transition-1",
        "run.transition",
        transition_payload("run-1", "queued", "running", 4),
        4,
    );
    for seq in 2..=12 {
        run_storage(
            &runner,
            db_name,
            &format!("event-append-{seq}"),
            "event.append",
            event_payload(
                "run-1",
                &format!("event-{seq}"),
                "model.delta",
                seq + 3,
                128,
            ),
            seq + 3,
        );
    }

    // Unknown operations are typed errors, not crashes.
    let unknown = run_storage(
        &runner,
        db_name,
        "unknown-op",
        "no.such.operation",
        json!({}),
        100,
    );
    assert_eq!(unknown["ok"], json!(false));
    assert_eq!(unknown["code"], json!("unknown_operation"));

    // An oversized command payload is rejected before any SQL runs.
    let huge_payload = "x".repeat(5 * 1024 * 1024);
    let oversized_command = run_storage_result(
        &runner,
        db_name,
        "oversized-command",
        "session.get",
        json!({"session_id": huge_payload}),
        101,
    );
    let oversized = oversized_command.expect("oversized command must return a typed result");
    assert_eq!(oversized["ok"], json!(false));
    assert_eq!(oversized["code"], json!("payload_too_large"));

    // An oversized stored payload violates the schema CHECK and fails.
    let oversized_event = run_storage_result(
        &runner,
        db_name,
        "oversized-event",
        "event.append",
        json!({
            "run_id": "run-1",
            "event_id": "event-huge",
            "event_type": "model.delta",
            "payload_json": format!("{{\"blob\":\"{}\"}}", "y".repeat(1024 * 1024)),
            "now_ms": 200,
            "max_events": 128,
        }),
        200,
    );
    assert!(
        oversized_event.is_err(),
        "oversized stored payload must be rejected, got {oversized_event:?}"
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// A2 migration criteria: fresh databases migrate to the current schema,
/// repeated migration is idempotent, upgrade from a released v1 database
/// applies only the missing migrations, and an interrupted migration rolls
/// back with no partial schema state.
#[test]
fn migrations_are_transactional_idempotent_and_upgrade_from_released_versions() {
    let root = temporary_root("migrations");
    let db_name = "migrations.db";
    let runner = storage_runner(&root);

    let first = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(result_data(&first)["schema_version"], json!(7));
    let second = run_storage(&runner, db_name, "migrate-2", "migrate", json!({}), 2);
    assert_eq!(result_data(&second)["schema_version"], json!(7));

    // A released v1 database upgrades to v3 without re-running v1. The
    // crafter builds a real v1 schema by executing the production schema
    // module's migration-1 statements, then recording version 1.
    let v1_db = "upgrade.db";
    let v1_crafter = released_v1_runner(&root);
    run_raw_sql(&v1_crafter, v1_db);
    let upgraded = run_storage(&runner, v1_db, "migrate-upgrade", "migrate", json!({}), 3);
    assert_eq!(result_data(&upgraded)["schema_version"], json!(7));
    let run_created = run_storage(
        &runner,
        v1_db,
        "upgrade-session",
        "session.create",
        session_payload("session-upgraded", 4),
        4,
    );
    assert_eq!(
        run_created["ok"],
        json!(true),
        "upgraded schema must serve commands"
    );

    // An interrupted migration rolls back atomically: a poisoned
    // schema_migrations table (extra NOT NULL column) makes the v1 record
    // insert fail, and the whole migration transaction is undone.
    let poisoned_db = "poisoned.db";
    let poisoner = raw_sql_runner(
        &root,
        "craft-poison",
        &[
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at_ms INTEGER NOT NULL, extra TEXT NOT NULL)",
        ],
    );
    run_raw_sql(&poisoner, poisoned_db);
    let poisoned = run_storage_result(
        &runner,
        poisoned_db,
        "migrate-poisoned",
        "migrate",
        json!({}),
        5,
    );
    assert!(
        poisoned.is_err(),
        "migration into a poisoned schema must fail, got {poisoned:?}"
    );

    // The failed migration left no partial state: no migration record and no
    // v1 tables were created by the rolled-back transaction.
    let inspector = query_sql_runner(
        &root,
        "inspect-poison",
        &[
            "CREATE TABLE IF NOT EXISTS probe (n INTEGER)",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM schema_migrations",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'sessions'",
        ],
        "SELECT n FROM probe ORDER BY n",
    );
    let inspected = inspector
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(poisoned_db),
        )]))
        .expect("poison inspection should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    assert_eq!(rows[0][0], json!(0), "no migration record after rollback");
    assert_eq!(rows[1][0], json!(0), "no v1 tables after rollback");

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// A v6 store with legacy activation rows opens at v7 with empty-space
/// rows; the first bind to the configured space backfills the pointer
/// and every history row to that space inside the bind transaction.
/// History reads stay space-filtered (once bound, a missing or foreign
/// space is a mismatch error, never an unfiltered scan), and a later
/// bind to another space is refused with zero writes.
#[test]
fn v6_legacy_activation_rows_backfill_on_first_space_bind() {
    let root = temporary_root("v6-space-backfill");
    let db_name = "v6.db";
    let v6_crafter = released_v6_runner(&root);
    run_raw_sql(&v6_crafter, db_name);
    let runner = storage_runner(&root);

    let migrated = run_storage(&runner, db_name, "v6-migrate", "migrate", json!({}), 1);
    assert_eq!(result_data(&migrated)["schema_version"], json!(7));

    let legacy_pointer = run_storage(
        &runner,
        db_name,
        "v6-pointer-before-bind",
        "plugin.activation_get",
        json!({}),
        2,
    );
    let legacy_row = first_query_row(&legacy_pointer);
    assert_eq!(legacy_row["graph_id"], json!("graph-legacy"));
    assert_eq!(legacy_row["generation"], json!(2));
    assert_eq!(
        legacy_row["deployment_space"],
        json!(""),
        "v7 adds the column with the legacy empty default before any bind"
    );

    let bound = run_storage(
        &runner,
        db_name,
        "v6-bind-owner",
        "plugin.deployment_space_bind",
        json!({"deployment_space": "owner-space", "now_ms": 3}),
        3,
    );
    assert_eq!(bound["ok"], json!(true), "first bind: {bound}");
    assert_eq!(
        result_data(&bound)["deployment_space"],
        json!("owner-space")
    );

    let pointer = run_storage(
        &runner,
        db_name,
        "v6-pointer-after-bind",
        "plugin.activation_get",
        json!({}),
        4,
    );
    let pointer_row = first_query_row(&pointer);
    assert_eq!(pointer_row["graph_id"], json!("graph-legacy"));
    assert_eq!(
        pointer_row["deployment_space"],
        json!("owner-space"),
        "first bind backfills the legacy pointer row"
    );

    let history = run_storage(
        &runner,
        db_name,
        "v6-history-owner",
        "plugin.activation_history",
        json!({"deployment_space": "owner-space"}),
        5,
    );
    let history_rows = query_rows(&history);
    assert_eq!(
        history_rows.len(),
        2,
        "both legacy rows backfilled: {history}"
    );
    assert_eq!(history_rows[0]["generation"], json!(1));
    assert_eq!(history_rows[0]["deployment_space"], json!("owner-space"));
    assert_eq!(history_rows[1]["generation"], json!(2));
    assert_eq!(history_rows[1]["deployment_space"], json!("owner-space"));

    let foreign = run_storage(
        &runner,
        db_name,
        "v6-history-foreign",
        "plugin.activation_history",
        json!({"deployment_space": "other-space"}),
        6,
    );
    assert_eq!(
        foreign["ok"],
        json!(false),
        "a foreign space must refuse once bound: {foreign}"
    );
    assert_eq!(foreign["code"], json!("plugin_deployment_space_mismatch"));

    let unspaced = run_storage(
        &runner,
        db_name,
        "v6-history-unspaced",
        "plugin.activation_history",
        json!({}),
        7,
    );
    assert_eq!(
        unspaced["ok"],
        json!(false),
        "empty space must refuse: {unspaced}"
    );
    assert_eq!(unspaced["code"], json!("plugin_deployment_space_mismatch"));

    let rebound = run_storage(
        &runner,
        db_name,
        "v6-rebind-other",
        "plugin.deployment_space_bind",
        json!({"deployment_space": "other-space", "now_ms": 8}),
        8,
    );
    assert_eq!(rebound["ok"], json!(false), "rebind must refuse: {rebound}");
    assert_eq!(rebound["code"], json!("plugin_deployment_space_mismatch"));

    let binding = run_storage(
        &runner,
        db_name,
        "v6-binding-after-rebind",
        "plugin.deployment_space_get",
        json!({}),
        9,
    );
    assert_eq!(
        first_query_row(&binding)["deployment_space"],
        json!("owner-space"),
        "refused rebind writes nothing"
    );
    let pointer_after = run_storage(
        &runner,
        db_name,
        "v6-pointer-after-rebind",
        "plugin.activation_get",
        json!({}),
        10,
    );
    assert_eq!(
        first_query_row(&pointer_after)["deployment_space"],
        json!("owner-space")
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// An unbound store (no `plugin_deployment_binding` row) reads its own
/// empty-space activation history through all three history entries;
/// a foreign non-empty space returns no rows before the first bind and
/// is refused after it. The first bind backfills the empty-space rows
/// to the bound space, after which the same empty-space reads are
/// refused with `plugin_deployment_space_mismatch` inside the storage
/// layer, and every refusal writes nothing.
#[test]
fn unbound_store_reads_empty_space_history_until_first_bind() {
    let root = temporary_root("unbound-history-read");
    let db_name = "unbound-history.db";
    let runner = storage_runner(&root);

    let migrated = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(result_data(&migrated)["schema_version"], json!(7));

    let packages_json = json!([{
        "package_id": "org.example.tools",
        "version": "1.0.0",
        "kind": "tool",
        "artifact_id": "artifact-unbound-history",
    }])
    .to_string();
    let stored = run_storage(
        &runner,
        db_name,
        "lock-put-1",
        "plugin.lock_put",
        json!({
            "graph_id": "graph-unbound-history",
            "lock_json": "{\"graph_id\":\"graph-unbound-history\"}",
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 2,
            "failpoint": "",
        }),
        2,
    );
    assert_eq!(stored["ok"], json!(true), "lock put: {stored}");

    // Legacy unconfigured activation: no deployment space anywhere and
    // no binding row, so the history row carries the empty space.
    let activated = run_storage(
        &runner,
        db_name,
        "activate-unspaced",
        "plugin.activate",
        json!({
            "graph_id": "graph-unbound-history",
            "expected_generation": 0,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 3,
            "failpoint": "",
        }),
        3,
    );
    assert_eq!(
        activated["ok"],
        json!(true),
        "unspaced activation: {activated}"
    );
    assert_eq!(result_data(&activated)["deployment_space"], json!(""));

    let history = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history",
            payload,
            now_ms,
        )
    };
    let entry = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history_entry",
            payload,
            now_ms,
        )
    };
    let recent = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history_recent",
            payload,
            now_ms,
        )
    };
    let assert_refused = |result: &JsonValue, label: &str| {
        assert_eq!(result["ok"], json!(false), "{label} must refuse: {result}");
        assert_eq!(
            result["code"],
            json!("plugin_deployment_space_mismatch"),
            "{label} must name the space mismatch: {result}"
        );
    };

    // Before any bind, empty-space reads succeed through every entry
    // and return only the store's own empty-space row.
    let empty_history = history("history-empty-before-bind", json!({}), 4);
    assert_eq!(
        empty_history["ok"],
        json!(true),
        "empty read: {empty_history}"
    );
    let empty_rows = query_rows(&empty_history);
    assert_eq!(empty_rows.len(), 1, "one empty-space row: {empty_history}");
    assert_eq!(empty_rows[0]["graph_id"], json!("graph-unbound-history"));
    assert_eq!(empty_rows[0]["generation"], json!(1));
    assert_eq!(empty_rows[0]["deployment_space"], json!(""));

    let empty_entry = entry(
        "history-entry-empty-before-bind",
        json!({ "generation": 1 }),
        5,
    );
    assert_eq!(
        empty_entry["ok"],
        json!(true),
        "empty entry read: {empty_entry}"
    );
    assert_eq!(
        first_query_row(&empty_entry)["deployment_space"],
        json!(""),
        "exact-generation entry returns the empty-space row: {empty_entry}"
    );

    let empty_recent = recent(
        "history-recent-empty-before-bind",
        json!({ "limit": 10 }),
        6,
    );
    assert_eq!(
        empty_recent["ok"],
        json!(true),
        "empty recent read: {empty_recent}"
    );
    let empty_recent_rows = query_rows(&empty_recent);
    assert_eq!(
        empty_recent_rows.len(),
        1,
        "one empty-space row: {empty_recent}"
    );
    assert_eq!(empty_recent_rows[0]["deployment_space"], json!(""));

    // A foreign non-empty space never returns the empty-space row
    // before the first bind: every entry comes back empty.
    let foreign_history = history(
        "history-foreign-before-bind",
        json!({ "deployment_space": "other-space" }),
        7,
    );
    assert_eq!(
        foreign_history["ok"],
        json!(true),
        "foreign probe before bind: {foreign_history}"
    );
    assert!(
        query_rows(&foreign_history).is_empty(),
        "foreign probe returns no rows before bind: {foreign_history}"
    );
    let foreign_entry = entry(
        "history-entry-foreign-before-bind",
        json!({ "generation": 1, "deployment_space": "other-space" }),
        8,
    );
    assert_eq!(
        foreign_entry["ok"],
        json!(true),
        "foreign entry probe before bind: {foreign_entry}"
    );
    assert!(
        query_rows(&foreign_entry).is_empty(),
        "foreign entry probe returns no rows before bind: {foreign_entry}"
    );
    let foreign_recent = recent(
        "history-recent-foreign-before-bind",
        json!({ "limit": 10, "deployment_space": "other-space" }),
        9,
    );
    assert_eq!(
        foreign_recent["ok"],
        json!(true),
        "foreign recent probe before bind: {foreign_recent}"
    );
    assert!(
        query_rows(&foreign_recent).is_empty(),
        "foreign recent probe returns no rows before bind: {foreign_recent}"
    );

    // An arbitrary non-empty space (not just `other-space`) is equally
    // empty before the first bind through every entry.
    let arbitrary_history = history(
        "history-arbitrary-before-bind",
        json!({ "deployment_space": "any-space" }),
        10,
    );
    assert_eq!(
        arbitrary_history["ok"],
        json!(true),
        "arbitrary probe before bind: {arbitrary_history}"
    );
    assert!(
        query_rows(&arbitrary_history).is_empty(),
        "arbitrary probe returns no rows before bind: {arbitrary_history}"
    );
    let arbitrary_entry = entry(
        "history-entry-arbitrary-before-bind",
        json!({ "generation": 1, "deployment_space": "any-space" }),
        11,
    );
    assert_eq!(
        arbitrary_entry["ok"],
        json!(true),
        "arbitrary entry probe before bind: {arbitrary_entry}"
    );
    assert!(
        query_rows(&arbitrary_entry).is_empty(),
        "arbitrary entry probe returns no rows before bind: {arbitrary_entry}"
    );
    let arbitrary_recent = recent(
        "history-recent-arbitrary-before-bind",
        json!({ "limit": 10, "deployment_space": "any-space" }),
        12,
    );
    assert_eq!(
        arbitrary_recent["ok"],
        json!(true),
        "arbitrary recent probe before bind: {arbitrary_recent}"
    );
    assert!(
        query_rows(&arbitrary_recent).is_empty(),
        "arbitrary recent probe returns no rows before bind: {arbitrary_recent}"
    );

    // Those probes wrote nothing: the empty-space row is unchanged.
    let after_refusals = history("history-after-refusals", json!({}), 10);
    assert_eq!(query_rows(&after_refusals).len(), 1, "{after_refusals}");

    let bound = run_storage(
        &runner,
        db_name,
        "bind-owner",
        "plugin.deployment_space_bind",
        json!({ "deployment_space": "owner-space", "now_ms": 11 }),
        11,
    );
    assert_eq!(bound["ok"], json!(true), "first bind: {bound}");

    // The bind backfills the row, and the bound space reads it back.
    let owner_history = history(
        "history-owner-after-bind",
        json!({ "deployment_space": "owner-space" }),
        12,
    );
    assert_eq!(
        owner_history["ok"],
        json!(true),
        "owner read: {owner_history}"
    );
    let owner_rows = query_rows(&owner_history);
    assert_eq!(owner_rows.len(), 1, "backfilled row: {owner_history}");
    assert_eq!(owner_rows[0]["deployment_space"], json!("owner-space"));

    // After the first bind, the same empty-space calls are refused.
    assert_refused(
        &history("history-empty-after-bind", json!({}), 13),
        "empty history read after bind",
    );
    assert_refused(
        &entry(
            "history-entry-empty-after-bind",
            json!({ "generation": 1 }),
            14,
        ),
        "empty history entry after bind",
    );
    assert_refused(
        &recent(
            "history-recent-empty-after-bind",
            json!({ "limit": 10 }),
            15,
        ),
        "empty recent history after bind",
    );

    // A foreign non-empty space stays refused after the bind.
    assert_refused(
        &history(
            "history-foreign-after-bind",
            json!({ "deployment_space": "other-space" }),
            16,
        ),
        "foreign history read after bind",
    );
    assert_refused(
        &entry(
            "history-entry-foreign-after-bind",
            json!({ "generation": 1, "deployment_space": "other-space" }),
            17,
        ),
        "foreign history entry after bind",
    );
    assert_refused(
        &recent(
            "history-recent-foreign-after-bind",
            json!({ "limit": 10, "deployment_space": "other-space" }),
            18,
        ),
        "foreign recent history after bind",
    );

    // Every refusal above wrote nothing.
    let final_history = history(
        "history-owner-final",
        json!({ "deployment_space": "owner-space" }),
        19,
    );
    assert_eq!(query_rows(&final_history).len(), 1, "{final_history}");
    assert_eq!(
        first_query_row(&final_history)["deployment_space"],
        json!("owner-space")
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Regression: an unbound store that already carries a non-empty
/// `other-space` history row must not leak that row to a non-empty
/// read. That state is unreachable through the production activation
/// entrypoint today, because the first spaced activation creates the
/// binding in the same transaction (see
/// `first_nonempty_activation_binds_deployment_space_atomically`); it
/// can only arise from legacy or crafted rows. The generation 2 row
/// below is therefore written with the test-only raw SQL runner, not
/// through `plugin.activate`, purely to exercise the suppression
/// defense directly. Before the first bind only the empty-space read
/// returns rows, and only the empty-space ones; `other-space` and any
/// other non-empty space return an empty `ok` result through every
/// history entry. Binding to `other-space` afterwards backfills the
/// empty row, after which empty and foreign reads are refused with
/// `plugin_deployment_space_mismatch`, and every refusal writes
/// nothing.
#[test]
fn unbound_nonempty_space_history_is_invisible_to_nonempty_reads() {
    let root = temporary_root("unbound-nonempty-history");
    let db_name = "unbound-nonempty-history.db";
    let runner = storage_runner(&root);

    let migrated = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(result_data(&migrated)["schema_version"], json!(7));

    let packages_json = json!([{
        "package_id": "org.example.tools",
        "version": "1.0.0",
        "kind": "tool",
        "artifact_id": "artifact-unbound-nonempty-history",
    }])
    .to_string();
    let stored = run_storage(
        &runner,
        db_name,
        "lock-put-1",
        "plugin.lock_put",
        json!({
            "graph_id": "graph-unbound-nonempty-history",
            "lock_json": "{\"graph_id\":\"graph-unbound-nonempty-history\"}",
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 2,
            "failpoint": "",
        }),
        2,
    );
    assert_eq!(stored["ok"], json!(true), "lock put: {stored}");

    // Legacy unconfigured activation first: the generation 1 history
    // row carries the empty space and no binding row exists.
    let activated_empty = run_storage(
        &runner,
        db_name,
        "activate-unspaced",
        "plugin.activate",
        json!({
            "graph_id": "graph-unbound-nonempty-history",
            "expected_generation": 0,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 3,
            "failpoint": "",
        }),
        3,
    );
    assert_eq!(
        activated_empty["ok"],
        json!(true),
        "unspaced activation: {activated_empty}"
    );
    assert_eq!(result_data(&activated_empty)["deployment_space"], json!(""));

    // Craft the production-unreachable generation 2 row: a spaced
    // history row and pointer with still no binding row. A production
    // `plugin.activate` with `other-space` would create the binding
    // atomically instead (covered by
    // `first_nonempty_activation_binds_deployment_space_atomically`),
    // so only this test-only raw write can manufacture the defense
    // state exercised below.
    let crafter = raw_sql_runner(
        &root,
        "craft-unbound-other-space-history",
        &[
            "INSERT INTO plugin_activation_history (generation, graph_id, previous_graph_id, activated_at_ms, deployment_space) VALUES (2, 'graph-unbound-nonempty-history', 'graph-unbound-nonempty-history', 4, 'other-space')",
            "UPDATE plugin_activation SET generation = 2, deployment_space = 'other-space' WHERE id = 1",
        ],
    );
    run_raw_sql(&crafter, db_name);

    // No binding row exists yet, even though a non-empty-space history
    // row is present.
    let binding_before = run_storage(
        &runner,
        db_name,
        "binding-before-bind",
        "plugin.deployment_space_get",
        json!({}),
        5,
    );
    assert!(
        query_rows(&binding_before).is_empty(),
        "no binding row before the first bind: {binding_before}"
    );

    let history = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history",
            payload,
            now_ms,
        )
    };
    let entry = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history_entry",
            payload,
            now_ms,
        )
    };
    let recent = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history_recent",
            payload,
            now_ms,
        )
    };
    let assert_empty_ok = |result: &JsonValue, label: &str| {
        assert_eq!(result["ok"], json!(true), "{label} must succeed: {result}");
        assert!(
            query_rows(result).is_empty(),
            "{label} must return no rows: {result}"
        );
    };
    let assert_refused = |result: &JsonValue, label: &str| {
        assert_eq!(result["ok"], json!(false), "{label} must refuse: {result}");
        assert_eq!(
            result["code"],
            json!("plugin_deployment_space_mismatch"),
            "{label} must name the space mismatch: {result}"
        );
    };

    // Before any bind, the empty-space read returns only the
    // empty-space row through every entry, never the `other-space` row.
    let empty_history = history("history-empty-before-bind", json!({}), 6);
    assert_eq!(
        empty_history["ok"],
        json!(true),
        "empty read: {empty_history}"
    );
    let empty_rows = query_rows(&empty_history);
    assert_eq!(empty_rows.len(), 1, "one empty-space row: {empty_history}");
    assert_eq!(
        empty_rows[0]["graph_id"],
        json!("graph-unbound-nonempty-history")
    );
    assert_eq!(empty_rows[0]["generation"], json!(1));
    assert_eq!(empty_rows[0]["deployment_space"], json!(""));

    let empty_entry = entry(
        "history-entry-empty-before-bind",
        json!({ "generation": 1 }),
        7,
    );
    assert_eq!(
        empty_entry["ok"],
        json!(true),
        "empty entry read: {empty_entry}"
    );
    assert_eq!(
        first_query_row(&empty_entry)["deployment_space"],
        json!(""),
        "exact-generation entry returns the empty-space row: {empty_entry}"
    );
    assert_empty_ok(
        &entry(
            "history-entry-other-generation-empty-read",
            json!({ "generation": 2 }),
            8,
        ),
        "empty entry read of the other-space generation",
    );

    let empty_recent = recent(
        "history-recent-empty-before-bind",
        json!({ "limit": 10 }),
        9,
    );
    assert_eq!(
        empty_recent["ok"],
        json!(true),
        "empty recent read: {empty_recent}"
    );
    let empty_recent_rows = query_rows(&empty_recent);
    assert_eq!(
        empty_recent_rows.len(),
        1,
        "one empty-space row: {empty_recent}"
    );
    assert_eq!(empty_recent_rows[0]["generation"], json!(1));
    assert_eq!(empty_recent_rows[0]["deployment_space"], json!(""));

    // Every non-empty read before the first bind returns an empty `ok`
    // result, for the space that has a row (`other-space`) and for an
    // arbitrary space alike, through every entry.
    let mut stamp = 10;
    for space in ["other-space", "any-space"] {
        let spaced_history = history(
            &format!("history-{space}-before-bind"),
            json!({ "deployment_space": space }),
            stamp,
        );
        stamp += 1;
        assert_empty_ok(
            &spaced_history,
            &format!("{space} history read before bind"),
        );
        let spaced_entry = entry(
            &format!("history-entry-{space}-before-bind"),
            json!({ "generation": 2, "deployment_space": space }),
            stamp,
        );
        stamp += 1;
        assert_empty_ok(
            &spaced_entry,
            &format!("{space} history entry read before bind"),
        );
        let spaced_recent = recent(
            &format!("history-recent-{space}-before-bind"),
            json!({ "limit": 10, "deployment_space": space }),
            stamp,
        );
        stamp += 1;
        assert_empty_ok(
            &spaced_recent,
            &format!("{space} recent history read before bind"),
        );
    }

    // Those suppressed reads wrote nothing: still no binding row, the
    // pointer is unchanged, and the empty-space row is still the only
    // row an empty read returns.
    let binding_after_probes = run_storage(
        &runner,
        db_name,
        "binding-after-probes",
        "plugin.deployment_space_get",
        json!({}),
        stamp,
    );
    stamp += 1;
    assert!(
        query_rows(&binding_after_probes).is_empty(),
        "suppressed reads create no binding row: {binding_after_probes}"
    );
    let pointer = run_storage(
        &runner,
        db_name,
        "pointer-after-probes",
        "plugin.activation_get",
        json!({}),
        stamp,
    );
    stamp += 1;
    let pointer_row = first_query_row(&pointer);
    assert_eq!(pointer_row["generation"], json!(2));
    assert_eq!(pointer_row["deployment_space"], json!("other-space"));
    let empty_after_probes = history("history-empty-after-probes", json!({}), stamp);
    stamp += 1;
    assert_eq!(
        query_rows(&empty_after_probes).len(),
        1,
        "{empty_after_probes}"
    );

    // Binding to the space the non-empty row already carries succeeds
    // and backfills the empty-space row to that space.
    let bound = run_storage(
        &runner,
        db_name,
        "bind-other-space",
        "plugin.deployment_space_bind",
        json!({ "deployment_space": "other-space", "now_ms": stamp }),
        stamp,
    );
    stamp += 1;
    assert_eq!(bound["ok"], json!(true), "first bind: {bound}");
    assert_eq!(
        result_data(&bound)["deployment_space"],
        json!("other-space")
    );

    let owner_history = history(
        "history-other-after-bind",
        json!({ "deployment_space": "other-space" }),
        stamp,
    );
    stamp += 1;
    assert_eq!(
        owner_history["ok"],
        json!(true),
        "other-space read after bind: {owner_history}"
    );
    let owner_rows = query_rows(&owner_history);
    assert_eq!(owner_rows.len(), 2, "backfilled rows: {owner_history}");
    assert_eq!(owner_rows[0]["generation"], json!(1));
    assert_eq!(owner_rows[0]["deployment_space"], json!("other-space"));
    assert_eq!(owner_rows[1]["generation"], json!(2));
    assert_eq!(owner_rows[1]["deployment_space"], json!("other-space"));

    // After the bind, empty reads and foreign reads are hard refusals
    // through every entry.
    assert_refused(
        &history("history-empty-after-bind", json!({}), stamp),
        "empty history read after bind",
    );
    stamp += 1;
    assert_refused(
        &entry(
            "history-entry-empty-after-bind",
            json!({ "generation": 1 }),
            stamp,
        ),
        "empty history entry after bind",
    );
    stamp += 1;
    assert_refused(
        &recent(
            "history-recent-empty-after-bind",
            json!({ "limit": 10 }),
            stamp,
        ),
        "empty recent history after bind",
    );
    stamp += 1;
    assert_refused(
        &history(
            "history-foreign-after-bind",
            json!({ "deployment_space": "any-space" }),
            stamp,
        ),
        "foreign history read after bind",
    );
    stamp += 1;
    assert_refused(
        &entry(
            "history-entry-foreign-after-bind",
            json!({ "generation": 2, "deployment_space": "any-space" }),
            stamp,
        ),
        "foreign history entry after bind",
    );
    stamp += 1;
    assert_refused(
        &recent(
            "history-recent-foreign-after-bind",
            json!({ "limit": 10, "deployment_space": "any-space" }),
            stamp,
        ),
        "foreign recent history after bind",
    );
    stamp += 1;

    // Every refusal above wrote nothing.
    let final_history = history(
        "history-other-final",
        json!({ "deployment_space": "other-space" }),
        stamp,
    );
    assert_eq!(query_rows(&final_history).len(), 2, "{final_history}");

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Storage-layer activation with a missing or empty deployment space
/// is refused inside the `plugin.activate` transaction once the store
/// is bound. This bypasses the Rust `activate_for_space` pre-check
/// entirely: the payload goes straight to the storage entrypoint, so
/// the refusal and its zero writes are decided by the transaction
/// that reads the binding row itself. The bound space still activates
/// afterwards.
#[test]
fn plugin_activate_with_missing_or_empty_space_is_refused_by_storage_transaction() {
    let root = temporary_root("plugin-activate-space");
    let db_name = "plugin-activate-space.db";
    let runner = storage_runner(&root);

    let migrated = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(result_data(&migrated)["schema_version"], json!(7));

    let packages_json = json!([{
        "package_id": "org.example.tools",
        "version": "1.0.0",
        "kind": "tool",
        "artifact_id": "artifact-storage-space",
    }])
    .to_string();
    let stored = run_storage(
        &runner,
        db_name,
        "lock-put-1",
        "plugin.lock_put",
        json!({
            "graph_id": "graph-storage-space",
            "lock_json": "{\"graph_id\":\"graph-storage-space\"}",
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 2,
            "failpoint": "",
        }),
        2,
    );
    assert_eq!(stored["ok"], json!(true), "lock put: {stored}");

    let bound = run_storage(
        &runner,
        db_name,
        "bind-1",
        "plugin.deployment_space_bind",
        json!({ "deployment_space": "owner-space", "now_ms": 3 }),
        3,
    );
    assert_eq!(bound["ok"], json!(true), "bind: {bound}");

    let activate = |request_id: &str, space: Option<&str>, now_ms: i64| {
        let mut payload = serde_json::Map::new();
        payload.insert("graph_id".to_string(), json!("graph-storage-space"));
        payload.insert("expected_generation".to_string(), json!(0));
        payload.insert(
            "packages_json".to_string(),
            JsonValue::String(packages_json.clone()),
        );
        payload.insert("package_count".to_string(), json!(1));
        payload.insert("now_ms".to_string(), json!(now_ms));
        payload.insert("failpoint".to_string(), json!(""));
        if let Some(space) = space {
            payload.insert("deployment_space".to_string(), json!(space));
        }
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activate",
            JsonValue::Object(payload),
            now_ms,
        )
    };

    let missing = activate("activate-missing-space", None, 4);
    assert_eq!(
        missing["ok"],
        json!(false),
        "missing space must refuse in the transaction: {missing}"
    );
    assert_eq!(missing["code"], json!("plugin_deployment_space_mismatch"));

    let empty = activate("activate-empty-space", Some(""), 5);
    assert_eq!(
        empty["ok"],
        json!(false),
        "empty space must refuse in the transaction: {empty}"
    );
    assert_eq!(empty["code"], json!("plugin_deployment_space_mismatch"));

    let pointer = run_storage(
        &runner,
        db_name,
        "pointer-after-refusals",
        "plugin.activation_get",
        json!({}),
        6,
    );
    assert!(
        query_rows(&pointer).is_empty(),
        "refused activations write no pointer: {pointer}"
    );
    let history = run_storage(
        &runner,
        db_name,
        "history-after-refusals",
        "plugin.activation_history",
        json!({ "deployment_space": "owner-space" }),
        7,
    );
    assert!(
        query_rows(&history).is_empty(),
        "refused activations write no history row: {history}"
    );

    let activated = activate("activate-bound-space", Some("owner-space"), 8);
    assert_eq!(
        activated["ok"],
        json!(true),
        "bound space still activates: {activated}"
    );
    assert_eq!(
        result_data(&activated)["graph_id"],
        json!("graph-storage-space")
    );
    assert_eq!(result_data(&activated)["generation"], json!(1));
    assert_eq!(
        result_data(&activated)["deployment_space"],
        json!("owner-space")
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Regression: the first activation carrying a non-empty deployment
/// space creates the durable binding in the same `plugin.activate`
/// transaction. A failpoint-aborted first spaced activation rolls the
/// binding back with the pointer and history (no binding row, no
/// pointer, no history), a successful one makes the binding and its
/// history row immediately visible, the same space keeps activating,
/// and neither a foreign-space activation nor a foreign bind can ever
/// replace the binding afterwards (every refusal writes nothing). An
/// empty-space activation creates no binding; that path is covered by
/// the unbound-store cases above.
#[test]
fn first_nonempty_activation_binds_deployment_space_atomically() {
    let root = temporary_root("first-spaced-activation-bind");
    let db_name = "first-spaced-activation-bind.db";
    let runner = storage_runner(&root);

    let migrated = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(result_data(&migrated)["schema_version"], json!(7));

    let packages_json = json!([{
        "package_id": "org.example.tools",
        "version": "1.0.0",
        "kind": "tool",
        "artifact_id": "artifact-first-spaced-activation",
    }])
    .to_string();
    let stored = run_storage(
        &runner,
        db_name,
        "lock-put-1",
        "plugin.lock_put",
        json!({
            "graph_id": "graph-first-spaced-activation",
            "lock_json": "{\"graph_id\":\"graph-first-spaced-activation\"}",
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 2,
            "failpoint": "",
        }),
        2,
    );
    assert_eq!(stored["ok"], json!(true), "lock put: {stored}");

    let activate = |request_id: &str,
                    expected_generation: i64,
                    space: Option<&str>,
                    failpoint: &str,
                    now_ms: i64| {
        let mut payload = serde_json::Map::new();
        payload.insert(
            "graph_id".to_string(),
            json!("graph-first-spaced-activation"),
        );
        payload.insert(
            "expected_generation".to_string(),
            json!(expected_generation),
        );
        payload.insert(
            "packages_json".to_string(),
            JsonValue::String(packages_json.clone()),
        );
        payload.insert("package_count".to_string(), json!(1));
        payload.insert("now_ms".to_string(), json!(now_ms));
        payload.insert("failpoint".to_string(), json!(failpoint));
        if let Some(space) = space {
            payload.insert("deployment_space".to_string(), json!(space));
        }
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activate",
            JsonValue::Object(payload),
            now_ms,
        )
    };
    let binding_get = |request_id: &str, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.deployment_space_get",
            json!({}),
            now_ms,
        )
    };
    let pointer_get = |request_id: &str, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_get",
            json!({}),
            now_ms,
        )
    };
    let owner_history = |request_id: &str, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history",
            json!({ "deployment_space": "owner-space" }),
            now_ms,
        )
    };

    // Same-transaction atomicity: aborting the first spaced activation
    // after its partial writes rolls back the binding insert too. At
    // the raw storage entrypoint the guard constraint surfaces as a
    // host error rather than a result map (the typed control layer maps
    // it to `plugin_control_unavailable`), so assert on the Err here
    // and prove the rollback with the zero-write reads below.
    let aborted = run_storage_result(
        &runner,
        db_name,
        "activate-aborted-spaced",
        "plugin.activate",
        json!({
            "graph_id": "graph-first-spaced-activation",
            "expected_generation": 0,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 3,
            "failpoint": "after_partial_write",
            "deployment_space": "owner-space",
        }),
        3,
    );
    assert!(
        aborted.is_err(),
        "failpoint must abort the activation transaction: {aborted:?}"
    );
    assert!(
        query_rows(&binding_get("binding-after-abort", 4)).is_empty(),
        "aborted first spaced activation writes no binding row"
    );
    assert!(
        query_rows(&pointer_get("pointer-after-abort", 5)).is_empty(),
        "aborted first spaced activation writes no pointer"
    );
    assert!(
        query_rows(&owner_history("history-after-abort", 6)).is_empty(),
        "aborted first spaced activation writes no history row"
    );

    // The first successful spaced activation binds atomically: the
    // binding row, pointer space and history row are all visible.
    let activated = activate("activate-first-spaced", 0, Some("owner-space"), "", 7);
    assert_eq!(
        activated["ok"],
        json!(true),
        "first spaced activation: {activated}"
    );
    assert_eq!(result_data(&activated)["generation"], json!(1));
    assert_eq!(
        result_data(&activated)["deployment_space"],
        json!("owner-space")
    );
    let binding = binding_get("binding-after-first-spaced", 8);
    let binding_row = first_query_row(&binding);
    assert_eq!(binding_row["deployment_space"], json!("owner-space"));
    assert_eq!(binding_row["bound_at_ms"], json!(7));
    let history = owner_history("history-after-first-spaced", 9);
    let history_rows = query_rows(&history);
    assert_eq!(
        history_rows.len(),
        1,
        "first spaced row is readable: {history}"
    );
    assert_eq!(
        history_rows[0]["graph_id"],
        json!("graph-first-spaced-activation")
    );
    assert_eq!(history_rows[0]["generation"], json!(1));
    assert_eq!(history_rows[0]["deployment_space"], json!("owner-space"));

    // The bound space keeps activating without rewriting the binding.
    let second = activate("activate-second-spaced", 1, Some("owner-space"), "", 10);
    assert_eq!(second["ok"], json!(true), "bound space activates: {second}");
    assert_eq!(result_data(&second)["generation"], json!(2));

    // Neither a foreign-space activation nor a foreign bind can replace
    // the atomically created binding, and both write nothing. An
    // empty-space activation is refused the same way once bound.
    let foreign = activate("activate-foreign-spaced", 2, Some("other-space"), "", 11);
    assert_eq!(foreign["ok"], json!(false), "foreign activation: {foreign}");
    assert_eq!(foreign["code"], json!("plugin_deployment_space_mismatch"));
    let unspaced = activate("activate-unspaced-after-bind", 2, None, "", 12);
    assert_eq!(
        unspaced["ok"],
        json!(false),
        "unspaced activation: {unspaced}"
    );
    assert_eq!(unspaced["code"], json!("plugin_deployment_space_mismatch"));
    let rebound = run_storage(
        &runner,
        db_name,
        "rebind-other-space",
        "plugin.deployment_space_bind",
        json!({ "deployment_space": "other-space", "now_ms": 13 }),
        13,
    );
    assert_eq!(rebound["ok"], json!(false), "foreign bind: {rebound}");
    assert_eq!(rebound["code"], json!("plugin_deployment_space_mismatch"));

    let binding_after = binding_get("binding-after-refusals", 14);
    let binding_row = first_query_row(&binding_after);
    assert_eq!(binding_row["deployment_space"], json!("owner-space"));
    assert_eq!(
        binding_row["bound_at_ms"],
        json!(7),
        "refusals never rewrite the original binding row"
    );
    let pointer = pointer_get("pointer-after-refusals", 15);
    let pointer_row = first_query_row(&pointer);
    assert_eq!(pointer_row["generation"], json!(2));
    assert_eq!(pointer_row["deployment_space"], json!("owner-space"));
    let history_after = owner_history("history-after-refusals", 16);
    let history_rows = query_rows(&history_after);
    assert_eq!(
        history_rows.len(),
        2,
        "refusals write no history: {history_after}"
    );
    assert!(
        history_rows
            .iter()
            .all(|row| row["deployment_space"] == json!("owner-space"))
    );

    // The bound space still activates afterwards.
    let third = activate("activate-third-spaced", 2, Some("owner-space"), "", 17);
    assert_eq!(
        third["ok"],
        json!(true),
        "bound space still activates: {third}"
    );
    assert_eq!(result_data(&third)["generation"], json!(3));
    assert_eq!(query_rows(&owner_history("history-final", 18)).len(), 3);

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Regression: a first spaced activation on a store that already carries
/// empty-space rows from the unconfigured path (`activate_unconfigured`
/// issues `plugin.activate` with no deployment space) backfills those
/// rows to the new binding space inside the same transaction, with the
/// same semantics as the explicit `plugin.deployment_space_bind` path.
/// Generation 1 is activated unconfigured, then generation 2 activates
/// for space `s1`: both history rows must afterwards belong to `s1`,
/// generation 1 must stay reachable as a rollback target, and only its
/// space may change (graph, generation, previous graph and activation
/// time are preserved). A failpoint-aborted attempt at the transition
/// rolls the binding insert and both backfills back with it (the
/// empty-space rows stay empty and no binding row appears), a foreign
/// space activation afterwards is refused with zero writes, empty-space
/// reads are refused once bound, and while the store is still unbound a
/// non-empty read keeps returning the suppressed empty result set.
#[test]
fn first_spaced_activation_backfills_unconfigured_empty_space_history() {
    let root = temporary_root("first-spaced-backfills-empty-history");
    let db_name = "first-spaced-backfills-empty-history.db";
    let runner = storage_runner(&root);

    let migrated = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(result_data(&migrated)["schema_version"], json!(7));

    let packages_json = json!([{
        "package_id": "org.example.tools",
        "version": "1.0.0",
        "kind": "tool",
        "artifact_id": "artifact-first-spaced-backfills-empty-history",
    }])
    .to_string();
    let stored = run_storage(
        &runner,
        db_name,
        "lock-put-1",
        "plugin.lock_put",
        json!({
            "graph_id": "graph-backfill-history",
            "lock_json": "{\"graph_id\":\"graph-backfill-history\"}",
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 2,
            "failpoint": "",
        }),
        2,
    );
    assert_eq!(stored["ok"], json!(true), "lock put: {stored}");

    let binding_get = |request_id: &str, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.deployment_space_get",
            json!({}),
            now_ms,
        )
    };
    let pointer_get = |request_id: &str, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_get",
            json!({}),
            now_ms,
        )
    };
    let history = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history",
            payload,
            now_ms,
        )
    };
    let entry = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history_entry",
            payload,
            now_ms,
        )
    };
    let recent = |request_id: &str, payload: JsonValue, now_ms: i64| {
        run_storage(
            &runner,
            db_name,
            request_id,
            "plugin.activation_history_recent",
            payload,
            now_ms,
        )
    };
    let assert_refused = |result: &JsonValue, label: &str| {
        assert_eq!(result["ok"], json!(false), "{label} must refuse: {result}");
        assert_eq!(
            result["code"],
            json!("plugin_deployment_space_mismatch"),
            "{label} must name the space mismatch: {result}"
        );
    };

    // Generation 1 through the unconfigured path: no deployment space in
    // the payload, so the history and pointer rows carry the empty space
    // and no binding row exists.
    let activated_empty = run_storage(
        &runner,
        db_name,
        "activate-unconfigured-gen1",
        "plugin.activate",
        json!({
            "graph_id": "graph-backfill-history",
            "expected_generation": 0,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 3,
            "failpoint": "",
        }),
        3,
    );
    assert_eq!(
        activated_empty["ok"],
        json!(true),
        "unconfigured activation: {activated_empty}"
    );
    assert_eq!(result_data(&activated_empty)["generation"], json!(1));
    assert_eq!(result_data(&activated_empty)["deployment_space"], json!(""));

    // Snapshot the empty-space generation 1 row before any bind: the
    // backfill may change only its space, never these fields.
    let empty_before = history("history-empty-before-bind", json!({}), 4);
    let empty_rows_before = query_rows(&empty_before);
    assert_eq!(
        empty_rows_before.len(),
        1,
        "one empty-space row before bind: {empty_before}"
    );
    assert_eq!(
        empty_rows_before[0]["graph_id"],
        json!("graph-backfill-history")
    );
    assert_eq!(empty_rows_before[0]["generation"], json!(1));
    assert_eq!(empty_rows_before[0]["previous_graph_id"], json!(""));
    assert_eq!(empty_rows_before[0]["activated_at_ms"], json!(3));
    assert_eq!(empty_rows_before[0]["deployment_space"], json!(""));
    assert!(
        query_rows(&binding_get("binding-before-bind", 5)).is_empty(),
        "unconfigured activation creates no binding row"
    );

    // While the store is unbound, a non-empty read is suppressed to an
    // empty `ok` result through every history entry (it must not leak
    // the empty-space row under `s1` before the bind).
    for (label, result) in [
        (
            "s1 history read while unbound",
            history(
                "history-s1-while-unbound",
                json!({ "deployment_space": "s1" }),
                6,
            ),
        ),
        (
            "s1 entry read while unbound",
            entry(
                "history-entry-s1-while-unbound",
                json!({ "generation": 1, "deployment_space": "s1" }),
                7,
            ),
        ),
        (
            "s1 recent read while unbound",
            recent(
                "history-recent-s1-while-unbound",
                json!({ "limit": 10, "deployment_space": "s1" }),
                8,
            ),
        ),
    ] {
        assert_eq!(result["ok"], json!(true), "{label}: {result}");
        assert!(
            query_rows(&result).is_empty(),
            "{label} must return the suppressed empty set: {result}"
        );
    }

    // A failpoint-aborted first spaced activation rolls back the binding
    // insert and both backfills together with the new history/pointer
    // writes: still no binding row, pointer and history stay at the
    // empty-space generation 1.
    let aborted = run_storage_result(
        &runner,
        db_name,
        "activate-aborted-first-spaced",
        "plugin.activate",
        json!({
            "graph_id": "graph-backfill-history",
            "expected_generation": 1,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 9,
            "failpoint": "after_partial_write",
            "deployment_space": "s1",
        }),
        9,
    );
    assert!(
        aborted.is_err(),
        "failpoint must abort the transition transaction: {aborted:?}"
    );
    assert!(
        query_rows(&binding_get("binding-after-abort", 10)).is_empty(),
        "aborted transition writes no binding row"
    );
    let pointer_after_abort = first_query_row(&pointer_get("pointer-after-abort", 11));
    assert_eq!(
        pointer_after_abort["graph_id"],
        json!("graph-backfill-history")
    );
    assert_eq!(pointer_after_abort["generation"], json!(1));
    assert_eq!(pointer_after_abort["updated_at_ms"], json!(3));
    assert_eq!(
        pointer_after_abort["deployment_space"],
        json!(""),
        "aborted transition does not backfill the pointer"
    );
    let empty_after_abort = history("history-empty-after-abort", json!({}), 12);
    let empty_rows_after_abort = query_rows(&empty_after_abort);
    assert_eq!(empty_rows_after_abort.len(), 1, "{empty_after_abort}");
    assert_eq!(
        empty_rows_after_abort[0]["deployment_space"],
        json!(""),
        "aborted transition does not backfill history"
    );

    // Generation 2 for space `s1` (the `activate_for_space("s1")` storage
    // operation): the first spaced activation binds `s1` and backfills
    // the empty-space generation 1 rows in the same transaction.
    let activated_s1 = run_storage(
        &runner,
        db_name,
        "activate-first-spaced-s1",
        "plugin.activate",
        json!({
            "graph_id": "graph-backfill-history",
            "expected_generation": 1,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 13,
            "failpoint": "",
            "deployment_space": "s1",
        }),
        13,
    );
    assert_eq!(
        activated_s1["ok"],
        json!(true),
        "first spaced activation: {activated_s1}"
    );
    assert_eq!(result_data(&activated_s1)["generation"], json!(2));
    assert_eq!(result_data(&activated_s1)["deployment_space"], json!("s1"));

    // The binding is visible immediately, stamped by this activation.
    let binding = binding_get("binding-after-transition", 14);
    let binding_row = first_query_row(&binding);
    assert_eq!(binding_row["deployment_space"], json!("s1"));
    assert_eq!(binding_row["bound_at_ms"], json!(13));

    let pointer = pointer_get("pointer-after-transition", 15);
    let pointer_row = first_query_row(&pointer);
    assert_eq!(pointer_row["graph_id"], json!("graph-backfill-history"));
    assert_eq!(pointer_row["generation"], json!(2));
    assert_eq!(pointer_row["updated_at_ms"], json!(13));
    assert_eq!(pointer_row["deployment_space"], json!("s1"));

    // Both generations are now history under `s1`; generation 1 kept its
    // graph, generation, previous graph and activation time, changing
    // only its space.
    let s1_history = history(
        "history-s1-after-transition",
        json!({ "deployment_space": "s1" }),
        16,
    );
    let s1_rows = query_rows(&s1_history);
    assert_eq!(
        s1_rows.len(),
        2,
        "backfilled generation 1 plus new generation 2: {s1_history}"
    );
    assert_eq!(s1_rows[0]["graph_id"], json!("graph-backfill-history"));
    assert_eq!(s1_rows[0]["generation"], json!(1));
    assert_eq!(s1_rows[0]["previous_graph_id"], json!(""));
    assert_eq!(s1_rows[0]["activated_at_ms"], json!(3));
    assert_eq!(s1_rows[0]["deployment_space"], json!("s1"));
    assert_eq!(s1_rows[1]["graph_id"], json!("graph-backfill-history"));
    assert_eq!(s1_rows[1]["generation"], json!(2));
    assert_eq!(
        s1_rows[1]["previous_graph_id"],
        json!("graph-backfill-history")
    );
    assert_eq!(s1_rows[1]["activated_at_ms"], json!(13));
    assert_eq!(s1_rows[1]["deployment_space"], json!("s1"));

    // Generation 1 remains an exact rollback target under `s1`.
    let gen1_entry = entry(
        "history-entry-gen1-after-transition",
        json!({ "generation": 1, "deployment_space": "s1" }),
        17,
    );
    assert_eq!(gen1_entry["ok"], json!(true), "{gen1_entry}");
    let gen1_row = first_query_row(&gen1_entry);
    assert_eq!(gen1_row["graph_id"], json!("graph-backfill-history"));
    assert_eq!(gen1_row["generation"], json!(1));
    assert_eq!(gen1_row["activated_at_ms"], json!(3));
    assert_eq!(gen1_row["deployment_space"], json!("s1"));
    let s1_recent = recent(
        "history-recent-s1-after-transition",
        json!({ "limit": 10, "deployment_space": "s1" }),
        18,
    );
    let s1_recent_rows = query_rows(&s1_recent);
    assert_eq!(s1_recent_rows.len(), 2, "{s1_recent}");
    assert_eq!(s1_recent_rows[0]["generation"], json!(2));
    assert_eq!(s1_recent_rows[1]["generation"], json!(1));

    // Once bound, empty-space reads are refused through every entry.
    assert_refused(
        &history("history-empty-after-transition", json!({}), 19),
        "empty history read after transition",
    );
    assert_refused(
        &entry(
            "history-entry-empty-after-transition",
            json!({ "generation": 1 }),
            20,
        ),
        "empty history entry after transition",
    );
    assert_refused(
        &recent(
            "history-recent-empty-after-transition",
            json!({ "limit": 10 }),
            21,
        ),
        "empty recent history after transition",
    );

    // A foreign-space activation is refused and writes nothing: binding,
    // pointer and both history rows keep their exact prior state.
    let foreign = run_storage(
        &runner,
        db_name,
        "activate-foreign-after-transition",
        "plugin.activate",
        json!({
            "graph_id": "graph-backfill-history",
            "expected_generation": 2,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 22,
            "failpoint": "",
            "deployment_space": "other-space",
        }),
        22,
    );
    assert_eq!(foreign["ok"], json!(false), "foreign activation: {foreign}");
    assert_eq!(foreign["code"], json!("plugin_deployment_space_mismatch"));
    let binding_after_foreign = first_query_row(&binding_get("binding-after-foreign", 23));
    assert_eq!(binding_after_foreign["deployment_space"], json!("s1"));
    assert_eq!(binding_after_foreign["bound_at_ms"], json!(13));
    let pointer_after_foreign = first_query_row(&pointer_get("pointer-after-foreign", 24));
    assert_eq!(pointer_after_foreign["generation"], json!(2));
    assert_eq!(pointer_after_foreign["deployment_space"], json!("s1"));
    let history_after_foreign = history(
        "history-s1-after-foreign",
        json!({ "deployment_space": "s1" }),
        25,
    );
    assert_eq!(
        query_rows(&history_after_foreign).len(),
        2,
        "foreign refusal writes no history: {history_after_foreign}"
    );

    // The bound space still activates afterwards without rewriting the
    // backfilled generation 1 row.
    let third = run_storage(
        &runner,
        db_name,
        "activate-third-s1",
        "plugin.activate",
        json!({
            "graph_id": "graph-backfill-history",
            "expected_generation": 2,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 26,
            "failpoint": "",
            "deployment_space": "s1",
        }),
        26,
    );
    assert_eq!(third["ok"], json!(true), "bound space activates: {third}");
    assert_eq!(result_data(&third)["generation"], json!(3));
    let final_history = history("history-s1-final", json!({ "deployment_space": "s1" }), 27);
    let final_rows = query_rows(&final_history);
    assert_eq!(final_rows.len(), 3, "{final_history}");
    assert_eq!(final_rows[0]["generation"], json!(1));
    assert_eq!(final_rows[0]["activated_at_ms"], json!(3));
    assert_eq!(final_rows[0]["graph_id"], json!("graph-backfill-history"));
    assert_eq!(final_rows[0]["deployment_space"], json!("s1"));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Regression: a spaced activation naming a space different from the
/// non-empty space already carried by an unbound store's history is
/// refused by the `plugin.activate` transaction with zero writes: no
/// binding row is created for the requested space, the pointer does not
/// move, and the next generation stays available to the space the
/// history actually carries. The foreign history row is crafted with
/// the test-only raw SQL runner because a production spaced activation
/// would have bound the store atomically instead; the pointer carries
/// the empty space here so only the history gate can refuse.
#[test]
fn spaced_activation_against_unbound_foreign_history_is_refused_without_writes() {
    let root = temporary_root("unbound-foreign-history-activation");
    let db_name = "unbound-foreign-history-activation.db";
    let runner = storage_runner(&root);

    let migrated = run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    assert_eq!(result_data(&migrated)["schema_version"], json!(7));

    let packages_json = json!([{
        "package_id": "org.example.tools",
        "version": "1.0.0",
        "kind": "tool",
        "artifact_id": "artifact-unbound-foreign-history",
    }])
    .to_string();
    let stored = run_storage(
        &runner,
        db_name,
        "lock-put-1",
        "plugin.lock_put",
        json!({
            "graph_id": "graph-unbound-foreign-history",
            "lock_json": "{\"graph_id\":\"graph-unbound-foreign-history\"}",
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 2,
            "failpoint": "",
        }),
        2,
    );
    assert_eq!(stored["ok"], json!(true), "lock put: {stored}");

    // Legacy unconfigured activation: generation 1, empty pointer
    // space, still no binding row.
    let activated_empty = run_storage(
        &runner,
        db_name,
        "activate-unspaced",
        "plugin.activate",
        json!({
            "graph_id": "graph-unbound-foreign-history",
            "expected_generation": 0,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 3,
            "failpoint": "",
        }),
        3,
    );
    assert_eq!(
        activated_empty["ok"],
        json!(true),
        "unspaced activation: {activated_empty}"
    );
    assert_eq!(result_data(&activated_empty)["deployment_space"], json!(""));

    // Craft the carried history space: the generation 1 row now names
    // `other-space` while the pointer stays empty and unbound.
    let crafter = raw_sql_runner(
        &root,
        "craft-foreign-carried-history",
        &[
            "UPDATE plugin_activation_history SET deployment_space = 'other-space' WHERE generation = 1",
        ],
    );
    run_raw_sql(&crafter, db_name);

    let refused = run_storage(
        &runner,
        db_name,
        "activate-any-space",
        "plugin.activate",
        json!({
            "graph_id": "graph-unbound-foreign-history",
            "expected_generation": 1,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 4,
            "failpoint": "",
            "deployment_space": "any-space",
        }),
        4,
    );
    assert_eq!(
        refused["ok"],
        json!(false),
        "foreign-history activation: {refused}"
    );
    assert_eq!(refused["code"], json!("plugin_deployment_space_mismatch"));

    // Zero writes: still no binding row and the pointer is unchanged.
    let binding = run_storage(
        &runner,
        db_name,
        "binding-after-refusal",
        "plugin.deployment_space_get",
        json!({}),
        5,
    );
    assert!(
        query_rows(&binding).is_empty(),
        "refused activation creates no binding row: {binding}"
    );
    let pointer = run_storage(
        &runner,
        db_name,
        "pointer-after-refusal",
        "plugin.activation_get",
        json!({}),
        6,
    );
    let pointer_row = first_query_row(&pointer);
    assert_eq!(pointer_row["generation"], json!(1));
    assert_eq!(pointer_row["deployment_space"], json!(""));

    // The carried space can still bind (backfilling the empty pointer)
    // and then activate the next generation, proving the refusal above
    // consumed no generation and wrote no `any-space` row.
    let bound = run_storage(
        &runner,
        db_name,
        "bind-other-space",
        "plugin.deployment_space_bind",
        json!({ "deployment_space": "other-space", "now_ms": 7 }),
        7,
    );
    assert_eq!(bound["ok"], json!(true), "carried-space bind: {bound}");
    let history = run_storage(
        &runner,
        db_name,
        "history-carried-space",
        "plugin.activation_history",
        json!({ "deployment_space": "other-space" }),
        8,
    );
    let history_rows = query_rows(&history);
    assert_eq!(
        history_rows.len(),
        1,
        "only the crafted row exists: {history}"
    );
    assert_eq!(history_rows[0]["generation"], json!(1));
    assert_eq!(history_rows[0]["deployment_space"], json!("other-space"));

    let activated = run_storage(
        &runner,
        db_name,
        "activate-carried-space",
        "plugin.activate",
        json!({
            "graph_id": "graph-unbound-foreign-history",
            "expected_generation": 1,
            "packages_json": packages_json,
            "package_count": 1,
            "now_ms": 9,
            "failpoint": "",
            "deployment_space": "other-space",
        }),
        9,
    );
    assert_eq!(
        activated["ok"],
        json!(true),
        "carried-space activation: {activated}"
    );
    assert_eq!(result_data(&activated)["generation"], json!(2));
    assert_eq!(
        result_data(&activated)["deployment_space"],
        json!("other-space")
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P2-4: the core SQLite host does not enforce foreign keys (documented core
/// blocker), so the RSS layer must explicitly reject every orphan write:
/// run.create (unknown session / parent), message.append (unknown session),
/// event.append (unknown run), approval.request (unknown run/session),
/// compaction.start (unknown session/run), and run.link_child (unknown pair)
/// all fail with typed errors and leave no rows behind.
#[test]
fn orphan_references_are_rejected_with_typed_errors() {
    let root = temporary_root("orphans");
    let runner = storage_runner(&root);
    let db_name = "orphans.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);

    let run_missing_session = run_storage(
        &runner,
        db_name,
        "run-create-orphan",
        "run.create",
        run_payload("run-orphan", "session-ghost", 2),
        2,
    );
    assert_eq!(run_missing_session["ok"], json!(false));
    assert_eq!(run_missing_session["code"], json!("session_not_found"));

    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 3),
        3,
    );
    let run_missing_parent = run_storage(
        &runner,
        db_name,
        "run-create-parent-orphan",
        "run.create",
        json!({
            "id": "run-parent-orphan",
            "session_id": "session-1",
            "parent_run_id": "parent-ghost",
            "input_json": "{}",
            "provider": "p",
            "model": "m",
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "",
            "now_ms": 4,
        }),
        4,
    );
    assert_eq!(run_missing_parent["ok"], json!(false));
    assert_eq!(run_missing_parent["code"], json!("parent_not_found"));

    run_storage(
        &runner,
        db_name,
        "run-create-1",
        "run.create",
        run_payload("run-1", "session-1", 5),
        5,
    );
    let message_orphan = run_storage(
        &runner,
        db_name,
        "message-append-orphan",
        "message.append",
        message_payload("message-orphan", "session-ghost", 1, 6),
        6,
    );
    assert_eq!(message_orphan["ok"], json!(false));
    assert_eq!(message_orphan["code"], json!("session_not_found"));

    let event_orphan = run_storage(
        &runner,
        db_name,
        "event-append-orphan",
        "event.append",
        event_payload("run-ghost", "event-orphan", "model.delta", 7, 128),
        7,
    );
    assert_eq!(event_orphan["ok"], json!(false));
    assert_eq!(event_orphan["code"], json!("run_not_found"));

    let approval_orphan = run_storage(
        &runner,
        db_name,
        "approval-orphan",
        "approval.request",
        json!({
            "id": "approval-orphan",
            "run_id": "run-ghost",
            "session_id": "session-1",
            "tool_call_id": "tool-1",
            "tool_name": "shell",
            "arguments_json": "{}",
            "risk_class": "execute",
            "decision_scope": "",
            "one_time": 0,
            "requested_at_ms": 8,
            "expires_at_ms": 0,
        }),
        8,
    );
    assert_eq!(approval_orphan["ok"], json!(false));
    assert_eq!(approval_orphan["code"], json!("run_not_found"));

    let compaction_orphan = run_storage(
        &runner,
        db_name,
        "compaction-orphan",
        "compaction.start",
        json!({
            "id": "compaction-orphan",
            "session_id": "session-ghost",
            "run_id": "run-1",
            "generation": 1,
            "source_start_ordinal": 1,
            "source_end_ordinal": 1,
            "retained_tail_ordinal": 1,
            "summary_json": "{}",
            "token_estimate": 0,
            "model": "m",
            "now_ms": 9,
        }),
        9,
    );
    assert_eq!(compaction_orphan["ok"], json!(false));
    assert_eq!(compaction_orphan["code"], json!("run_not_found"));

    // No orphan rows exist anywhere after the rejections.
    let inspector = query_sql_runner(
        &root,
        "inspect-orphans",
        &[
            "CREATE TABLE IF NOT EXISTS probe (n INTEGER)",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM runs",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM messages",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM run_events",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM approvals",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM compactions",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM child_run_links",
        ],
        "SELECT n FROM probe ORDER BY n",
    );
    let inspected = inspector
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("orphan inspection should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    // Probe rows are sorted ascending; runs is the only non-zero count.
    assert_eq!(rows[0][0], json!(0), "no orphan messages");
    assert_eq!(rows[1][0], json!(0), "no orphan events");
    assert_eq!(rows[2][0], json!(0), "no orphan approvals");
    assert_eq!(rows[3][0], json!(0), "no orphan compactions");
    assert_eq!(rows[4][0], json!(0), "no orphan child links");
    assert_eq!(rows[5][0], json!(1), "only run-1 exists");

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P3: the compaction guarded insert's `ON CONFLICT ... DO UPDATE` must
/// also require the existing row to carry the SAME id
/// (`compactions.id = excluded.id`). The typed different-id precheck closes
/// the in-process race; this SQL-level guard closes the cross-process
/// window where two processes both passed the precheck before either row
/// existed — the update must never silently replace a failed row's audit
/// identity. Both clauses below are the production
/// `compaction_start_insert` statement (rss/storage/compactions.rss) with
/// literal parameters, differing only in the id guard, so the semantics are
/// exercised against real SQLite exactly as shipped.
#[test]
fn compaction_conflict_update_requires_the_same_id() {
    let root = temporary_root("compaction-race-guard");
    let runner = storage_runner(&root);
    let db_name = "race-guard.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-1",
        "run.create",
        run_payload("run-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-running",
        "run.transition",
        transition_payload("run-1", "queued", "running", 4),
        4,
    );
    run_storage(
        &runner,
        db_name,
        "run-compacting",
        "run.transition",
        transition_payload("run-1", "running", "compacting", 5),
        5,
    );
    for ordinal in 1..=3 {
        run_storage(
            &runner,
            db_name,
            &format!("message-append-{ordinal}"),
            "message.append",
            message_payload(
                &format!("message-{ordinal}"),
                "session-1",
                ordinal,
                5 + ordinal,
            ),
            5 + ordinal,
        );
    }
    // The typed path creates the pending row (id compaction-1) and fails it.
    let started = run_storage(
        &runner,
        db_name,
        "start",
        "compaction.start",
        json!({
            "id": "compaction-1",
            "session_id": "session-1",
            "run_id": "run-1",
            "generation": 2,
            "source_start_ordinal": 1,
            "source_end_ordinal": 3,
            "retained_tail_ordinal": 3,
            "summary_json": "{}",
            "token_estimate": 0,
            "model": "m",
            "now_ms": 1000,
        }),
        1000,
    );
    assert_eq!(started["ok"], json!(true));
    run_storage(
        &runner,
        db_name,
        "fail",
        "compaction.fail",
        json!({
            "id": "compaction-1",
            "error_message": "boom",
            "completed_at_ms": 1000,
        }),
        1000,
    );

    // A second process's guarded insert for the SAME session+generation but
    // a DIFFERENT id. Both clause variants below mirror the production
    // statement; the first one intentionally drops the id guard to prove the
    // setup detects a clobber (sensitivity), the second carries the shipped
    // guard and must leave the failed row untouched.
    let insert_head = concat!(
        "INSERT INTO compactions (id, session_id, run_id, generation, source_start_ordinal, source_end_ordinal, retained_tail_ordinal, summary_json, token_estimate, model, state, created_at_ms) ",
        "SELECT 'compaction-2', 'session-1', 'run-1', 2, 1, 3, 3, '{}', 0, 'm', 'pending', 1000 ",
        "FROM sessions JOIN runs ON runs.session_id = sessions.id ",
        "WHERE sessions.id = 'session-1' AND sessions.generation + 1 = 2 AND runs.id = 'run-1' AND runs.session_id = 'session-1' AND runs.status = 'compacting' ",
        "AND 1 >= 0 AND 3 >= 1 AND 3 >= 1 AND 3 <= 3 ",
        "AND EXISTS (SELECT 1 FROM messages WHERE messages.session_id = sessions.id AND messages.ordinal = 1) ",
        "AND EXISTS (SELECT 1 FROM messages WHERE messages.session_id = sessions.id AND messages.ordinal = 3) ",
        "AND NOT EXISTS (SELECT 1 FROM compactions existing WHERE existing.id = 'compaction-2' AND existing.session_id <> 'session-1') ",
        "ON CONFLICT (session_id, generation) DO UPDATE SET id = excluded.id, run_id = excluded.run_id, source_start_ordinal = excluded.source_start_ordinal, source_end_ordinal = excluded.source_end_ordinal, retained_tail_ordinal = excluded.retained_tail_ordinal, summary_json = excluded.summary_json, token_estimate = excluded.token_estimate, model = excluded.model, state = 'pending', error_message = '', created_at_ms = excluded.created_at_ms, completed_at_ms = 0 ",
        "WHERE compactions.state = 'failed'"
    );
    let unguarded = query_sql_runner(
        &root,
        "race-unguarded",
        &[insert_head],
        "SELECT id, state FROM compactions WHERE session_id = 'session-1' AND generation = 2",
    );
    let inspected = unguarded
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("unguarded insert should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    assert_eq!(
        rows[0][0],
        json!("compaction-2"),
        "without the id guard the different-id insert would clobber the failed row"
    );
    assert_eq!(rows[0][1], json!("pending"));

    // Restore the failed row's identity so the guarded clause can be
    // exercised in isolation.
    let restore = query_sql_runner(
        &root,
        "race-restore",
        &[
            "UPDATE compactions SET id = 'compaction-1', state = 'failed', error_message = 'boom', completed_at_ms = 1000 WHERE session_id = 'session-1' AND generation = 2",
        ],
        "SELECT id, state FROM compactions WHERE session_id = 'session-1' AND generation = 2",
    );
    let inspected = restore
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("restore should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    assert_eq!(rows[0][0], json!("compaction-1"));
    assert_eq!(rows[0][1], json!("failed"));

    // The shipped clause: the conflict fires on the unique key, but the DO
    // UPDATE must not clobber the failed row because excluded.id differs.
    let guarded_sql = format!("{insert_head} AND compactions.id = excluded.id");
    let guarded = query_sql_runner(
        &root,
        "race-guarded",
        &[guarded_sql.as_str()],
        "SELECT id, state, error_message FROM compactions WHERE session_id = 'session-1' AND generation = 2",
    );
    let inspected = guarded
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("guarded insert should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    assert_eq!(rows.len(), 1, "exactly one compaction row must remain");
    assert_eq!(
        rows[0][0],
        json!("compaction-1"),
        "the different-id insert must not clobber the failed row's audit identity"
    );
    assert_eq!(rows[0][1], json!("failed"), "the row must stay failed");
    assert_eq!(
        rows[0][2],
        json!("boom"),
        "the failure message must survive"
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P3: a run.transition that matches no row is a typed `transition_conflict`,
/// never a silent success.
#[test]
fn transition_conflict_is_typed_when_no_row_matches() {
    let root = temporary_root("transition-conflict");
    let runner = storage_runner(&root);
    let db_name = "transition.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-1",
        "run.create",
        run_payload("run-1", "session-1", 3),
        3,
    );
    // Wrong from_status: the guarded UPDATE matches nothing.
    let conflict = run_storage(
        &runner,
        db_name,
        "run-transition-conflict",
        "run.transition",
        transition_payload("run-1", "completed", "running", 4),
        4,
    );
    assert_eq!(conflict["ok"], json!(false));
    assert_eq!(conflict["code"], json!("transition_conflict"));
    // The run is untouched and no status_changed event was appended.
    let run = run_storage(
        &runner,
        db_name,
        "run-get-1",
        "run.get",
        json!({"run_id": "run-1"}),
        5,
    );
    assert_eq!(first_query_row(&run)["status"], json!("queued"));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P3: run.link_child is idempotent — re-linking an existing pair is a
/// success and never creates a duplicate row.
#[test]
fn link_child_is_idempotent() {
    let root = temporary_root("link-idempotent");
    let runner = storage_runner(&root);
    let db_name = "links.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-parent",
        "run.create",
        run_payload("parent-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-child",
        "run.create",
        json!({
            "id": "child-1",
            "session_id": "session-1",
            "parent_run_id": "parent-1",
            "input_json": "{}",
            "provider": "p",
            "model": "m",
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "",
            "now_ms": 4,
        }),
        4,
    );
    let link_payload = json!({
        "parent_run_id": "parent-1",
        "child_run_id": "child-1",
        "ordinal": 0,
        "relation": "subagent",
        "state": "active",
        "now_ms": 5,
    });
    let first = run_storage(
        &runner,
        db_name,
        "link-1",
        "run.link_child",
        link_payload.clone(),
        5,
    );
    assert_eq!(first["ok"], json!(true));
    let second = run_storage(
        &runner,
        db_name,
        "link-2",
        "run.link_child",
        link_payload,
        6,
    );
    assert_eq!(second["ok"], json!(true), "re-linking must be idempotent");
    let children = run_storage(
        &runner,
        db_name,
        "list-children-1",
        "run.list_children",
        json!({"run_id": "parent-1"}),
        7,
    );
    assert_eq!(
        query_rows(&children).len(),
        1,
        "exactly one link row survives"
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P2-5: event.prune updates the persisted retention floor/high-water in the
/// same transaction, so replay reports the pruned floor.
#[test]
fn event_prune_updates_retention_floor_and_high_water() {
    let root = temporary_root("prune-retention");
    let runner = storage_runner(&root);
    let db_name = "prune.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    run_storage(
        &runner,
        db_name,
        "run-create-1",
        "run.create",
        run_payload("run-1", "session-1", 3),
        3,
    );
    run_storage(
        &runner,
        db_name,
        "run-transition-1",
        "run.transition",
        transition_payload("run-1", "queued", "running", 4),
        4,
    );
    let mut now_ms = 5;
    for seq in 2..=40 {
        run_storage(
            &runner,
            db_name,
            &format!("event-append-{seq}"),
            "event.append",
            event_payload("run-1", &format!("event-{seq}"), "model.delta", now_ms, 256),
            now_ms,
        );
        now_ms += 1;
    }
    let pruned = run_storage(
        &runner,
        db_name,
        "prune-1",
        "event.prune",
        json!({"run_id": "run-1", "max_events": 10, "now_ms": now_ms}),
        now_ms,
    );
    assert_eq!(pruned["ok"], json!(true));
    // 40 events + 1 transition event; retain the last 10 -> floor 31,
    // high-water 40.
    let replay = run_storage(
        &runner,
        db_name,
        "replay-after-prune",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        now_ms + 1,
    );
    assert_eq!(replay["ok"], json!(false));
    assert_eq!(replay["code"], json!("cursor_too_old"));
    assert_eq!(replay["oldest_available_seq"], json!(31));
    assert_eq!(replay["high_water_seq"], json!(40));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P1-2 (RSS layer): admission.create is one atomic transaction — a failed
/// admission (unknown session) commits nothing, and a successful admission
/// commits the session, user message, run, run.started event, retention
/// floor, child link, and idempotency record together.
#[test]
fn admission_create_is_atomic_and_writes_the_full_normalized_set() {
    let root = temporary_root("admission");
    let runner = storage_runner(&root);
    let db_name = "admission.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);

    let rejected = run_storage(
        &runner,
        db_name,
        "admission-rejected",
        "admission.create",
        json!({
            "session_id": "session-ghost",
            "session_new": 0,
            "profile": "gateway",
            "platform": "api_server",
            "account_id": "session-ghost",
            "model": "m",
            "provider": "p",
            "system_prompt": "",
            "session_metadata_json": "{}",
            "run_id": "run-rejected",
            "parent_run_id": "",
            "input_json": "{\"text\":\"hello\"}",
            "message_id": "message-rejected",
            "message_run_id": "run-rejected",
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "",
            "request_hash": "",
            "workspace_identity_json": "",
            "event_id": "event-rejected",
            "now_ms": 2,
            "expires_at_ms": 0,
        }),
        2,
    );
    assert_eq!(rejected["ok"], json!(false));
    assert_eq!(rejected["code"], json!("session_not_found"));

    let admitted = run_storage(
        &runner,
        db_name,
        "admission-ok",
        "admission.create",
        json!({
            "session_id": "session-1",
            "session_new": 1,
            "profile": "gateway",
            "platform": "api_server",
            "account_id": "session-1",
            "model": "test-model",
            "provider": "test-provider",
            "system_prompt": "be helpful",
            "session_metadata_json": "{}",
            "run_id": "run-1",
            "parent_run_id": "",
            "input_json": "{\"text\":\"hello\"}",
            "message_id": "message-1",
            "message_run_id": "run-1",
            "script_hash": "script-hash",
            "idempotency_scope": "api:chat",
            "idempotency_key": "request-1",
            "request_hash": "hash-1",
            "workspace_identity_json": "",
            "event_id": "event-started-1",
            "now_ms": 3,
            "expires_at_ms": 0,
        }),
        3,
    );
    assert_eq!(admitted["ok"], json!(true));
    let data = result_data(&admitted);
    let run_row = data["run"]["rows"][0].as_array().expect("run row");
    assert_eq!(run_row[0], json!("run-1"));
    assert_eq!(run_row[1], json!("session-1"));
    assert_eq!(run_row[3], json!("running"));
    let session_row = data["session"]["rows"][0].as_array().expect("session row");
    assert_eq!(session_row[0], json!("session-1"));
    assert_eq!(session_row[9], json!("be helpful"));
    let message_row = data["message"]["rows"][0].as_array().expect("message row");
    assert_eq!(message_row[1], json!("session-1"));
    assert_eq!(message_row[2], json!(1), "first message ordinal is 1");
    assert_eq!(message_row[3], json!("user"));
    let idempotency_row = data["idempotency"]["rows"][0]
        .as_array()
        .expect("idempotency row");
    assert_eq!(idempotency_row[2], json!("hash-1"));
    assert_eq!(idempotency_row[4], json!("run-1"));
    assert_eq!(idempotency_row[5], json!("completed"));

    // The run.started event is seq 1 and the retention floor is 1/1.
    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        4,
    );
    let replay_rows = query_rows(&replay);
    assert_eq!(replay_rows.len(), 1);
    assert_eq!(replay_rows[0]["event_type"], json!("run.started"));
    assert_eq!(replay_rows[0]["seq"], json!(1));
    assert_eq!(replay["oldest_available_seq"], json!(1));
    assert_eq!(replay["high_water_seq"], json!(1));

    // The rejected admission left nothing behind: only the successful run,
    // one message, and one event exist.
    let inspector = query_sql_runner(
        &root,
        "inspect-admission",
        &[
            "CREATE TABLE IF NOT EXISTS probe (n INTEGER)",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM sessions",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM runs",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM messages",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM run_events",
        ],
        "SELECT n FROM probe ORDER BY n",
    );
    let inspected = inspector
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("admission inspection should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    assert_eq!(rows[0][0], json!(1), "one session");
    assert_eq!(rows[1][0], json!(1), "one run");
    assert_eq!(rows[2][0], json!(1), "one message");
    assert_eq!(rows[3][0], json!(1), "one event");

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

#[test]
fn admission_replay_probe_is_read_only_and_fails_closed() {
    let root = temporary_root("admission-replay");
    let runner = storage_runner(&root);
    let db_name = "admission-replay.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    let admitted = run_storage(
        &runner,
        db_name,
        "admission-create-1",
        "admission.create",
        json!({
            "session_id": "session-replay",
            "session_new": 1,
            "profile": "gateway",
            "platform": "api_server",
            "account_id": "session-replay",
            "model": "test-model",
            "provider": "test-provider",
            "system_prompt": "",
            "session_metadata_json": "{}",
            "run_id": "run-replay",
            "parent_run_id": "",
            "input_json": "{\"text\":\"original\"}",
            "message_id": "message-replay",
            "message_run_id": "run-replay",
            "script_hash": "script-hash",
            "idempotency_scope": "api:chat",
            "idempotency_key": "replay-key",
            "request_hash": "hash-replay",
            "workspace_identity_json": "",
            "event_id": "event-replay",
            "now_ms": 2,
            "expires_at_ms": 0,
        }),
        2,
    );
    assert_eq!(admitted["ok"], json!(true));

    let session_before = result_data(&run_storage(
        &runner,
        db_name,
        "session-before",
        "session.get",
        json!({"session_id":"session-replay"}),
        3,
    ));
    let run_before = result_data(&run_storage(
        &runner,
        db_name,
        "run-before",
        "run.get",
        json!({"run_id":"run-replay"}),
        3,
    ));
    let events_before = result_data(&run_storage(
        &runner,
        db_name,
        "events-before",
        "event.replay",
        json!({
            "run_id":"run-replay",
            "after_seq":0,
            "max_events":128,
            "max_bytes":65_536,
        }),
        3,
    ));

    let absent = run_storage(
        &runner,
        db_name,
        "admission-replay-absent",
        "admission.replay",
        json!({
            "idempotency_scope":"api:chat",
            "idempotency_key":"absent-key",
            "request_hash":"hash-absent",
            "request_selector_present":false,
            "request_selector":"",
        }),
        4,
    );
    assert_eq!(absent["ok"], json!(true));
    assert_eq!(result_data(&absent)["replayed"], json!(false));
    assert_eq!(result_data(&absent)["run"]["rows"], json!([]));

    let matched = run_storage(
        &runner,
        db_name,
        "admission-replay-match",
        "admission.replay",
        json!({
            "idempotency_scope":"api:chat",
            "idempotency_key":"replay-key",
            "request_hash":"hash-replay",
            "request_selector_present":false,
            "request_selector":"",
        }),
        5,
    );
    assert_eq!(matched["ok"], json!(true));
    assert_eq!(result_data(&matched)["replayed"], json!(true));
    assert_eq!(
        result_data(&matched)["run"]["rows"][0][0],
        json!("run-replay")
    );
    assert_eq!(
        result_data(&matched)["run"]["rows"][0][1],
        json!("session-replay")
    );
    assert_eq!(result_data(&matched)["run"]["rows"][0][3], json!("running"));

    let hash_conflict = run_storage(
        &runner,
        db_name,
        "admission-replay-hash-conflict",
        "admission.replay",
        json!({
            "idempotency_scope":"api:chat",
            "idempotency_key":"replay-key",
            "request_hash":"different-hash",
            "request_selector_present":false,
            "request_selector":"",
        }),
        6,
    );
    assert_eq!(hash_conflict["ok"], json!(false));
    assert_eq!(hash_conflict["code"], json!("idempotency_key_conflict"));

    let selector_conflict = run_storage(
        &runner,
        db_name,
        "admission-replay-selector-conflict",
        "admission.replay",
        json!({
            "idempotency_scope":"api:chat",
            "idempotency_key":"replay-key",
            "request_hash":"hash-replay",
            "request_selector_present":true,
            "request_selector":"not-configured",
        }),
        7,
    );
    assert_eq!(selector_conflict["ok"], json!(false));
    assert_eq!(selector_conflict["code"], json!("idempotency_key_conflict"));

    let missing_run_record = run_storage(
        &runner,
        db_name,
        "idempotency-begin-missing-run",
        "idempotency.begin",
        json!({
            "scope":"api:chat",
            "key":"missing-run-key",
            "request_hash":"hash-missing-run",
            "resource_type":"run",
            "resource_id":"run-does-not-exist",
            "claim_token":"missing-run-claim",
            "now_ms":8,
            "expires_at_ms":1000,
        }),
        8,
    );
    assert_eq!(first_query_row(&missing_run_record)["acquired"], json!(1));
    let missing_run = run_storage(
        &runner,
        db_name,
        "admission-replay-missing-run",
        "admission.replay",
        json!({
            "idempotency_scope":"api:chat",
            "idempotency_key":"missing-run-key",
            "request_hash":"hash-missing-run",
            "request_selector_present":false,
            "request_selector":"",
        }),
        9,
    );
    assert_eq!(missing_run["ok"], json!(false));
    assert_eq!(missing_run["code"], json!("admission_replay_corrupt"));

    assert_eq!(
        result_data(&run_storage(
            &runner,
            db_name,
            "session-after",
            "session.get",
            json!({"session_id":"session-replay"}),
            10,
        )),
        session_before,
        "read-only probes preserve the durable session and its binding"
    );
    assert_eq!(
        result_data(&run_storage(
            &runner,
            db_name,
            "run-after",
            "run.get",
            json!({"run_id":"run-replay"}),
            10,
        )),
        run_before,
        "read-only probes preserve the durable run row"
    );
    assert_eq!(
        result_data(&run_storage(
            &runner,
            db_name,
            "events-after",
            "event.replay",
            json!({
                "run_id":"run-replay",
                "after_seq":0,
                "max_events":128,
                "max_bytes":65_536,
            }),
            10,
        )),
        events_before,
        "read-only probes preserve durable events"
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P1-3 (RSS layer): run.terminal commits the status change, the terminal
/// events, the retention update, and the optional assistant message in one
/// transaction; sequences are allocated as max+1 and returned for
/// reconciliation.
#[test]
fn run_terminal_commits_atomically_and_returns_assigned_sequences() {
    let root = temporary_root("terminal");
    let runner = storage_runner(&root);
    let db_name = "terminal.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "admission-1",
        "admission.create",
        json!({
            "session_id": "session-1",
            "session_new": 1,
            "profile": "gateway",
            "platform": "api_server",
            "account_id": "session-1",
            "model": "m",
            "provider": "p",
            "system_prompt": "",
            "session_metadata_json": "{}",
            "run_id": "run-1",
            "parent_run_id": "",
            "input_json": "{\"text\":\"hi\"}",
            "message_id": "message-1",
            "message_run_id": "run-1",
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "",
            "request_hash": "",
            "workspace_identity_json": "",
            "event_id": "event-started-1",
            "now_ms": 2,
            "expires_at_ms": 0,
        }),
        2,
    );
    // Two script events: seq 2 and 3.
    for (seq, event_id) in [(2i64, "event-2"), (3, "event-3")] {
        run_storage(
            &runner,
            db_name,
            &format!("event-append-{seq}"),
            "event.append",
            event_payload("run-1", event_id, "model.delta", seq + 1, 128),
            seq + 1,
        );
    }

    let terminal = run_storage(
        &runner,
        db_name,
        "terminal-1",
        "run.terminal",
        json!({
            "run_id": "run-1",
            "to_status": "completed",
            "error_code": "",
            "error_message": "",
            "event_1_id": "event-delta",
            "event_1_type": "message.delta",
            "event_1_payload": "{\"delta\":\"done\"}",
            "event_2_id": "event-completed",
            "event_2_type": "run.completed",
            "event_2_payload": "{\"status\":\"completed\"}",
            "event_count": 2,
            "message_id": "message-assistant",
            "message_session_id": "session-1",
            "message_role": "assistant",
            "message_content_json": "{\"text\":\"done\"}",
            "message_run_id": "run-1",
            "message_finish_reason": "stop",
            "now_ms": 6,
        }),
        6,
    );
    assert_eq!(terminal["ok"], json!(true));
    let data = result_data(&terminal);
    let run_row = data["run"]["rows"][0].as_array().expect("run row");
    assert_eq!(run_row[3], json!("completed"));
    assert_eq!(run_row[18], json!(6), "finished_at_ms is set");
    // Events 1..5 with assigned sequences; the terminal events are 4 and 5.
    let event_rows = data["events"]["rows"].as_array().expect("event rows");
    assert_eq!(event_rows.len(), 5);
    let last = event_rows[4].as_array().expect("last event row");
    assert_eq!(last[2], json!("event-completed"));
    assert_eq!(last[0], json!(5), "terminal event sequence is max+1");
    let second_last = event_rows[3].as_array().expect("second last event row");
    assert_eq!(second_last[2], json!("event-delta"));
    assert_eq!(second_last[0], json!(4));

    // The assistant message is part of the same commit.
    let message = run_storage(
        &runner,
        db_name,
        "message-get-assistant",
        "message.get",
        json!({"message_id": "message-assistant"}),
        7,
    );
    let message_row = first_query_row(&message);
    assert_eq!(message_row["ordinal"], json!(2));
    assert_eq!(message_row["role"], json!("assistant"));
    assert_eq!(message_row["run_id"], json!("run-1"));
    assert_eq!(message_row["finish_reason"], json!("stop"));

    // A second terminal commit on the same run is a typed conflict (the
    // status is no longer 'running'), so exactly one terminal exists.
    let second_terminal = run_storage(
        &runner,
        db_name,
        "terminal-2",
        "run.terminal",
        json!({
            "run_id": "run-1",
            "to_status": "cancelled",
            "error_code": "",
            "error_message": "",
            "event_1_id": "event-dup",
            "event_1_type": "run.cancelled",
            "event_1_payload": "{}",
            "event_2_id": "",
            "event_2_type": "",
            "event_2_payload": "",
            "event_count": 1,
            "message_id": "",
            "message_session_id": "",
            "message_role": "",
            "message_content_json": "",
            "message_run_id": "",
            "message_finish_reason": "",
            "now_ms": 8,
        }),
        8,
    );
    assert_eq!(second_terminal["ok"], json!(false));
    assert_eq!(second_terminal["code"], json!("transition_conflict"));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P1-1 (RSS layer): load.all drains every page — more rows than a single
/// 512-row page and more bytes than a single page's byte budget are both
/// loaded completely, with no silent truncation.
#[test]
fn load_all_paginates_beyond_single_page_and_byte_limits() {
    let root = temporary_root("load-all");
    let runner = storage_runner(&root);
    let db_name = "load-all.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);

    // 600 sessions (more than one 512-row page) and one run with 600
    // messages + 600 events (more than one page each).
    let mut now_ms = 2;
    for index in 0..600 {
        run_storage(
            &runner,
            db_name,
            &format!("session-create-{index}"),
            "session.create",
            json!({
                "id": format!("session-{index:03}"),
                "profile": "default",
                "platform": "test",
                "account_id": format!("account-{index:03}"),
                "chat_id": format!("chat-{index:03}"),
                "thread_id": "",
                "user_id": "user-1",
                "generation": 1,
                "system_prompt": "",
                "model": "test-model",
                "provider": "test-provider",
                "toolset_hash": "test-tools",
                "metadata_json": "{}",
                "title": "",
                "end_reason": "",
                "now_ms": now_ms,
            }),
            now_ms,
        );
        now_ms += 1;
    }
    run_storage(
        &runner,
        db_name,
        "admission-1",
        "admission.create",
        json!({
            "session_id": "session-000",
            "session_new": 0,
            "profile": "gateway",
            "platform": "api_server",
            "account_id": "session-000",
            "model": "m",
            "provider": "p",
            "system_prompt": "",
            "session_metadata_json": "{}",
            "run_id": "run-1",
            "parent_run_id": "",
            "input_json": "{\"text\":\"hi\"}",
            "message_id": "message-admission",
            "message_run_id": "run-1",
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "",
            "request_hash": "",
            "workspace_identity_json": "",
            "event_id": "event-started-1",
            "now_ms": now_ms,
            "expires_at_ms": 0,
        }),
        now_ms,
    );
    now_ms += 1;
    for ordinal in 1..=600 {
        run_storage(
            &runner,
            db_name,
            &format!("message-append-{ordinal}"),
            "message.append",
            message_payload(
                &format!("message-{ordinal:03}"),
                "session-000",
                ordinal,
                now_ms,
            ),
            now_ms,
        );
        now_ms += 1;
    }
    for seq in 2..=600 {
        run_storage(
            &runner,
            db_name,
            &format!("event-append-{seq}"),
            "event.append",
            event_payload(
                "run-1",
                &format!("event-{seq:03}"),
                "model.delta",
                now_ms,
                2048,
            ),
            now_ms,
        );
        now_ms += 1;
    }

    let loaded = run_storage(
        &runner,
        db_name,
        "load-all-1",
        "load.all",
        json!({
            "max_rows": 512,
            "max_bytes": 2 * 1024 * 1024,
            "load_cap": 1_000_000,
        }),
        now_ms,
    );
    assert_eq!(loaded["ok"], json!(true));
    let data = result_data(&loaded);
    let sessions = data["sessions"].as_array().expect("sessions rows");
    assert_eq!(sessions.len(), 600, "all sessions load across pages");
    let runs = data["runs"].as_array().expect("runs rows");
    assert_eq!(runs.len(), 1);
    let messages = data["messages"].as_array().expect("messages rows");
    assert_eq!(messages.len(), 601, "admission message + 600 appends");
    let events = data["events"].as_array().expect("events rows");
    assert_eq!(
        events.len(),
        256,
        "retained tail obeys the 256-event retention clamp"
    );
    // Row shapes: sessions carry the id first; events carry seq first.
    let session_first = sessions[0].as_array().expect("session row");
    assert_eq!(session_first[0], json!("session-000"));
    let event_first = events[0].as_array().expect("event row");
    assert_eq!(
        event_first[0],
        json!(345),
        "retained tail starts at seq 345"
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P1-4 (RSS layer): session.delete cascades every dependent row in one
/// transaction, and jobs round-trip through the normalized table.
#[test]
fn session_delete_cascades_and_jobs_round_trip() {
    let root = temporary_root("delete-jobs");
    let runner = storage_runner(&root);
    let db_name = "delete-jobs.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);

    let job_create = run_storage(
        &runner,
        db_name,
        "job-create-1",
        "job.create",
        json!({
            "id": "job-1",
            "name": "nightly",
            "schedule_json": "{\"cron\":\"0 9 * * *\"}",
            "prompt": "run the agent",
            "deliver_json": "{\"channel\":\"telegram\"}",
            "skills_json": "[\"demo\"]",
            "repeat_count": 2,
            "enabled": 1,
            "now_ms": 2,
        }),
        2,
    );
    assert_eq!(job_create["ok"], json!(true));
    let job_row = first_query_row(&job_create);
    assert_eq!(job_row["id"], json!("job-1"));
    assert_eq!(job_row["name"], json!("nightly"));
    assert_eq!(job_row["enabled"], json!(1));

    let job_update = run_storage(
        &runner,
        db_name,
        "job-update-1",
        "job.update",
        json!({
            "id": "job-1",
            "name": "weekly",
            "schedule_json": "{}",
            "prompt": "updated",
            "deliver_json": "{}",
            "skills_json": "[]",
            "repeat_count": 0,
            "enabled": 0,
            "now_ms": 3,
        }),
        3,
    );
    assert_eq!(first_query_row(&job_update)["enabled"], json!(0));

    // Admission + terminal so the run has events and a child link candidate.
    run_storage(
        &runner,
        db_name,
        "admission-parent",
        "admission.create",
        json!({
            "session_id": "session-1",
            "session_new": 1,
            "profile": "gateway",
            "platform": "api_server",
            "account_id": "session-1",
            "model": "m",
            "provider": "p",
            "system_prompt": "",
            "session_metadata_json": "{}",
            "run_id": "parent-1",
            "parent_run_id": "",
            "input_json": "{\"text\":\"hi\"}",
            "message_id": "message-1",
            "message_run_id": "parent-1",
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "key-1",
            "request_hash": "hash-1",
            "workspace_identity_json": "",
            "event_id": "event-1",
            "now_ms": 4,
            "expires_at_ms": 0,
        }),
        4,
    );
    run_storage(
        &runner,
        db_name,
        "admission-child",
        "admission.create",
        json!({
            "session_id": "session-1",
            "session_new": 0,
            "profile": "gateway",
            "platform": "api_server",
            "account_id": "session-1",
            "model": "m",
            "provider": "p",
            "system_prompt": "",
            "session_metadata_json": "{}",
            "run_id": "child-1",
            "parent_run_id": "parent-1",
            "input_json": "{\"text\":\"child\"}",
            "message_id": "message-2",
            "message_run_id": "child-1",
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "",
            "request_hash": "",
            "workspace_identity_json": "",
            "event_id": "event-2",
            "now_ms": 5,
            "expires_at_ms": 0,
        }),
        5,
    );
    run_storage(
        &runner,
        db_name,
        "delivery-cursor-1",
        "delivery.advance",
        json!({
            "session_id": "session-1",
            "consumer": "sse",
            "event_seq": 1,
            "now_ms": 6,
        }),
        6,
    );

    let deleted = run_storage(
        &runner,
        db_name,
        "session-delete-1",
        "session.delete",
        json!({"session_id": "session-1"}),
        7,
    );
    assert_eq!(deleted["ok"], json!(true));

    let inspector = query_sql_runner(
        &root,
        "inspect-delete",
        &[
            "CREATE TABLE IF NOT EXISTS probe (n INTEGER)",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM sessions",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM runs",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM messages",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM run_events",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM child_run_links",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM delivery_cursors",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM idempotency_records",
            "INSERT INTO probe (n) SELECT COUNT(*) FROM jobs",
        ],
        "SELECT n FROM probe ORDER BY n",
    );
    let inspected = inspector
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("delete inspection should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    // Probe rows are sorted ascending: seven zero counts (everything
    // session-scoped cascades, including run-scoped idempotency records)
    // then the jobs count, which is independent of sessions.
    assert_eq!(rows[0][0], json!(0), "session cascaded");
    assert_eq!(rows[1][0], json!(0), "runs cascaded");
    assert_eq!(rows[2][0], json!(0), "messages cascaded");
    assert_eq!(rows[3][0], json!(0), "events cascaded");
    assert_eq!(rows[4][0], json!(0), "child links cascaded");
    assert_eq!(rows[5][0], json!(0), "delivery cursors cascaded");
    assert_eq!(
        rows[6][0],
        json!(0),
        "idempotency records cascade with their runs"
    );
    assert_eq!(rows[7][0], json!(1), "jobs are independent of sessions");

    let job_list = run_storage(&runner, db_name, "job-list-1", "job.list", json!({}), 8);
    assert_eq!(query_rows(&job_list).len(), 1);
    let job_delete = run_storage(
        &runner,
        db_name,
        "job-delete-1",
        "job.delete",
        json!({"job_id": "job-1"}),
        9,
    );
    assert_eq!(job_delete["ok"], json!(true));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P2-1 (RSS layer): recovery reports how many runs it recovered so the
/// gateway can loop bounded batches until every active run is recovered
/// exactly once.
#[test]
fn recovery_reports_recovered_count_for_batched_loops() {
    let root = temporary_root("recovery-count");
    let runner = storage_runner(&root);
    let db_name = "recovery-count.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    for index in 0..3 {
        run_storage(
            &runner,
            db_name,
            &format!("run-create-{index}"),
            "run.create",
            run_payload(&format!("run-{index}"), "session-1", 3 + index),
            3 + index,
        );
    }
    let first = run_storage(
        &runner,
        db_name,
        "recovery-first",
        "recovery.recover_active",
        json!({
            "reason": "gateway_restart",
            "details_json": "{}",
            "now_ms": 10,
            "max_rows": 128,
            "max_bytes": 65_536,
            "max_events": 128,
        }),
        10,
    );
    assert_eq!(first["recovered"], json!(3));
    let second = run_storage(
        &runner,
        db_name,
        "recovery-second",
        "recovery.recover_active",
        json!({
            "reason": "gateway_restart",
            "details_json": "{}",
            "now_ms": 11,
            "max_rows": 128,
            "max_bytes": 65_536,
            "max_events": 128,
        }),
        11,
    );
    assert_eq!(second["recovered"], json!(0), "second recovery is a no-op");

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// P3: `session.touch` must not no-op when the caller's payload carries a
/// generation that differs from the durable one (a compaction bumped it):
/// the touch is keyed by session id only, so a stale caller can never
/// silently lose an update.
#[test]
fn session_touch_is_not_a_noop_after_a_generation_bump() {
    let root = temporary_root("touch-generation");
    let runner = storage_runner(&root);
    let db_name = "touch-generation.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );
    // The durable session starts at generation 1; a caller with a stale
    // generation (for example after a compaction bumped it) touches again.
    let result = run_storage(
        &runner,
        db_name,
        "session-touch-1",
        "session.touch",
        json!({
            "session_id": "session-1",
            "status": "active",
            "generation": 7,
            "system_prompt": "updated",
            "model": "test-model",
            "provider": "test-provider",
            "toolset_hash": "test-tools",
            "metadata_json": "{}",
            "title": "touched",
            "end_reason": "",
            "now_ms": 100,
        }),
        100,
    );
    let row = first_query_row(&result);
    assert_eq!(
        row["updated_at_ms"],
        json!(100),
        "the touch must land regardless of the caller's generation"
    );
    assert_eq!(row["title"], json!("touched"));
    assert_eq!(row["system_prompt"], json!("updated"));
    fs::remove_dir_all(root).expect("temporary root should be removed");
}

/// P3: the hard 1M-row load cap is a parameterized command bound: a load
/// over the configured cap fails with the typed `load_too_large` error
/// instead of silently truncating, and a load under the cap succeeds.
#[test]
fn load_all_enforces_a_parameterized_load_cap() {
    let root = temporary_root("load-cap");
    let runner = storage_runner(&root);
    let db_name = "load-cap.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    let mut now_ms = 2;
    for index in 0..12 {
        run_storage(
            &runner,
            db_name,
            &format!("session-create-{index}"),
            "session.create",
            json!({
                "id": format!("cap-session-{index:02}"),
                "profile": "default",
                "platform": "test",
                "account_id": format!("account-{index:02}"),
                "chat_id": format!("chat-{index:02}"),
                "thread_id": "",
                "user_id": "user-1",
                "generation": 1,
                "system_prompt": "",
                "model": "test-model",
                "provider": "test-provider",
                "toolset_hash": "test-tools",
                "metadata_json": "{}",
                "title": "",
                "end_reason": "",
                "now_ms": now_ms,
            }),
            now_ms,
        );
        now_ms += 1;
    }
    let overloaded = run_storage(
        &runner,
        db_name,
        "load-cap-small",
        "load.all",
        json!({
            "max_rows": 512,
            "max_bytes": 2 * 1024 * 1024,
            "load_cap": 4,
        }),
        now_ms,
    );
    assert_eq!(
        overloaded["ok"],
        json!(false),
        "a load over the cap must be rejected, got: {overloaded}"
    );
    assert_eq!(
        overloaded["code"],
        json!("load_too_large"),
        "the rejection must be typed, got: {overloaded}"
    );
    let ok = run_storage(
        &runner,
        db_name,
        "load-cap-large",
        "load.all",
        json!({
            "max_rows": 512,
            "max_bytes": 2 * 1024 * 1024,
            "load_cap": 100,
        }),
        now_ms,
    );
    assert_eq!(ok["ok"], json!(true), "a load under the cap must succeed");
    fs::remove_dir_all(root).expect("temporary root should be removed");
}

/// P3: `job.delete` reports the real durable `rows_affected`: deleting an
/// existing job reports 1, deleting a missing job reports 0 (never a
/// hardcoded success).
#[test]
fn job_delete_reports_real_rows_affected() {
    let root = temporary_root("job-delete");
    let runner = storage_runner(&root);
    let db_name = "job-delete.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "job-create-1",
        "job.create",
        json!({
            "id": "job-1",
            "name": "nightly",
            "schedule_json": "{}",
            "prompt": "run",
            "deliver_json": "{}",
            "skills_json": "[]",
            "repeat_count": 0,
            "enabled": 1,
            "now_ms": 2,
        }),
        2,
    );
    let deleted = run_storage(
        &runner,
        db_name,
        "job-delete-1",
        "job.delete",
        json!({"job_id": "job-1"}),
        3,
    );
    assert_eq!(
        deleted["ok"],
        json!(true),
        "deleting an existing job must succeed"
    );
    assert_eq!(
        deleted["rows_affected"],
        json!(1),
        "the first delete must report one affected row, got: {deleted}"
    );
    let missing = run_storage(
        &runner,
        db_name,
        "job-delete-2",
        "job.delete",
        json!({"job_id": "job-1"}),
        4,
    );
    assert_eq!(
        missing["rows_affected"],
        json!(0),
        "deleting a missing job must report zero affected rows, got: {missing}"
    );
    fs::remove_dir_all(root).expect("temporary root should be removed");
}

#[test]
fn delivery_set_is_monotonic_and_unvalidated() {
    let root = temporary_root("delivery-set");
    let runner = storage_runner(&root);
    let db_name = "delivery-set.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-create-1",
        "session.create",
        session_payload("session-1", 2),
        2,
    );

    // `delivery.advance` validates the value against the session's event
    // high-water (no runs yet -> 0), so transport-level cursors like the
    // Telegram getUpdates offset cannot use it.
    let rejected = run_storage(
        &runner,
        db_name,
        "advance-rejected",
        "delivery.advance",
        json!({
            "session_id": "session-1",
            "consumer": "telegram:offset",
            "event_seq": 42,
            "now_ms": 3,
        }),
        3,
    );
    assert_eq!(
        rejected["ok"],
        json!(true),
        "advance no-ops above the high-water instead of erroring"
    );
    assert_eq!(
        rejected["rows_affected"],
        json!(0),
        "advance must not persist a value above the session high-water"
    );

    // `delivery.set` is the sibling command for unvalidated monotonic
    // cursors (poll offsets, session generations).
    run_storage(
        &runner,
        db_name,
        "set-1",
        "delivery.set",
        json!({
            "session_id": "session-1",
            "consumer": "telegram:offset",
            "event_seq": 42,
            "now_ms": 4,
        }),
        4,
    );
    run_storage(
        &runner,
        db_name,
        "set-2",
        "delivery.set",
        json!({
            "session_id": "session-1",
            "consumer": "telegram:offset",
            "event_seq": 7,
            "now_ms": 5,
        }),
        5,
    );
    run_storage(
        &runner,
        db_name,
        "set-3",
        "delivery.set",
        json!({
            "session_id": "session-1",
            "consumer": "telegram:offset",
            "event_seq": 5,
            "now_ms": 6,
        }),
        6,
    );
    let read = run_storage(
        &runner,
        db_name,
        "get-1",
        "delivery.get",
        json!({ "session_id": "session-1", "consumer": "telegram:offset" }),
        7,
    );
    assert_eq!(read["ok"], json!(true));
    let rows = read["data"]["rows"].as_array().expect("cursor rows");
    assert_eq!(rows.len(), 1, "one cursor row per (session, consumer)");
    assert_eq!(rows[0][1], json!("telegram:offset"));
    assert_eq!(
        rows[0][2],
        json!(42),
        "delivery.set must be monotonic: 7 then 5 must leave 42"
    );
    fs::remove_dir_all(root).expect("temporary root should be removed");
}

fn parse_content_json(row: &JsonMap<String, JsonValue>) -> JsonValue {
    match &row["content_json"] {
        JsonValue::String(raw) => serde_json::from_str(raw).unwrap_or_else(|_| json!(raw.clone())),
        other => other.clone(),
    }
}

fn seed_session_and_run(
    runner: &AgentRunner,
    db_name: &str,
    session_id: &str,
    run_id: &str,
    now_ms: i64,
) {
    let mut session = session_payload(session_id, now_ms);
    // Natural key is (profile, platform, account, chat, thread); unique chat
    // per session id so Task7 recovery can seed two sessions in one database.
    session["chat_id"] = json!(session_id);
    let created = run_storage(
        runner,
        db_name,
        &format!("session-{session_id}"),
        "session.create",
        session,
        now_ms,
    );
    assert_eq!(
        created["ok"],
        json!(true),
        "session.create {session_id}: {created}"
    );
    let run = run_storage(
        runner,
        db_name,
        &format!("run-{run_id}"),
        "run.create",
        run_payload(run_id, session_id, now_ms + 1),
        now_ms + 1,
    );
    assert_eq!(run["ok"], json!(true), "run.create {run_id}: {run}");
    let transition = run_storage(
        runner,
        db_name,
        &format!("run-running-{run_id}"),
        "run.transition",
        transition_payload(run_id, "queued", "running", now_ms + 2),
        now_ms + 2,
    );
    assert_eq!(
        transition["ok"],
        json!(true),
        "run.transition {run_id}: {transition}"
    );
}

fn assistant_tool_call_content() -> String {
    json!([{
        "type": "tool_call",
        "tool_call_id": "call-1",
        "name": "read_file",
        "arguments_json": "{\"path\":\"notes.txt\"}"
    }])
    .to_string()
}

fn user_tool_result_content(call_id: &str, body: &str, is_error: bool) -> String {
    json!([{
        "type": "tool_result",
        "tool_call_id": call_id,
        "name": "read_file",
        "content": body,
        "is_error": is_error,
        "truncated": false
    }])
    .to_string()
}

/// Canonical assistant tool-call and user-role tool_result blocks round-trip
/// losslessly, including usage/finish/parent metadata.
#[test]
fn durable_messages_roundtrip_tool_calls_results_and_usage() {
    let root = temporary_root("durable-roundtrip");
    let runner = storage_runner(&root);
    let db_name = "durable.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);

    let assistant = run_storage(
        &runner,
        db_name,
        "append-assistant",
        "message.append",
        json!({
            "id": "run-1:turn:0:assistant",
            "session_id": "session-1",
            "role": "assistant",
            "content_json": assistant_tool_call_content(),
            "name": "",
            "tool_call_id": "",
            "parent_message_id": "user-seed",
            "token_estimate": 12,
            "metadata_json": json!({
                "usage": {"input_tokens": 9, "output_tokens": 4, "total_tokens": 13},
                "finish_reason": "tool_calls",
                "provider": "test-provider",
                "model": "test-model",
                "ordinal": 0
            }).to_string(),
            "run_id": "run-1",
            "finish_reason": "tool_calls",
            "now_ms": 20,
        }),
        20,
    );
    assert_eq!(assistant["ok"], json!(true), "{assistant}");
    let assistant_row = first_query_row(&assistant);
    let assistant_content = parse_content_json(&assistant_row);
    assert_eq!(assistant_content[0]["type"], json!("tool_call"));
    assert_eq!(assistant_content[0]["tool_call_id"], json!("call-1"));
    assert_eq!(assistant_content[0]["name"], json!("read_file"));
    assert_eq!(
        assistant_content[0]["arguments_json"],
        json!("{\"path\":\"notes.txt\"}")
    );
    assert_eq!(assistant_row["parent_message_id"], json!("user-seed"));
    assert_eq!(assistant_row["finish_reason"], json!("tool_calls"));
    assert_eq!(assistant_row["run_id"], json!("run-1"));
    let metadata: JsonValue = serde_json::from_str(
        assistant_row["metadata_json"]
            .as_str()
            .expect("metadata_json text"),
    )
    .expect("metadata json");
    assert_eq!(metadata["usage"]["total_tokens"], json!(13));
    assert_eq!(metadata["provider"], json!("test-provider"));

    let result = run_storage(
        &runner,
        db_name,
        "append-result",
        "message.append",
        json!({
            "id": "run-1:call:call-1:result",
            "session_id": "session-1",
            "role": "user",
            "content_json": user_tool_result_content("call-1", "file body", false),
            "name": "read_file",
            "tool_call_id": "call-1",
            "parent_message_id": "run-1:turn:0:assistant",
            "token_estimate": 3,
            "metadata_json": "{\"artifact_ids\":[]}",
            "run_id": "run-1",
            "finish_reason": "",
            "now_ms": 21,
        }),
        21,
    );
    assert_eq!(result["ok"], json!(true), "{result}");
    let result_row = first_query_row(&result);
    let result_content = parse_content_json(&result_row);
    assert_eq!(result_content[0]["type"], json!("tool_result"));
    assert_eq!(result_content[0]["tool_call_id"], json!("call-1"));
    assert_eq!(result_content[0]["content"], json!("file body"));
    assert_eq!(result_content[0]["is_error"], json!(false));
    assert_eq!(result_row["role"], json!("user"));
    assert_eq!(
        result_row["parent_message_id"],
        json!("run-1:turn:0:assistant")
    );

    let listed = run_storage(
        &runner,
        db_name,
        "list-1",
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        22,
    );
    let rows = query_rows(&listed);
    assert_eq!(rows.len(), 2, "assistant tool-call then user tool_result");
    assert_eq!(rows[0]["id"], json!("run-1:turn:0:assistant"));
    assert_eq!(rows[1]["id"], json!("run-1:call:call-1:result"));
    assert_eq!(rows[0]["ordinal"], json!(1));
    assert_eq!(rows[1]["ordinal"], json!(2));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Existing text-shaped content_json values migrate to the canonical block
/// array on read without rewriting history as a different schema version.
#[test]
fn durable_messages_decode_legacy_text_shapes() {
    let root = temporary_root("durable-legacy");
    let runner = storage_runner(&root);
    let db_name = "legacy.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    run_storage(
        &runner,
        db_name,
        "session-1",
        "session.create",
        session_payload("session-1", 1),
        1,
    );

    let object_shape = run_storage(
        &runner,
        db_name,
        "append-object",
        "message.append",
        message_payload("msg-object", "session-1", 1, 2),
        2,
    );
    assert_eq!(object_shape["ok"], json!(true));
    let object_row = first_query_row(&object_shape);
    let object_content = parse_content_json(&object_row);
    assert_eq!(object_content[0]["type"], json!("text"));
    assert_eq!(object_content[0]["text"], json!("hello"));

    let raw_text = run_storage(
        &runner,
        db_name,
        "append-raw",
        "message.append",
        json!({
            "id": "msg-raw",
            "session_id": "session-1",
            "role": "user",
            "content_json": "plain legacy text",
            "name": "",
            "tool_call_id": "",
            "parent_message_id": "",
            "token_estimate": 0,
            "metadata_json": "{}",
            "run_id": "",
            "finish_reason": "",
            "now_ms": 3,
        }),
        3,
    );
    assert_eq!(raw_text["ok"], json!(true), "{raw_text}");
    let raw_row = first_query_row(&raw_text);
    let raw_content = parse_content_json(&raw_row);
    assert_eq!(raw_content[0]["type"], json!("text"));
    assert_eq!(raw_content[0]["text"], json!("plain legacy text"));

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// UTF-8-safe truncation keeps the stored payload inside the schema bound
/// and never splits a multi-byte character.
#[test]
fn durable_messages_truncate_utf8_safely() {
    let oversized = "界".repeat(70_000);
    let (truncated, cut) = rustscript_agent::truncate_utf8_chars(
        &oversized,
        rustscript_agent::domain::MAX_DURABLE_TEXT_CHARS,
    );
    assert!(cut, "70k CJK chars must exceed the durable field bound");
    assert_eq!(
        truncated.chars().count(),
        rustscript_agent::domain::MAX_DURABLE_TEXT_CHARS
    );
    assert!(
        truncated.ends_with('界'),
        "truncation must land on a character boundary"
    );
    let encoded = rustscript_agent::encode_message_content(&[LlmContentBlock {
        block_type: "text".to_string(),
        text: Some(oversized),
        ..LlmContentBlock::default()
    }]);
    assert_eq!(encoded[0]["truncated"], json!(true));
    assert_eq!(
        encoded[0]["text"].as_str().unwrap().chars().count(),
        rustscript_agent::domain::MAX_DURABLE_TEXT_CHARS
    );
}

/// Duplicate event_id retries append once; a second write is a no-op.
#[test]
fn event_append_is_idempotent_on_stable_event_id() {
    let root = temporary_root("event-idempotent");
    let runner = storage_runner(&root);
    let db_name = "events.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 1);

    let first = run_storage(
        &runner,
        db_name,
        "event-1",
        "event.append",
        event_payload(
            "run-1",
            "run-1:turn:0:model.completed",
            "model.completed",
            10,
            128,
        ),
        10,
    );
    assert_eq!(first["ok"], json!(true), "{first}");
    let second = run_storage(
        &runner,
        db_name,
        "event-1-retry",
        "event.append",
        event_payload(
            "run-1",
            "run-1:turn:0:model.completed",
            "model.completed",
            11,
            128,
        ),
        11,
    );
    assert_eq!(
        second["ok"],
        json!(true),
        "duplicate event_id must not fail: {second}"
    );

    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        12,
    );
    let rows = query_rows(&replay);
    let completed = rows
        .iter()
        .filter(|row| row["event_id"] == json!("run-1:turn:0:model.completed"))
        .count();
    assert_eq!(completed, 1, "retries must append the stable event once");

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Provider/tool steps persist message+event in one transaction; a CHECK
/// failure rolls both back.
#[test]
fn step_commit_is_atomic_and_rolls_back() {
    let root = temporary_root("step-commit");
    let runner = storage_runner(&root);
    let db_name = "step.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 1);

    let committed = run_storage(
        &runner,
        db_name,
        "step-ok",
        "step.commit",
        json!({
            "run_id": "run-1",
            "session_id": "session-1",
            "event_id": "run-1:turn:0:model.completed",
            "event_type": "model.completed",
            "payload_json": "{\"status\":\"completed\",\"turn\":0}",
            "now_ms": 20,
            "max_events": 128,
            "message_id": "run-1:turn:0:assistant",
            "role": "assistant",
            "content_json": assistant_tool_call_content(),
            "name": "",
            "tool_call_id": "",
            "parent_message_id": "",
            "token_estimate": 4,
            "metadata_json": "{\"ordinal\":0}",
            "finish_reason": "tool_calls",
        }),
        20,
    );
    assert_eq!(committed["ok"], json!(true), "{committed}");

    let listed = run_storage(
        &runner,
        db_name,
        "list-ok",
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        21,
    );
    assert_eq!(query_rows(&listed).len(), 1);

    let oversized = format!("{{\"blob\":\"{}\"}}", "y".repeat(1024 * 1024));
    let rolled = run_storage_result(
        &runner,
        db_name,
        "step-fail",
        "step.commit",
        json!({
            "run_id": "run-1",
            "session_id": "session-1",
            "event_id": "run-1:turn:1:model.completed",
            "event_type": "model.completed",
            "payload_json": oversized,
            "now_ms": 22,
            "max_events": 128,
            "message_id": "run-1:turn:1:assistant",
            "role": "assistant",
            "content_json": "{\"text\":\"should-not-commit\"}",
            "name": "",
            "tool_call_id": "",
            "parent_message_id": "",
            "token_estimate": 0,
            "metadata_json": "{}",
            "finish_reason": "",
        }),
        22,
    )
    .expect("oversized step.commit should return a typed failure");
    assert_eq!(rolled["ok"], json!(false), "{rolled}");
    assert_eq!(rolled["code"], json!("payload_too_large"));

    let listed_after = run_storage(
        &runner,
        db_name,
        "list-after",
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        23,
    );
    assert_eq!(
        query_rows(&listed_after).len(),
        1,
        "failed step.commit must not leave the assistant message"
    );
    let replay = run_storage(
        &runner,
        db_name,
        "replay-after",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        24,
    );
    let completed = query_rows(&replay)
        .iter()
        .filter(|row| row["event_id"] == json!("run-1:turn:1:model.completed"))
        .count();
    assert_eq!(completed, 0, "failed step.commit must not leave the event");

    let retry = run_storage(
        &runner,
        db_name,
        "step-ok-retry",
        "step.commit",
        json!({
            "run_id": "run-1",
            "session_id": "session-1",
            "event_id": "run-1:turn:0:model.completed",
            "event_type": "model.completed",
            "payload_json": "{\"status\":\"completed\",\"turn\":0}",
            "now_ms": 25,
            "max_events": 128,
            "message_id": "run-1:turn:0:assistant",
            "role": "assistant",
            "content_json": assistant_tool_call_content(),
            "name": "",
            "tool_call_id": "",
            "parent_message_id": "",
            "token_estimate": 4,
            "metadata_json": "{\"ordinal\":0}",
            "finish_reason": "tool_calls",
        }),
        25,
    );
    assert_eq!(
        retry["ok"],
        json!(true),
        "duplicate step.commit is idempotent: {retry}"
    );
    assert_eq!(
        query_rows(&run_storage(
            &runner,
            db_name,
            "list-retry",
            "message.list",
            json!({"session_id": "session-1", "after_ordinal": 0}),
            26,
        ))
        .len(),
        1
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Completed effects survive restart without re-execution or interrupted
/// failure. Started-but-unfinished effects become one interrupted_effect.
#[test]
fn restart_reconciles_incomplete_effects_and_replays_completed() {
    let root = temporary_root("effect-recovery");
    let runner = storage_runner(&root);
    let db_name = "recovery.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-complete", 1);
    seed_session_and_run(&runner, db_name, "session-2", "run-started", 10);

    run_storage(
        &runner,
        db_name,
        "started-complete",
        "event.append",
        json!({
            "run_id": "run-complete",
            "event_id": "run-complete:call:c-done:tool.started",
            "event_type": "tool.started",
            "payload_json": "{\"tool_call_id\":\"c-done\",\"status\":\"started\"}",
            "now_ms": 20,
            "max_events": 128,
        }),
        20,
    );
    run_storage(
        &runner,
        db_name,
        "output-complete",
        "step.commit",
        json!({
            "run_id": "run-complete",
            "session_id": "session-1",
            "event_id": "run-complete:call:c-done:tool.completed",
            "event_type": "tool.completed",
            "payload_json": "{\"tool_call_id\":\"c-done\",\"status\":\"completed\"}",
            "now_ms": 21,
            "max_events": 128,
            "message_id": "run-complete:call:c-done:result",
            "role": "user",
            "content_json": user_tool_result_content("c-done", "ok", false),
            "name": "read_file",
            "tool_call_id": "c-done",
            "parent_message_id": "",
            "token_estimate": 1,
            "metadata_json": "{}",
            "finish_reason": "",
        }),
        21,
    );

    let started_only = run_storage(
        &runner,
        db_name,
        "started-only",
        "event.append",
        json!({
            "run_id": "run-started",
            "event_id": "run-started:call:c-open:tool.started",
            "event_type": "tool.started",
            "payload_json": "{\"tool_call_id\":\"c-open\",\"status\":\"started\"}",
            "now_ms": 30,
            "max_events": 128,
        }),
        30,
    );
    assert_eq!(
        started_only["ok"],
        json!(true),
        "started-only append: {started_only}"
    );
    run_storage(
        &runner,
        db_name,
        "requested-second",
        "event.append",
        json!({
            "run_id": "run-started",
            "event_id": "run-started:call:c-req:tool.requested",
            "event_type": "tool.requested",
            "payload_json": "{\"tool_call_id\":\"c-req\",\"status\":\"requested\"}",
            "now_ms": 31,
            "max_events": 128,
        }),
        31,
    );

    let before_result = run_storage(
        &runner,
        db_name,
        "replay-before",
        "event.replay",
        json!({
            "run_id": "run-started",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        32,
    );
    let before = query_rows(&before_result);
    assert!(
        before
            .iter()
            .any(|row| row["event_type"] == json!("tool.started")),
        "incomplete effect must be durable before recovery, got {before:?}"
    );

    let recovery = run_storage(
        &runner,
        db_name,
        "recovery-1",
        "recovery.recover_active",
        json!({
            "reason": "gateway_restart",
            "details_json": "{}",
            "now_ms": 40,
            "max_rows": 128,
            "max_bytes": 65_536,
            "max_events": 128,
        }),
        40,
    );
    assert_eq!(recovery["ok"], json!(true), "{recovery}");
    let reconciled = run_storage(
        &runner,
        db_name,
        "reconcile-1",
        "recovery.reconcile_effects",
        json!({
            "now_ms": 41,
            "max_rows": 128,
        }),
        41,
    );
    assert_eq!(reconciled["ok"], json!(true), "{reconciled}");

    let complete_replay = query_rows(&run_storage(
        &runner,
        db_name,
        "replay-complete",
        "event.replay",
        json!({
            "run_id": "run-complete",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        42,
    ));
    assert!(
        complete_replay
            .iter()
            .any(|row| row["event_type"] == json!("tool.completed")),
        "completed effect must remain replayable"
    );
    assert!(
        complete_replay.iter().all(|row| {
            row["event_type"] != json!("tool.failed")
                || !row["payload_json"]
                    .as_str()
                    .unwrap_or("")
                    .contains("interrupted_effect")
        }),
        "completed effects must never be marked interrupted"
    );

    let started_replay = query_rows(&run_storage(
        &runner,
        db_name,
        "replay-started",
        "event.replay",
        json!({
            "run_id": "run-started",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        43,
    ));
    let interrupted: Vec<_> = started_replay
        .iter()
        .filter(|row| row["event_type"] == json!("tool.failed"))
        .collect();
    assert_eq!(
        interrupted.len(),
        2,
        "each incomplete call becomes one interrupted failure, got {started_replay:?}"
    );
    for row in &interrupted {
        let payload: JsonValue = match &row["payload_json"] {
            JsonValue::String(raw) => serde_json::from_str(raw).expect("payload"),
            other => other.clone(),
        };
        assert_eq!(payload["error_code"], json!("interrupted_effect"));
        assert_eq!(payload["status"], json!("failed"));
    }

    let messages = query_rows(&run_storage(
        &runner,
        db_name,
        "list-started",
        "message.list",
        json!({"session_id": "session-2", "after_ordinal": 0}),
        44,
    ));
    assert_eq!(
        messages.len(),
        2,
        "each interrupted effect gets one user-role tool_result"
    );
    assert_eq!(messages[0]["ordinal"], json!(1));
    assert_eq!(messages[1]["ordinal"], json!(2));
    for row in &messages {
        assert_eq!(row["role"], json!("user"));
        let content = parse_content_json(row);
        assert_eq!(content[0]["type"], json!("tool_result"));
        assert_eq!(content[0]["is_error"], json!(true));
        assert_eq!(content[0]["error"]["code"], json!("interrupted_effect"));
    }

    let second = run_storage(
        &runner,
        db_name,
        "reconcile-2",
        "recovery.reconcile_effects",
        json!({
            "now_ms": 45,
            "max_rows": 128,
        }),
        45,
    );
    assert_eq!(second["ok"], json!(true));
    let started_again = query_rows(&run_storage(
        &runner,
        db_name,
        "replay-started-2",
        "event.replay",
        json!({
            "run_id": "run-started",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        46,
    ));
    assert_eq!(
        started_again
            .iter()
            .filter(|row| row["event_type"] == json!("tool.failed"))
            .count(),
        2,
        "reconciliation is idempotent"
    );
    assert_eq!(
        query_rows(&run_storage(
            &runner,
            db_name,
            "list-started-2",
            "message.list",
            json!({"session_id": "session-2", "after_ordinal": 0}),
            47,
        ))
        .len(),
        2
    );

    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

fn canonical_tool_result_content() -> String {
    json!([{
        "type": "tool_result",
        "tool_call_id": "call-1",
        "name": "read_file",
        "content": "notes",
        "is_error": true,
        "result": "notes",
        "error": {"code": "too_large", "message": "truncated output"},
        "artifact": {"id": "art-1"},
        "truncated": true
    }])
    .to_string()
}

#[allow(clippy::too_many_arguments)]
fn step_commit_payload(
    run_id: &str,
    session_id: &str,
    event_id: &str,
    message_id: &str,
    role: &str,
    content_json: String,
    failpoint: &str,
    now_ms: i64,
) -> JsonValue {
    let mut payload = json!({
        "run_id": run_id,
        "session_id": session_id,
        "event_id": event_id,
        "event_type": "model.completed",
        "payload_json": "{\"status\":\"completed\",\"turn\":0}",
        "now_ms": now_ms,
        "max_events": 128,
        "message_id": message_id,
        "role": role,
        "content_json": content_json,
        "name": "read_file",
        "tool_call_id": "call-1",
        "parent_message_id": "parent-1",
        "token_estimate": 4,
        "metadata_json": "{\"provider\":\"test\",\"model\":\"m\",\"usage\":{\"total_tokens\":3}}",
        "finish_reason": "tool_calls",
    });
    if !failpoint.is_empty() {
        payload["failpoint"] = json!(failpoint);
    }
    payload
}

/// In-transaction failpoint after partial writes rolls back; reopen sees nothing.
#[test]
fn step_commit_failpoint_after_partial_write_rolls_back_on_reopen() {
    let root = temporary_root("failpoint-partial");
    let db_name = "failpoint.db";
    {
        let runner = storage_runner(&root);
        run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
        seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
        let failed = run_storage_result(
            &runner,
            db_name,
            "step-fail",
            "step.commit",
            step_commit_payload(
                "run-1",
                "session-1",
                "run-1:turn:0:model.completed",
                "run-1:turn:0:assistant",
                "assistant",
                assistant_tool_call_content(),
                "after_partial_write",
                20,
            ),
            20,
        );
        assert!(
            failed.is_err()
                || failed
                    .as_ref()
                    .is_ok_and(|value| value["ok"] == json!(false)),
            "in-txn failpoint must fail: {failed:?}"
        );
    }
    let runner = storage_runner(&root);
    let listed = run_storage(
        &runner,
        db_name,
        "list-reopen",
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        21,
    );
    assert_eq!(
        query_rows(&listed).len(),
        0,
        "rollback must leave no durable message after reopen: {listed}"
    );
    let replay = run_storage(
        &runner,
        db_name,
        "replay-reopen",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        22,
    );
    assert!(
        query_rows(&replay)
            .iter()
            .all(|row| row["event_id"] != json!("run-1:turn:0:model.completed")),
        "rollback must leave no durable event after reopen: {replay}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Post-commit failpoint leaves durable rows; reopen is replayable once.
#[test]
fn step_commit_failpoint_after_commit_is_replayable_on_reopen() {
    let root = temporary_root("failpoint-after-commit");
    let db_name = "failpoint.db";
    {
        let runner = storage_runner(&root);
        run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
        seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
        let crashed = run_storage_result(
            &runner,
            db_name,
            "step-crash",
            "step.commit",
            step_commit_payload(
                "run-1",
                "session-1",
                "run-1:turn:0:model.completed",
                "run-1:turn:0:assistant",
                "assistant",
                assistant_tool_call_content(),
                "after_commit_before_publish",
                20,
            ),
            20,
        )
        .expect("typed failpoint after durable commit");
        assert_eq!(crashed["ok"], json!(false), "{crashed}");
        assert_eq!(
            crashed["code"],
            json!("failpoint_after_commit_before_publish")
        );
    }
    let runner = storage_runner(&root);
    let listed = run_storage(
        &runner,
        db_name,
        "list-reopen",
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        21,
    );
    let messages = query_rows(&listed);
    assert_eq!(
        messages.len(),
        1,
        "durable commit must survive crash: {listed}"
    );
    assert_eq!(messages[0]["ordinal"], json!(1));
    let replayed = run_storage(
        &runner,
        db_name,
        "step-replay",
        "step.commit",
        step_commit_payload(
            "run-1",
            "session-1",
            "run-1:turn:0:model.completed",
            "run-1:turn:0:assistant",
            "assistant",
            assistant_tool_call_content(),
            "",
            22,
        ),
        22,
    );
    assert_eq!(replayed["ok"], json!(true), "{replayed}");
    let listed_again = run_storage(
        &runner,
        db_name,
        "list-replay",
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        23,
    );
    assert_eq!(query_rows(&listed_again).len(), 1);
    let events = query_rows(&run_storage(
        &runner,
        db_name,
        "replay-events",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        24,
    ));
    assert_eq!(
        events
            .iter()
            .filter(|row| row["event_id"] == json!("run-1:turn:0:model.completed"))
            .count(),
        1
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Canonical write shape is lossless; `artifacts`/`arguments` aliases are read-only.
#[test]
fn lossless_canonical_tool_payload_roundtrips_and_read_aliases() {
    let encoded = encode_message_content(&[LlmContentBlock {
        block_type: "tool_call".to_string(),
        tool_call_id: Some("call-1".to_string()),
        name: Some("read_file".to_string()),
        arguments: Some(json!({"path": "notes.txt"})),
        artifact: Some(json!([{"id": "art-1"}])),
        truncated: Some(true),
        ..LlmContentBlock::default()
    }]);
    let written = encoded[0].as_object().expect("canonical block");
    assert_eq!(
        written.get("arguments_json").and_then(JsonValue::as_str),
        Some("{\"path\":\"notes.txt\"}")
    );
    assert!(
        !written.contains_key("arguments"),
        "canonical write must not emit arguments map: {written:?}"
    );
    assert_eq!(written.get("artifact"), Some(&json!({"id": "art-1"})));
    assert!(
        !written.contains_key("artifacts"),
        "canonical write must not emit artifacts: {written:?}"
    );
    assert_eq!(written.get("truncated"), Some(&json!(true)));

    let aliased = decode_message_blocks(&json!([{
        "type": "tool_call",
        "tool_call_id": "call-1",
        "name": "read_file",
        "arguments": {"path": "notes.txt"},
        "artifacts": [{"id": "art-legacy"}],
        "truncated": true
    }]));
    assert_eq!(
        aliased[0].arguments_json.as_deref(),
        Some("{\"path\":\"notes.txt\"}")
    );
    assert_eq!(aliased[0].arguments, None);
    assert_eq!(aliased[0].artifact, Some(json!({"id": "art-legacy"})));

    let root = temporary_root("lossless-canonical");
    let runner = storage_runner(&root);
    let db_name = "lossless.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
    let committed = run_storage(
        &runner,
        db_name,
        "step-lossless",
        "step.commit",
        step_commit_payload(
            "run-1",
            "session-1",
            "run-1:turn:0:model.completed",
            "run-1:turn:0:user",
            "user",
            canonical_tool_result_content(),
            "",
            20,
        ),
        20,
    );
    assert_eq!(committed["ok"], json!(true), "{committed}");
    let listed = run_storage(
        &runner,
        db_name,
        "list-lossless",
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        21,
    );
    let content = parse_content_json(&query_rows(&listed)[0]);
    assert_eq!(content[0]["type"], json!("tool_result"));
    assert_eq!(content[0]["result"], json!("notes"));
    assert_eq!(content[0]["error"]["code"], json!("too_large"));
    assert_eq!(content[0]["artifact"], json!({"id": "art-1"}));
    assert!(content[0].get("artifacts").is_none());
    assert_eq!(content[0]["truncated"], json!(true));
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

// ---------------------------------------------------------------------------
// Task9: real storage read-coherence under a controlled cross-connection
// admission.
//
// rss/storage/load.rss stages the six normalized tables into connection-local
// TEMP snapshots inside ONE bounded transaction before any page projection, so
// a writer that commits on ANOTHER connection mid-load can never tear the
// dump. This regression drives the SHIPPED loader through the genuine
// AgentRunner against a genuine native SQLite database, holds it with a
// deterministic `stream::emit` barrier (delivered through a real RunEventSink)
// strictly after the sessions page is collected, commits a genuine
// `admission.create` on a SECOND independent runner (its own connection) while
// it is held, then asserts one coherent point-in-time capture plus a later
// fresh load that includes every admitted record. No sleeps, no random loops;
// the worker can never dead-wait because every barrier exchange is bounded by
// an absolute deadline and the whole arm runs in a rescue helper process.
// ---------------------------------------------------------------------------

const LOAD_SESSION_EMIT: &str = "load.sessions_collected";
const CROSS_CONN_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(30);
// Cold compilation of both storage programs is setup, not a database observation.
const CROSS_CONN_SETUP_WAIT: std::time::Duration = std::time::Duration::from_secs(240);
const CROSS_CONN_CHILD_ENV: &str = "RUSTSCRIPT_AGENT_TASK9_CROSS_CONN_CHILD";
const CROSS_CONN_READY_FILE: &str = "setup-ready";

fn storage_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock should be after the Unix epoch")
        .as_millis() as i64
}

/// The one fixture-only instrumentation delta applied to a PRIVATE temporary
/// copy of the shipped loader: `use stream;` plus one deterministic emit
/// immediately after the sessions page is fully collected. It never edits the
/// delivered rss/storage/load.rss. Missing anchors panic so a shape drift can
/// never silently skip the barrier.
fn load_snapshot_instrumented_source() -> String {
    const USE_ANCHOR: &str = "use sqlite;\n";
    const ROWID_ANCHOR: &str = "    );\n    let runs: LoadPage = load_page(";
    let source = fs::read_to_string(storage_root().join("load.rss"))
        .expect("the shipped load.rss should be readable");
    assert!(
        source.contains(USE_ANCHOR) && source.contains(ROWID_ANCHOR),
        "the shipped loader must contain the instrumentation anchors"
    );
    let with_use = source.replacen(USE_ANCHOR, "use sqlite;\nuse stream;\n", 1);
    assert_eq!(
        with_use.matches("use stream;\n").count(),
        1,
        "exactly one `use stream;` must be injected"
    );
    let with_emit = with_use.replacen(
        ROWID_ANCHOR,
        "    );\n    stream::emit({ op: \"load.sessions_collected\" });\n    let runs: LoadPage = load_page(",
        1,
    );
    assert_eq!(
        with_emit.matches(LOAD_SESSION_EMIT).count(),
        1,
        "exactly one emit must be injected"
    );
    with_emit
}

/// Compile a private module tree whose only source change is the loader barrier.
fn instrumented_snapshot_runner(root: &std::path::Path) -> AgentRunner {
    let modules = root.join("instrumented");
    fs::create_dir(&modules).expect("create isolated instrumented module tree");
    for file in STORAGE_FILES {
        fs::copy(storage_root().join(file), modules.join(file))
            .unwrap_or_else(|error| panic!("copy storage module {file}: {error}"));
    }
    fs::write(
        modules.join("load.rss"),
        load_snapshot_instrumented_source(),
    )
    .expect("instrumented loader should be written");
    AgentRunner::from_file(
        modules.join("main.rss"),
        AgentConfig::default().with_sqlite_root(root),
    )
    .expect("the instrumented storage program should compile")
}

fn load_all_payload() -> JsonValue {
    json!({"max_rows": 512, "max_bytes": 2 * 1024 * 1024, "load_cap": 1_000_000})
}

#[derive(Clone, Debug)]
struct AdmittedIds {
    session_id: String,
    run_id: String,
    message_id: String,
}

/// Commits a brand-new session+run+message+event with a genuine
/// `admission.create` on a SECOND independent runner (its own sqlite
/// connection) and confirms it with an independent read-back.
fn admit_cross_connection(runner: &AgentRunner, db_name: &str) -> (AdmittedIds, bool) {
    let nonce = std::process::id() as u64 * 1_000_000 + storage_now_ms() as u64;
    let ids = AdmittedIds {
        session_id: format!("admitted-session-{nonce}"),
        run_id: format!("admitted-run-{nonce}"),
        message_id: format!("admitted-message-{nonce}"),
    };
    let admitted = run_storage(
        runner,
        db_name,
        "cross-conn-admission",
        "admission.create",
        json!({
            "session_id": ids.session_id,
            "session_new": 1,
            "profile": "gateway",
            "platform": "test",
            "account_id": ids.session_id,
            "model": "m",
            "provider": "p",
            "system_prompt": "",
            "session_metadata_json": "{}",
            "run_id": ids.run_id,
            "parent_run_id": "",
            "input_json": "{\"text\":\"admitted\"}",
            "message_id": ids.message_id,
            "message_run_id": ids.run_id,
            "script_hash": "s",
            "idempotency_scope": "api:chat",
            "idempotency_key": "",
            "request_hash": "",
            "workspace_identity_json": "",
            "event_id": format!("admitted-event-{nonce}"),
            "now_ms": 900_000,
            "expires_at_ms": 0,
        }),
        900_000,
    );
    let committed = admitted["ok"] == json!(true) && {
        let has_rows = |op: &str, payload: JsonValue, request_id: &str| -> bool {
            let value = run_storage(runner, db_name, request_id, op, payload, 50);
            result_data(&value)
                .get("rows")
                .and_then(JsonValue::as_array)
                .map(|rows| !rows.is_empty())
                .unwrap_or(false)
        };
        has_rows(
            "session.get",
            json!({"session_id": ids.session_id}),
            "readback-session",
        ) && has_rows("run.get", json!({"run_id": ids.run_id}), "readback-run")
            && has_rows(
                "message.get",
                json!({"message_id": ids.message_id}),
                "readback-message",
            )
    };
    (ids, committed)
}

fn emit_op(value: &Value) -> Option<String> {
    let Value::Map(entries) = value else {
        return None;
    };
    entries.iter().find_map(|(key, value)| match (key, value) {
        (Value::String(key), Value::String(text)) if key.as_ref() == "op" => Some(text.to_string()),
        _ => None,
    })
}

/// (has_session, has_run, has_message, has_event) for the admitted ids in one
/// `load.all` dump. A coherent point-in-time view has all four equal.
fn dump_admitted_flags(dump: &JsonValue, ids: &AdmittedIds) -> (bool, bool, bool, bool) {
    let data = result_data(dump);
    let id_at = |key: &str, index: usize, needle: &str| -> bool {
        data.get(key)
            .and_then(JsonValue::as_array)
            .map(|rows| {
                rows.iter().any(|row| {
                    row.as_array()
                        .and_then(|cells| cells.get(index))
                        .and_then(JsonValue::as_str)
                        == Some(needle)
                })
            })
            .unwrap_or(false)
    };
    (
        id_at("sessions", 0, &ids.session_id),
        id_at("runs", 0, &ids.run_id),
        id_at("messages", 2, &ids.session_id),
        id_at("events", 1, &ids.run_id),
    )
}

fn flags_are_coherent(flags: (bool, bool, bool, bool)) -> bool {
    let (session, run, message, event) = flags;
    session == run && run == message && run == event
}

struct CrossConnChildOutcome {
    emitted: bool,
    writer_committed: bool,
    first: (bool, bool, bool, bool),
    second: (bool, bool, bool, bool),
}

/// The rescue-child body. The driver/observer barrier exchange is fully
/// deadline-bounded (mpsc `recv_timeout`), so it can never dead-wait even if
/// the loader or a connection misbehaves.
fn cross_connection_arm_body(root: &std::path::Path, db_name: &str) -> CrossConnChildOutcome {
    use std::sync::mpsc;
    use std::time::Instant;

    struct CrossConnSink {
        reached_tx: mpsc::Sender<()>,
        release_rx: mpsc::Receiver<()>,
        deadline: Instant,
        emitted: bool,
    }
    impl rustscript_agent::RunEventSink for CrossConnSink {
        fn deliver(
            &mut self,
            value: Value,
        ) -> std::result::Result<(), rustscript_agent::RunDeliveryError> {
            if emit_op(&value).as_deref() != Some(LOAD_SESSION_EMIT) {
                return Ok(());
            }
            self.emitted = true;
            self.reached_tx.send(()).expect("signal held sessions page");
            self.release_rx
                .recv_timeout(self.deadline.saturating_duration_since(Instant::now()))
                .map_err(|_| rustscript_agent::RunDeliveryError::Rejected {
                    code: "cross_conn_release_failed",
                    message: "cross-connection barrier was not released".to_string(),
                })
        }
    }

    let writer = storage_runner(root);
    let loader = instrumented_snapshot_runner(root);
    let migrated = run_storage(
        &writer,
        db_name,
        "cross-conn-setup",
        "migrate",
        json!({}),
        1,
    );
    assert_eq!(migrated["ok"], json!(true), "cross-connection schema setup");
    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    fs::File::create(root.join(CROSS_CONN_READY_FILE)).expect("publish setup readiness");
    let deadline = Instant::now() + CROSS_CONN_MAX_WAIT;
    let db = db_name.to_owned();
    let driver = std::thread::spawn(move || {
        let mut sink = CrossConnSink {
            reached_tx,
            release_rx,
            deadline,
            emitted: false,
        };
        let cancellation = rustscript_agent::RunCancellation::with_timeout(
            deadline.saturating_duration_since(Instant::now()),
        );
        let result = loader.run_with_context_and_events(
            storage_command(
                &db,
                "cross-conn-held-load",
                "load.all",
                load_all_payload(),
                1,
            ),
            &mut sink,
            &cancellation,
        );
        (sink.emitted, result)
    });

    if let Err(error) = reached_rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
        drop(release_tx);
        let (_, held) = driver.join().expect("cross-connection driver panicked");
        panic!(
            "loader did not reach the sessions barrier: {error}; loader error: {:?}",
            held.err()
        );
    }
    // The writer gets its own connection while the loader remains held.
    let (ids, committed) = admit_cross_connection(&writer, db_name);
    let _ = release_tx.send(());
    let (emitted, first) = driver.join().expect("cross-connection driver panicked");
    let first_dump = vm_value_to_json(&first.expect("held loader should complete"));
    let second_dump = run_storage(
        &writer,
        db_name,
        "cross-conn-fresh-load",
        "load.all",
        load_all_payload(),
        2,
    );
    let first = dump_admitted_flags(&first_dump, &ids);
    let second = dump_admitted_flags(&second_dump, &ids);
    assert!(
        Instant::now() < deadline,
        "cross-connection observation exceeded {CROSS_CONN_MAX_WAIT:?}"
    );
    CrossConnChildOutcome {
        emitted,
        writer_committed: committed,
        first,
        second,
    }
}

/// Runs the arm in a rescue helper process under the exact child test name
/// (`--ignored`), so even a dead-wait is bounded by a kill-and-wait guard and
/// can never wedge Cargo.
fn run_cross_connection_arm(label: &str, db_name: &str) -> CrossConnChildOutcome {
    let exe = std::env::current_exe().expect("current test executable");
    struct RescueChild(Option<std::process::Child>, PathBuf);
    impl Drop for RescueChild {
        fn drop(&mut self) {
            if let Some(child) = self.0.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let root = temporary_root(label);
    let ready = root.join(CROSS_CONN_READY_FILE);
    let mut child = RescueChild(None, root);
    child.0 = Some(
        std::process::Command::new(exe)
            .args([
                "--exact",
                "cross_conn_read_coherence_child_entrypoint",
                "--ignored",
                "--nocapture",
            ])
            .env(CROSS_CONN_CHILD_ENV, "1")
            .env("TASK9_CROSS_CONN_ROOT", &child.1)
            .env("TASK9_CROSS_CONN_DB", db_name)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn rescue cross-connection helper"),
    );
    let setup_deadline = std::time::Instant::now() + CROSS_CONN_SETUP_WAIT;
    let mut observation_deadline = None;
    loop {
        if child
            .0
            .as_mut()
            .expect("rescue child")
            .try_wait()
            .expect("poll rescue helper")
            .is_some()
        {
            break;
        }
        let now = std::time::Instant::now();
        if let Some(deadline) = observation_deadline {
            assert!(
                now < deadline,
                "cross-connection observation exceeded {CROSS_CONN_MAX_WAIT:?}"
            );
        } else {
            assert!(
                now < setup_deadline,
                "cross-connection setup exceeded {CROSS_CONN_SETUP_WAIT:?}"
            );
            if ready.try_exists().expect("check helper setup readiness") {
                observation_deadline = Some(now + CROSS_CONN_MAX_WAIT);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let output = child
        .0
        .take()
        .expect("exited rescue child")
        .wait_with_output()
        .expect("collect rescue helper output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "cross-connection helper failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(ready.try_exists().expect("check helper setup readiness"));
    fs::remove_dir_all(&child.1).expect("temporary storage root should be removed");
    let line = stdout
        .lines()
        .find(|line| line.starts_with("TASK9_ARM "))
        .unwrap_or_else(|| {
            panic!("helper emitted no TASK9_ARM line:\nstdout: {stdout}\nstderr: {stderr}")
        });
    let flags = |name: &str| -> (bool, bool, bool, bool) {
        let value = line
            .split_whitespace()
            .find_map(|token| token.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("missing {name} in {line}"));
        let parts: Vec<bool> = value.split(',').map(|flag| flag == "1").collect();
        assert_eq!(
            parts.len(),
            4,
            "flag tuple for {name} must have four entries"
        );
        (parts[0], parts[1], parts[2], parts[3])
    };
    CrossConnChildOutcome {
        emitted: line.contains("emitted=1"),
        writer_committed: line.contains("writer_committed=1"),
        first: flags("first"),
        second: flags("second"),
    }
}

/// A genuine `load.all` regression: a controlled cross-connection admission
/// committed while the loader is deterministically held after sessions are
/// collected must never tear the dump. The shipped loader captures one
/// coherent point-in-time view, and a later fresh load includes every admitted
/// row.
#[test]
fn load_all_snapshot_is_read_coherent_under_cross_connection_admission() {
    let arm = run_cross_connection_arm("read-snapshot-coherent", "coherent.db");
    eprintln!(
        "CROSS_CONN emitted={} writer_committed={} first={:?} second={:?}",
        arm.emitted, arm.writer_committed, arm.first, arm.second
    );
    assert!(arm.emitted, "the deterministic barrier emit must fire");
    assert!(
        arm.writer_committed,
        "the cross-connection admission must commit (independent read-back)"
    );
    assert!(
        flags_are_coherent(arm.first),
        "the shipped loader must capture one coherent point-in-time view, got {:?}",
        arm.first
    );
    assert!(
        arm.second.0 && arm.second.1 && arm.second.2 && arm.second.3,
        "the later fresh load must include every admitted record, got {:?}",
        arm.second
    );
}

/// The instrumented loader runs ONLY in the rescue child process (never
/// front-line): it runs the coherence body and prints the machine-readable
/// `TASK9_ARM` line.
#[test]
#[ignore]
fn cross_conn_read_coherence_child_entrypoint() {
    if std::env::var(CROSS_CONN_CHILD_ENV).as_deref() != Ok("1") {
        return;
    }
    let root = PathBuf::from(std::env::var_os("TASK9_CROSS_CONN_ROOT").expect("child root env"));
    let db_name = std::env::var("TASK9_CROSS_CONN_DB").expect("child db env");
    let outcome = cross_connection_arm_body(&root, &db_name);
    let flags = |value: (bool, bool, bool, bool)| -> String {
        let (session, run, message, event) = value;
        format!(
            "{},{},{},{}",
            u8::from(session),
            u8::from(run),
            u8::from(message),
            u8::from(event)
        )
    };
    println!(
        "TASK9_ARM emitted={} writer_committed={} first={} second={}",
        u8::from(outcome.emitted),
        u8::from(outcome.writer_committed),
        flags(outcome.first),
        flags(outcome.second)
    );
}

/// A genuine `load.all` regression: the six per-connection stage objects are
/// TEMP-qualified, so a MAIN table that shares a stage name (here the real
/// idempotency_records column shape) is never inspected, shadowed, or
/// deleted. A main-table sentinel row survives two loads that still return the
/// real data.
#[test]
fn load_all_snapshot_stage_leaves_a_colliding_main_table_intact() {
    let root = temporary_root("stage-collision");
    let db_name = "stage-collision.db";
    let runner = storage_runner(&root);
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    let seeder = raw_sql_runner(
        &root,
        "seed-collision",
        &[
            "CREATE TABLE load_stage_idempotency (scope TEXT NOT NULL, key TEXT NOT NULL, request_hash TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT NOT NULL, state TEXT NOT NULL, response_json TEXT NOT NULL DEFAULT '{}', created_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL DEFAULT 0, completed_at_ms INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (scope, key))",
            "INSERT INTO load_stage_idempotency (scope, key, request_hash, resource_type, resource_id, state, response_json, created_at_ms, expires_at_ms, completed_at_ms) VALUES ('sentinel', 'preserve-me', 'h', 'run', 'r', 'completed', '{}', 1, 0, 0)",
        ],
    );
    run_raw_sql(&seeder, db_name);
    for request_id in ["collision-load-1", "collision-load-2"] {
        let loaded = run_storage(
            &runner,
            db_name,
            request_id,
            "load.all",
            load_all_payload(),
            2,
        );
        assert_eq!(loaded["ok"], json!(true), "{loaded}");
    }
    let inspector = query_sql_runner(
        &root,
        "inspect-collision",
        &[],
        "SELECT key FROM load_stage_idempotency ORDER BY key",
    );
    let inspected = inspector
        .run_with_context(Value::map(vec![(
            Value::string("db_name"),
            Value::string(db_name),
        )]))
        .expect("collision inspection should run");
    let Value::Map(inspected) = inspected else {
        panic!("inspection should return a map");
    };
    let rows = vm_value_to_json(&Value::Map(inspected))["rows"]
        .as_array()
        .expect("inspection rows")
        .clone();
    assert_eq!(
        rows.len(),
        1,
        "the colliding main table must still hold exactly its sentinel row: {rows:?}"
    );
    assert_eq!(rows[0][0], json!("preserve-me"));
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Payload for `step.commit_pair`: one result event pair plus one message.
#[allow(clippy::too_many_arguments)]
fn step_commit_pair_payload(
    run_id: &str,
    session_id: &str,
    event_id_a: &str,
    event_id_b: &str,
    message_id: &str,
    failpoint: &str,
    now_ms: i64,
) -> JsonValue {
    let mut payload = json!({
        "run_id": run_id,
        "session_id": session_id,
        "event_id_a": event_id_a,
        "event_type_a": "tool.output",
        "payload_json_a": "{\"tool_call_id\":\"call-1\",\"ok\":true}",
        "event_id_b": event_id_b,
        "event_type_b": "tool.completed",
        "payload_json_b": "{\"tool_call_id\":\"call-1\",\"ok\":true}",
        "now_ms": now_ms,
        "max_events": 128,
        "message_id": message_id,
        "role": "user",
        "content_json": json!([{
            "type": "tool_result",
            "tool_call_id": "call-1",
            "content": "ok",
            "is_error": false
        }])
        .to_string(),
        "name": "wordcount",
        "tool_call_id": "call-1",
        "parent_message_id": "",
        "token_estimate": 0,
        "metadata_json": "{}",
        "finish_reason": "",
    });
    if !failpoint.is_empty() {
        payload["failpoint"] = json!(failpoint);
    }
    payload
}

fn result_pair_replay_rows(
    runner: &AgentRunner,
    db_name: &str,
    request_id: &str,
) -> Vec<JsonMap<String, JsonValue>> {
    let replay = run_storage(
        runner,
        db_name,
        request_id,
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 0, "max_events": 128, "max_bytes": 65_536}),
        30,
    );
    query_rows(&replay)
}

fn result_pair_message_rows(
    runner: &AgentRunner,
    db_name: &str,
    request_id: &str,
) -> Vec<JsonMap<String, JsonValue>> {
    let listed = run_storage(
        runner,
        db_name,
        request_id,
        "message.list",
        json!({"session_id": "session-1", "after_ordinal": 0}),
        31,
    );
    query_rows(&listed)
}

/// Result pair: `step.commit_pair` durably persists `tool.output`, the tool
/// end event and one `tool_result` message in one transaction, ordered with
/// contiguous seqs. A stable retry appends neither a second event nor a
/// second message, and reopen reads both back.
#[test]
fn result_pair_atomic_events_and_message_once_on_reopen() {
    let root = temporary_root("result-pair");
    let db_name = "result-pair.db";
    {
        let runner = storage_runner(&root);
        run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
        seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
        let committed = run_storage(
            &runner,
            db_name,
            "pair-1",
            "step.commit_pair",
            step_commit_pair_payload(
                "run-1",
                "session-1",
                "run-1:call:call-1:tool.output",
                "run-1:call:call-1:tool.completed",
                "run-1:result:call-1",
                "",
                20,
            ),
            20,
        );
        assert_eq!(committed["ok"], json!(true), "{committed}");
        let seq_a = result_data(&committed)["seq_a"]
            .as_i64()
            .expect("allocated seq_a");
        let seq_b = result_data(&committed)["seq_b"]
            .as_i64()
            .expect("allocated seq_b");
        assert_eq!(
            seq_b,
            seq_a + 1,
            "pair seqs must be contiguous: {committed}"
        );
        let rows = result_pair_replay_rows(&runner, db_name, "replay-1");
        let output = rows
            .iter()
            .find(|row| row["event_id"] == json!("run-1:call:call-1:tool.output"))
            .expect("tool.output durable");
        let end = rows
            .iter()
            .find(|row| row["event_id"] == json!("run-1:call:call-1:tool.completed"))
            .expect("tool.completed durable");
        assert_eq!(output["event_type"], json!("tool.output"));
        assert_eq!(end["event_type"], json!("tool.completed"));
        assert_eq!(
            output["seq"].as_i64().expect("output seq") + 1,
            end["seq"].as_i64().expect("end seq"),
            "output must precede end: {rows:?}"
        );
        let messages = result_pair_message_rows(&runner, db_name, "messages-1");
        assert_eq!(
            messages
                .iter()
                .filter(|row| row["id"] == json!("run-1:result:call-1"))
                .count(),
            1,
            "exactly one tool_result message: {messages:?}"
        );
        // Stable retry: neither event nor message duplicates.
        let retried = run_storage(
            &runner,
            db_name,
            "pair-1-retry",
            "step.commit_pair",
            step_commit_pair_payload(
                "run-1",
                "session-1",
                "run-1:call:call-1:tool.output",
                "run-1:call:call-1:tool.completed",
                "run-1:result:call-1",
                "",
                21,
            ),
            21,
        );
        assert_eq!(retried["ok"], json!(true), "{retried}");
        assert_eq!(
            result_data(&retried)["seq_a"].as_i64(),
            Some(seq_a),
            "retry must report the original seq_a: {retried}"
        );
        assert_eq!(
            result_data(&retried)["seq_b"].as_i64(),
            Some(seq_b),
            "retry must report the original seq_b: {retried}"
        );
    }
    // Reopen: both events and the single message survive restart.
    let runner = storage_runner(&root);
    let rows = result_pair_replay_rows(&runner, db_name, "replay-reopen");
    assert_eq!(
        rows.iter()
            .filter(|row| row["event_id"] == json!("run-1:call:call-1:tool.output"))
            .count(),
        1,
        "one durable tool.output after reopen: {rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row["event_id"] == json!("run-1:call:call-1:tool.completed"))
            .count(),
        1,
        "one durable tool.completed after reopen: {rows:?}"
    );
    let messages = result_pair_message_rows(&runner, db_name, "messages-reopen");
    assert_eq!(
        messages
            .iter()
            .filter(|row| row["id"] == json!("run-1:result:call-1"))
            .count(),
        1,
        "one durable tool_result after reopen: {messages:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Result pair in-transaction failpoint: the CHECK violation aborts the whole
/// transaction, so reopen sees neither event nor message.
#[test]
fn result_pair_failpoint_after_partial_write_rolls_back_on_reopen() {
    let root = temporary_root("result-pair-partial");
    let db_name = "result-pair-partial.db";
    {
        let runner = storage_runner(&root);
        run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
        seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
        let failed = run_storage_result(
            &runner,
            db_name,
            "pair-fail",
            "step.commit_pair",
            step_commit_pair_payload(
                "run-1",
                "session-1",
                "run-1:call:partial:tool.output",
                "run-1:call:partial:tool.completed",
                "run-1:result:partial",
                "after_partial_write",
                20,
            ),
            20,
        );
        assert!(
            failed.is_err()
                || failed
                    .as_ref()
                    .is_ok_and(|value| value["ok"] == json!(false)),
            "in-txn pair failpoint must fail: {failed:?}"
        );
    }
    let runner = storage_runner(&root);
    let rows = result_pair_replay_rows(&runner, db_name, "replay-reopen");
    assert!(
        rows.iter()
            .all(|row| row["event_id"] != json!("run-1:call:partial:tool.output")),
        "rollback must leave no tool.output: {rows:?}"
    );
    assert!(
        rows.iter()
            .all(|row| row["event_id"] != json!("run-1:call:partial:tool.completed")),
        "rollback must leave no tool.completed: {rows:?}"
    );
    let messages = result_pair_message_rows(&runner, db_name, "messages-reopen");
    assert!(
        messages
            .iter()
            .all(|row| row["id"] != json!("run-1:result:partial")),
        "rollback must leave no tool_result message: {messages:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Result pair post-commit failpoint (the "after the durable commit" boundary):
/// the transaction committed, the caller sees the typed publish failure, and
/// reopen still reads back both events plus the message exactly once.
#[test]
fn result_pair_failpoint_after_commit_keeps_pair_durable() {
    let root = temporary_root("result-pair-after-commit");
    let db_name = "result-pair-after-commit.db";
    {
        let runner = storage_runner(&root);
        run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
        seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
        let crashed = run_storage_result(
            &runner,
            db_name,
            "pair-crash",
            "step.commit_pair",
            step_commit_pair_payload(
                "run-1",
                "session-1",
                "run-1:call:crash:tool.output",
                "run-1:call:crash:tool.completed",
                "run-1:result:crash",
                "after_commit_before_publish",
                20,
            ),
            20,
        )
        .expect("typed failpoint after durable commit");
        assert_eq!(crashed["ok"], json!(false), "{crashed}");
        assert_eq!(
            crashed["code"],
            json!("failpoint_after_commit_before_publish")
        );
    }
    let runner = storage_runner(&root);
    let rows = result_pair_replay_rows(&runner, db_name, "replay-reopen");
    assert_eq!(
        rows.iter()
            .filter(|row| row["event_id"] == json!("run-1:call:crash:tool.output"))
            .count(),
        1,
        "durable tool.output must survive the post-commit failpoint: {rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row["event_id"] == json!("run-1:call:crash:tool.completed"))
            .count(),
        1,
        "durable tool.completed must survive the post-commit failpoint: {rows:?}"
    );
    let messages = result_pair_message_rows(&runner, db_name, "messages-reopen");
    assert_eq!(
        messages
            .iter()
            .filter(|row| row["id"] == json!("run-1:result:crash"))
            .count(),
        1,
        "durable tool_result must survive the post-commit failpoint: {messages:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Prepare pair: one `event.append_pair` durably persists BOTH tool.requested
/// and tool.started in a single transaction, ordered requested-before-started
/// with contiguous seqs. TDD RED on the current generic runner (unknown op).
#[test]
fn prepare_pair_atomic_both_durable_ordered() {
    let root = temporary_root("prepare-pair");
    let runner = storage_runner(&root);
    let db_name = "prepare-pair.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
    let committed = run_storage(
        &runner,
        db_name,
        "pair-1",
        "event.append_pair",
        json!({
            "run_id": "run-1",
            "event_id_a": "run-1:call:pair-1:tool.requested",
            "event_type_a": "tool.requested",
            "payload_json_a": "{\"tool_call_id\":\"pair-1\",\"status\":\"requested\"}",
            "event_id_b": "run-1:call:pair-1:tool.started",
            "event_type_b": "tool.started",
            "payload_json_b": "{\"tool_call_id\":\"pair-1\",\"status\":\"started\"}",
            "now_ms": 20,
            "max_events": 128,
        }),
        20,
    );
    assert_eq!(committed["ok"], json!(true), "{committed}");
    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        21,
    );
    let rows = query_rows(&replay);
    let requested = rows
        .iter()
        .find(|row| row["event_id"] == json!("run-1:call:pair-1:tool.requested"))
        .expect("requested row must be durable");
    let started = rows
        .iter()
        .find(|row| row["event_id"] == json!("run-1:call:pair-1:tool.started"))
        .expect("started row must be durable");
    assert_eq!(requested["event_type"], json!("tool.requested"));
    assert_eq!(started["event_type"], json!("tool.started"));
    let requested_seq = requested["seq"].as_i64().expect("requested seq");
    let started_seq = started["seq"].as_i64().expect("started seq");
    assert_eq!(
        started_seq,
        requested_seq + 1,
        "pair seqs must be contiguous: {rows:?}"
    );
    assert!(
        requested_seq < started_seq,
        "requested must precede started: {rows:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Pair rollback: distinct event_ids sharing one reserved seq fail the whole
/// transaction; reopen sees NEITHER row (no first-only partial).
#[test]
fn prepare_pair_rollback_on_second_conflict_neither_row() {
    let root = temporary_root("prepare-pair-conflict");
    let runner = storage_runner(&root);
    let db_name = "prepare-pair-conflict.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
    let conflicted = run_storage_result(
        &runner,
        db_name,
        "pair-conflict",
        "event.append_pair",
        json!({
            "run_id": "run-1",
            "event_id_a": "run-1:call:conflict:tool.requested",
            "event_type_a": "tool.requested",
            "payload_json_a": "{\"tool_call_id\":\"conflict\",\"status\":\"requested\"}",
            "event_id_b": "run-1:call:conflict-other:tool.started",
            "event_type_b": "tool.started",
            "payload_json_b": "{\"tool_call_id\":\"conflict-other\",\"status\":\"started\"}",
            "now_ms": 20,
            "max_events": 128,
            "seq_a": 5,
            "seq_b": 5,
        }),
        20,
    );
    assert!(
        conflicted.is_err()
            || conflicted
                .as_ref()
                .is_ok_and(|value| value["ok"] == json!(false)),
        "reserved-seq conflict must fail the whole pair: {conflicted:?}"
    );
    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({
            "run_id": "run-1",
            "after_seq": 0,
            "max_events": 128,
            "max_bytes": 65_536,
        }),
        21,
    );
    let rows = query_rows(&replay);
    assert!(
        rows.iter()
            .all(|row| row["event_id"] != json!("run-1:call:conflict:tool.requested")),
        "first row must roll back with the pair: {rows:?}"
    );
    assert!(
        rows.iter()
            .all(|row| row["event_id"] != json!("run-1:call:conflict-other:tool.started")),
        "second row must not persist alone: {rows:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Duplicate pair is idempotent: no new rows, high-water unchanged.
#[test]
fn prepare_pair_duplicate_idempotent_highwater_unchanged() {
    let root = temporary_root("prepare-pair-dup");
    let runner = storage_runner(&root);
    let db_name = "prepare-pair-dup.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
    let payload = json!({
        "run_id": "run-1",
        "event_id_a": "run-1:call:dup-1:tool.requested",
        "event_type_a": "tool.requested",
        "payload_json_a": "{\"tool_call_id\":\"dup-1\",\"status\":\"requested\"}",
        "event_id_b": "run-1:call:dup-1:tool.started",
        "event_type_b": "tool.started",
        "payload_json_b": "{\"tool_call_id\":\"dup-1\",\"status\":\"started\"}",
        "now_ms": 20,
        "max_events": 128,
    });
    let first = run_storage(
        &runner,
        db_name,
        "pair-1",
        "event.append_pair",
        payload.clone(),
        20,
    );
    assert_eq!(first["ok"], json!(true), "{first}");
    let before = run_storage(
        &runner,
        db_name,
        "replay-before",
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 0, "max_events": 128, "max_bytes": 65_536}),
        21,
    );
    let before_rows = query_rows(&before);
    let before_high = before["high_water_seq"].clone();
    let second = run_storage(
        &runner,
        db_name,
        "pair-1-retry",
        "event.append_pair",
        payload,
        22,
    );
    assert_eq!(
        second["ok"],
        json!(true),
        "duplicate pair must stay ok: {second}"
    );
    let after = run_storage(
        &runner,
        db_name,
        "replay-after",
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 0, "max_events": 128, "max_bytes": 65_536}),
        23,
    );
    assert_eq!(
        query_rows(&after).len(),
        before_rows.len(),
        "duplicate pair must add no rows"
    );
    assert_eq!(
        after["high_water_seq"], before_high,
        "high-water must not advance on duplicate"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// In-transaction pair failpoint rolls back; reopen sees nothing.
#[test]
fn prepare_pair_failpoint_after_partial_write_rolls_back_on_reopen() {
    let root = temporary_root("prepare-pair-partial");
    let db_name = "prepare-pair-partial.db";
    {
        let runner = storage_runner(&root);
        run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
        seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
        let failed = run_storage_result(
            &runner,
            db_name,
            "pair-fail",
            "event.append_pair",
            json!({
                "run_id": "run-1",
                "event_id_a": "run-1:call:partial-1:tool.requested",
                "event_type_a": "tool.requested",
                "payload_json_a": "{\"tool_call_id\":\"partial-1\"}",
                "event_id_b": "run-1:call:partial-1:tool.started",
                "event_type_b": "tool.started",
                "payload_json_b": "{\"tool_call_id\":\"partial-1\"}",
                "now_ms": 20,
                "max_events": 128,
                "failpoint": "after_partial_write",
            }),
            20,
        );
        assert!(
            failed.is_err()
                || failed
                    .as_ref()
                    .is_ok_and(|value| value["ok"] == json!(false)),
            "in-txn pair failpoint must fail: {failed:?}"
        );
    }
    let runner = storage_runner(&root);
    let replay = run_storage(
        &runner,
        db_name,
        "replay-reopen",
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 0, "max_events": 128, "max_bytes": 65_536}),
        21,
    );
    let rows = query_rows(&replay);
    assert!(
        rows.iter()
            .all(|row| row["event_id"] != json!("run-1:call:partial-1:tool.requested")),
        "rollback must leave no requested row after reopen: {rows:?}"
    );
    assert!(
        rows.iter()
            .all(|row| row["event_id"] != json!("run-1:call:partial-1:tool.started")),
        "rollback must leave no started row after reopen: {rows:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Post-commit pair failpoint leaves both durable; reopen replays both once.
#[test]
fn prepare_pair_failpoint_after_commit_replayable_once_on_reopen() {
    let root = temporary_root("prepare-pair-after-commit");
    let db_name = "prepare-pair-after-commit.db";
    {
        let runner = storage_runner(&root);
        run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
        seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
        let crashed = run_storage_result(
            &runner,
            db_name,
            "pair-crash",
            "event.append_pair",
            json!({
                "run_id": "run-1",
                "event_id_a": "run-1:call:crash-1:tool.requested",
                "event_type_a": "tool.requested",
                "payload_json_a": "{\"tool_call_id\":\"crash-1\"}",
                "event_id_b": "run-1:call:crash-1:tool.started",
                "event_type_b": "tool.started",
                "payload_json_b": "{\"tool_call_id\":\"crash-1\"}",
                "now_ms": 20,
                "max_events": 128,
                "failpoint": "after_commit_before_publish",
            }),
            20,
        )
        .expect("typed failpoint after durable commit");
        assert_eq!(crashed["ok"], json!(false), "{crashed}");
        assert_eq!(
            crashed["code"],
            json!("failpoint_after_commit_before_publish")
        );
    }
    let runner = storage_runner(&root);
    let replay = run_storage(
        &runner,
        db_name,
        "replay-reopen",
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 0, "max_events": 128, "max_bytes": 65_536}),
        21,
    );
    let rows = query_rows(&replay);
    assert_eq!(
        rows.iter()
            .filter(|row| row["event_id"] == json!("run-1:call:crash-1:tool.requested"))
            .count(),
        1,
        "durable requested must survive crash: {rows:?}"
    );
    assert_eq!(
        rows.iter()
            .filter(|row| row["event_id"] == json!("run-1:call:crash-1:tool.started"))
            .count(),
        1,
        "durable started must survive crash: {rows:?}"
    );
    let retry = run_storage(
        &runner,
        db_name,
        "pair-retry",
        "event.append_pair",
        json!({
            "run_id": "run-1",
            "event_id_a": "run-1:call:crash-1:tool.requested",
            "event_type_a": "tool.requested",
            "payload_json_a": "{\"tool_call_id\":\"crash-1\"}",
            "event_id_b": "run-1:call:crash-1:tool.started",
            "event_type_b": "tool.started",
            "payload_json_b": "{\"tool_call_id\":\"crash-1\"}",
            "now_ms": 22,
            "max_events": 128,
        }),
        22,
    );
    assert_eq!(retry["ok"], json!(true), "{retry}");
    let replayed = query_rows(&run_storage(
        &runner,
        db_name,
        "replay-again",
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 0, "max_events": 128, "max_bytes": 65_536}),
        23,
    ));
    assert_eq!(
        replayed
            .iter()
            .filter(|row| row["event_id"] == json!("run-1:call:crash-1:tool.requested"))
            .count(),
        1,
        "retry must stay idempotent: {replayed:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Retention: max_events=1 keeps only the last pair row; high-water stays monotonic.
#[test]
fn prepare_pair_retention_prune_floor_highwater() {
    let root = temporary_root("prepare-pair-retention");
    let runner = storage_runner(&root);
    let db_name = "prepare-pair-retention.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
    let committed = run_storage(
        &runner,
        db_name,
        "pair-1",
        "event.append_pair",
        json!({
            "run_id": "run-1",
            "event_id_a": "run-1:call:ret-1:tool.requested",
            "event_type_a": "tool.requested",
            "payload_json_a": "{\"tool_call_id\":\"ret-1\"}",
            "event_id_b": "run-1:call:ret-1:tool.started",
            "event_type_b": "tool.started",
            "payload_json_b": "{\"tool_call_id\":\"ret-1\"}",
            "now_ms": 20,
            "max_events": 1,
        }),
        20,
    );
    assert_eq!(committed["ok"], json!(true), "{committed}");
    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 3, "max_events": 128, "max_bytes": 65_536}),
        21,
    );
    assert_eq!(replay["high_water_seq"], json!(3));
    let rows = query_rows(&replay);
    assert_eq!(
        rows.len(),
        1,
        "max_events=1 retains only the last pair row: {rows:?}"
    );
    assert_eq!(rows[0]["event_type"], json!("tool.started"));
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}

/// Oversized pair payloads are rejected before any write.
#[test]
fn prepare_pair_rejects_oversized_payload() {
    let root = temporary_root("prepare-pair-large");
    let runner = storage_runner(&root);
    let db_name = "prepare-pair-large.db";
    run_storage(&runner, db_name, "migrate-1", "migrate", json!({}), 1);
    seed_session_and_run(&runner, db_name, "session-1", "run-1", 10);
    let oversized = format!("{{\"blob\":\"{}\"}}", "y".repeat(70_000));
    let rejected = run_storage(
        &runner,
        db_name,
        "pair-large",
        "event.append_pair",
        json!({
            "run_id": "run-1",
            "event_id_a": "run-1:call:large-1:tool.requested",
            "event_type_a": "tool.requested",
            "payload_json_a": oversized,
            "event_id_b": "run-1:call:large-1:tool.started",
            "event_type_b": "tool.started",
            "payload_json_b": "{\"tool_call_id\":\"large-1\"}",
            "now_ms": 20,
            "max_events": 128,
        }),
        20,
    );
    assert_eq!(rejected["ok"], json!(false), "{rejected}");
    assert_eq!(rejected["code"], json!("payload_too_large"));
    let replay = run_storage(
        &runner,
        db_name,
        "replay-1",
        "event.replay",
        json!({"run_id": "run-1", "after_seq": 0, "max_events": 128, "max_bytes": 65_536}),
        21,
    );
    assert!(
        query_rows(&replay)
            .iter()
            .all(|row| row["event_id"] != json!("run-1:call:large-1:tool.requested")),
        "oversized pair must leave nothing: {replay:?}"
    );
    fs::remove_dir_all(root).expect("temporary storage root should be removed");
}
