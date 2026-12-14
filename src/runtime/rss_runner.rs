//! RSS run execution: one exported `run(context)` callable driven through the
//! core invocation item stream.
//!
//! The runner resolves the exported `run` entry, passes the exact structured
//! context as the sole callable argument, and consumes the ordered invocation
//! stream: zero or more `Event(Value)` items delivered through the embedding
//! sink, then exactly one `Complete(Value)` or one typed error, then a fused
//! end of stream. Only the `Complete` value is returned. Script-visible events
//! come exclusively from `stream::emit(value)`.
//!
//! Cancellation is authoritative and typed. A shared [`RunCancellation`]
//! carries the requested reason and wall-clock deadline; the runner observes
//! it between polls and calls the core cancellation API with the typed reason,
//! and a watcher thread jumps the epoch so pure CPU work is interrupted within
//! the configured epoch bound (surfacing as a typed deadline failure).

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, Instant};

use rustscript_vm::{
    CallReturn, CapabilityProfile, CompileSourceFileOptions, EpochHandle, HostAsyncBridge,
    HostFunctionRegistry, HostFuture, HostFutureOutput, HostModuleDescriptor, HttpConfig,
    HttpHostExt, InvocationError, InvocationItem, InvocationPoll, SourceFlavor, SqliteHostExt,
    SqlitePolicy, Value, Vm, VmError, VmResult, VmStatus, VmYieldReason,
    compile_source_at_path_with_flavor_and_options, compile_source_with_flavor_and_options,
    register_http_builtin_module_from_catalog, register_sqlite_builtin_module_from_catalog,
};

use super::cancellation::{CancellationReason, CancellationToken};
use super::closed_bundle;
use super::host_wait::wait_for_host_op_blocking_with_cancel;

use super::agent_host::{
    AgentHostBridges, AgentHostState, AgentProviderHost, AuthHostFactory, ExpectedCallGrant,
    agent_host_catalog, agent_host_module, register_agent_host_functions,
};
use crate::auth::host::AuthHost;
use crate::capabilities::sha256_hex;
use crate::domain::{json_to_vm_value, vm_value_to_json};
use crate::registry::ToolRegistry;
use crate::tool_schema::ToolDescriptor;
use serde_json::json;

pub const MAX_AGENT_SOURCE_BYTES: usize = 1024 * 1024;
pub const COMPILE_CACHE_CAP: usize = 8;
pub const COMPILE_CACHE_WEIGHT_CAP: usize = COMPILE_CACHE_CAP * MAX_AGENT_SOURCE_BYTES;

thread_local! {
    static AFTER_SNAPSHOT_HOOK: Cell<Option<fn(&Path)>> = const { Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    // Invocation-local observation of the adapter's code allocation only.
    // This does not observe or certify execution state or authority.
    static PREPARED_CODE_ALLOCATION: Cell<Option<usize>> = const { Cell::new(None) };
    static CACHED_CODE_ALLOCATION: Cell<Option<usize>> = const { Cell::new(None) };
}

#[cfg(test)]
thread_local! {
    // Records the mode of the runner constructed by the real bundled-loader path.
    // Kept thread-local and private so the test adds no production surface.
    static BUNDLED_TOOL_REGISTRY_PROVIDER_MODE: Cell<Option<ProviderMode>> = const { Cell::new(None) };
}

/// Test seam: invoked after `from_file` captures an immutable snapshot and
/// before the compiler reads the materialized sandbox copy.
pub fn set_after_snapshot_hook(hook: Option<fn(&Path)>) {
    AFTER_SNAPSHOT_HOOK.with(|cell| cell.set(hook));
}

fn invoke_after_snapshot(path: &Path) {
    AFTER_SNAPSHOT_HOOK.with(|cell| {
        if let Some(hook) = cell.get() {
            hook(path);
        }
    });
}

/// Private origin metadata of one bundled compiled runner. Never a resource
/// framework or public type: it records only the chosen catalog key, the
/// requested logical export, and the exact root callable the semantic model
/// selected for that export.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BundledOrigin {
    resource_key: String,
    entry_export: String,
    entry_name: String,
    /// Digest of the selected closure's owned bytes + chosen entry key. Program
    /// identity domain is `bundled:<identity>:<export>`; it can never collide
    /// with a legacy source/file digest.
    identity: String,
}

struct CachedProgram {
    program: Arc<rustscript_vm::Program>,
    weight: usize,
    /// Optional exact-root binding fact for a bundled program. Legacy source
    /// and file programs carry `None`; cached programs stay pure.
    origin: Option<BundledOrigin>,
}

struct ProgramLru {
    entries: HashMap<String, CachedProgram>,
    order: VecDeque<String>,
    total_weight: usize,
}

impl ProgramLru {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_weight: 0,
        }
    }

    fn get(&mut self, digest: &str) -> Option<Arc<rustscript_vm::Program>> {
        self.get_bound(digest).map(|(program, _)| program)
    }

    fn get_bound(
        &mut self,
        digest: &str,
    ) -> Option<(Arc<rustscript_vm::Program>, Option<BundledOrigin>)> {
        if !self.entries.contains_key(digest) {
            return None;
        }
        if let Some(index) = self.order.iter().position(|key| key == digest) {
            self.order.remove(index);
        }
        self.order.push_back(digest.to_string());
        self.entries.get(digest).map(|entry| {
            #[cfg(test)]
            CACHED_CODE_ALLOCATION
                .with(|seen| seen.set(Some(entry.program.code.as_ptr() as usize)));
            (Arc::clone(&entry.program), entry.origin.clone())
        })
    }

    fn insert(&mut self, digest: String, program: Arc<rustscript_vm::Program>, weight: usize) {
        self.insert_bound(digest, program, weight, None);
    }

    fn insert_bound(
        &mut self,
        digest: String,
        program: Arc<rustscript_vm::Program>,
        weight: usize,
        origin: Option<BundledOrigin>,
    ) {
        if self.entries.contains_key(&digest) {
            if let Some(index) = self.order.iter().position(|key| key == &digest) {
                self.order.remove(index);
            }
            self.order.push_back(digest);
            return;
        }
        if weight > COMPILE_CACHE_WEIGHT_CAP {
            return;
        }
        while !self.order.is_empty()
            && (self.order.len() >= COMPILE_CACHE_CAP
                || self.total_weight.saturating_add(weight) > COMPILE_CACHE_WEIGHT_CAP)
        {
            if let Some(old) = self.order.pop_front()
                && let Some(entry) = self.entries.remove(&old)
            {
                self.total_weight = self.total_weight.saturating_sub(entry.weight);
            }
        }
        self.total_weight = self.total_weight.saturating_add(weight);
        #[cfg(test)]
        CACHED_CODE_ALLOCATION.with(|seen| seen.set(Some(program.code.as_ptr() as usize)));
        self.entries.insert(
            digest.clone(),
            CachedProgram {
                program,
                weight,
                origin,
            },
        );
        self.order.push_back(digest);
    }
}

#[cfg(test)]
static FILE_COMPILE_STARTS: AtomicUsize = AtomicUsize::new(0);

#[cfg(test)]
fn watched_file_compile() -> &'static Mutex<Option<PathBuf>> {
    static WATCH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
    WATCH.get_or_init(|| Mutex::new(None))
}

fn program_cache() -> std::sync::MutexGuard<'static, ProgramLru> {
    static CACHE: OnceLock<Mutex<ProgramLru>> = OnceLock::new();
    CACHE
        .get_or_init(|| Mutex::new(ProgramLru::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One in-flight compile per process. Waiters recheck the existing LRU and do
/// not materialize or compile the same snapshot again.
fn compile_flight() -> std::sync::MutexGuard<'static, ()> {
    static FLIGHT: OnceLock<Mutex<()>> = OnceLock::new();
    FLIGHT
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)] // Compatibility wrapper used by the non-memo unit regression.
fn snapshot_module_tree(entry: &Path) -> Result<String> {
    super::module_snapshot::module_tree_digest(entry)
}

fn redact_compile_error(error: impl Display, sandbox: &Path) -> AgentError {
    let mut text = error.to_string();
    if let Some(root) = sandbox.to_str()
        && !root.is_empty()
    {
        text = text.replace(root, "");
    }
    if let Some(tmp) = compile_temp_root().to_str()
        && !tmp.is_empty()
    {
        text = text.replace(tmp, "");
    }
    if let Some(tmp) = std::env::temp_dir().to_str()
        && !tmp.is_empty()
    {
        text = text.replace(tmp, "");
    }
    AgentError::Compile(text)
}

fn compile_temp_root() -> PathBuf {
    std::env::var_os("TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

fn compiled_source_program(source: &str) -> Result<(Arc<rustscript_vm::Program>, String)> {
    if source.len() > MAX_AGENT_SOURCE_BYTES {
        return Err(AgentError::Compile(format!(
            "agent source exceeds {} bytes",
            MAX_AGENT_SOURCE_BYTES
        )));
    }
    let digest = sha256_hex(source.as_bytes());
    {
        let mut cache = program_cache();
        if let Some(program) = cache.get(&digest) {
            return Ok((program, digest));
        }
    }
    let _flight = compile_flight();
    {
        let mut cache = program_cache();
        if let Some(program) = cache.get(&digest) {
            return Ok((program, digest));
        }
    }
    let program = Arc::new(
        compile_source_with_flavor_and_options(source, SourceFlavor::RustScript, compile_options())
            .map_err(|error| AgentError::Compile(error.to_string()))?
            .program,
    );
    {
        let mut cache = program_cache();
        if let Some(cached) = cache.get(&digest) {
            return Ok((cached, digest));
        }
        cache.insert(digest.clone(), program.clone(), source.len());
    }
    Ok((program, digest))
}

fn compiled_file_program(path: &Path) -> Result<(Arc<rustscript_vm::Program>, String)> {
    let snapshot = super::module_snapshot::capture_module_snapshot(path)?;
    invoke_after_snapshot(path);
    let digest = snapshot.digest().to_string();
    {
        let mut cache = program_cache();
        if let Some(program) = cache.get(&digest) {
            return Ok((program, digest));
        }
    }
    let _flight = compile_flight();
    {
        let mut cache = program_cache();
        if let Some(program) = cache.get(&digest) {
            return Ok((program, digest));
        }
    }
    #[cfg(test)]
    {
        let watched = watched_file_compile()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if watched
            .as_ref()
            .is_some_and(|watched_path| watched_path == path)
        {
            FILE_COMPILE_STARTS.fetch_add(1, Ordering::Relaxed);
        }
    }
    let sandbox = snapshot.materialize()?;
    let mut options = compile_options();
    for (rel, bytes) in snapshot.files() {
        let source = std::str::from_utf8(bytes)
            .map_err(|_| AgentError::Compile("module tree file is not valid UTF-8".to_string()))?;
        for key in sandbox.override_source_keys(rel) {
            options = options.with_module_override_source(key, source);
        }
    }
    let program = Arc::new(
        compile_source_at_path_with_flavor_and_options(
            sandbox.entry(),
            snapshot.entry_source()?,
            SourceFlavor::RustScript,
            options,
        )
        .map_err(|error| redact_compile_error(error, sandbox.sandbox()))?
        .program,
    );
    drop(sandbox);
    {
        let mut cache = program_cache();
        if let Some(cached) = cache.get(&digest) {
            return Ok((cached, digest));
        }
        cache.insert(
            digest.clone(),
            program.clone(),
            snapshot.total_source_bytes(),
        );
    }
    Ok((program, digest))
}

fn rss_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("rss")
}

/// Virtual root identity of the embedded bundled-resource compilation. No
/// bundled source is ever opened or materialized on disk.
const BUNDLED_VIRTUAL_ROOT: &str = "/__rustscript_agent_bundled_rss__";
const BUNDLED_MAX_FILES: usize = 256;
const BUNDLED_MAX_DEPTH: usize = 16;
const BUNDLED_MAX_TOTAL_BYTES: usize = 8 * 1024 * 1024;

/// The immutable embedded catalog (original `rss/...` keys, unchanged).
fn bundled_catalog() -> &'static [(&'static str, &'static str)] {
    crate::bundled_rss_sources()
}

/// Catalog namespace roots plus descriptor-only `json`/`bytes` builtins.
/// Parsing admission stays separate from restricted runtime authorization.
fn bundled_host_roots() -> BTreeSet<String> {
    let mut roots: BTreeSet<String> = ["json", "bytes"].into_iter().map(str::to_owned).collect();
    for function in agent_host_catalog().functions() {
        if let Some((namespace, _)) = function.name.split_once("::") {
            roots.insert(namespace.to_owned());
        }
    }
    roots
}

/// Compile (or reuse from the existing bounded program LRU) one bundled
/// resource. Returns the compiled program plus its private exact-root origin.
/// All failures are static: no resource key, source, or path is echoed.
fn compiled_bundled_program(
    resource_key: &str,
    entry_export: &str,
) -> Result<(Arc<rustscript_vm::Program>, BundledOrigin)> {
    if !closed_bundle::valid_module_identifier(entry_export) {
        return Err(AgentError::Compile(
            "bundled resource export is invalid".to_string(),
        ));
    }
    let catalog = bundled_catalog();
    if !catalog.iter().any(|(key, _)| *key == resource_key) {
        return Err(AgentError::UnknownResource);
    }
    let host_roots = bundled_host_roots();
    let host_catalog = agent_host_catalog();
    let closure = closed_bundle::select_catalog_closure(
        catalog,
        host_catalog.as_ref(),
        resource_key,
        &host_roots,
    )
    .map_err(|_| AgentError::Compile("bundled resource is unavailable".to_string()))?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(closure.len());
    for key in &closure {
        let source = catalog
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, source)| *source)
            .ok_or_else(|| AgentError::Compile("bundled resource is unavailable".to_string()))?;
        files.push((key.clone(), source.as_bytes().to_vec()));
    }
    files.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    let identity = super::module_snapshot::owned_memory_snapshot_digest(&files, resource_key);
    let cache_key = format!("bundled:{identity}:{entry_export}");
    {
        let mut cache = program_cache();
        if let Some((program, Some(origin))) = cache.get_bound(&cache_key) {
            return Ok((program, origin));
        }
    }
    let _flight = compile_flight();
    {
        let mut cache = program_cache();
        if let Some((program, Some(origin))) = cache.get_bound(&cache_key) {
            return Ok((program, origin));
        }
    }
    let sources: Vec<(&str, &str)> = closure
        .iter()
        .map(|key| {
            catalog
                .iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(candidate, source)| (*candidate, *source))
                .ok_or_else(|| AgentError::Compile("bundled resource is unavailable".to_string()))
        })
        .collect::<Result<Vec<_>>>()?;
    let compiled = closed_bundle::compile_bundled_closed_bundle(
        resource_key,
        &sources,
        closed_bundle::ClosedBundleOptions {
            limits: closed_bundle::ClosedBundleLimits {
                max_files: BUNDLED_MAX_FILES,
                max_depth: BUNDLED_MAX_DEPTH,
                max_file_bytes: MAX_AGENT_SOURCE_BYTES,
                max_total_bytes: BUNDLED_MAX_TOTAL_BYTES,
            },
            virtual_root: Path::new(BUNDLED_VIRTUAL_ROOT),
            host_roots: &host_roots,
            catalog: Arc::clone(&host_catalog),
            dialect: super::module_snapshot::snapshot_parser_dialect(),
            entry_export,
        },
    )
    .map_err(|_| AgentError::Compile("bundled resource is unavailable".to_string()))?;
    let entry_name = compiled
        .entry_name
        .ok_or_else(|| AgentError::Compile("bundled resource export is missing".to_string()))?;
    let origin = BundledOrigin {
        resource_key: resource_key.to_owned(),
        entry_export: entry_export.to_owned(),
        entry_name,
        identity: identity.clone(),
    };
    let weight = files.iter().map(|(_, bytes)| bytes.len()).sum();
    let program = Arc::new(compiled.program);
    {
        let mut cache = program_cache();
        if let Some((program, Some(cached_origin))) = cache.get_bound(&cache_key) {
            return Ok((program, cached_origin));
        }
        cache.insert_bound(
            cache_key,
            Arc::clone(&program),
            weight,
            Some(origin.clone()),
        );
    }
    Ok((program, origin))
}

/// Production bundled coding-agent entry (`rss/agent/main.rss`).
pub fn bundled_agent_main_path() -> PathBuf {
    rss_root().join("agent/main.rss")
}

#[cfg(test)] // Compatibility wrapper used by the non-memo unit regression.
pub(crate) fn module_tree_digest(path: impl AsRef<Path>) -> Result<String> {
    snapshot_module_tree(path.as_ref())
}

pub(crate) fn module_tree_digest_with_import_memo(
    path: impl AsRef<Path>,
    memo: &super::module_snapshot::ImportValidationMemo,
) -> Result<String> {
    super::module_snapshot::module_tree_digest_with_import_memo(path.as_ref(), memo)
}

/// Admits the production RSS tool-registry descriptors after generic bounds.
pub fn bundled_tool_registry() -> std::result::Result<ToolRegistry, String> {
    load_bundled_tool_registry()
}

fn load_bundled_tool_registry() -> std::result::Result<ToolRegistry, String> {
    let runner = AgentRunner::from_bundled_provider_disabled(
        "rss/tools/registry.rss",
        "run",
        AgentConfig::default(),
    )
    .map_err(|error| error.to_string())?;
    #[cfg(test)]
    BUNDLED_TOOL_REGISTRY_PROVIDER_MODE.with(|mode| mode.set(Some(runner.provider_mode())));
    let result = runner
        .run_with_context(json_to_vm_value(
            &json!({"kind": "descriptors", "config": {}}),
        ))
        .map_err(|error| format!("run RSS registry: {error}"))?;
    let json = vm_value_to_json(&result);
    if json.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(format!("RSS registry failed: {json}"));
    }
    let descriptors = json
        .get("descriptors")
        .cloned()
        .ok_or_else(|| "RSS registry missing descriptors".to_string())?;
    let parsed: Vec<ToolDescriptor> =
        serde_json::from_value(descriptors).map_err(|error| error.to_string())?;
    ToolRegistry::from_descriptors(parsed).map_err(|error| error.to_string())
}

/// Admitted production RSS registry entries for tests that mutate a snapshot.
pub fn bundled_tool_entries() -> Vec<crate::registry::ToolRegistryEntry> {
    bundled_tool_registry()
        .expect("RSS tool registry validates")
        .snapshot()
        .entries()
        .to_vec()
}

/// Epoch ticks granted to one cancellable run. The cancellation watcher jumps
/// the epoch past this deadline, so the interpreter's next epoch check
/// interrupts pure CPU work within one check interval.
pub const RUN_EPOCH_DEADLINE_TICKS: u64 = 1_000_000_000;

/// Interpreter operations between epoch checks on cancellable runs.
pub const RUN_EPOCH_CHECK_INTERVAL: u32 = 1_000;

pub type Result<T> = std::result::Result<T, AgentError>;

/// Compiles one RSS agent source and drives its exported `run(context)` entry
/// with the given delivery sink and cancellation. Shared by the AgentService
/// worker and the legacy chat completion path.
pub(crate) fn execute_rss_source(
    source: &str,
    http_config: HttpConfig,
    sqlite_policy: SqlitePolicy,
    context: Value,
    sink: &mut dyn RunEventSink,
    cancellation: &RunCancellation,
) -> std::result::Result<Value, RunError> {
    if source.len() > MAX_AGENT_SOURCE_BYTES {
        return Err(RunError::Setup(VmError::HostError(format!(
            "RSS source exceeds {} bytes",
            MAX_AGENT_SOURCE_BYTES
        ))));
    }
    let runner = AgentRunner::from_source(
        source,
        AgentConfig {
            http: http_config,
            sqlite: sqlite_policy,
            fuel: None,
        },
    )
    .map_err(|error| {
        RunError::Vm(VmError::HostError(format!(
            "compile RSS run source: {error}"
        )))
    })?;
    runner.run_with_context_and_events(context, sink, cancellation)
}

#[derive(Debug)]
pub enum AgentError {
    Io(std::io::Error),
    Compile(String),
    /// The requested embedded bundled resource is not part of the immutable
    /// catalog. Static: the key is never echoed.
    UnknownResource,
}

impl Display for AgentError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Compile(error) => write!(formatter, "RustScript compile error: {error}"),
            Self::UnknownResource => formatter.write_str("bundled resource is unknown"),
        }
    }
}

impl Error for AgentError {}

impl From<std::io::Error> for AgentError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub http: HttpConfig,
    pub sqlite: SqlitePolicy,
    pub fuel: Option<u64>,
}

impl PartialEq for AgentConfig {
    fn eq(&self, other: &Self) -> bool {
        self.http == other.http
            && self.fuel == other.fuel
            && self.sqlite.database_root == other.sqlite.database_root
            && self.sqlite.allow_unsafe_sql == other.sqlite.allow_unsafe_sql
            && self.sqlite.limits.max_connections == other.sqlite.limits.max_connections
            && self.sqlite.limits.max_statements == other.sqlite.limits.max_statements
            && self.sqlite.limits.max_rows == other.sqlite.limits.max_rows
            && self.sqlite.limits.max_columns == other.sqlite.limits.max_columns
            && self.sqlite.limits.max_result_bytes == other.sqlite.limits.max_result_bytes
            && self.sqlite.limits.max_statement_bytes == other.sqlite.limits.max_statement_bytes
            && self.sqlite.limits.max_parameters == other.sqlite.limits.max_parameters
            && self.sqlite.limits.max_parameter_bytes == other.sqlite.limits.max_parameter_bytes
            && self.sqlite.limits.max_pending_operations
                == other.sqlite.limits.max_pending_operations
            && self.sqlite.limits.max_transaction_ms == other.sqlite.limits.max_transaction_ms
            && self.sqlite.limits.busy_timeout_ms == other.sqlite.limits.busy_timeout_ms
    }
}

impl Eq for AgentConfig {}

impl AgentConfig {
    pub fn new(http: HttpConfig) -> Self {
        Self {
            http,
            sqlite: SqlitePolicy::default(),
            fuel: Some(10_000_000),
        }
    }

    pub fn for_hosts<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let allowed_hosts = hosts
            .into_iter()
            .map(|host| host.as_ref().to_ascii_lowercase())
            .collect();
        Self {
            http: HttpConfig {
                allowed_hosts,
                ..HttpConfig::default()
            },
            sqlite: SqlitePolicy::default(),
            fuel: Some(10_000_000),
        }
    }

    pub fn with_sqlite_root(mut self, root: impl AsRef<Path>) -> Self {
        self.sqlite.database_root = Some(root.as_ref().to_string_lossy().into_owned());
        self
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self::new(HttpConfig::default())
    }
}

/// Typed terminal failure of one run.
///
/// The categories mirror the core invocation stream so the service can commit
/// typed transitions without string comparison.
#[derive(Debug)]
pub enum RunError {
    /// The program does not export a `run` callable.
    NoEntry,
    /// The exported `run` entry has an incompatible signature.
    EntryArity { expected: usize, got: usize },
    /// A typed terminal failure from the core invocation stream.
    Invocation(InvocationError),
    /// The invocation stream fused without delivering a terminal item.
    EarlyEnd,
    /// The event sink closed before completion (a terminal was committed
    /// elsewhere, or delivery is unavailable).
    DeliveryClosed,
    /// The event sink rejected an event with a typed code.
    DeliveryRejected { code: &'static str, message: String },
    /// The invocation could not be started or driven (VM configuration or
    /// frame-state failure).
    Setup(VmError),
    /// The root frame failed before the invocation started.
    Vm(VmError),
}

impl Display for RunError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoEntry => formatter.write_str("agent script does not export run(context)"),
            Self::EntryArity { expected, got } => write!(
                formatter,
                "exported run takes {got} parameter(s); expected exactly {expected}"
            ),
            Self::Invocation(error) => match error {
                InvocationError::Cancelled(reason) => {
                    write!(formatter, "run cancelled ({})", reason.as_str())
                }
                InvocationError::OutOfFuel { needed, remaining } => write!(
                    formatter,
                    "run exceeded its fuel budget (needed {needed}, remaining {remaining})"
                ),
                InvocationError::DeadlineReached { current, deadline } => write!(
                    formatter,
                    "run exceeded its deadline (current {current}, deadline {deadline})"
                ),
                InvocationError::Capability(error) => {
                    write!(formatter, "run capability failure: {}", error.message())
                }
                InvocationError::Host { message } => {
                    write!(formatter, "run host failure: {message}")
                }
                InvocationError::Vm(error) => write!(formatter, "run vm failure: {error}"),
            },
            Self::EarlyEnd => {
                formatter.write_str("invocation stream ended without a terminal item")
            }
            Self::DeliveryClosed => {
                formatter.write_str("event delivery closed before the run completed")
            }
            Self::DeliveryRejected { code, message } => {
                write!(formatter, "event rejected ({code}): {message}")
            }
            Self::Setup(error) => write!(formatter, "run setup failure: {error}"),
            Self::Vm(error) => write!(formatter, "root frame failure: {error}"),
        }
    }
}

impl Error for RunError {}

/// One rejected event delivery. `Closed` means the bounded delivery path was
/// closed (a terminal was committed elsewhere); `Rejected` carries a typed
/// machine-readable code from the embedding.
#[derive(Debug)]
pub enum RunDeliveryError {
    Closed,
    Rejected { code: &'static str, message: String },
}

/// Event delivery sink owned by the embedding. `deliver` blocks while the
/// bounded delivery path is full, which pauses invocation polling and therefore
/// script execution (backpressure).
pub trait RunEventSink {
    fn deliver(&mut self, value: Value) -> std::result::Result<(), RunDeliveryError>;
}

/// Authoritative run cancellation shared between the service and the worker.
///
/// `request` records the first typed reason; the watcher thread (armed by the
/// runner once the VM exists) jumps the epoch so a pure CPU loop is interrupted
/// within the configured epoch bound. The runner also observes the request
/// between polls and cancels through the core invocation API, preserving the
/// exact typed reason.
#[derive(Clone)]
pub struct RunCancellation {
    inner: Arc<RunCancellationInner>,
}

struct RunCancellationInner {
    requested: Arc<Mutex<Option<CancellationReason>>>,
    deadline: Arc<Mutex<Option<Instant>>>,
    epoch: Arc<Mutex<Option<EpochHandle>>>,
    watcher: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
    stop: Arc<AtomicBool>,
    /// Process token linked to this root. `request` and deadline fire cancel it.
    token: CancellationToken,
    /// Async wake for native async callers. `request` publishes `true` once;
    /// readers await the change instead of polling the atomic reason.
    cancel_watch: tokio::sync::watch::Sender<bool>,
    /// Set when a timeout/deadline cannot be represented as `Instant`.
    deadline_overflow: AtomicBool,
    /// Set by the watcher after it really jumped the VM epoch. A test can wait
    /// for this acknowledgment instead of racing the watcher's schedule.
    epoch_advanced: Arc<AtomicBool>,
}

/// RAII guard that disarms the epoch watcher on every exit path, including panic.
struct EpochWatcherGuard<'a> {
    cancellation: &'a RunCancellation,
}

impl Drop for EpochWatcherGuard<'_> {
    fn drop(&mut self) {
        self.cancellation.disarm();
    }
}

/// Injected runner fault used to prove watcher cleanup on error/panic paths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RunnerPrepareFault {
    #[default]
    None,
    PanicAfterArm,
    ErrorAfterArm,
    PanicDuringDrive,
}

pub const MAX_RUN_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Guard proving the caller's spawn decision is ordered against the first
/// `RunCancellation::request`. Constructed only by
/// [`RunCancellation::spawn_arbitration`].
pub struct RunSpawnArbitration<'a> {
    requested: std::sync::MutexGuard<'a, Option<CancellationReason>>,
}

impl RunSpawnArbitration<'_> {
    /// The first typed cancellation reason, if a stop already won.
    pub fn requested(&self) -> Option<CancellationReason> {
        *self.requested
    }
}

impl RunCancellation {
    /// Synchronous arbitration shared with [`Self::request`].
    ///
    /// The returned guard holds the same mutex `request` takes to publish the
    /// first typed reason. A caller that checks cancellation and creates the
    /// external process while holding it establishes one real order: a stop
    /// either happened before the check (zero spawn) or waits until the
    /// process exists and is then observed by the normal cancellation path.
    /// The guard is deliberately not `Send` and must never cross an await.
    pub fn spawn_arbitration(&self) -> RunSpawnArbitration<'_> {
        RunSpawnArbitration {
            requested: self.inner.requested.lock().expect("requested lock"),
        }
    }

    pub(crate) fn same_root(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    pub(crate) fn ensure_open(&self) -> std::result::Result<(), &'static str> {
        if self.has_deadline_overflow()
            || self.deadline_instant().is_none()
            || self.deadline_passed()
        {
            return Err("deadline_elapsed");
        }
        if self.requested().is_some() {
            return Err("cancelled");
        }
        Ok(())
    }

    pub fn new() -> Self {
        Self {
            inner: Arc::new(RunCancellationInner {
                requested: Arc::new(Mutex::new(None)),
                deadline: Arc::new(Mutex::new(None)),
                epoch: Arc::new(Mutex::new(None)),
                watcher: Arc::new(Mutex::new(None)),
                stop: Arc::new(AtomicBool::new(false)),
                token: CancellationToken::new(),
                cancel_watch: tokio::sync::watch::channel(false).0,
                deadline_overflow: AtomicBool::new(false),
                epoch_advanced: Arc::new(AtomicBool::new(false)),
            }),
        }
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        if timeout > MAX_RUN_TIMEOUT {
            let cancellation = Self::new();
            cancellation
                .inner
                .deadline_overflow
                .store(true, Ordering::SeqCst);
            return cancellation;
        }
        match Instant::now().checked_add(timeout) {
            Some(deadline) => Self::with_deadline(deadline),
            None => {
                let cancellation = Self::new();
                cancellation
                    .inner
                    .deadline_overflow
                    .store(true, Ordering::SeqCst);
                cancellation
            }
        }
    }

    pub fn with_deadline(deadline: Instant) -> Self {
        let cancellation = Self::new();
        *cancellation.inner.deadline.lock().expect("deadline lock") = Some(deadline);
        cancellation
    }

    /// Rebuilds cancellation from a persisted wall-clock deadline. Expired
    /// deadlines fail immediately and never grant a fresh full timeout.
    /// Enormous remaining durations never panic; they mark overflow instead.
    pub fn from_wall_deadline_ms(deadline_at_ms: u64, now_ms: u64) -> Self {
        if now_ms >= deadline_at_ms {
            let cancellation = Self::new();
            cancellation.request(CancellationReason::Deadline);
            cancellation
        } else {
            Self::with_timeout(Duration::from_millis(deadline_at_ms - now_ms))
        }
    }

    /// True when a timeout or persisted deadline could not be converted to Instant.
    pub fn has_deadline_overflow(&self) -> bool {
        self.inner.deadline_overflow.load(Ordering::SeqCst)
    }

    /// True while an epoch watcher thread is armed.
    pub fn watcher_is_armed(&self) -> bool {
        self.inner.watcher.lock().expect("watcher lock").is_some()
    }

    /// True once the armed watcher really advanced the VM epoch after a
    /// request/deadline. Waiting on this acknowledgment makes a pre-commit
    /// stop deterministic; waiting on `requested()` alone does not, because the
    /// watcher runs on its own schedule.
    #[doc(hidden)]
    pub fn epoch_advanced(&self) -> bool {
        self.inner.epoch_advanced.load(Ordering::SeqCst)
    }

    /// Records the first terminal cancellation reason. The first reason wins
    /// permanently: a later request never rewrites an already recorded reason,
    /// so the call settlement and the run terminal always read the same
    /// decision. An absolute deadline that already elapsed is frozen into the
    /// record first, under this same mutex, so a stop, disconnect or halt that
    /// arrives afterwards loses and returns `false`. Returns `true` only when
    /// this call itself became the first recorded reason.
    pub fn request(&self, reason: CancellationReason) -> bool {
        let mut requested = self.inner.requested.lock().expect("requested lock");
        if requested.is_none() && self.deadline_passed() {
            *requested = Some(CancellationReason::Deadline);
        }
        let recorded = if requested.is_none() {
            *requested = Some(reason);
            true
        } else {
            false
        };
        drop(requested);
        self.inner.token.cancel();
        self.inner.cancel_watch.send_replace(true);
        recorded
    }

    /// The recorded first typed cancellation reason, if any. A frozen deadline
    /// reason becomes part of the record through [`Self::settled_reason`].
    pub fn requested(&self) -> Option<CancellationReason> {
        *self.inner.requested.lock().expect("requested lock")
    }

    /// The winning cancellation fact for this run, frozen exactly once.
    ///
    /// The read takes the same mutex as [`Self::request`]. If no reason was
    /// recorded yet and the absolute deadline already elapsed, this read
    /// records `Deadline` before returning it; every later read — the result
    /// publication gate, the call settlement, the run terminal and the
    /// extension boundary — sees that same record and never re-evaluates the
    /// clock. A stop that arrives after the freeze therefore cannot rewrite
    /// the reason, and a stop that won before the freeze stays `Requested`.
    pub fn settled_reason(&self) -> Option<CancellationReason> {
        let (reason, frozen) = {
            let mut requested = self.inner.requested.lock().expect("requested lock");
            match *requested {
                Some(reason) => (Some(reason), false),
                None if self.deadline_passed() => {
                    *requested = Some(CancellationReason::Deadline);
                    (Some(CancellationReason::Deadline), true)
                }
                None => (None, false),
            }
        };
        if frozen {
            self.inner.token.cancel();
            self.inner.cancel_watch.send_replace(true);
        }
        reason
    }

    /// Resolves as soon as this run's cancellation is requested. Native async
    /// callers await this instead of polling `requested()`, so the first
    /// request is observed without waiting for a poll interval.
    pub fn cancelled(&self) -> impl std::future::Future<Output = ()> + Send + 'static {
        let mut watch = self.inner.cancel_watch.subscribe();
        async move {
            if *watch.borrow_and_update() {
                return;
            }
            loop {
                if watch.changed().await.is_err() {
                    // The owning run state is gone; cancellation can no longer
                    // be published, so this wait never completes.
                    std::future::pending::<()>().await;
                }
                if *watch.borrow_and_update() {
                    return;
                }
            }
        }
    }

    /// Native dispatcher parent token linked to this cancellation root.
    pub fn token(&self) -> CancellationToken {
        self.inner.token.clone()
    }

    pub fn deadline_passed(&self) -> bool {
        self.deadline_instant()
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    pub fn deadline_instant(&self) -> Option<Instant> {
        *self.inner.deadline.lock().expect("deadline lock")
    }

    /// Test-only seam: move this run's absolute deadline without re-arming the
    /// watcher. Used to place a run past its deadline at an exact interleaving
    /// point; production deadlines are fixed at construction and never move.
    #[cfg(test)]
    pub(crate) fn set_deadline_for_test(&self, deadline: Instant) {
        *self.inner.deadline.lock().expect("deadline lock") = Some(deadline);
    }

    #[cfg(test)]
    pub(crate) fn shares_original_clock(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner.deadline, &other.inner.deadline)
            && Arc::ptr_eq(&self.inner.requested, &other.inner.requested)
    }

    pub fn remaining_deadline(&self) -> Option<Duration> {
        self.deadline_instant()
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// Nested adapter runs share request/deadline/token flags but own their epoch
    /// watcher so the parent run is not disarmed when the nested invocation ends.
    pub(crate) fn child(&self) -> Self {
        Self {
            inner: Arc::new(RunCancellationInner {
                requested: Arc::clone(&self.inner.requested),
                deadline: Arc::clone(&self.inner.deadline),
                epoch: Arc::new(Mutex::new(None)),
                watcher: Arc::new(Mutex::new(None)),
                stop: Arc::new(AtomicBool::new(false)),
                token: self.inner.token.clone(),
                cancel_watch: self.inner.cancel_watch.clone(),
                deadline_overflow: AtomicBool::new(
                    self.inner.deadline_overflow.load(Ordering::SeqCst),
                ),
                epoch_advanced: Arc::new(AtomicBool::new(false)),
            }),
        }
    }

    /// Spawns the epoch watcher once the VM (and its epoch handle) exists.
    pub(crate) fn arm(&self, epoch: EpochHandle) {
        *self.inner.epoch.lock().expect("epoch lock") = Some(epoch);
        let stop = Arc::clone(&self.inner.stop);
        let epoch = self
            .inner
            .epoch
            .lock()
            .expect("epoch lock")
            .clone()
            .expect("armed epoch");
        let requested = Arc::clone(&self.inner.requested);
        let deadline = Arc::clone(&self.inner.deadline);
        let token = self.inner.token.clone();
        let epoch_advanced = Arc::clone(&self.inner.epoch_advanced);
        let watcher = thread::Builder::new()
            .name("run-epoch-watcher".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let fire = requested.lock().expect("requested lock").is_some()
                        || deadline
                            .lock()
                            .expect("deadline lock")
                            .is_some_and(|deadline| Instant::now() >= deadline);
                    if fire {
                        token.cancel();
                        epoch.increment_by(RUN_EPOCH_DEADLINE_TICKS);
                        epoch_advanced.store(true, Ordering::SeqCst);
                        return;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
            })
            .expect("spawn run-epoch-watcher");
        *self.inner.watcher.lock().expect("watcher lock") = Some(watcher);
    }

    /// Stops and joins the watcher; the run is over.
    pub(crate) fn disarm(&self) {
        self.inner.stop.store(true, Ordering::Release);
        if let Some(watcher) = self.inner.watcher.lock().expect("watcher lock").take() {
            let _ = watcher.join();
        }
    }
}

impl Default for RunCancellation {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether an [`AgentRunner`] may reach the default provider bridge.
///
/// Legacy construction stays provider-enabled. The provider-free MCP tool
/// core uses [`AgentRunner::from_bundled_provider_disabled`] so registry
/// compilation/loading and tool dispatch fail closed without constructing
/// `RssAdapterProvider` or loading native auth credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderMode {
    Enabled,
    Disabled,
}

/// Compiles and drives one exported `run(context)` callable per run.
#[derive(Clone)]
pub struct AgentRunner {
    // Only the compiled code handle is shared. Each prepare retains the
    // original checked constructor and installs fresh per-invocation state.
    program: Arc<rustscript_vm::Program>,
    config: AgentConfig,
    registry: Arc<HostFunctionRegistry>,
    host: AgentHostBridges,
    provider_mode: ProviderMode,
    prepare_fault: RunnerPrepareFault,
    /// Test-only override of the VM epoch check interval. Production runners
    /// keep the standard interval.
    epoch_check_interval: Option<u32>,
    snapshot_digest: String,
    /// Private origin metadata of a bundled runner: the chosen catalog key,
    /// the requested logical export, and the exact root callable. `None` for
    /// legacy `from_source`/`from_file` runners.
    bundled_origin: Option<BundledOrigin>,
    expected_call: Option<ExpectedCallGrant>,
    acp_tool: Option<Arc<super::agent_host::AcpToolInvoke>>,
    plugin_evolution_tool: Option<Arc<super::agent_host::PluginEvolutionInvoke>>,
    /// Crate-private caller-side child plumbing for the one captured
    /// stateless delegation. Install before the caller VM can run.
    pub(crate) child_call: Option<Arc<super::agent_host::ChildCallRuntime>>,
    /// Crate-private child-side read adapter; only a child runner sets it.
    pub(crate) child_read: Option<Arc<super::agent_host::ChildFilesystemReadAdapter>>,
    /// Crate-private child-side state authority; only a child runner sets it.
    /// It is the clone of the caller-side `ChildCallRuntime.child_state_call`,
    /// so both sides share the same staged `Arc`. `None` on the S1 path.
    pub(crate) child_state: Option<super::agent_host::PluginStateCall>,
}

struct NativeAuthBinding {
    host: AuthHost,
    context: Value,
}

pub(crate) struct WorkspaceAdmissionOutcome {
    pub(crate) ok: bool,
    pub(crate) code: String,
    pub(crate) canonical_path: Option<String>,
    pub(crate) effective_selector: Option<String>,
    pub(crate) selected_name: Option<String>,
    pub(crate) generation: Option<u64>,
    pub(crate) authority: Option<Arc<WorkspaceAuthority>>,
}

pub(crate) struct WorkspaceAuthority {
    binding: NativeAuthBinding,
    grant: Arc<crate::auth::host::workspace::WorkspaceGrant>,
    /// Set only by this captured authority's explicit Native revoke method.
    /// The host owner may also retire with the guest VM; that is not a revoke.
    explicitly_revoked: AtomicBool,
    /// Shared with the delegation spawn commit, so a revoke either publishes
    /// before the spawn decision or waits until the process exists.
    spawn_gate: Arc<std::sync::Mutex<()>>,
    /// Explicit-revoke wakeup for an already started delegation. `revoke`
    /// publishes `true` once; a running call awaits this instead of polling.
    revoke_watch: tokio::sync::watch::Sender<bool>,
}

impl WorkspaceAuthority {
    pub(crate) fn check(&self) -> std::result::Result<(), String> {
        self.grant.check()
    }

    pub(crate) fn canonical_path(&self) -> &str {
        self.grant.held().canonical_path()
    }

    pub(crate) fn grant(&self) -> Arc<crate::auth::host::workspace::WorkspaceGrant> {
        Arc::clone(&self.grant)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.grant.generation()
    }

    /// Narrow forwarding of the retained grant's two real generation values:
    /// the captured generation and the owner's current workspace epoch. It
    /// grants no authority and performs no check.
    pub(crate) fn generation_observation(&self) -> (u64, u64) {
        self.grant.generation_observation()
    }

    pub(crate) fn revoke(&self) {
        let _gate = self
            .spawn_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.explicitly_revoked.store(true, Ordering::Release);
        self.revoke_watch.send_replace(true);
        self.binding.host.revoke();
    }

    /// Arbitration shared with the delegation spawn commit.
    pub(crate) fn spawn_gate(&self) -> Arc<std::sync::Mutex<()>> {
        Arc::clone(&self.spawn_gate)
    }

    /// Wakeup for a delegation that already started. The receiver observes the
    /// current explicit-revoke fact and every later publication; guest
    /// teardown (`release`) never publishes here.
    pub(crate) fn revoked_watch(&self) -> tokio::sync::watch::Receiver<bool> {
        self.revoke_watch.subscribe()
    }

    /// Guest capability teardown: release the host owners without recording an
    /// explicit authority revocation. The completion owner must not treat its
    /// own run-end cleanup as a withdrawal of the workspace authority.
    pub(crate) fn release(&self) {
        self.binding.host.revoke();
    }

    /// Explicit-revoke fact only.
    pub(crate) fn revoked(&self) -> bool {
        self.explicitly_revoked.load(Ordering::Acquire)
    }
}

impl Drop for NativeAuthBinding {
    fn drop(&mut self) {
        self.host.revoke();
    }
}

fn has_caller_auth_home(context: &Value) -> bool {
    matches!(context, Value::Map(fields) if fields.iter().any(|(key, _)| {
        matches!(key, Value::String(key) if key.as_ref() == "host_home")
    }))
}

fn workspace_field<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Map(fields) = value else {
        return None;
    };
    fields.iter().find_map(|(key, value)| match key {
        Value::String(key) if key.as_ref() == name => Some(carried(value)),
        _ => None,
    })
}

/// Unwraps a logical `Option` carrier into the value it holds.
///
/// The workspace entry publishes its nullable leaves as `Option`, so a present
/// value arrives as `{tag: true, payload: value}` and an absent one as
/// `{tag: false}`. Every consumer below expects the plain value.
fn carried(value: &Value) -> &Value {
    static NULL: Value = Value::Null;
    let Value::Map(fields) = value else {
        return value;
    };
    let mut tag = None;
    let mut payload = None;
    for (key, field) in fields.iter() {
        match key {
            Value::String(key) if key.as_ref() == "tag" => {
                if let Value::Bool(value) = field {
                    tag = Some(*value);
                }
            }
            Value::String(key) if key.as_ref() == "payload" => payload = Some(field),
            _ => {}
        }
    }
    match tag {
        Some(true) => payload.unwrap_or(&NULL),
        Some(false) => &NULL,
        _ => value,
    }
}

fn workspace_string(value: &Value, name: &str) -> Option<String> {
    match workspace_field(value, name) {
        Some(Value::String(value)) => Some(value.to_string()),
        _ => None,
    }
}

fn workspace_generation(value: &Value) -> Option<u64> {
    match workspace_field(value, "generation") {
        Some(Value::Int(value)) => u64::try_from(*value).ok(),
        _ => None,
    }
}

fn with_native_auth_home(
    context: Value,
    binding: Option<&NativeAuthBinding>,
) -> std::result::Result<Value, RunError> {
    let Some(binding) = binding else {
        return Ok(context);
    };
    let Value::Map(auth_fields) = &binding.context else {
        return Err(RunError::Setup(VmError::HostError(
            "native auth binding context is invalid".to_string(),
        )));
    };
    let Some(host_home) = auth_fields.iter().find_map(|(key, value)| match key {
        Value::String(key) if key.as_ref() == "host_home" => Some(value.clone()),
        _ => None,
    }) else {
        return Err(RunError::Setup(VmError::HostError(
            "native auth binding omitted host_home".to_string(),
        )));
    };
    let Value::Map(fields) = context else {
        return Err(RunError::Setup(VmError::HostError(
            "auth-enabled entry context must be a map".to_string(),
        )));
    };
    let mut fields = fields
        .iter()
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect::<Vec<_>>();
    fields.push((Value::string("host_home"), host_home));
    Ok(Value::map(fields))
}

/// Upper bound of one idle wait slice in the synchronous invocation pump. This
/// matches the historical unconditional sleep; signaled readiness wakes resume
/// earlier through the shared notification below.
const INVOCATION_PUMP_IDLE_WAIT: Duration = Duration::from_millis(1);

/// Per-invocation readiness notification for the synchronous invocation pump.
/// One allocation per [`AgentRunner::run_invocation`]; no global state, no new
/// runtime, and no interference with other threads or runs.
struct InvocationWakeState {
    notified: Mutex<bool>,
    ready: Condvar,
}

impl InvocationWakeState {
    fn new() -> Self {
        Self {
            notified: Mutex::new(false),
            ready: Condvar::new(),
        }
    }
}

/// [`Wake`] backed by [`InvocationWakeState`]. Notifications coalesce in the
/// flag: every wake is preserved until the pump consumes it, so a wake that
/// lands before or during the idle wait is never lost.
struct InvocationWaker {
    state: Arc<InvocationWakeState>,
}

impl Wake for InvocationWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let mut notified = self.state.notified.lock().expect("invocation wake flag");
        *notified = true;
        self.state.ready.notify_one();
    }
}

/// Parks the pump until the pending native operation signals readiness or the
/// bounded idle slice elapses. A notification that arrived before the wait is
/// consumed immediately without blocking; every notification is consumed
/// exactly once. Returns true when a notification was consumed.
fn await_invocation_readiness(state: &InvocationWakeState) -> bool {
    let mut notified = state.notified.lock().expect("invocation wake flag");
    let deadline = Instant::now() + INVOCATION_PUMP_IDLE_WAIT;
    loop {
        if *notified {
            *notified = false;
            return true;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        notified = state
            .ready
            .wait_timeout(notified, remaining)
            .expect("invocation wake wait")
            .0;
    }
}

impl AgentRunner {
    pub fn from_source(source: &str, config: AgentConfig) -> Result<Self> {
        let (program, digest) = compiled_source_program(source)?;
        Self::from_program(program, config, digest)
    }

    /// Compiles one source without any provider or native auth bridge.
    ///
    /// The runner still compiles the full restricted host catalog, so an
    /// `agent::provider_call` that becomes reachable fails closed with a
    /// canonical `provider_disabled` envelope instead of constructing the
    /// default RSS provider adapter or loading credentials.
    pub fn from_source_provider_disabled(source: &str, config: AgentConfig) -> Result<Self> {
        let mut runner = Self::from_source(source, config)?;
        runner.provider_mode = ProviderMode::Disabled;
        Ok(runner)
    }

    pub fn from_file(path: impl AsRef<Path>, config: AgentConfig) -> Result<Self> {
        let (program, digest) = compiled_file_program(path.as_ref())?;
        Self::from_program(program, config, digest)
    }

    fn from_program(
        program: Arc<rustscript_vm::Program>,
        config: AgentConfig,
        snapshot_digest: String,
    ) -> Result<Self> {
        Self::from_program_with_origin(program, config, snapshot_digest, None)
    }

    fn from_program_with_origin(
        program: Arc<rustscript_vm::Program>,
        config: AgentConfig,
        snapshot_digest: String,
        bundled_origin: Option<BundledOrigin>,
    ) -> Result<Self> {
        let registry = build_restricted_registry()
            .map_err(|error| AgentError::Compile(format!("host registry: {error}")))?;
        Ok(Self {
            program,
            config,
            registry: Arc::new(registry),
            host: AgentHostBridges::default(),
            provider_mode: ProviderMode::Enabled,
            prepare_fault: RunnerPrepareFault::None,
            epoch_check_interval: None,
            snapshot_digest,
            bundled_origin,
            expected_call: None,
            child_call: None,
            child_read: None,
            child_state: None,
            acp_tool: None,
            plugin_evolution_tool: None,
        })
    }

    /// Compiles an embedded bundled resource (`run` export) into a compiled,
    /// admitted runner. No input path is opened or materialized on disk.
    /// Unknown resources and invalid root exports fail with static errors that
    /// never echo the key, source, or path.
    pub fn from_bundled(resource_key: &str, config: AgentConfig) -> Result<Self> {
        Self::from_bundled_named(resource_key, "run", config)
    }

    /// Like [`Self::from_bundled`], selecting an explicit logical
    /// `entry_export` from the same compiled resource.
    pub fn from_bundled_named(
        resource_key: &str,
        entry_export: &str,
        config: AgentConfig,
    ) -> Result<Self> {
        let (program, origin) = compiled_bundled_program(resource_key, entry_export)?;
        let identity = origin.identity.clone();
        Self::from_program_with_origin(program, config, identity, Some(origin))
    }

    /// Compiles one verified bundled resource without any provider bridge.
    ///
    /// This is the narrow provider-free execution path used by the standalone
    /// MCP tool registry/dispatch runners. It never reads provider credentials
    /// and never instantiates the default RSS provider adapter.
    pub fn from_bundled_provider_disabled(
        resource_key: &str,
        entry_export: &str,
        config: AgentConfig,
    ) -> Result<Self> {
        let mut runner = Self::from_bundled_named(resource_key, entry_export, config)?;
        runner.provider_mode = ProviderMode::Disabled;
        Ok(runner)
    }

    /// Provider access policy fixed at construction. Legacy callers remain
    /// [`ProviderMode::Enabled`].
    pub fn provider_mode(&self) -> ProviderMode {
        self.provider_mode
    }

    /// The embedded catalog key this runner was compiled from, or `None` for a
    /// legacy source/file runner. Consumed by service integration.
    #[allow(dead_code)]
    pub(crate) fn bundled_resource_key(&self) -> Option<&str> {
        self.bundled_origin
            .as_ref()
            .map(|origin| origin.resource_key.as_str())
    }

    /// Digest of the snapshot or source bytes this runner compiled.
    pub fn snapshot_digest(&self) -> &str {
        &self.snapshot_digest
    }

    /// Effective HTTP/SQLite/fuel policy compiled into this runner.
    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    /// Injects a prepare/drive fault for watcher RAII tests.
    pub fn with_prepare_fault(mut self, fault: RunnerPrepareFault) -> Self {
        self.prepare_fault = fault;
        self
    }

    /// Test-only deterministic control over how often the VM observes armed
    /// cancellation. Production runners keep [`RUN_EPOCH_CHECK_INTERVAL`].
    #[doc(hidden)]
    pub fn with_epoch_check_interval_for_test(mut self, interval: u32) -> Self {
        self.epoch_check_interval = Some(interval.max(1));
        self
    }

    /// Installs a scripted or custom provider for the serial loop host bridge.
    pub fn with_provider(mut self, provider: Arc<dyn AgentProviderHost>) -> Self {
        self.host.provider = Some(provider);
        self
    }

    /// Replaces the full host-bridge bundle for one run.
    pub(crate) fn with_acp_tool(
        mut self,
        tool: Option<Arc<super::agent_host::AcpToolInvoke>>,
    ) -> Self {
        self.acp_tool = tool;
        self
    }

    pub(crate) fn with_plugin_evolution_tool(
        mut self,
        tool: Option<Arc<super::agent_host::PluginEvolutionInvoke>>,
    ) -> Self {
        self.plugin_evolution_tool = tool;
        self
    }

    pub fn with_host(mut self, host: AgentHostBridges) -> Self {
        if self.provider_mode == ProviderMode::Enabled
            && host.provider.is_none()
            && host.auth_host_factory.is_some()
            && self
                .program
                .imports
                .iter()
                .any(|import| import.name == "agent::provider_call")
        {
            // The builder cannot report this error; dispatch revalidates live bytes.
            let _ = compiled_bundled_program("rss/llm/provider_dispatch.rss", "dispatch");
        }
        self.host = host;
        self
    }

    /// Installs the sole run cancellation root onto the host bridges.
    pub fn with_cancellation(mut self, cancellation: RunCancellation) -> Self {
        self.host.cancellation = Some(cancellation);
        self
    }

    /// Records backoff delays without sleeping (loop tests).
    pub fn with_skip_sleep(mut self, skip: bool) -> Self {
        self.host.skip_sleep = skip;
        self
    }

    /// Backoff delays requested by the RSS loop, in milliseconds.
    pub fn recorded_sleeps(&self) -> Vec<i64> {
        self.host.sleeps.lock().expect("sleep log lock").requested()
    }

    /// Number of backoff records dropped after the bounded sleep ring filled.
    pub fn recorded_sleep_dropped(&self) -> u64 {
        self.host.sleeps.lock().expect("sleep log lock").dropped()
    }

    /// Runs the bundled restricted workspace admission entry and adopts its
    /// typed directory resource before the VM arena is dropped.
    pub(crate) fn run_workspace_admission(
        &self,
        entry_name: &str,
        context: Value,
        cancellation: &RunCancellation,
    ) -> std::result::Result<WorkspaceAdmissionOutcome, RunError> {
        if has_caller_auth_home(&context) {
            return Err(RunError::Setup(VmError::HostError(
                "caller-supplied host_home is reserved".to_string(),
            )));
        }
        if cancellation.deadline_instant().is_none() {
            return Err(RunError::Setup(VmError::HostError(
                "workspace admission requires finite cancellation".to_string(),
            )));
        }
        let _watcher_guard = EpochWatcherGuard { cancellation };
        let (mut vm, callable, binding) = self.prepare_vm(entry_name, Some(cancellation))?;
        let context = with_native_auth_home(context, binding.as_ref())?;
        // Workspace admission creates a fresh VM for one short policy
        // invocation. Native trace compilation cannot be reused and can
        // consume the original admission budget before opening the directory.
        let mut jit = *vm.jit_config();
        jit.enabled = false;
        vm.set_jit_config(jit);
        let value = self.run_invocation(&mut vm, callable, context, None, Some(cancellation))?;
        let ok = matches!(workspace_field(&value, "ok"), Some(Value::Bool(true)));
        let code =
            workspace_string(&value, "code").unwrap_or_else(|| "workspace_unavailable".to_string());
        let canonical_path =
            workspace_string(&value, "canonical_path").filter(|path| !path.is_empty());
        let effective_selector =
            workspace_string(&value, "effective_selector").filter(|selector| !selector.is_empty());
        let selected_name =
            workspace_string(&value, "selected_name").filter(|name| !name.is_empty());
        let generation = workspace_generation(&value);
        let grant = match workspace_field(&value, "directory") {
            Some(directory @ Value::Int(_)) => {
                let binding = binding.as_ref().ok_or_else(|| {
                    RunError::Setup(VmError::HostError(
                        "workspace resource returned without trusted host".to_string(),
                    ))
                })?;
                Some(
                    binding
                        .host
                        .take_workspace_directory(&mut vm, directory)
                        .map_err(RunError::Setup)?,
                )
            }
            Some(Value::Null) | None => None,
            Some(_) => {
                return Err(RunError::Setup(VmError::HostError(
                    "workspace admission returned an invalid directory resource".to_string(),
                )));
            }
        };
        let authority = match (grant, binding) {
            (Some(grant), Some(binding)) => Some(Arc::new(WorkspaceAuthority {
                binding,
                grant,
                explicitly_revoked: AtomicBool::new(false),
                spawn_gate: Arc::new(std::sync::Mutex::new(())),
                revoke_watch: tokio::sync::watch::channel(false).0,
            })),
            (Some(_), None) => {
                return Err(RunError::Setup(VmError::HostError(
                    "workspace resource returned without trusted host".to_string(),
                )));
            }
            (None, _) => None,
        };
        Ok(WorkspaceAdmissionOutcome {
            ok,
            code,
            canonical_path,
            effective_selector,
            selected_name,
            generation,
            authority,
        })
    }

    /// Runs RSS-only idempotency equality without binding a workspace host.
    pub(crate) fn workspace_replay_identity_matches(
        context: Value,
        config: AgentConfig,
        cancellation: &RunCancellation,
    ) -> std::result::Result<bool, String> {
        let runner =
            Self::from_bundled_named("rss/agent/workspace.rss", "replay_identity_matches", config)
                .map_err(|error| error.to_string())?;
        let mut sink = DiscardSink;
        let value = runner
            .run_named_with_context_and_events(
                "replay_identity_matches",
                context,
                &mut sink,
                cancellation,
            )
            .map_err(|error| error.to_string())?;
        Ok(matches!(
            workspace_field(&value, "matches"),
            Some(Value::Bool(true))
        ))
    }

    /// Runs the exported `run(context)` entry with no event sink and no
    /// cancellation. Returns only the `Complete` value.
    pub fn run_with_context(&self, context: Value) -> std::result::Result<Value, RunError> {
        if self.host.auth_host_factory.is_none() {
            let (mut vm, callable, _auth_binding) = self.prepare_vm("run", None)?;
            return self.run_invocation(&mut vm, callable, context, None, None);
        }
        if has_caller_auth_home(&context) {
            return Err(RunError::Setup(VmError::HostError(
                "caller-supplied host_home is reserved".to_string(),
            )));
        }
        let root = self
            .host
            .cancellation
            .as_ref()
            .filter(|cancellation| cancellation.deadline_instant().is_some())
            .ok_or_else(|| {
                RunError::Setup(VmError::HostError(
                    "auth host factory requires finite cancellation".to_string(),
                ))
            })?;
        let cancellation = root.child();
        let _watcher_guard = EpochWatcherGuard {
            cancellation: &cancellation,
        };
        let (mut vm, callable, auth_binding) = self.prepare_vm("run", Some(&cancellation))?;
        let context = with_native_auth_home(context, auth_binding.as_ref())?;
        self.run_invocation(&mut vm, callable, context, None, Some(&cancellation))
    }

    /// Runs the exported `run(context)` entry, delivering each `Event(Value)`
    /// item through the sink before the terminal item. Blocking inside
    /// `deliver` pauses polling and therefore script execution.
    pub fn run_with_context_and_events(
        &self,
        context: Value,
        sink: &mut dyn RunEventSink,
        cancellation: &RunCancellation,
    ) -> std::result::Result<Value, RunError> {
        self.run_named_with_context_and_events("run", context, sink, cancellation)
    }

    /// Runs the named exported entry with the same auth/cancellation guards as
    /// [`Self::run_with_context_and_events`]. Used by the default provider
    /// dispatcher, whose entry is `dispatch` so the flattened exported-callable
    /// table can also reach the opaque entry's canonical `run`.
    pub fn run_named_with_context_and_events(
        &self,
        entry: &str,
        context: Value,
        sink: &mut dyn RunEventSink,
        cancellation: &RunCancellation,
    ) -> std::result::Result<Value, RunError> {
        if self.host.auth_host_factory.is_some() {
            if has_caller_auth_home(&context) {
                return Err(RunError::Setup(VmError::HostError(
                    "caller-supplied host_home is reserved".to_string(),
                )));
            }
            if cancellation.deadline_instant().is_none() {
                return Err(RunError::Setup(VmError::HostError(
                    "auth host factory requires finite cancellation".to_string(),
                )));
            }
        }
        let _watcher_guard = EpochWatcherGuard { cancellation };
        let (mut vm, callable, auth_binding) = self.prepare_vm(entry, Some(cancellation))?;
        if self.prepare_fault == RunnerPrepareFault::PanicDuringDrive {
            panic!("injected drive panic");
        }
        let context = with_native_auth_home(context, auth_binding.as_ref())?;
        self.run_invocation(&mut vm, callable, context, Some(sink), Some(cancellation))
    }

    fn prepare_vm(
        &self,
        entry: &str,
        cancellation: Option<&RunCancellation>,
    ) -> std::result::Result<(Vm, Value, Option<NativeAuthBinding>), RunError> {
        // A bundled runner binds EXACTLY its recorded logical export to the
        // semantic root callable the compile step selected. Any other caller
        // entry (including a sibling `run`) is rejected; there is no child
        // entry hijack and no fallback to a different root.
        if let Some(origin) = &self.bundled_origin
            && entry != origin.entry_export
        {
            return Err(RunError::NoEntry);
        }
        #[cfg(test)]
        PREPARED_CODE_ALLOCATION.with(|seen| seen.set(Some(self.program.code.as_ptr() as usize)));
        let mut vm = Vm::try_new(self.program.as_ref().clone()).map_err(RunError::Vm)?;
        vm.set_async_bridge(Box::new(AgentAsyncBridge::new()))
            .map_err(RunError::Setup)?;
        // The storage runner creates a fresh VM for each durable transition.
        // Keep the same configuration validation, but don't construct a TLS
        // connector and client in a program that cannot call the HTTP host.
        if self
            .program
            .imports
            .iter()
            .any(|import| import.name.starts_with("http::"))
        {
            vm.configure_http(self.config.http.clone())
                .map_err(RunError::Setup)?;
        } else {
            self.config.http.validate().map_err(RunError::Setup)?;
        }
        vm.configure_sqlite(self.config.sqlite.clone());
        self.registry
            .bind_vm_cached(&mut vm)
            .map_err(RunError::Setup)?;
        if self.provider_mode == ProviderMode::Disabled && self.host.auth_host_factory.is_some() {
            return Err(RunError::Setup(VmError::HostError(
                "provider-disabled runner cannot install an auth host factory".to_string(),
            )));
        }
        let provider: Arc<dyn AgentProviderHost> = match self.provider_mode {
            ProviderMode::Disabled => Arc::new(ProviderDisabledHost),
            ProviderMode::Enabled => self.host.provider.clone().unwrap_or_else(|| {
                new_default_agent_provider_host(self.host.auth_host_factory.clone(), None)
            }),
        };
        vm.host_context().set_module_state(AgentHostState {
            provider,
            cancellation: cancellation
                .cloned()
                .or_else(|| self.host.cancellation.clone())
                .unwrap_or_default(),
            sleeps: Arc::clone(&self.host.sleeps),
            skip_sleep: self.host.skip_sleep,
            metrics: self.host.metrics.clone(),
            lifecycle: self.host.lifecycle.clone(),
            capability_owner: self.host.capability_owner.clone(),
            filesystem: self.host.filesystem.clone(),
            processes: self.host.processes.clone(),
            artifacts: self.host.artifacts.clone(),
            leases: Arc::new(Mutex::new(HashMap::new())),
            control_hook: self.host.control_hook.clone(),
            commit_observer: self.host.commit_observer.clone(),
            pinned_tool: self.host.pinned_tool.clone(),
            allow_stateless_pin: self.host.allow_stateless_pin,
            expected_call: self.expected_call.clone(),
            plugin_state_call: self
                .expected_call
                .as_ref()
                .and_then(|grant| grant.plugin_state_call.clone())
                .or_else(|| self.child_state.clone()),
            provider_arguments: Default::default(),
            acp_tool: self.acp_tool.clone(),
            plugin_evolution_tool: self.plugin_evolution_tool.clone(),
            child_call: self.child_call.clone(),
            child_read: self.child_read.clone(),
        });
        let auth_binding = if let Some(factory) = &self.host.auth_host_factory {
            let cancellation = cancellation
                .or(self.host.cancellation.as_ref())
                .filter(|cancellation| cancellation.deadline_instant().is_some())
                .ok_or_else(|| {
                    RunError::Setup(VmError::HostError(
                        "auth host factory requires finite cancellation".to_string(),
                    ))
                })?;
            let host = factory(cancellation.clone())
                .map_err(|message| RunError::Setup(VmError::HostError(message)))?;
            let mut binding = NativeAuthBinding {
                host,
                context: Value::Null,
            };
            // The general RSS runner hosts the agent's own dispatch, which uses
            // the standard JSON encoder; only the restricted auth entry lane
            // binds the owner with the encoder denied.
            binding.context = binding
                .host
                .bind_vm_with_public_json_encode(&mut vm)
                .map_err(RunError::Setup)?;
            Some(binding)
        } else {
            None
        };
        if let Some(cancellation) = cancellation {
            vm.set_epoch_check_interval(
                self.epoch_check_interval
                    .unwrap_or(RUN_EPOCH_CHECK_INTERVAL),
            )
            .map_err(RunError::Setup)?;
            vm.set_epoch_deadline(RUN_EPOCH_DEADLINE_TICKS)
                .map_err(RunError::Setup)?;
            cancellation.arm(vm.epoch_handle());
            match self.prepare_fault {
                RunnerPrepareFault::PanicAfterArm => panic!("injected prepare panic"),
                RunnerPrepareFault::ErrorAfterArm => {
                    return Err(RunError::Setup(VmError::HostError(
                        "injected prepare error".to_string(),
                    )));
                }
                RunnerPrepareFault::None | RunnerPrepareFault::PanicDuringDrive => {}
            }
        } else if let Some(fuel) = self.config.fuel {
            vm.set_fuel(fuel);
        }
        self.drive_root_frame(&mut vm, cancellation)?;
        let resolved_entry = self
            .bundled_origin
            .as_ref()
            .map_or(entry, |origin| origin.entry_name.as_str());
        let callable = vm
            .resolve_exported_callable(resolved_entry)
            .map_err(|_| RunError::NoEntry)?;
        let arity = match &callable {
            Value::Callable(callable) => self
                .program
                .callable_prototypes
                .get(callable.prototype_id as usize)
                .map(|prototype| prototype.arity as usize)
                .unwrap_or(0),
            _ => 0,
        };
        if arity != 1 {
            return Err(RunError::EntryArity {
                expected: 1,
                got: arity,
            });
        }
        Ok((vm, callable, auth_binding))
    }

    /// Halts the root frame so the exported callable can be started.
    fn drive_root_frame(
        &self,
        vm: &mut Vm,
        cancellation: Option<&RunCancellation>,
    ) -> std::result::Result<(), RunError> {
        loop {
            match vm.run() {
                Ok(VmStatus::Halted) => return Ok(()),
                Ok(VmStatus::Waiting(_)) => {
                    wait_for_host_op_blocking_with_cancel(vm, || {
                        cancellation.is_some_and(|cancel| {
                            cancel.requested().is_some() || cancel.deadline_passed()
                        })
                    })
                    .map_err(|error| {
                        if let Some(reason) = cancellation.and_then(|cancel| cancel.requested()) {
                            RunError::Invocation(InvocationError::Cancelled(reason))
                        } else if cancellation.is_some_and(|cancel| cancel.deadline_passed()) {
                            RunError::Invocation(InvocationError::Cancelled(
                                CancellationReason::Deadline,
                            ))
                        } else {
                            RunError::Vm(error)
                        }
                    })?;
                }
                Ok(VmStatus::Yielded) => match vm.last_yield_reason() {
                    Some(VmYieldReason::Fuel) => {
                        return Err(RunError::Invocation(InvocationError::OutOfFuel {
                            needed: 1,
                            remaining: vm.get_fuel().unwrap_or(0),
                        }));
                    }
                    Some(VmYieldReason::Epoch) => {
                        if let Some(reason) = cancellation.and_then(|cancel| cancel.requested()) {
                            return Err(RunError::Invocation(InvocationError::Cancelled(reason)));
                        }
                        return Err(RunError::Invocation(InvocationError::DeadlineReached {
                            current: vm.current_epoch(),
                            deadline: vm.epoch_deadline().unwrap_or(0),
                        }));
                    }
                    _ => {
                        return Err(RunError::Vm(VmError::HostError(
                            "root frame yielded unexpectedly".to_string(),
                        )));
                    }
                },
                Err(error) => return Err(RunError::Vm(error)),
            }
        }
    }

    fn run_invocation(
        &self,
        vm: &mut Vm,
        callable: Value,
        context: Value,
        mut sink: Option<&mut dyn RunEventSink>,
        cancellation: Option<&RunCancellation>,
    ) -> std::result::Result<Value, RunError> {
        if matches!(self.prepare_fault, RunnerPrepareFault::PanicDuringDrive) {
            panic!("injected drive panic");
        }
        let result = (|| {
            let mut invocation = vm
                .start_invocation(callable, vec![context])
                .map_err(RunError::Setup)?;
            // Wake-aware synchronous pump: one per-invocation readiness
            // notification. The live waker is forwarded into the pending
            // native operation through the public context-aware poll entry
            // point, so signaled readiness resumes the pump immediately. The
            // bounded idle wait below only covers operations that never
            // signal, and never exceeds the historical sleep.
            let wake_state = Arc::new(InvocationWakeState::new());
            let waker = Waker::from(Arc::new(InvocationWaker {
                state: Arc::clone(&wake_state),
            }));
            let mut poll_cx = Context::from_waker(&waker);
            loop {
                if let Some(reason) = cancellation.and_then(|cancel| cancel.requested()) {
                    invocation.cancel(reason).map_err(RunError::Setup)?;
                } else if cancellation.is_some_and(|cancel| cancel.deadline_passed()) {
                    invocation
                        .cancel(CancellationReason::Deadline)
                        .map_err(RunError::Setup)?;
                }
                // The callable stream pump polls its transport driver inside
                // the VM, so the polling thread must hold a Tokio runtime
                // context for the duration of each poll.
                let runtime = agent_runtime_handle();
                let guard = runtime.enter();
                let poll = invocation
                    .poll_next_with_context(&mut poll_cx)
                    .map_err(RunError::Setup);
                drop(guard);
                match poll? {
                    InvocationPoll::Pending => {
                        await_invocation_readiness(&wake_state);
                    }
                    InvocationPoll::Ready(Some(Ok(InvocationItem::Event(value)))) => {
                        if let Some(sink) = sink.as_deref_mut() {
                            sink.deliver(value).map_err(|error| match error {
                                RunDeliveryError::Closed => RunError::DeliveryClosed,
                                RunDeliveryError::Rejected { code, message } => {
                                    RunError::DeliveryRejected { code, message }
                                }
                            })?;
                        }
                    }
                    InvocationPoll::Ready(Some(Ok(InvocationItem::Complete(value)))) => {
                        return Ok(value);
                    }
                    InvocationPoll::Ready(Some(Err(error))) => {
                        return Err(RunError::Invocation(error));
                    }
                    InvocationPoll::Ready(None) => return Err(RunError::EarlyEnd),
                }
            }
        })();
        if let Some(cancellation) = cancellation {
            cancellation.disarm();
        }
        result
    }
}

/// Pure compiler-lowered conversions. They are not recorded as host imports,
/// but the capability profile still checks them. Effect builtins stay denied
/// unless the captured program imported them.
pub(crate) const PINNED_PURE_BUILTINS: &[&str] = &[
    "json::encode",
    "json::decode",
    "bytes::to_utf8",
    "bytes::to_utf8_lossy",
    "bytes::to_array_u8",
    "bytes::from_utf8",
];

#[cfg(test)]
thread_local! {
    static PINNED_REGISTRY_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Evaluate captured declaration code without an Agent host or ambient IO.
/// Root and invocation consume one existing default fuel counter.
pub(crate) fn eval_captured_pure_export(
    program: Arc<rustscript_vm::Program>,
    entry: &str,
) -> std::result::Result<Value, String> {
    eval_captured_pure_export_with_input(program, entry, serde_json::json!({}))
}

/// Pure evaluation with one typed, resource-free input record. The compiler
/// still sees an empty import table; callers cannot smuggle host capabilities
/// through the argument.
pub(crate) fn eval_captured_pure_export_with_input(
    program: Arc<rustscript_vm::Program>,
    entry: &str,
    input: serde_json::Value,
) -> std::result::Result<Value, String> {
    if !program.imports.is_empty() {
        return Err("managed pure export imports denied".into());
    }
    let mut registry = HostFunctionRegistry::empty();
    registry.set_capability_profile(CapabilityProfile::deny_all());
    for name in PINNED_PURE_BUILTINS {
        registry.allow_builtin(name).map_err(|e| e.to_string())?;
    }
    let mut vm = Vm::try_new(program.as_ref().clone()).map_err(|e| e.to_string())?;
    registry
        .bind_vm_cached(&mut vm)
        .map_err(|e| e.to_string())?;
    vm.set_fuel(10_000_000);
    if !matches!(vm.run(), Ok(VmStatus::Halted)) {
        return Err("managed pure root did not halt".into());
    }
    let callable = vm
        .resolve_exported_callable(entry)
        .map_err(|e| e.to_string())?;
    let mut invocation = vm
        .start_invocation(callable, vec![json_to_vm_value(&input)])
        .map_err(|e| e.to_string())?;
    let mut cx = Context::from_waker(Waker::noop());
    match invocation
        .poll_next_with_context(&mut cx)
        .map_err(|e| e.to_string())?
    {
        InvocationPoll::Ready(Some(Ok(InvocationItem::Complete(value)))) => Ok(value),
        _ => Err("managed pure invocation did not complete".into()),
    }
}

/// Invoke one captured pure extension on the Agent execution boundary.
///
/// The pinned identity, the captured entry and the pure-import refusal stay
/// here; the VM, its pure registry, the result conversion and the exit/quota
/// accounting run inside [`super::extension_exec`]'s worker. The worker never
/// receives the run's live cancellation token.
pub(crate) fn invoke_pure_extension_program(
    job: super::extension_exec::ExtensionJob,
    cancellation: &RunCancellation,
) -> super::extension_exec::ExtensionExecution {
    if job
        .program
        .imports
        .iter()
        .any(|import| !crate::plugins::extension::import_is_pure(&import.name))
    {
        return super::extension_exec::ExtensionExecution::Failed(
            "pure extension import denied".to_string(),
        );
    }
    super::extension_exec::execute(job, cancellation)
}

/// Prepare immutable tool adapters against the original compile catalog.
/// The sealed code retains this registry; each child binds fresh native state.
pub(crate) fn build_pinned_registry(
    allowed: &[String],
) -> std::result::Result<HostFunctionRegistry, VmError> {
    #[cfg(test)]
    PINNED_REGISTRY_BUILDS.with(|count| count.set(count.get() + 1));
    let catalog = agent_host_catalog();
    let mut registry = HostFunctionRegistry::empty();
    registry.set_capability_profile(CapabilityProfile::deny_all());
    super::agent_host::retained_tool_host_module()
        .install_from_catalog(&mut registry, catalog.as_ref())?;
    if allowed.iter().any(|name| name.starts_with("http::")) {
        register_http_builtin_module_from_catalog(&mut registry, catalog.as_ref())?;
    }
    if allowed.iter().any(|name| name == "stream::emit") {
        HostModuleDescriptor {
            name: "context",
            functions: &[super::host_compose::typed_stream_emit_descriptor],
            resources: &[],
        }
        .install_from_catalog(&mut registry, catalog.as_ref())?;
    }
    registry.set_capability_profile(CapabilityProfile::deny_all());
    for name in allowed
        .iter()
        .map(String::as_str)
        .chain(PINNED_PURE_BUILTINS.iter().copied())
    {
        if registry.contains_name(name) {
            registry.authorize_registered_builtin_import(name);
        } else {
            registry.allow_builtin(name)?;
        }
    }
    Ok(registry)
}

/// Child-role registry: pure builtins plus the existing filesystem
/// metadata/range descriptors only. Nothing else is installed, so the
/// `AgentHostBridges.provider=None` default object, lifecycle, state, storage,
/// process, artifact, auth and the caller bridge stay unreachable even though
/// the runner materializes an internal default provider for any child.
pub(crate) fn build_pinned_child_registry(
    allowed: &[String],
) -> std::result::Result<HostFunctionRegistry, VmError> {
    let catalog = agent_host_catalog();
    let mut registry = HostFunctionRegistry::empty();
    registry.set_capability_profile(CapabilityProfile::deny_all());
    super::agent_host::retained_child_host_module()
        .install_from_catalog(&mut registry, catalog.as_ref())?;
    registry.set_capability_profile(CapabilityProfile::deny_all());
    for name in allowed
        .iter()
        .map(String::as_str)
        .chain(PINNED_PURE_BUILTINS.iter().copied())
    {
        if registry.contains_name(name) {
            registry.authorize_registered_builtin_import(name);
        } else {
            registry.allow_builtin(name)?;
        }
    }
    Ok(registry)
}

/// Binds the restricted capability registry: JSON, bytes conversion, the
/// invocation stream emit builtin, generic SQLite, the HTTP client, and the
/// bounded agent provider/tool host bridges. Ambient runtime input/emit
/// builtins are intentionally absent from agent execution.
fn build_restricted_registry() -> std::result::Result<HostFunctionRegistry, VmError> {
    build_restricted_registry_with_builtins(
        crate::runtime::host_compose::RESTRICTED_STANDARD_BUILTINS,
    )
}

fn build_restricted_registry_with_builtins(
    builtins: &[&str],
) -> std::result::Result<HostFunctionRegistry, VmError> {
    let catalog = agent_host_catalog();
    // `restricted()` starts from `new()`, which already installs the standard
    // HTTP/SQLite snapshot. Re-installing those modules from the composed
    // agent catalog then conflicts on identity (same dispatch shape, different
    // catalog fingerprint). Start empty and install exactly the compile catalog.
    let mut registry = HostFunctionRegistry::empty();
    registry.set_capability_profile(CapabilityProfile::deny_all());
    register_sqlite_builtin_module_from_catalog(&mut registry, catalog.as_ref())?;
    register_http_builtin_module_from_catalog(&mut registry, catalog.as_ref())?;
    HostModuleDescriptor {
        name: "context",
        functions: &[super::host_compose::typed_stream_emit_descriptor],
        resources: &[],
    }
    .install_from_catalog(&mut registry, catalog.as_ref())?;
    register_agent_host_functions(&mut registry, catalog.as_ref())?;
    crate::auth::host::auth_host_module().install_from_catalog(&mut registry, catalog.as_ref())?;
    // Module installation grants every declared import by default. Reset that
    // grant before applying the explicit builtin list, so omitted HTTP imports
    // cannot remain authorized merely because the full module was installed.
    registry.set_capability_profile(CapabilityProfile::deny_all());
    for descriptor in agent_host_module().descriptors() {
        registry.authorize_registered_builtin_import(&descriptor.schema.name);
    }
    for descriptor in crate::auth::host::auth_host_module().descriptors() {
        registry.authorize_registered_builtin_import(&descriptor.schema.name);
    }
    for &name in builtins {
        if registry.contains_name(name) {
            registry.authorize_registered_builtin_import(name);
        } else {
            registry.allow_builtin(name)?;
        }
    }
    Ok(registry)
}

fn compile_options() -> CompileSourceFileOptions {
    CompileSourceFileOptions::default().with_host_api_catalog(agent_host_catalog())
}

/// Default production provider: drive the bounded RSS opaque provider
/// dispatcher (`rss/llm/provider_dispatch.rss`) in a child VM.
///
/// The dispatcher owns provider selection and canonical dispatch. The native
/// side forwards only the unchanged public request and injects a fresh
/// `AuthHostFactory` into the child VM; the child `AuthHost` is created inside
/// the child invocation, so `host_home` is never serialized across VMs. The
/// child inherits the caller's finite cancellation.
pub(crate) fn default_agent_provider_host() -> Arc<dyn AgentProviderHost> {
    default_agent_provider_host_with_auth_factory(None, None)
}

pub(crate) type ProviderDeltaSink =
    Arc<dyn Fn(&str) -> std::result::Result<(), RunDeliveryError> + Send + Sync>;

/// Bounded real default provider with an optional native auth host factory.
///
/// Without a factory the dispatcher fails closed statically: it is not invoked
/// at all and reports a canonical `auth_unavailable` envelope, never falling
/// back to a direct HTTP path.
pub(crate) fn default_agent_provider_host_with_auth_factory(
    auth_host_factory: Option<AuthHostFactory>,
    delta_sink: Option<ProviderDeltaSink>,
) -> Arc<dyn AgentProviderHost> {
    if auth_host_factory.is_some() {
        // The actual child invocation revalidates current bytes before dispatch.
        let _ = compiled_bundled_program("rss/llm/provider_dispatch.rss", "dispatch");
    }
    new_default_agent_provider_host(auth_host_factory, delta_sink)
}

fn new_default_agent_provider_host(
    auth_host_factory: Option<AuthHostFactory>,
    delta_sink: Option<ProviderDeltaSink>,
) -> Arc<dyn AgentProviderHost> {
    Arc::new(RssAdapterProvider {
        factory: auth_host_factory,
        delta_sink,
    })
}

/// Fail-closed provider bridge for provider-free runners.
///
/// It owns no adapter, auth factory, credential store, or network client. A
/// reachable `agent::provider_call` receives the canonical typed failure.
struct ProviderDisabledHost;

impl AgentProviderHost for ProviderDisabledHost {
    fn call(
        &self,
        _request: &serde_json::Value,
        _cancellation: &RunCancellation,
    ) -> serde_json::Value {
        super::agent_host::typed_fail(
            "provider_disabled",
            "provider access is disabled for this runner",
        )
    }

    fn approval_storage(
        &self,
        _operation: &str,
        _payload: &serde_json::Value,
        _cancellation: &RunCancellation,
    ) -> serde_json::Value {
        super::agent_host::typed_fail(
            "provider_disabled",
            "provider access is disabled for this runner",
        )
    }
}

struct RssAdapterProvider {
    /// Native auth host factory injected into the child VM. `None` fails closed.
    factory: Option<AuthHostFactory>,
    delta_sink: Option<ProviderDeltaSink>,
}

impl AgentProviderHost for RssAdapterProvider {
    fn call(
        &self,
        request: &serde_json::Value,
        cancellation: &RunCancellation,
    ) -> serde_json::Value {
        invoke_default_opaque_dispatch(
            request,
            cancellation,
            self.factory.clone(),
            self.delta_sink.clone(),
        )
    }
}

/// Dispatch one default provider call through a child RSS VM.
///
/// Provider choice and canonical dispatch are owned by the RSS dispatcher; the
/// native side supplies the public request unchanged and a fresh native auth
/// host factory. The child invocation inherits the caller's finite deadline.
fn invoke_default_opaque_dispatch(
    request: &serde_json::Value,
    cancellation: &RunCancellation,
    factory: Option<AuthHostFactory>,
    delta_sink: Option<ProviderDeltaSink>,
) -> serde_json::Value {
    let Some(factory) = factory else {
        return adapter_fail(
            "auth_unavailable",
            "native auth host is unavailable for default provider",
        );
    };
    let runner = match AgentRunner::from_bundled_named(
        "rss/llm/provider_dispatch.rss",
        "dispatch",
        AgentConfig::default(),
    ) {
        Ok(runner) => runner,
        Err(_) => {
            return adapter_fail("adapter_unavailable", "provider adapter is unavailable");
        }
    };
    // Forward only the unchanged public request; the dispatcher forwards its own
    // private local context (with the native host_home) to the opaque entry.
    let context = json_to_vm_value(&serde_json::json!({ "request": request.clone() }));
    let bridges = AgentHostBridges {
        auth_host_factory: Some(factory),
        ..AgentHostBridges::default()
    };
    let runner = runner.with_host(bridges);
    let child = cancellation.child();
    let mut events = ProviderEvents(delta_sink);
    match runner.run_named_with_context_and_events("dispatch", context, &mut events, &child) {
        Ok(value) => vm_value_to_json(&value),
        Err(RunError::Invocation(InvocationError::Cancelled(reason))) => {
            if matches!(reason, CancellationReason::Deadline) {
                adapter_fail("deadline_elapsed", "run deadline elapsed")
            } else {
                adapter_fail("cancelled", "run was cancelled")
            }
        }
        Err(RunError::Invocation(InvocationError::DeadlineReached { .. })) => {
            adapter_fail("deadline_elapsed", "run deadline elapsed")
        }
        Err(_) => adapter_fail("adapter_failed", "provider adapter invocation failed"),
    }
}

struct ProviderEvents(Option<ProviderDeltaSink>);

impl RunEventSink for ProviderEvents {
    fn deliver(&mut self, value: Value) -> std::result::Result<(), RunDeliveryError> {
        let Some(sink) = &self.0 else {
            return Ok(());
        };
        let event = vm_value_to_json(&value);
        if event["type"] != "model.delta" {
            return Err(RunDeliveryError::Rejected {
                code: "provider_event_invalid",
                message: "provider event must be a text delta".into(),
            });
        }
        let delta = event["delta"]
            .as_str()
            .ok_or_else(|| RunDeliveryError::Rejected {
                code: "provider_event_invalid",
                message: "provider text delta must be a string".into(),
            })?;
        sink(delta)
    }
}

struct DiscardSink;

impl RunEventSink for DiscardSink {
    fn deliver(&mut self, _value: Value) -> std::result::Result<(), RunDeliveryError> {
        Ok(())
    }
}

/// Runs one retained tool program on a child cancellation of the caller's run.
/// The child shares the original deadline and cancel flag and owns only its watcher.
#[cfg(test)]
pub(crate) fn invoke_retained_tool(
    program: Arc<rustscript_vm::Program>,
    entry: &str,
    host: AgentHostBridges,
    context: Value,
    cancellation: &RunCancellation,
    registry: &std::result::Result<Arc<HostFunctionRegistry>, String>,
    expected_call: Option<ExpectedCallGrant>,
) -> std::result::Result<Value, String> {
    invoke_retained_tool_with_child(
        program,
        entry,
        host,
        context,
        cancellation,
        registry,
        expected_call,
        None,
    )
}

/// Retained caller invocation with the crate-private per-call child plumbing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_retained_tool_with_child(
    program: Arc<rustscript_vm::Program>,
    entry: &str,
    mut host: AgentHostBridges,
    context: Value,
    cancellation: &RunCancellation,
    registry: &std::result::Result<Arc<HostFunctionRegistry>, String>,
    expected_call: Option<ExpectedCallGrant>,
    child_call: Option<Arc<super::agent_host::ChildCallRuntime>>,
) -> std::result::Result<Value, String> {
    let child = cancellation.child();
    host.cancellation = Some(child.clone());
    host.pinned_tool = None;
    let registry = registry.as_ref().map_err(Clone::clone)?;
    let runner = AgentRunner {
        program,
        config: AgentConfig::default(),
        registry: Arc::clone(registry),
        host,
        provider_mode: ProviderMode::Enabled,
        prepare_fault: RunnerPrepareFault::None,
        epoch_check_interval: None,
        snapshot_digest: "pinned-tool".to_string(),
        bundled_origin: None,
        expected_call,
        child_call,
        acp_tool: None,
        plugin_evolution_tool: None,
        child_read: None,
        child_state: None,
    };
    runner
        .run_named_with_context_and_events(entry, context, &mut DiscardSink, &child)
        .map_err(|error| error.to_string())
}

/// Runs one captured callee program in its own narrow registry with only the
/// private child read adapter plus, on the S2 path, the callee's own run
/// state call. No lifecycle, owner, provider, storage, process, artifact or
/// full filesystem bridge is installed. The program, its private adapter,
/// the run cancellation and the optional state call are one atomic invocation;
/// a context struct would duplicate the typed host handoff.
#[allow(clippy::too_many_arguments)]
pub(crate) fn invoke_retained_child(
    program: Arc<rustscript_vm::Program>,
    entry: &str,
    mut host: AgentHostBridges,
    context: Value,
    cancellation: &RunCancellation,
    registry: &std::result::Result<Arc<HostFunctionRegistry>, String>,
    adapter: Arc<super::agent_host::ChildFilesystemReadAdapter>,
    child_state: Option<super::agent_host::PluginStateCall>,
) -> std::result::Result<Value, String> {
    let child = cancellation.child();
    host.cancellation = Some(child.clone());
    host.pinned_tool = None;
    let registry = registry.as_ref().map_err(Clone::clone)?;
    let runner = AgentRunner {
        program,
        config: AgentConfig::default(),
        registry: Arc::clone(registry),
        host,
        provider_mode: ProviderMode::Enabled,
        prepare_fault: RunnerPrepareFault::None,
        epoch_check_interval: None,
        snapshot_digest: "pinned-child".to_string(),
        bundled_origin: None,
        expected_call: None,
        child_call: None,
        acp_tool: None,
        plugin_evolution_tool: None,
        child_read: Some(adapter),
        child_state,
    };
    runner
        .run_named_with_context_and_events(entry, context, &mut DiscardSink, &child)
        .map_err(|error| error.to_string())
}

fn adapter_fail(code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({
        "ok": false,
        "response": {},
        "error": {
            "status": 0,
            "type": "api_error",
            "code": code,
            "message": message,
            "param": "",
            "request_id": "",
            "retryable": false
        }
    })
}

/// Drives futures submitted by async host builtins (for example the HTTP
/// client) on the shared agent Tokio runtime.
///
/// The VM polls the bridge on its own cadence; the runtime advances timers and
/// I/O readiness in the background so submitted futures make progress without
/// blocking the VM thread. The runtime is process-lifetime (it must never be
/// dropped inside an asynchronous context); dropping the bridge drops the
/// outstanding owned host operations.
struct AgentAsyncBridge {
    runtime: tokio::runtime::Handle,
    futures: HashMap<rustscript_vm::HostOpId, HostFuture>,
}

static AGENT_RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();

fn agent_runtime_handle() -> tokio::runtime::Handle {
    AGENT_RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("agent async bridge runtime should build")
        })
        .handle()
        .clone()
}

impl AgentAsyncBridge {
    fn new() -> Self {
        Self {
            runtime: agent_runtime_handle(),
            futures: HashMap::new(),
        }
    }
}

impl HostAsyncBridge for AgentAsyncBridge {
    fn submit_op(&mut self, op_id: rustscript_vm::HostOpId, future: HostFuture) -> VmResult<()> {
        if self.futures.insert(op_id, future).is_some() {
            return Err(VmError::HostError(format!(
                "duplicate submitted host op {op_id}"
            )));
        }
        Ok(())
    }

    fn poll_op(
        &mut self,
        _op_id: rustscript_vm::HostOpId,
        _cx: &mut Context<'_>,
    ) -> Poll<VmResult<CallReturn>> {
        Poll::Ready(Err(VmError::HostError(
            "unexpected external host op".to_string(),
        )))
    }

    fn poll_submitted_op(
        &mut self,
        op_id: rustscript_vm::HostOpId,
        cx: &mut Context<'_>,
    ) -> Poll<VmResult<HostFutureOutput<CallReturn>>> {
        let poll = {
            let future = match self.futures.get_mut(&op_id) {
                Some(future) => future,
                None => {
                    return Poll::Ready(Err(VmError::HostError(format!(
                        "unknown submitted host op {op_id}"
                    ))));
                }
            };
            let _guard = self.runtime.enter();
            // The synchronous VM pump cannot yield the caller's Tokio task to
            // replenish its budget. Poll without that budget, restoring it
            // on return so the caller still cooperates with its executor.
            std::pin::pin!(tokio::task::unconstrained(future.as_mut())).poll(cx)
        };
        if poll.is_ready() {
            self.futures.remove(&op_id);
        }
        poll
    }

    /// Drops the bridge-owned future once the VM reports a terminal outcome.
    ///
    /// The pinned Core invokes this at most once per tracked operation and no
    /// longer routes terminal cleanup through a `cancel_op` hook, so the future
    /// removal that used to live there belongs here for every terminal state.
    fn cleanup_op(
        &mut self,
        op_id: rustscript_vm::HostOpId,
        _terminal: rustscript_vm::HostAsyncOpTerminal,
    ) -> VmResult<()> {
        self.futures.remove(&op_id);
        Ok(())
    }
}

#[cfg(test)]
mod compile_cache_tests {
    use super::*;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;

    static CAPTURED_SANDBOX: OnceLock<Mutex<Option<std::path::PathBuf>>> = OnceLock::new();

    fn tiny_source(tag: &str) -> String {
        format!(
            "pub fn run(context: map) -> map {{ let _x: string = \"{tag}\"; {{ ok: true }} }}\n"
        )
    }

    fn capture_sandbox_root(allowed_root: &std::path::Path) {
        let mut sandbox = allowed_root.to_path_buf();
        loop {
            if sandbox
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("rss-compile-sandbox-"))
            {
                break;
            }
            assert!(
                sandbox.pop(),
                "sandbox root must be an ancestor of the allowed root"
            );
        }
        *CAPTURED_SANDBOX
            .get_or_init(|| Mutex::new(None))
            .lock()
            .expect("captured sandbox lock") = Some(sandbox);
    }

    #[test]
    fn from_file_cleans_compile_sandbox_after_success() {
        let marker = format!(
            "from-file-cleanup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(format!(
            "rss-runner-sandbox-cleanup-{}-{marker}",
            std::process::id()
        ));
        let path = dir.join("main.rss");
        std::fs::create_dir_all(&dir).expect("create test directory");
        std::fs::write(
            &path,
            format!(
                "pub fn run(context: map) -> map {{ let _marker: string = \"{marker}\"; {{ ok: true }} }}\n"
            ),
        )
        .expect("write entry");
        *CAPTURED_SANDBOX
            .get_or_init(|| Mutex::new(None))
            .lock()
            .expect("captured sandbox lock") = None;
        crate::runtime::module_snapshot::set_after_sandbox_dir_hook(Some(capture_sandbox_root));
        let result = AgentRunner::from_file(&path, AgentConfig::default());
        crate::runtime::module_snapshot::set_after_sandbox_dir_hook(None);
        let _runner = result.expect("compile from snapshot");
        let sandbox = CAPTURED_SANDBOX
            .get()
            .expect("captured sandbox")
            .lock()
            .expect("captured sandbox lock")
            .take()
            .expect("from_file must materialize a sandbox");
        assert!(!sandbox.exists(), "compile sandbox must be removed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn code_handles_share_source_cache_and_runner_copies() {
        let source = tiny_source("shared-code-handles");
        let (program, digest) = compiled_source_program(&source).expect("compile code");
        assert_eq!(
            Some(program.code.as_ptr() as usize),
            CACHED_CODE_ALLOCATION.with(Cell::get),
            "cache return must not copy bytecode"
        );
        // An owned LRU exercises a hit without assuming that other parallel
        // compilers cannot evict the global cache's eight bounded entries.
        let mut cache = ProgramLru::new();
        cache.insert(digest.clone(), Arc::clone(&program), source.len());
        let cached = cache.get(&digest).expect("owned cache hit");
        let runner =
            AgentRunner::from_program(program, AgentConfig::default(), digest).expect("runner");
        let copy = runner.clone();
        assert_eq!(
            runner.program.code.as_ptr(),
            copy.program.code.as_ptr(),
            "runner clone must not copy bytecode"
        );
        assert_eq!(cached.code.as_ptr(), runner.program.code.as_ptr());
        for runner in [runner, copy] {
            assert_eq!(
                vm_value_to_json(
                    &runner
                        .run_with_context(Value::map(vec![]))
                        .expect("fresh run")
                ),
                json!({"ok": true})
            );
        }
    }

    #[test]
    fn compile_cache_recovers_from_poison_and_compiles_outside_lock() {
        let _ = thread::spawn(|| {
            let _guard = program_cache();
            panic!("poison cache");
        })
        .join();
        compiled_source_program(&tiny_source("poison")).expect("poison recovery");
    }

    #[test]
    fn compile_cache_bounds_entries_and_weight() {
        let program = compiled_source_program(&tiny_source("seed"))
            .expect("compile")
            .0;
        let mut cache = ProgramLru::new();
        for i in 0..COMPILE_CACHE_CAP {
            cache.insert(format!("d{i}"), program.clone(), MAX_AGENT_SOURCE_BYTES);
        }
        assert_eq!(cache.entries.len(), COMPILE_CACHE_CAP);
        assert_eq!(cache.total_weight, COMPILE_CACHE_WEIGHT_CAP);
        cache.insert(
            "overflow".to_string(),
            program.clone(),
            MAX_AGENT_SOURCE_BYTES,
        );
        assert_eq!(cache.entries.len(), COMPILE_CACHE_CAP);
        assert!(!cache.entries.contains_key("d0"));
        assert!(cache.entries.contains_key("overflow"));
        cache.insert(
            "too-heavy".to_string(),
            program,
            COMPILE_CACHE_WEIGHT_CAP + 1,
        );
        assert!(!cache.entries.contains_key("too-heavy"));
    }

    #[test]
    fn compile_cache_concurrent_same_digest_is_safe() {
        let source = tiny_source("concurrent");
        let source = Arc::new(source);
        let mut handles = Vec::new();
        for _ in 0..8 {
            let source = Arc::clone(&source);
            handles.push(thread::spawn(move || compiled_source_program(&source)));
        }
        let mut digests = Vec::new();
        for handle in handles {
            let (_, digest) = handle.join().expect("thread").expect("compile");
            digests.push(digest);
        }
        assert!(digests.iter().all(|digest| digest == &digests[0]));
        {
            let cache = program_cache();
            assert!(cache.entries.contains_key(&digests[0]));
        }
    }

    fn watch_isolation() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn cold_snapshot_path(salt: &str) -> std::path::PathBuf {
        let root = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")
            .map(std::path::PathBuf::from)
            .or_else(|| std::env::var_os("TEST_TMPDIR").map(std::path::PathBuf::from))
            .unwrap_or_else(std::env::temp_dir);
        let dir = root.join(format!(
            "compile-cache-cold-{}-{}-{salt}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("cold snapshot dir");
        let path = dir.join("main.rss");
        std::fs::write(&path, tiny_source(salt)).expect("cold snapshot");
        path
    }

    fn install_watch(path: &std::path::Path) {
        let mut watched = watched_file_compile()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *watched = Some(path.to_path_buf());
        FILE_COMPILE_STARTS.store(0, Ordering::Relaxed);
    }

    fn clear_watch() -> usize {
        let mut watched = watched_file_compile()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *watched = None;
        FILE_COMPILE_STARTS.load(Ordering::Relaxed)
    }

    fn sync_cold_entry(_path: &std::path::Path) {
        let barrier = COLD_ENTRY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(barrier) = barrier {
            barrier.wait();
        }
    }

    static COLD_ENTRY: Mutex<Option<Arc<std::sync::Barrier>>> = Mutex::new(None);

    #[test]
    fn concurrent_same_file_snapshot_compiles_once() {
        let _isolation = watch_isolation();
        let salt = format!("cold-{}", std::process::id());
        let path = cold_snapshot_path(&salt);
        install_watch(&path);
        *COLD_ENTRY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            Some(Arc::new(std::sync::Barrier::new(4)));
        let started = Instant::now();
        let mut handles = Vec::new();
        for _ in 0..4 {
            let path = path.clone();
            handles.push(thread::spawn(move || {
                set_after_snapshot_hook(Some(sync_cold_entry));
                let runner = AgentRunner::from_file(&path, AgentConfig::default());
                set_after_snapshot_hook(None);
                runner.map(|runner| runner.snapshot_digest().to_string())
            }));
        }
        let mut digests = Vec::new();
        for handle in handles {
            digests.push(
                handle
                    .join()
                    .expect("compile thread")
                    .expect("compile file"),
            );
        }
        *COLD_ENTRY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        let starts = clear_watch();
        let wall_ms = started.elapsed().as_millis();
        assert!(
            digests.iter().all(|digest| digest == &digests[0]),
            "four callers must share one program snapshot"
        );
        assert_eq!(
            starts, 1,
            "same cold snapshot started {starts} compiles in {wall_ms} ms"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("cold dir"));
    }

    #[test]
    fn warm_file_snapshot_hit_does_not_compile() {
        let _isolation = watch_isolation();
        let salt = format!("warm-{}", std::process::id());
        let path = cold_snapshot_path(&salt);
        let warmed = AgentRunner::from_file(&path, AgentConfig::default()).expect("warm compile");
        let warmed_digest = warmed.snapshot_digest().to_string();
        install_watch(&path);
        let mut handles = Vec::new();
        for _ in 0..4 {
            let path = path.clone();
            handles.push(thread::spawn(move || {
                AgentRunner::from_file(&path, AgentConfig::default())
                    .map(|runner| runner.snapshot_digest().to_string())
            }));
        }
        let mut digests = Vec::new();
        for handle in handles {
            digests.push(handle.join().expect("warm thread").expect("warm hit"));
        }
        let starts = clear_watch();
        assert!(
            digests.iter().all(|digest| digest == &warmed_digest),
            "warm hits must keep the original program snapshot"
        );
        assert_eq!(
            starts, 0,
            "a warm cache hit must not be required to compile"
        );
        let _ = std::fs::remove_dir_all(path.parent().expect("warm dir"));
    }
}

#[cfg(test)]
mod shared_program_tests {
    use super::*;

    #[test]
    fn concurrent_shared_code_keeps_cancellation_and_context_private() {
        struct RendezvousSink {
            entered: std::sync::mpsc::Sender<()>,
            peer_entered: std::sync::mpsc::Receiver<()>,
            cancel: Option<RunCancellation>,
            seen: Option<serde_json::Value>,
        }
        impl RunEventSink for RendezvousSink {
            fn deliver(&mut self, value: Value) -> std::result::Result<(), RunDeliveryError> {
                self.seen = Some(vm_value_to_json(&value));
                self.entered.send(()).expect("notify peer invocation");
                // A peer that fails before emitting drops its sender, so this
                // fixture also exits on setup failure without an extra clock.
                self.peer_entered.recv().expect("peer invocation emits");
                if let Some(cancel) = &self.cancel {
                    cancel.request(CancellationReason::Requested);
                }
                Ok(())
            }
        }
        let runner = AgentRunner::from_source(
            "use stream; pub fn run(context: map) -> map { stream::emit(context); context }",
            AgentConfig::default(),
        )
        .expect("concurrent fixture");
        let (entered_a, peer_b) = std::sync::mpsc::channel();
        let (entered_b, peer_a) = std::sync::mpsc::channel();
        let mut handles = Vec::new();
        for (cancelled, entered, peer_entered) in
            [(true, entered_a, peer_a), (false, entered_b, peer_b)]
        {
            let runner = runner.clone();
            handles.push(thread::spawn(move || {
                let cancellation = RunCancellation::with_timeout(Duration::from_secs(1));
                let mut sink = RendezvousSink {
                    entered,
                    peer_entered,
                    cancel: cancelled.then(|| cancellation.clone()),
                    seen: None,
                };
                let context = json!({"cancelled_run": cancelled});
                let result = runner.run_with_context_and_events(
                    json_to_vm_value(&context),
                    &mut sink,
                    &cancellation,
                );
                assert_eq!(sink.seen, Some(context.clone()));
                assert!(!cancellation.watcher_is_armed());
                if cancelled {
                    assert!(matches!(
                        result,
                        Err(RunError::Invocation(InvocationError::Cancelled(
                            CancellationReason::Requested
                        )))
                    ));
                } else {
                    assert_eq!(
                        vm_value_to_json(&result.expect("other run completes")),
                        context
                    );
                    assert_eq!(cancellation.requested(), None);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("concurrent run");
        }
    }

    #[test]
    fn file_and_bundled_entries_preserve_cached_code_handles() {
        let dir = std::env::temp_dir().join(format!("runner-sharing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("fixture directory");
        let path = dir.join("main.rss");
        std::fs::write(&path, "pub fn run(context: map) -> map { context }")
            .expect("fixture source");
        let a = AgentRunner::from_file(&path, AgentConfig::default()).expect("file miss");
        assert_eq!(
            Some(a.program.code.as_ptr() as usize),
            CACHED_CODE_ALLOCATION.with(Cell::get)
        );
        let b = AgentRunner::from_file(&path, AgentConfig::default()).expect("file hit");
        assert_eq!(
            Some(b.program.code.as_ptr() as usize),
            CACHED_CODE_ALLOCATION.with(Cell::get)
        );
        assert!(Arc::ptr_eq(&a.program, &a.clone().program));
        for runner in [a, b] {
            assert_eq!(
                vm_value_to_json(
                    &runner
                        .run_with_context(json_to_vm_value(&json!({"fresh": true})))
                        .expect("file run")
                ),
                json!({"fresh": true})
            );
        }
        std::fs::remove_dir_all(dir).expect("remove fixture");
        let a = AgentRunner::from_bundled("rss/tools/registry.rss", AgentConfig::default())
            .expect("bundled miss");
        assert_eq!(
            Some(a.program.code.as_ptr() as usize),
            CACHED_CODE_ALLOCATION.with(Cell::get)
        );
        let b = AgentRunner::from_bundled("rss/tools/registry.rss", AgentConfig::default())
            .expect("bundled hit");
        assert_eq!(
            Some(b.program.code.as_ptr() as usize),
            CACHED_CODE_ALLOCATION.with(Cell::get)
        );
        let mut cache = ProgramLru::new();
        cache.insert_bound(
            "owned-bundle".into(),
            Arc::clone(&a.program),
            1,
            a.bundled_origin.clone(),
        );
        let (cached, origin) = cache.get_bound("owned-bundle").expect("owned bundled hit");
        assert!(Arc::ptr_eq(&a.program, &cached));
        assert_eq!(origin, a.bundled_origin);
        assert_eq!(a.bundled_origin, b.bundled_origin);
        assert_eq!(
            vm_value_to_json(
                &a.run_with_context(json_to_vm_value(
                    &json!({"kind": "descriptors", "config": {}})
                ))
                .expect("bundled run")
            )["ok"],
            json!(true)
        );
    }

    #[test]
    fn shared_code_still_copies_once_into_each_checked_fresh_vm() {
        let runner = AgentRunner::from_source(
            "let mut count: int = 0; pub fn run(context: map) -> int { count = count + 1; count }",
            AgentConfig::default(),
        )
        .expect("stateful fixture");
        let copy = runner.clone();
        assert!(Arc::ptr_eq(&runner.program, &copy.program));
        let (mut a, callable_a, _) = runner.prepare_vm("run", None).expect("VM A");
        let (mut b, callable_b, _) = copy.prepare_vm("run", None).expect("VM B");
        assert_ne!(runner.program.code.as_ptr(), a.program().code.as_ptr());
        assert_ne!(a.program().code.as_ptr(), b.program().code.as_ptr());
        let state_a = a
            .host_context()
            .module_state::<AgentHostState>()
            .expect("state A")
            .clone();
        let state_b = b
            .host_context()
            .module_state::<AgentHostState>()
            .expect("state B")
            .clone();
        assert!(!Arc::ptr_eq(&state_a.leases, &state_b.leases));
        assert!(!Arc::ptr_eq(
            &state_a.provider_arguments,
            &state_b.provider_arguments
        ));
        state_a
            .provider_arguments
            .lock()
            .expect("arguments A")
            .insert(("run-a".into(), "call-a".into()), json!({"a": 1}));
        assert!(
            state_b
                .provider_arguments
                .lock()
                .expect("arguments B")
                .is_empty()
        );
        state_a.cancellation.request(CancellationReason::Requested);
        assert_eq!(state_b.cancellation.requested(), None);
        for (runner, vm, callable) in [(&runner, &mut a, callable_a), (&copy, &mut b, callable_b)] {
            assert_eq!(
                vm_value_to_json(
                    &runner
                        .run_invocation(vm, callable, Value::map(vec![]), None, None)
                        .expect("private captured counter")
                ),
                json!(1)
            );
        }
        assert_eq!(
            vm_value_to_json(
                &runner
                    .run_with_context(Value::map(vec![]))
                    .expect("third fresh VM")
            ),
            json!(1)
        );
    }

    #[test]
    fn shared_code_keeps_original_frame_errors_and_entry_check_order() {
        let (program, _) =
            compiled_source_program("pub fn run(context: map) -> int { 1 }").expect("compile");
        let limit = rustscript_vm::MAX_FRAME_LOCAL_COUNT;
        for root_invalid in [false, true] {
            let mut invalid = program.as_ref().clone();
            invalid.callable_prototypes[0].frame_local_count = limit + 2;
            let mut later = invalid.callable_prototypes[0].clone();
            later.frame_local_count = limit + 3;
            invalid.callable_prototypes.push(later);
            if root_invalid {
                invalid.local_count = limit + 1;
            }
            let expected = if root_invalid { limit + 1 } else { limit + 2 };
            assert!(
                matches!(Vm::try_new(invalid.clone()), Err(VmError::FrameAllocationLimit { requested, limit: actual_limit }) if requested == expected && actual_limit == limit)
            );
            let mut runner = AgentRunner::from_program(
                Arc::new(invalid),
                AgentConfig::default(),
                "invalid-frame".into(),
            )
            .expect("no eager VM validation");
            for copy in [runner.clone(), runner.clone()] {
                assert!(
                    matches!(copy.prepare_vm("run", None), Err(RunError::Vm(VmError::FrameAllocationLimit { requested, limit: actual_limit })) if requested == expected && actual_limit == limit)
                );
            }
            runner.bundled_origin = Some(BundledOrigin {
                resource_key: "fixture".into(),
                entry_export: "run".into(),
                entry_name: "run".into(),
                identity: "fixture".into(),
            });
            assert!(matches!(
                runner.prepare_vm("wrong-entry", None),
                Err(RunError::NoEntry)
            ));
            let registry = Err("retained registry rejected".to_string());
            assert_eq!(
                invoke_retained_tool(
                    Arc::clone(&runner.program),
                    "run",
                    AgentHostBridges::default(),
                    Value::map(vec![]),
                    &RunCancellation::with_timeout(Duration::from_secs(1)),
                    &registry,
                    None,
                )
                .expect_err("registry first"),
                "retained registry rejected"
            );
        }
        let mut boundary = program.as_ref().clone();
        boundary.local_count = limit;
        boundary.callable_prototypes[0].frame_local_count = limit;
        assert!(
            Vm::try_new(boundary).is_ok(),
            "equal frame limit remains allowed"
        );
    }
}

#[cfg(test)]
mod restricted_registry_tests {
    use super::*;

    #[test]
    fn retained_shared_code_rechecks_each_invocations_registry_profile() {
        let (program, _) = compiled_source_program(
            "use agent; pub fn run(context: map) -> int { agent::utf8_byte_len(\"test\") }",
        )
        .expect("host import fixture");
        let imports: Vec<_> = program
            .imports
            .iter()
            .map(|import| import.name.clone())
            .collect();
        let allowed = build_pinned_registry(&imports)
            .map(Arc::new)
            .map_err(|error| error.to_string());
        let denied = build_pinned_registry(&[])
            .map(Arc::new)
            .map_err(|error| error.to_string());
        for allow in [true, false, false, true] {
            let cancellation = RunCancellation::with_timeout(Duration::from_secs(1));
            let result = invoke_retained_tool(
                Arc::clone(&program),
                "run",
                AgentHostBridges::default(),
                Value::map(vec![]),
                &cancellation,
                if allow { &allowed } else { &denied },
                None,
            );
            if allow {
                assert_eq!(
                    vm_value_to_json(&result.expect("authorized execution")),
                    json!(4)
                );
            } else {
                assert!(
                    result
                        .expect_err("fresh profile rejects import")
                        .contains("capability profile does not allow host import")
                );
            }
            assert!(!cancellation.watcher_is_armed());
        }
    }

    #[test]
    fn retained_adapter_preserves_code_allocation_for_each_fresh_invocation() {
        let (program, _) = compiled_source_program(
            "pub fn run(context: map) -> map { { retained_shared: true } }",
        )
        .expect("compile retained code");
        let registry = build_pinned_registry(&[])
            .map(Arc::new)
            .map_err(|error| error.to_string());
        for _ in 0..2 {
            PREPARED_CODE_ALLOCATION.with(|seen| seen.set(None));
            let cancellation = RunCancellation::with_timeout(Duration::from_secs(1));
            let value = invoke_retained_tool(
                Arc::clone(&program),
                "run",
                AgentHostBridges::default(),
                Value::map(vec![]),
                &cancellation,
                &registry,
                None,
            )
            .expect("real retained invocation");
            assert_eq!(vm_value_to_json(&value), json!({"retained_shared": true}));
            assert_eq!(
                PREPARED_CODE_ALLOCATION.with(Cell::get),
                Some(program.code.as_ptr() as usize),
                "retained adapter must not copy the code before the checked VM constructor"
            );
            assert!(!cancellation.watcher_is_armed());
        }
    }

    #[test]
    fn retained_invocations_reuse_prepared_registry_without_reconstruction() {
        let (program, _) =
            compiled_source_program("pub fn run(context: map) -> map { { ok: true } }")
                .expect("compile immutable retained program");
        let allowed: Vec<_> = program
            .imports
            .iter()
            .map(|import| import.name.clone())
            .collect();
        let prepared_registry = build_pinned_registry(&allowed)
            .map(Arc::new)
            .map_err(|error| error.to_string());
        assert!(prepared_registry.is_ok());
        let before = PINNED_REGISTRY_BUILDS.with(|count| count.get());
        for _ in 0..2 {
            let cancellation = RunCancellation::with_timeout(Duration::from_secs(1));
            let value = invoke_retained_tool(
                Arc::clone(&program),
                "run",
                AgentHostBridges::default(),
                Value::map(vec![]),
                &cancellation,
                &prepared_registry,
                None,
            )
            .expect("real retained child completes");
            assert_eq!(vm_value_to_json(&value), serde_json::json!({"ok":true}));
        }
        assert_eq!(
            PINNED_REGISTRY_BUILDS.with(|count| count.get()) - before,
            0,
            "invocation must not repeat immutable descriptor/catalog preparation"
        );
    }

    #[test]
    fn retained_registry_keeps_captured_import_profiles_separate() {
        let (program, _) = compiled_source_program(
            "use agent; pub fn run(context: map) -> int { agent::utf8_byte_len(\"test\") }",
        )
        .expect("compile real retained host import");
        let imports: Vec<_> = program
            .imports
            .iter()
            .map(|import| import.name.clone())
            .collect();
        assert!(!imports.is_empty());
        let allowed = build_pinned_registry(&imports).expect("captured imports");
        let denied = build_pinned_registry(&[]).expect("separate captured profile");
        for _ in 0..2 {
            let mut allowed_vm = Vm::try_new(program.as_ref().clone()).expect("allowed VM");
            allowed
                .bind_vm_cached(&mut allowed_vm)
                .expect("captured import binds");
            let mut denied_vm = Vm::try_new(program.as_ref().clone()).expect("denied VM");
            let error = denied
                .bind_vm_cached(&mut denied_vm)
                .expect_err("other capture cannot borrow import permission");
            assert!(
                error
                    .to_string()
                    .contains("capability profile does not allow host import"),
                "{error}"
            );
        }
    }

    #[test]
    fn retained_registry_preparation_error_stays_fail_closed_at_invocation() {
        let (program, _) =
            compiled_source_program("pub fn run(context: map) -> map { { ok: true } }")
                .expect("compile immutable retained program");
        let registry = build_pinned_registry(&["unavailable::retained_import".to_string()])
            .map(Arc::new)
            .map_err(|error| error.to_string());
        let expected = registry
            .as_ref()
            .err()
            .expect("unavailable import rejected")
            .clone();
        let before = PINNED_REGISTRY_BUILDS.with(|count| count.get());
        let cancellation = RunCancellation::with_timeout(Duration::from_secs(1));
        let error = invoke_retained_tool(
            program,
            "run",
            AgentHostBridges::default(),
            Value::map(vec![]),
            &cancellation,
            &registry,
            None,
        )
        .expect_err("failed capture cannot execute");
        assert_eq!(error, expected);
        assert!(!cancellation.watcher_is_armed());
        assert_eq!(PINNED_REGISTRY_BUILDS.with(|count| count.get()), before);
    }

    #[test]
    fn missing_real_http_import_fails_before_guest_execution() {
        const MISSING: &str = "http::client::request";
        let catalog = agent_host_catalog();
        assert!(
            catalog
                .functions()
                .iter()
                .any(|function| function.name == MISSING),
            "the omitted import must exist in the full compile catalog"
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let port = listener.local_addr().expect("listener address").port();
        // Use the resource call shape published by the pinned Core catalog.
        let source = format!(
            r#"use http;
            pub fn run(input: map) -> int {{
                let request = http::request::new("GET", "http://127.0.0.1:{port}/");
                let response = http::client::request(request);
                http::response::status(&response);
            }}"#
        );
        let (program, _) = compiled_source_program(&source)
            .expect("real HTTP import compiles against the complete catalog");
        let available: Vec<_> = crate::runtime::host_compose::RESTRICTED_STANDARD_BUILTINS.to_vec();
        assert!(available.contains(&MISSING));
        let allowed = build_restricted_registry_with_builtins(&available)
            .expect("authorized registry from the full catalog");
        let mut vm = Vm::try_new(program.as_ref().clone()).expect("authorized VM");
        allowed
            .bind_vm_cached(&mut vm)
            .expect("authorized HTTP import must bind");

        let builtins: Vec<_> = available
            .iter()
            .copied()
            .filter(|name| *name != MISSING)
            .collect();
        assert_eq!(builtins.len() + 1, available.len());
        let denied = build_restricted_registry_with_builtins(&builtins)
            .expect("limited registry from the same full catalog");
        let mut vm = Vm::try_new(program.as_ref().clone()).expect("limited VM");
        let error = denied
            .bind_vm_cached(&mut vm)
            .expect_err("missing import must fail bind");
        assert!(
            error
                .to_string()
                .contains("capability profile does not allow host import"),
            "expected authorization failure, got {error}"
        );
        assert!(
            error.to_string().contains(MISSING),
            "unexpected error: {error}"
        );
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
            "the guest must not make a network request"
        );
    }
}

#[cfg(test)]
mod wake_aware_pump_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    #[tokio::test]
    async fn synchronous_sqlite_invocation_completes_after_tokio_budget_is_exhausted() {
        let runner = AgentRunner::from_source(
            r#"use sqlite;
            pub fn run(input: int) -> bool {
                let options: SqliteOpenOptions = { path: Some(":memory:"), mode: Some("memory") };
                let db = sqlite::open(options);
                sqlite::execute(&db, "CREATE TABLE fixture (id INTEGER)", []);
                sqlite::close(db);
                true
            }"#,
            AgentConfig::default(),
        )
        .expect("compile SQLite fixture");

        tokio::spawn(async move {
            while tokio::task::coop::has_budget_remaining() {
                tokio::task::consume_budget().await;
            }
            let cancellation = RunCancellation::with_timeout(Duration::from_secs(5));
            let result = runner
                .run_with_context_and_events(Value::Int(0), &mut DiscardSink, &cancellation)
                .expect("SQLite invocation should complete without yielding the caller's task");
            assert!(matches!(result, Value::Bool(true)));
            assert!(!tokio::task::coop::has_budget_remaining());
        })
        .await
        .expect("SQLite invocation task");
    }

    /// Waker sightings recorded by the forwarding bridge wrapper below. The
    /// pump's waker is fingerprinted by raw identity: a std no-op waker always
    /// carries a null data pointer, while the wake-aware pump's `Arc` waker
    /// carries one stable non-null allocation. (`Waker::will_wake` is
    /// documented best-effort address comparison and cannot reliably compare
    /// no-op wakers across crates, so identity pointers are used instead.)
    #[derive(Default)]
    struct WakerSightings {
        polls: AtomicUsize,
        wakers: Mutex<Vec<(usize, usize)>>,
    }

    impl WakerSightings {
        fn saw_only_null_wakers(&self) -> bool {
            let wakers = self.wakers.lock().expect("sightings lock");
            !wakers.is_empty() && wakers.iter().all(|(data, _)| *data == 0)
        }

        fn saw_single_shared_waker(&self) -> bool {
            let wakers = self.wakers.lock().expect("sightings lock");
            !wakers.is_empty() && wakers.iter().all(|entry| *entry == wakers[0]) && wakers[0].0 != 0
        }
    }

    /// Test-only [`HostAsyncBridge`] wrapper that forwards submitted futures to
    /// the real [`AgentAsyncBridge`] and drives external pending operations
    /// itself with a real Tokio timer future, while observing which waker the
    /// invocation pump supplies on every poll.
    struct RecordingBridge {
        inner: AgentAsyncBridge,
        runtime: tokio::runtime::Handle,
        seen: Arc<WakerSightings>,
        timers: HashMap<rustscript_vm::HostOpId, std::pin::Pin<Box<tokio::time::Sleep>>>,
    }

    impl RecordingBridge {
        fn new(seen: Arc<WakerSightings>) -> Self {
            Self {
                inner: AgentAsyncBridge::new(),
                runtime: agent_runtime_handle(),
                seen,
                timers: HashMap::new(),
            }
        }

        fn observe(&self, cx: &mut Context<'_>) {
            self.seen.polls.fetch_add(1, AtomicOrdering::SeqCst);
            self.seen.wakers.lock().expect("sightings lock").push((
                cx.waker().data() as usize,
                cx.waker().vtable() as *const _ as usize,
            ));
        }
    }

    impl HostAsyncBridge for RecordingBridge {
        fn submit_op(
            &mut self,
            op_id: rustscript_vm::HostOpId,
            future: HostFuture,
        ) -> VmResult<()> {
            self.inner.submit_op(op_id, future)
        }

        fn poll_op(
            &mut self,
            op_id: rustscript_vm::HostOpId,
            cx: &mut Context<'_>,
        ) -> Poll<VmResult<CallReturn>> {
            self.observe(cx);
            let timer = self
                .timers
                .entry(op_id)
                .or_insert_with(|| Box::pin(tokio::time::sleep(DEFERRED_NATIVE_COMPLETION)));
            let _guard = self.runtime.enter();
            match timer.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(()) => {
                    self.timers.remove(&op_id);
                    Poll::Ready(Ok(CallReturn::one(Value::Null)))
                }
            }
        }

        fn poll_submitted_op(
            &mut self,
            op_id: rustscript_vm::HostOpId,
            cx: &mut Context<'_>,
        ) -> Poll<VmResult<HostFutureOutput<CallReturn>>> {
            self.observe(cx);
            self.inner.poll_submitted_op(op_id, cx)
        }

        fn cleanup_op(
            &mut self,
            op_id: rustscript_vm::HostOpId,
            terminal: rustscript_vm::HostAsyncOpTerminal,
        ) -> VmResult<()> {
            self.timers.remove(&op_id);
            self.inner.cleanup_op(op_id, terminal)
        }
    }

    /// Completion latency of the deferred native operation: a real Tokio timer
    /// future. No test asserts on this duration; it only bounds the run.
    const DEFERRED_NATIVE_COMPLETION: Duration = Duration::from_millis(20);
    /// Fixed completion value of the deferred native operation.
    const DEFERRED_NATIVE_OUTPUT: &str = "deferred-encode";

    /// Test-only stand-in for a pending native operation. It keeps a real
    /// `agent::*` guest contract (one string argument, Unit return) but returns
    /// a genuinely pending host operation instead of computing synchronously,
    /// so the VM parks the invocation on the async bridge and the pump must
    /// drive it. Installed only in this test's registry copy; the production
    /// registry is untouched.
    fn deferred_pending_wake(vm: &mut Vm, _args: &[Value]) -> VmResult<rustscript_vm::CallOutcome> {
        Ok(rustscript_vm::CallOutcome::Pending(
            vm.allocate_host_op_id(),
        ))
    }

    /// Guest name of the deferred native operation.
    const DEFERRED_WAKE_FN: &str = "agent::test_deferred_wake";

    fn deferred_wake_function_schema() -> rustscript_vm::HostFunctionSchema {
        rustscript_vm::HostFunctionSchema::with_return(
            DEFERRED_WAKE_FN,
            vec![rustscript_vm::HostParamSchema::value(
                "text",
                rustscript_vm::HostTypeSchema::String,
            )],
            rustscript_vm::HostTypeSchema::Unit,
        )
    }

    /// Real agent catalog extended by exactly one test function, so the fixture
    /// compiles through the genuine compiler path with a consistent catalog
    /// fingerprint.
    fn deferred_wake_catalog() -> Arc<rustscript_vm::HostApiCatalog> {
        let mut builder = rustscript_vm::HostApiBuilder::new();
        super::super::host_compose::absorb_catalog(&mut builder, agent_host_catalog().as_ref());
        builder.function(deferred_wake_function_schema());
        Arc::new(builder.build().expect("extended test catalog must build"))
    }

    /// The synchronous invocation pump must forward a live caller waker to a
    /// pending native operation so readiness can resume the pump early. Drives
    /// the actual [`AgentRunner::run_invocation`] over a genuinely compiled
    /// fixture whose deferred native call pends on the async bridge, driven
    /// there by a real Tokio timer future through the real `poll_op` path.
    #[test]
    fn invocation_pump_forwards_live_waker_to_pending_native_operation() {
        const SOURCE: &str = r#"use agent;
pub fn run(context: map) -> string {
    agent::test_deferred_wake("probe");
    "deferred-encode"
}"#;
        let catalog = deferred_wake_catalog();
        let schema = rustscript_vm::HostImportSchema::from_function(
            &catalog,
            &deferred_wake_function_schema(),
        );
        let options =
            CompileSourceFileOptions::default().with_host_api_catalog(Arc::clone(&catalog));
        let program =
            compile_source_with_flavor_and_options(SOURCE, SourceFlavor::RustScript, options)
                .expect("deferred fixture must compile")
                .program;
        let runner = AgentRunner::from_program(
            Arc::new(program),
            AgentConfig::default(),
            "deferred-wake-fixture".to_string(),
        )
        .expect("deferred fixture runner");
        let mut registry = build_restricted_registry().expect("real restricted registry");
        registry
            .register_catalog_static(schema, deferred_pending_wake)
            .expect("register deferred native operation");
        registry.authorize_registered_builtin_import(DEFERRED_WAKE_FN);
        let mut runner = runner;
        runner.registry = Arc::new(registry);
        let (mut vm, callable, _auth_binding) = runner.prepare_vm("run", None).expect("prepare vm");
        let seen = Arc::new(WakerSightings::default());
        vm.set_async_bridge(Box::new(RecordingBridge::new(Arc::clone(&seen))))
            .expect("install recording bridge");
        let output = runner
            .run_invocation(&mut vm, callable, json_to_vm_value(&json!({})), None, None)
            .expect("deferred run completes");
        assert_eq!(
            vm_value_to_json(&output),
            json!(DEFERRED_NATIVE_OUTPUT),
            "the deferred native operation must complete the run"
        );
        assert!(
            seen.polls.load(AtomicOrdering::SeqCst) > 0,
            "the pending native operation must be polled through the bridge"
        );
        assert!(
            !seen.saw_only_null_wakers(),
            "the pump must not poll a pending native operation with a no-op waker"
        );
        assert!(
            seen.saw_single_shared_waker(),
            "the pump must forward one live waker to the pending native operation"
        );
    }

    fn test_waker_for(state: &Arc<InvocationWakeState>) -> Waker {
        Waker::from(Arc::new(InvocationWaker {
            state: Arc::clone(state),
        }))
    }

    #[test]
    fn wake_before_wait_is_consumed_without_blocking() {
        let state = Arc::new(InvocationWakeState::new());
        test_waker_for(&state).wake();
        assert!(
            await_invocation_readiness(&state),
            "a wake before the wait must be consumed"
        );
        assert!(
            !await_invocation_readiness(&state),
            "the notification must be consumed exactly once"
        );
    }

    #[test]
    fn coalesced_wakes_consume_once() {
        let state = Arc::new(InvocationWakeState::new());
        let waker = test_waker_for(&state);
        waker.wake_by_ref();
        waker.wake_by_ref();
        waker.wake();
        assert!(
            await_invocation_readiness(&state),
            "coalesced wakes must surface"
        );
        assert!(
            !await_invocation_readiness(&state),
            "coalesced wakes must consume exactly once"
        );
    }

    #[test]
    fn idle_wait_without_notification_is_bounded() {
        let state = InvocationWakeState::new();
        assert!(
            !await_invocation_readiness(&state),
            "an unsignaled wait must report the bounded idle slice"
        );
    }

    #[test]
    fn wake_during_wait_is_observed() {
        use std::thread;

        let state = Arc::new(InvocationWakeState::new());
        let waker_state = Arc::clone(&state);
        let handle = thread::spawn(move || {
            test_waker_for(&waker_state).wake();
        });
        let mut observed = false;
        for _ in 0..1000 {
            if await_invocation_readiness(&state) {
                observed = true;
                break;
            }
        }
        handle.join().expect("waker thread joins");
        assert!(observed, "a wake during the wait must be observed");
        assert!(
            !await_invocation_readiness(&state),
            "the notification must be consumed exactly once"
        );
    }
}

#[cfg(test)]
mod captured_pure_tests {
    use super::*;
    #[test]
    fn captured_pure_vm_rejects_effects_events_and_fuel_exhaustion() {
        let (program, _) =
            compiled_source_program("pub fn run(context: map) -> map { { ok:true } }").unwrap();
        let value = eval_captured_pure_export(program, "run").unwrap();
        assert_eq!(vm_value_to_json(&value), serde_json::json!({"ok":true}));
        for source in [
            "use stream; pub fn run(context: map) -> map { stream::emit(context); context }",
            "use stream; stream::emit({}); pub fn run(context: map) -> map { context }",
            "use cap; pub fn run(context: map) -> map { cap::clock_monotonic_ms(\"guest\"); context }",
            "pub fn run(context: map) -> map { while true { } context }",
            "while true { } pub fn run(context: map) -> map { context }",
        ] {
            let (program, _) = compiled_source_program(source).unwrap();
            assert!(eval_captured_pure_export(program, "run").is_err());
        }
    }
}

#[cfg(test)]
mod bundled_loader_isolation_tests {
    use super::*;

    #[test]
    fn bundled_registry_loader_constructs_a_provider_disabled_runner() {
        BUNDLED_TOOL_REGISTRY_PROVIDER_MODE.with(|mode| mode.set(None));
        let registry = load_bundled_tool_registry().expect("load the real bundled tool registry");
        assert!(
            !registry.snapshot().entries().is_empty(),
            "the production loader returns its admitted bundled descriptors"
        );
        let mode = BUNDLED_TOOL_REGISTRY_PROVIDER_MODE.with(Cell::get);
        assert_eq!(
            mode,
            Some(ProviderMode::Disabled),
            "the runner constructed by the actual loader must have no provider path"
        );
    }
}
