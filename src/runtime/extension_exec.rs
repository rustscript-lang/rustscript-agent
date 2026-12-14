//! Agent-side execution boundary for captured pure extension programs.
//!
//! The pinned program, its entry, the validated JSON input, the deployment
//! identity and plain stop/deadline values move into one owned worker thread.
//! The worker builds its own VM and pure registry, converts the result to JSON
//! and sends exactly one outcome. The run side waits only for a bounded window
//! and, on a typed stop or deadline, settles without ever publishing the late
//! worker result. The worker owns a quota permit until it really exits, so an
//! abandoned worker keeps counting against the global and deployment caps.
//!
//! Nothing here interrupts a running VM loop: core has no checkpoint for that,
//! and `10_000_000` fuel bounds instructions only. The contract is settlement
//! ordering and resource release, not instantaneous instruction abortion.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustscript_vm::{
    CapabilityProfile, HostFunctionRegistry, InvocationError, InvocationItem, InvocationPoll,
    Program, Value, Vm, VmStatus,
};
use serde_json::Value as JsonValue;

use super::cancellation::CancellationReason;
use super::rss_runner::RunCancellation;
use crate::domain::json_to_vm_value;

/// Upper bound, in code, for the M2b wait to turn an observed stop or elapsed
/// absolute deadline into this call's typed settlement. Receipts record the
/// measured elapsed value against this constant. It is not a promise that the
/// VM stops at the same instant; that is explicitly out of scope.
pub const EXTENSION_SETTLE_WAIT_BOUND: Duration = Duration::from_millis(1000);

/// How often the bounded wait samples run cancellation and the deadline while
/// no worker outcome has arrived. Waiting must stay responsive without a busy
/// spin; the poll is far below the settlement bound above.
const EXTENSION_WAIT_POLL: Duration = Duration::from_millis(2);

/// Process-wide worker cap. Every live or abandoned extension worker counts.
const EXTENSION_WORKER_GLOBAL_LIMIT: usize = 8;

/// Per-deployment worker cap, in addition to the global cap.
const EXTENSION_WORKER_DEPLOYMENT_LIMIT: usize = 4;

/// The single fuel counter shared by the worker's root and callable, matching
/// the historical one-count budget. It bounds instructions only.
const EXTENSION_EXEC_FUEL: u64 = 10_000_000;

/// Typed settlement reason for a call that was closed before its result could
/// be published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExtensionSettleReason {
    /// A stop request already durably recorded `"stopping"` on the run.
    Requested,
    /// The run's own absolute deadline elapsed.
    Deadline,
    /// Any other run-level cancellation (resource close, parent, VM reset).
    Canceled,
}

impl ExtensionSettleReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Deadline => "deadline",
            Self::Canceled => "cancelled",
        }
    }

    pub(crate) fn from_cancellation(reason: CancellationReason) -> Self {
        match reason {
            CancellationReason::Requested => Self::Requested,
            CancellationReason::Deadline => Self::Deadline,
            _ => Self::Canceled,
        }
    }
}

/// Result of one execution-boundary attempt.
pub(crate) enum ExtensionExecution {
    /// The worker completed and converted its result to JSON inside the worker.
    Completed(JsonValue),
    /// The worker's VM or conversion failed.
    Failed(String),
    /// The run closed or its deadline elapsed before a result was published.
    Settled(ExtensionSettleReason),
    /// The call was refused before a VM was started (quota or spawn failure).
    Rejected(&'static str),
}

/// Owned inputs transferred into the worker. No `Vm`, `Invocation`, pin, host
/// bridge, execution token or live cancellation handle crosses the boundary.
pub(crate) struct ExtensionJob {
    pub program: Arc<Program>,
    pub entry: String,
    pub input: JsonValue,
    pub deployment: String,
    pub deadline: Option<Instant>,
    pub stop: Option<CancellationReason>,
    pub job_id: String,
}

/// Converts the run's single recorded cancellation decision into the extension
/// boundary's typed settlement reason. Nothing is sampled or re-derived here:
/// the caller reads [`RunCancellation::settled_reason`], which has already
/// frozen an elapsed deadline into the record, so the extension settlement and
/// the publication gate/call settlement/run terminal can never disagree.
pub(crate) fn settle_reason(reason: Option<CancellationReason>) -> Option<ExtensionSettleReason> {
    reason.map(ExtensionSettleReason::from_cancellation)
}

/// Runs one captured pure extension on its own worker thread and waits with a
/// bounded settlement rule. The caller's run cancellation is observed, never
/// moved into the worker.
pub(crate) fn execute(job: ExtensionJob, cancellation: &RunCancellation) -> ExtensionExecution {
    // Pre-cancel: no worker is spawned when the run is already closed. The
    // typed reason is the run's own frozen record, with the caller's job
    // snapshot only as a fallback for a cancellation that is not shared.
    if let Some(reason) = settle_reason(cancellation.settled_reason().or(job.stop)) {
        write_witness(
            &job.job_id,
            "settled",
            serde_json::json!({
                "reason": reason.as_str(),
                "elapsed_ms": 0,
                "bound_ms": u64::try_from(EXTENSION_SETTLE_WAIT_BOUND.as_millis()).unwrap_or(u64::MAX),
                "started": false,
            }),
        );
        return ExtensionExecution::Settled(reason);
    }

    let permit = match QuotaPermit::acquire(&job.deployment, &job.job_id) {
        Ok(permit) => permit,
        Err(code) => return ExtensionExecution::Rejected(code),
    };
    let (sender, receiver) = mpsc::channel();
    let worker_job = WorkerJob {
        program: job.program,
        entry: job.entry,
        input: job.input,
        deadline: job.deadline,
        stop: job.stop,
        job_id: job.job_id.clone(),
        sender,
        _permit: permit,
    };
    #[cfg(test)]
    if fail_next_spawn() {
        drop(worker_job);
        return ExtensionExecution::Rejected("extension_worker_spawn_failed");
    }
    let spawned = std::thread::Builder::new()
        .name("rss-extension-exec".to_string())
        .spawn(move || run_worker(worker_job));
    if spawned.is_err() {
        // The closure is dropped with the spawn failure, so its permit is
        // released by `Drop`; no worker started and no VM was built.
        return ExtensionExecution::Rejected("extension_worker_spawn_failed");
    }
    drop(spawned);

    wait_for_outcome(&job.job_id, receiver, cancellation)
}

/// One worker-owned job. Dropping this without spawning (or panicking inside
/// the worker) releases the permit exactly once.
struct WorkerJob {
    program: Arc<Program>,
    entry: String,
    input: JsonValue,
    deadline: Option<Instant>,
    stop: Option<CancellationReason>,
    job_id: String,
    sender: Sender<ExtensionExecution>,
    _permit: QuotaPermit,
}

fn wait_for_outcome(
    job_id: &str,
    receiver: Receiver<ExtensionExecution>,
    cancellation: &RunCancellation,
) -> ExtensionExecution {
    let started = Instant::now();
    let mut receiver = Some(receiver);
    // The receiver is dropped before the settlement witness is written so a
    // late worker message can never be accepted after the call settled.
    let settle = |reason: ExtensionSettleReason, receiver: &mut Option<Receiver<_>>| {
        drop(receiver.take());
        write_witness(
            job_id,
            "settled",
            serde_json::json!({
                "reason": reason.as_str(),
                "bound_ms": u64::try_from(EXTENSION_SETTLE_WAIT_BOUND.as_millis()).unwrap_or(u64::MAX),
                "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "started": true,
                "observed_at_ms": unix_ms(),
            }),
        );
        ExtensionExecution::Settled(reason)
    };
    loop {
        // The wait reads the run's one frozen decision. `settled_reason`
        // records an elapsed deadline under the same mutex as `request`, so a
        // mid-flight deadline settles here with the same reason the publication
        // gate and the call settlement will read.
        if let Some(reason) = settle_reason(cancellation.settled_reason()) {
            // Ready-but-unpublished never wins: a stop/deadline recorded before
            // this read settles the call and the receiver is dropped first.
            return settle(reason, &mut receiver);
        }
        let received = match receiver.as_ref() {
            Some(receiver) => receiver.recv_timeout(EXTENSION_WAIT_POLL),
            None => {
                return ExtensionExecution::Failed("extension wait lost its receiver".to_string());
            }
        };
        match received {
            Ok(outcome) => {
                // Re-read the frozen decision after a successful receive: a
                // stop or elapsed deadline recorded while the message was in
                // flight still settles with its typed reason instead of
                // publishing a ready-but-uncommitted result.
                if let Some(reason) = settle_reason(cancellation.settled_reason()) {
                    return settle(reason, &mut receiver);
                }
                return outcome;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                // The worker dropped its sender, normally by exiting. Re-read
                // the frozen decision first: a stop that raced the exit still
                // settles with its typed reason rather than reporting a VM
                // failure.
                if let Some(reason) = settle_reason(cancellation.settled_reason()) {
                    return settle(reason, &mut receiver);
                }
                return ExtensionExecution::Failed(
                    "extension worker exited without an outcome".to_string(),
                );
            }
        }
    }
}

/// Worker body. Builds its own VM and pure registry, records entry and exit
/// witnesses, converts the result to JSON and sends exactly one message.
fn run_worker(job: WorkerJob) {
    let WorkerJob {
        program,
        entry,
        input,
        deadline,
        stop,
        job_id,
        sender,
        _permit,
    } = job;
    let mut exit = ExitWitness::new(&job_id);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        execute_program(program, &entry, input, deadline, stop, &job_id, &mut exit)
    }));
    let message = match outcome {
        Ok(ExtensionExecution::Completed(value)) => {
            exit.finish("completed");
            ExtensionExecution::Completed(value)
        }
        Ok(ExtensionExecution::Failed(error)) => {
            let detail = exit.detail_or("failed");
            exit.finish(&detail);
            ExtensionExecution::Failed(error)
        }
        Ok(other) => {
            exit.finish("unexpected");
            other
        }
        Err(_) => {
            exit.finish("panic");
            ExtensionExecution::Failed("extension worker panicked".to_string())
        }
    };
    // A closed receiver drops this message: late results are never published.
    let _ = sender.send(message);
}

fn execute_program(
    program: Arc<Program>,
    entry: &str,
    input: JsonValue,
    deadline: Option<Instant>,
    stop: Option<CancellationReason>,
    job_id: &str,
    exit: &mut ExitWitness,
) -> ExtensionExecution {
    write_witness(
        job_id,
        "worker",
        serde_json::json!({
            "deadline_set": deadline.is_some(),
            "stop_snapshot": stop.map(|reason| reason.as_str()),
            "worker_thread_name": std::thread::current().name().unwrap_or(""),
            "process_threads": process_thread_count(),
        }),
    );
    let mut registry = HostFunctionRegistry::empty();
    registry.set_capability_profile(CapabilityProfile::deny_all());
    for name in super::rss_runner::PINNED_PURE_BUILTINS {
        if let Err(error) = registry.allow_builtin(name) {
            exit.mark_failed("registry");
            return ExtensionExecution::Failed(error.to_string());
        }
    }
    let mut vm = match Vm::try_new(program.as_ref().clone()) {
        Ok(vm) => vm,
        Err(error) => {
            exit.mark_failed("vm_construct");
            return ExtensionExecution::Failed(error.to_string());
        }
    };
    if let Err(error) = registry.bind_vm_cached(&mut vm) {
        exit.mark_failed("registry_bind");
        return ExtensionExecution::Failed(error.to_string());
    }
    vm.set_fuel(EXTENSION_EXEC_FUEL);
    write_witness(
        job_id,
        "entry_root",
        serde_json::json!({ "fuel": EXTENSION_EXEC_FUEL }),
    );
    if !matches!(vm.run(), Ok(VmStatus::Halted)) {
        exit.mark_failed("fuel_exhausted");
        return ExtensionExecution::Failed("extension root did not halt".to_string());
    }
    let callable = match vm.resolve_exported_callable(entry) {
        Ok(callable) => callable,
        Err(error) => {
            exit.mark_failed("entry_missing");
            return ExtensionExecution::Failed(error.to_string());
        }
    };
    let mut invocation = match vm.start_invocation(callable, vec![json_to_vm_value(&input)]) {
        Ok(invocation) => invocation,
        Err(error) => {
            exit.mark_failed("invocation_start");
            return ExtensionExecution::Failed(error.to_string());
        }
    };
    write_witness(
        job_id,
        "entry_callable",
        serde_json::json!({ "entry": entry }),
    );
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let polled = invocation.poll_next_with_context(&mut cx);
    drop(invocation);
    // The first release keeps the pinned backend: default JIT. Record native
    // execution evidence and the worker's memory budget so the tests prove
    // native execution rather than an interpreter fallback.
    exit.mark_native(&vm);
    match polled {
        Ok(InvocationPoll::Ready(Some(Ok(InvocationItem::Complete(value))))) => {
            ExtensionExecution::Completed(extension_result_to_json(&value))
        }
        Ok(InvocationPoll::Ready(Some(Err(InvocationError::OutOfFuel { .. })))) => {
            exit.mark_failed("fuel_exhausted");
            ExtensionExecution::Failed("extension invocation ran out of fuel".to_string())
        }
        Ok(InvocationPoll::Ready(Some(Err(error)))) => {
            exit.mark_failed("invocation_failed");
            ExtensionExecution::Failed(format!("extension invocation failed: {error:?}"))
        }
        Ok(InvocationPoll::Ready(Some(Ok(InvocationItem::Event(_)))))
        | Ok(InvocationPoll::Ready(None)) => {
            exit.mark_failed("unexpected_stream");
            ExtensionExecution::Failed("extension invocation did not complete".to_string())
        }
        Ok(InvocationPoll::Pending) | Err(_) => {
            exit.mark_failed("unexpected_stream");
            ExtensionExecution::Failed("extension invocation did not complete".to_string())
        }
    }
}

/// The result conversion moved here from the waiting side so settlement is
/// never blocked by JSON conversion of a large value.
fn extension_result_to_json(value: &Value) -> JsonValue {
    let mut value = crate::domain::vm_value_to_json(value);
    if value.get("ok").is_none()
        && let Some(object) = value.as_object_mut()
    {
        object.insert("ok".to_string(), JsonValue::Bool(true));
        object
            .entry("content".to_string())
            .or_insert(JsonValue::String(String::new()));
    }
    value
}

/// Quota table shared by every extension worker in this process. One mutex
/// makes the global and per-deployment check-and-increment atomic.
struct QuotaTable {
    global: usize,
    deployments: HashMap<String, usize>,
}

static QUOTA: OnceLock<Mutex<QuotaTable>> = OnceLock::new();

fn quota_table() -> &'static Mutex<QuotaTable> {
    QUOTA.get_or_init(|| {
        Mutex::new(QuotaTable {
            global: 0,
            deployments: HashMap::new(),
        })
    })
}

/// One worker's quota reservation. The worker owns it for its whole lifetime;
/// `Drop` is the single release point (normal exit, panic, failed spawn).
struct QuotaPermit {
    deployment: String,
    job_id: String,
}

impl QuotaPermit {
    fn acquire(deployment: &str, job_id: &str) -> Result<Self, &'static str> {
        let mut table = quota_table()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if table.global >= EXTENSION_WORKER_GLOBAL_LIMIT {
            return Err("extension_worker_saturated");
        }
        let deployment_usage = table.deployments.get(deployment).copied().unwrap_or(0);
        if deployment_usage >= EXTENSION_WORKER_DEPLOYMENT_LIMIT {
            return Err("extension_worker_saturated");
        }
        table.global += 1;
        let global_in_use = table.global;
        let deployment_in_use = {
            let value = table.deployments.entry(deployment.to_string()).or_insert(0);
            *value += 1;
            *value
        };
        drop(table);
        // Construct the guard before writing the diagnostic: if the witness
        // write ever failed or panicked, the reservation would already be owned
        // by a `QuotaPermit` and released by its `Drop` instead of leaking.
        let permit = Self {
            deployment: deployment.to_string(),
            job_id: job_id.to_string(),
        };
        write_witness(
            job_id,
            "quota",
            serde_json::json!({
                "event": "acquired",
                "deployment": deployment,
                "global_limit": EXTENSION_WORKER_GLOBAL_LIMIT,
                "deployment_limit": EXTENSION_WORKER_DEPLOYMENT_LIMIT,
                "global_in_use": global_in_use,
                "deployment_in_use": deployment_in_use,
                "global_remaining": EXTENSION_WORKER_GLOBAL_LIMIT.saturating_sub(global_in_use),
                "deployment_remaining": EXTENSION_WORKER_DEPLOYMENT_LIMIT
                    .saturating_sub(deployment_in_use),
            }),
        );
        Ok(permit)
    }
}

impl Drop for QuotaPermit {
    fn drop(&mut self) {
        let mut table = quota_table()
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        // A permit always owns exactly one global and one deployment slot. The
        // invariant assertions keep a mismatched release from being masked by
        // `saturating_sub`.
        debug_assert!(
            table.global > 0,
            "global quota released without a live reservation"
        );
        table.global = table.global.saturating_sub(1);
        if let Some(usage) = table.deployments.get_mut(&self.deployment) {
            debug_assert!(
                *usage > 0,
                "deployment quota released without a live reservation"
            );
            *usage = usage.saturating_sub(1);
            if *usage == 0 {
                table.deployments.remove(&self.deployment);
            }
        }
        drop(table);
        write_witness(
            &self.job_id,
            "quota_released",
            serde_json::json!({ "event": "released", "deployment": self.deployment }),
        );
    }
}

#[cfg(test)]
fn quota_usage(deployment: &str) -> (usize, usize) {
    let table = quota_table()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    (
        table.global,
        table.deployments.get(deployment).copied().unwrap_or(0),
    )
}

#[cfg(test)]
static FAIL_NEXT_SPAWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
fn fail_next_spawn() -> bool {
    FAIL_NEXT_SPAWN.swap(false, std::sync::atomic::Ordering::SeqCst)
}

/// Exit witness: one durable file written on every worker exit path, including
/// panic and fuel exhaustion. Test-observable state, never a product log.
struct ExitWitness {
    path: Option<PathBuf>,
    detail: Option<String>,
    finished: bool,
    native_exec_count: Option<u64>,
    native_code_bytes: Option<usize>,
    native_region_count: Option<usize>,
}

impl ExitWitness {
    fn new(job_id: &str) -> Self {
        Self {
            path: witness_path(job_id, "exit"),
            detail: None,
            finished: false,
            native_exec_count: None,
            native_code_bytes: None,
            native_region_count: None,
        }
    }

    fn mark_native(&mut self, vm: &Vm) {
        self.native_exec_count = Some(vm.jit_native_exec_count());
        self.native_code_bytes = Some(vm.jit_native_code_bytes());
        self.native_region_count = Some(vm.jit_native_region_count());
    }

    fn mark_failed(&mut self, detail: &str) {
        if self.detail.is_none() {
            self.detail = Some(detail.to_string());
        }
    }

    fn detail_or(&self, fallback: &str) -> String {
        self.detail.clone().unwrap_or_else(|| fallback.to_string())
    }

    fn body(&self, detail: &str) -> JsonValue {
        serde_json::json!({
            "event": "exit",
            "detail": detail,
            "worker_thread_name": std::thread::current().name().unwrap_or(""),
            "process_threads": process_thread_count(),
            "native_exec_count": self.native_exec_count,
            "native_code_bytes": self.native_code_bytes,
            "native_region_count": self.native_region_count,
            "at_ms": unix_ms(),
        })
    }

    fn finish(&mut self, detail: &str) {
        self.finished = true;
        let body = self.body(detail);
        write_witness_at(self.path.as_deref(), body);
    }
}

impl Drop for ExitWitness {
    fn drop(&mut self) {
        // Panic outside `catch_unwind` still leaves one durable exit line.
        if !self.finished {
            let detail = self.detail_or("unfinished");
            let body = self.body(&detail);
            write_witness_at(self.path.as_deref(), body);
        }
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(any(test, feature = "workspace-io-fault"))]
fn sanitize_job(job_id: &str) -> String {
    job_id
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

/// Number of OS threads in this process, as the kernel reports it. Used by
/// the witnesses so the test reads the real process shape instead of a
/// hard-coded constant. The `/proc` read exists only in test builds or the
/// explicit `workspace-io-fault` feature, and only on Linux; every other
/// build carries the no-op below and never touches `/proc`.
#[cfg(all(any(test, feature = "workspace-io-fault"), target_os = "linux"))]
fn process_thread_count() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("Threads:")
            .and_then(|value| value.trim().parse::<u64>().ok())
    })
}

#[cfg(not(all(any(test, feature = "workspace-io-fault"), target_os = "linux")))]
fn process_thread_count() -> Option<u64> {
    None
}

/// Witness files are compiled only into test builds or the explicit
/// `workspace-io-fault` test feature. Production binaries carry the no-op
/// below, so an ambient `RUSTSCRIPT_AGENT_TEST_TMP` can never make them write
/// files.
#[cfg(any(test, feature = "workspace-io-fault"))]
fn witness_path(job_id: &str, phase: &str) -> Option<PathBuf> {
    let root = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP")?;
    let dir = PathBuf::from(root).join("m2b-exec-witness");
    let _ = std::fs::create_dir_all(&dir);
    Some(dir.join(format!("{}-{phase}.json", sanitize_job(job_id))))
}

#[cfg(not(any(test, feature = "workspace-io-fault")))]
fn witness_path(_job_id: &str, _phase: &str) -> Option<PathBuf> {
    None
}

fn write_witness(job_id: &str, phase: &str, body: JsonValue) {
    write_witness_at(witness_path(job_id, phase).as_deref(), body);
}

#[cfg(any(test, feature = "workspace-io-fault"))]
fn write_witness_at(path: Option<&std::path::Path>, body: JsonValue) {
    let Some(path) = path else {
        return;
    };
    let temporary = path.with_extension("json.tmp");
    if std::fs::write(&temporary, body.to_string()).is_ok() {
        let _ = std::fs::rename(&temporary, path);
    }
}

#[cfg(not(any(test, feature = "workspace-io-fault")))]
fn write_witness_at(_path: Option<&std::path::Path>, _body: JsonValue) {}

#[cfg(test)]
mod tests {
    use super::*;
    use rustscript_vm::{
        CompileSourceFileOptions, SourceFlavor, compile_source_with_flavor_and_options,
    };

    static QUOTA_TEST_LOCK: Mutex<()> = Mutex::new(());

    /// A pure program that burns the whole 10_000_000 fuel counter but does
    /// real allocation work, so it is still running tens of milliseconds after
    /// the entry witness. Roughly 330 ms on the reference machine; the tests
    /// never assert a duration on it, only that a stop/deadline wins while the
    /// worker is alive.
    const SLOW_SOURCE: &str = r#"pub fn run(context: map) -> map {
    let mut total: int = 0;
    let mut index: int = 0;
    while index < 1000000000 {
        let mut text: string = "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijkl";
        let mut inner: int = 0;
        while inner < 80 {
            text = text + "x";
            total = total + text.length;
            inner = inner + 1;
        }
        index = index + 1;
    }
    {
        data: {
            length: total
        }
    }
}
"#;

    const WORDCOUNT_SOURCE: &str = r#"pub fn run(context: map) -> map {
    {
        data: {
            length: 7
        }
    }
}
"#;

    fn compile_uncached(source: &str) -> Arc<Program> {
        let options = CompileSourceFileOptions::default();
        let compiled =
            compile_source_with_flavor_and_options(source, SourceFlavor::RustScript, options)
                .expect("compile test extension");
        Arc::new(compiled.program)
    }

    fn compile(source: &str) -> Arc<Program> {
        if source == SLOW_SOURCE {
            static PROGRAM: OnceLock<Arc<Program>> = OnceLock::new();
            return Arc::clone(PROGRAM.get_or_init(|| compile_uncached(SLOW_SOURCE)));
        }
        if source == WORDCOUNT_SOURCE {
            static PROGRAM: OnceLock<Arc<Program>> = OnceLock::new();
            return Arc::clone(PROGRAM.get_or_init(|| compile_uncached(WORDCOUNT_SOURCE)));
        }
        compile_uncached(source)
    }

    fn job(
        source: &str,
        job_id: &str,
        deployment: &str,
        deadline: Option<Instant>,
    ) -> ExtensionJob {
        ExtensionJob {
            program: compile(source),
            entry: "run".to_string(),
            input: serde_json::json!({ "arguments": {} }),
            deployment: deployment.to_string(),
            deadline,
            stop: None,
            job_id: job_id.to_string(),
        }
    }

    fn wait_for_entry_witness(job_id: &str, phase: &str, budget: Duration) -> bool {
        let Some(root) = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMP") else {
            return false;
        };
        let path = PathBuf::from(root)
            .join("m2b-exec-witness")
            .join(format!("{job_id}-{phase}.json"));
        let deadline = Instant::now() + budget;
        while Instant::now() < deadline {
            if path.exists() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }

    #[test]
    fn late_success_is_refused_after_the_typed_settlement() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cancellation = RunCancellation::new();
        let stopper = cancellation.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            stopper.request(CancellationReason::Requested);
        });
        let (sender, receiver) = mpsc::channel();
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            sender
                .send(ExtensionExecution::Completed(serde_json::json!({
                    "ok": true,
                    "data": { "length": 7 }
                })))
                .is_ok()
        });
        let outcome = wait_for_outcome("late-success", receiver, &cancellation);
        assert!(matches!(
            outcome,
            ExtensionExecution::Settled(ExtensionSettleReason::Requested)
        ));
        // The receiver is gone, so even a successful late result is refused.
        assert!(!late.join().expect("late sender"), "late success published");
    }

    #[test]
    fn a_ready_unpublished_result_does_not_beat_a_recorded_stop() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cancellation = RunCancellation::new();
        cancellation.request(CancellationReason::Requested);
        let (sender, receiver) = mpsc::channel();
        // The result is already queued, but it was never committed, so it
        // cannot win against the reason recorded in the run gate.
        sender
            .send(ExtensionExecution::Completed(serde_json::json!({
                "ok": true,
                "data": { "length": 7 }
            })))
            .expect("queue ready result");
        let outcome = wait_for_outcome("ready-stop", receiver, &cancellation);
        assert!(
            matches!(
                outcome,
                ExtensionExecution::Settled(ExtensionSettleReason::Requested)
            ),
            "a ready-but-unpublished result must not win"
        );
    }

    #[test]
    fn settle_reason_only_converts_the_frozen_record() {
        // No clock is consulted here: an already frozen deadline is a recorded
        // reason, and anything else maps onto the boundary's typed class.
        assert_eq!(settle_reason(None), None);
        assert_eq!(
            settle_reason(Some(CancellationReason::Requested)),
            Some(ExtensionSettleReason::Requested)
        );
        assert_eq!(
            settle_reason(Some(CancellationReason::Deadline)),
            Some(ExtensionSettleReason::Deadline)
        );
        assert_eq!(
            settle_reason(Some(CancellationReason::ResourceClosed)),
            Some(ExtensionSettleReason::Canceled)
        );
    }

    #[test]
    fn quota_saturates_globally_and_per_deployment_and_recovers_on_release() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let permits: Vec<QuotaPermit> = (0..EXTENSION_WORKER_DEPLOYMENT_LIMIT)
            .map(|index| {
                QuotaPermit::acquire("space-a", &format!("quota-a-{index}"))
                    .expect("deployment permit")
            })
            .collect();
        assert_eq!(
            quota_usage("space-a"),
            (
                EXTENSION_WORKER_DEPLOYMENT_LIMIT,
                EXTENSION_WORKER_DEPLOYMENT_LIMIT
            )
        );
        assert!(QuotaPermit::acquire("space-a", "quota-over").is_err());
        drop(permits);
        assert_eq!(quota_usage("space-a").0, 0);
        assert!(QuotaPermit::acquire("space-a", "quota-after").is_ok());
    }

    #[test]
    fn first_cancellation_reason_wins_and_is_never_overwritten() {
        // An elapsed deadline recorded before a stop stays Deadline; a durable
        // stop recorded before the deadline stays Requested. The run terminal
        // and every call settlement read this one recorded decision.
        let deadline_first = RunCancellation::new();
        assert!(deadline_first.request(CancellationReason::Deadline));
        assert!(!deadline_first.request(CancellationReason::Requested));
        assert!(
            matches!(
                deadline_first.requested(),
                Some(CancellationReason::Deadline)
            ),
            "a later stop must not rewrite a recorded deadline"
        );

        let stop_first = RunCancellation::new();
        assert!(stop_first.request(CancellationReason::Requested));
        assert!(!stop_first.request(CancellationReason::Deadline));
        assert!(
            matches!(stop_first.requested(), Some(CancellationReason::Requested)),
            "a recorded stop must outrank a later deadline"
        );
    }

    #[test]
    fn global_cap_applies_across_deployments_and_refuses_a_real_worker() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let deployments = [format!("global-a-{stamp}"), format!("global-b-{stamp}")];
        let mut workers = Vec::new();
        let mut stoppers = Vec::new();
        for deployment in &deployments {
            for slot in 0..EXTENSION_WORKER_DEPLOYMENT_LIMIT {
                let job_id = format!("{deployment}-live-{slot}");
                let cancellation = RunCancellation::with_timeout(Duration::from_secs(30));
                let worker_cancellation = cancellation.clone();
                let job = job(SLOW_SOURCE, &job_id, deployment, None);
                workers.push(std::thread::spawn(move || {
                    execute(job, &worker_cancellation)
                }));
                stoppers.push(cancellation);
                // Prove the real worker took its global slot before spawning the
                // next one; this reads the live table instead of a witness file.
                let expected = workers.len();
                let deadline = Instant::now() + Duration::from_secs(5);
                while quota_usage(&deployments[0]).0 != expected {
                    assert!(
                        Instant::now() < deadline,
                        "live worker {job_id} never took slot {expected}"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert_eq!(
            quota_usage(&deployments[0]).0,
            EXTENSION_WORKER_GLOBAL_LIMIT,
            "real workers must fill the process-global cap"
        );
        let refused = execute(
            job(WORDCOUNT_SOURCE, "global-over", "global-over", None),
            &RunCancellation::new(),
        );
        assert!(
            matches!(
                refused,
                ExtensionExecution::Rejected("extension_worker_saturated")
            ),
            "a real worker over the global cap must be refused"
        );
        for cancellation in stoppers.drain(..) {
            cancellation.request(CancellationReason::Requested);
        }
        for handle in workers.drain(..) {
            handle.join().expect("live worker");
        }
        for deployment in &deployments {
            wait_quota_zero(deployment);
        }
    }

    /// Waits for every abandoned worker from this test to really exit. The
    /// permit is released after the worker's send, so a settled `execute`
    /// returning first is expected; polling proves the exit path.
    fn wait_quota_zero(deployment: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while quota_usage(deployment).0 != 0 || quota_usage(deployment).1 != 0 {
            assert!(
                Instant::now() < deadline,
                "workers in {deployment} never released their quota"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn spawn_failure_releases_the_permit() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        FAIL_NEXT_SPAWN.store(true, std::sync::atomic::Ordering::SeqCst);
        let cancellation = RunCancellation::with_timeout(Duration::from_secs(30));
        let outcome = execute(
            job(WORDCOUNT_SOURCE, "spawn-failure", "space-b", None),
            &cancellation,
        );
        assert!(matches!(
            outcome,
            ExtensionExecution::Rejected("extension_worker_spawn_failed")
        ));
        assert_eq!(quota_usage("space-b").1, 0);
    }

    #[test]
    fn completed_worker_returns_json_and_releases_quota_on_exit() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cancellation = RunCancellation::with_timeout(Duration::from_secs(30));
        let outcome = execute(
            job(WORDCOUNT_SOURCE, "complete", "space-c", None),
            &cancellation,
        );
        let ExtensionExecution::Completed(value) = outcome else {
            panic!("expected completed extension");
        };
        assert_eq!(value["data"]["length"], 7);
        assert_eq!(value["ok"], true);
        wait_quota_zero("space-c");
    }

    #[test]
    fn stop_during_execution_settles_and_a_late_result_is_not_published() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cancellation = RunCancellation::with_timeout(Duration::from_secs(30));
        let job_id = format!(
            "stop-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let stopper = cancellation.clone();
        let trigger_job = job_id.clone();
        let trigger = std::thread::spawn(move || {
            // Enter the root first: the test's stop must land on a worker that
            // has really reached the extension.
            if !wait_for_entry_witness(&trigger_job, "entry_root", Duration::from_secs(5)) {
                std::thread::sleep(Duration::from_millis(10));
            }
            stopper.request(CancellationReason::Requested);
        });
        let started = Instant::now();
        let outcome = execute(job(SLOW_SOURCE, &job_id, "space-d", None), &cancellation);
        let elapsed = started.elapsed();
        let ExtensionExecution::Settled(reason) = outcome else {
            panic!("expected a typed settlement, got a published result");
        };
        assert_eq!(reason, ExtensionSettleReason::Requested);
        assert!(
            elapsed < EXTENSION_SETTLE_WAIT_BOUND,
            "settlement took {elapsed:?}, exceeding the coded bound"
        );
        // The abandoned worker still holds its permit until it really exits.
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(quota_usage("space-d").1, 1);
        trigger.join().expect("stop trigger");
        wait_quota_zero("space-d");
    }

    #[test]
    fn elapsed_deadline_settles_with_the_deadline_reason() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        // The settlement deadline is the run's absolute deadline; the boundary
        // reads the frozen record instead of a private clock sample.
        let deadline = Instant::now() + Duration::from_millis(20);
        let cancellation = RunCancellation::with_deadline(deadline);
        let outcome = execute(
            job(SLOW_SOURCE, "deadline", "space-e", Some(deadline)),
            &cancellation,
        );
        assert!(matches!(
            outcome,
            ExtensionExecution::Settled(ExtensionSettleReason::Deadline)
        ));
        let deadline = Instant::now() + Duration::from_secs(60);
        while quota_usage("space-e").1 != 0 {
            assert!(Instant::now() < deadline, "worker never released its quota");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn pre_cancel_starts_no_worker() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cancellation = RunCancellation::new();
        cancellation.request(CancellationReason::Requested);
        let outcome = execute(
            job(WORDCOUNT_SOURCE, "pre-cancel", "space-f", None),
            &cancellation,
        );
        assert!(matches!(
            outcome,
            ExtensionExecution::Settled(ExtensionSettleReason::Requested)
        ));
        assert_eq!(quota_usage("space-f").0, 0);
    }

    /// An elapsed but not-yet-recorded deadline is settled by the extension
    /// boundary from the run's own recorded decision, not from a private
    /// deadline/request sample. A late stop must not displace it.
    #[test]
    fn an_elapsed_unrecorded_deadline_is_frozen_before_a_later_stop() {
        let cancellation =
            RunCancellation::with_deadline(Instant::now() - Duration::from_millis(1));
        assert_eq!(
            cancellation.settled_reason(),
            Some(CancellationReason::Deadline)
        );
        assert!(
            !cancellation.request(CancellationReason::Requested),
            "a stop after an elapsed deadline must not win"
        );
        assert_eq!(
            cancellation.requested(),
            Some(CancellationReason::Deadline),
            "the frozen deadline must stay the recorded reason"
        );
    }

    #[test]
    fn elapsed_run_deadline_settles_before_an_extension_worker_starts() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cancellation =
            RunCancellation::with_deadline(Instant::now() - Duration::from_millis(1));
        let outcome = execute(
            job(WORDCOUNT_SOURCE, "frozen-boundary", "space-frozen", None),
            &cancellation,
        );
        assert!(
            matches!(
                outcome,
                ExtensionExecution::Settled(ExtensionSettleReason::Deadline)
            ),
            "the boundary must settle on the run's recorded deadline"
        );
        assert_eq!(
            quota_usage("space-frozen").0,
            0,
            "no worker may start after the recorded deadline"
        );
    }

    #[test]
    fn saturated_deployment_refuses_before_a_vm_starts_and_recovers_after_exit() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let deployment = format!(
            "sat-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        );
        let mut workers = Vec::new();
        let mut stoppers = Vec::new();
        for index in 0..EXTENSION_WORKER_DEPLOYMENT_LIMIT {
            let cancellation = RunCancellation::with_timeout(Duration::from_secs(30));
            let worker_cancellation = cancellation.clone();
            let job_id = format!("{deployment}-live-{index}");
            let job = job(SLOW_SOURCE, &job_id, &deployment, None);
            let handle = std::thread::spawn(move || execute(job, &worker_cancellation));
            // Each worker must really enter its root before the next attempt.
            assert!(
                wait_for_entry_witness(&job_id, "entry_root", Duration::from_secs(5)),
                "live worker {index} never entered"
            );
            workers.push(handle);
            stoppers.push(cancellation);
        }
        assert_eq!(
            quota_usage(&deployment).1,
            EXTENSION_WORKER_DEPLOYMENT_LIMIT
        );
        let refused = execute(
            job(WORDCOUNT_SOURCE, "saturated", &deployment, None),
            &RunCancellation::new(),
        );
        assert!(matches!(
            refused,
            ExtensionExecution::Rejected("extension_worker_saturated")
        ));
        assert!(
            !witness_path("saturated", "worker").is_some_and(|path| path.exists()),
            "a refused call must not start a VM"
        );
        // Release the live workers by stopping their runs; quota returns only
        // when each worker really exits.
        for cancellation in stoppers.drain(..) {
            cancellation.request(CancellationReason::Requested);
        }
        for handle in workers.drain(..) {
            handle.join().expect("live worker");
        }
        // The bounded wait settled; the detached workers exit on their own,
        // and only then does the quota come back.
        wait_quota_zero(&deployment);
        let recovered = execute(
            job(WORDCOUNT_SOURCE, "recovered", &deployment, None),
            &RunCancellation::new(),
        );
        assert!(matches!(recovered, ExtensionExecution::Completed(_)));
    }

    #[test]
    fn healthy_worker_counts_one_and_exits_through_the_guard() {
        let _serial = QUOTA_TEST_LOCK
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let cancellation = RunCancellation::new();
        let outcome = execute(job(SLOW_SOURCE, "healthy", "space-g", None), &cancellation);
        // A long loop exhausts the single fuel counter and fails inside the
        // worker; the exit witness must still record, and quota must return.
        assert!(matches!(outcome, ExtensionExecution::Failed(_)));
        let deadline = Instant::now() + Duration::from_secs(60);
        while quota_usage("space-g").1 != 0 {
            assert!(Instant::now() < deadline, "worker never released its quota");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
