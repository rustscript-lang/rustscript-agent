//! Generic confined filesystem, process, and artifact capabilities.
//!
//! These tests drive native primitives that later RSS tools will consume.
//! Capability code must not know model-visible tool names.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use rustscript_agent::{
    AgentConfig, AgentHostBridges, AgentRunner,
    capabilities::{
        ApprovalGate, ArtifactCapability, ArtifactLimits, CancellationFlag, CapabilityError,
        CapabilityLifecycle, CapabilityOwner, CapabilityRisk, DurableStarted, DurableToolLifecycle,
        FilesystemCapability, FilesystemLimits, LifecycleClock, LifecycleError, LifecycleLimits,
        NeverCancelled, PrepareMetadata, PrepareOutcome, ProcessCapability, ProcessLimits,
        PublishedTokenPolicy, SystemClock, TokenIssuer,
    },
};
use rustscript_vm::{HostTypeSchema, Value as VmValue};
use serde_json::{Value, json};

struct ScriptedClock {
    now_ms: Mutex<u64>,
    instant: Mutex<Instant>,
}

impl ScriptedClock {
    fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            now_ms: Mutex::new(now_ms),
            instant: Mutex::new(Instant::now()),
        })
    }

    fn set_now_ms(&self, now_ms: u64) {
        *self.now_ms.lock().expect("clock ms") = now_ms;
    }
}

impl LifecycleClock for ScriptedClock {
    fn now_ms(&self) -> u64 {
        *self.now_ms.lock().expect("clock ms")
    }

    fn now(&self) -> Instant {
        *self.instant.lock().expect("clock instant")
    }
}

struct SequenceIssuer {
    next: Mutex<u64>,
}

impl SequenceIssuer {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            next: Mutex::new(1),
        })
    }
}

impl TokenIssuer for SequenceIssuer {
    fn issue(&self) -> String {
        let mut next = self.next.lock().expect("issuer");
        let id = *next;
        *next += 1;
        format!("tok-{id}")
    }
}

struct MemoryDurable {
    active: Mutex<bool>,
    results: Mutex<HashMap<String, Value>>,
}

impl MemoryDurable {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Mutex::new(true),
            results: Mutex::new(HashMap::new()),
        })
    }
}

impl DurableToolLifecycle for MemoryDurable {
    fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
        if *self.active.lock().expect("active") {
            Ok(())
        } else {
            Err(LifecycleError::InactiveRun)
        }
    }

    fn prepare_parent(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn replay_result(
        &self,
        _run_id: &str,
        call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(self.results.lock().expect("results").get(call_id).cloned())
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn commit_result(&self, call_id: &str, result: &Value) -> Result<Value, LifecycleError> {
        self.results
            .lock()
            .expect("results")
            .insert(call_id.to_string(), result.clone());
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}

struct AllowAll;

impl ApprovalGate for AllowAll {
    fn authorize(&self, metadata: &PrepareMetadata) -> Result<CapabilityRisk, LifecycleError> {
        Ok(metadata.risk_class)
    }
}

struct FlagCancel {
    cancelled: AtomicBool,
}

impl FlagCancel {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            cancelled: AtomicBool::new(false),
        })
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

impl CancellationFlag for FlagCancel {
    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

struct Fixture {
    root: PathBuf,
    lifecycle: CapabilityLifecycle,
    owner: CapabilityOwner,
    clock: Arc<ScriptedClock>,
    cancel: Arc<FlagCancel>,
    next_call: AtomicU64,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn tmp_root(label: &str) -> PathBuf {
    let unique = format!(
        "cap-{}-{}-{}",
        label.replace('/', "-"),
        std::process::id(),
        NEXT_CAP_TMP.fetch_add(1, Ordering::Relaxed)
    );
    let root = std::env::temp_dir().join(unique);
    fs::create_dir_all(&root).expect("create workspace");
    root
}

static NEXT_CAP_TMP: AtomicU64 = AtomicU64::new(0);

fn owner() -> CapabilityOwner {
    CapabilityOwner::new("profile-a", "session-a", "run-a").expect("owner")
}

fn metadata(call_id: &str, risk: CapabilityRisk) -> PrepareMetadata {
    PrepareMetadata {
        run_id: "run-a".to_string(),
        call_id: call_id.to_string(),
        tool_name: "fixture_capability".to_string(),
        argument_digest: "digest-a".to_string(),
        registry_identity: "registry-a".to_string(),
        risk_class: risk,
        summary: "capability fixture".to_string(),
    }
}

fn token_of(outcome: PrepareOutcome) -> String {
    match outcome {
        PrepareOutcome::Execute {
            execution_token, ..
        } => execution_token,
        other => panic!("expected execute token, got {other:?}"),
    }
}

impl Fixture {
    fn new(label: &str) -> Self {
        Self::with_policy(label, PublishedTokenPolicy::Abort)
    }

    fn with_policy(label: &str, policy: PublishedTokenPolicy) -> Self {
        let root = tmp_root(label);
        let owner = owner();
        let clock = ScriptedClock::new(1_000);
        let cancel = FlagCancel::new();
        let lifecycle = CapabilityLifecycle::builder()
            .owner(owner.clone())
            .registry_identity("registry-a")
            .workspace(&root)
            .limits(LifecycleLimits {
                max_tool_calls: 32,
                max_output_bytes: 64 * 1024,
                max_summary_bytes: 256,
            })
            .deadline_ms(60_000)
            .clock(Arc::clone(&clock) as Arc<dyn LifecycleClock>)
            .tokens(SequenceIssuer::new() as Arc<dyn TokenIssuer>)
            .durable(MemoryDurable::new() as Arc<dyn DurableToolLifecycle>)
            .approval(Arc::new(AllowAll) as Arc<dyn ApprovalGate>)
            .cancellation(Arc::clone(&cancel) as Arc<dyn CancellationFlag>)
            .generation(1)
            .published_token_policy(policy)
            .build()
            .expect("lifecycle");
        Self {
            root,
            lifecycle,
            owner,
            clock,
            cancel,
            next_call: AtomicU64::new(1),
        }
    }

    fn token(&self, risk: CapabilityRisk) -> String {
        let call = self.next_call.fetch_add(1, Ordering::SeqCst);
        token_of(
            self.lifecycle
                .prepare(&self.owner, metadata(&format!("call-{call}"), risk))
                .expect("prepare"),
        )
    }

    fn filesystem(&self) -> FilesystemCapability {
        FilesystemCapability::new(
            self.lifecycle.clone(),
            self.owner.clone(),
            FilesystemLimits {
                max_read_bytes: 64,
                max_write_bytes: 64,
                max_list_entries: 4,
            },
        )
        .expect("filesystem")
    }

    fn processes(&self) -> ProcessCapability {
        ProcessCapability::new(
            self.lifecycle.clone(),
            self.owner.clone(),
            ProcessLimits::default(),
        )
        .expect("processes")
    }

    fn processes_with(&self, host_limits: ProcessLimits) -> ProcessCapability {
        ProcessCapability::new(self.lifecycle.clone(), self.owner.clone(), host_limits)
            .expect("processes")
    }

    fn artifacts(&self, limits: ArtifactLimits) -> ArtifactCapability {
        ArtifactCapability::new(self.lifecycle.clone(), self.owner.clone(), limits)
            .expect("artifacts")
    }
}

fn error_code(error: &CapabilityError) -> &str {
    error.code()
}

fn assert_stdin_workers_joined(processes: &ProcessCapability) {
    assert_eq!(
        processes.active_stdin_workers(),
        0,
        "stdin write worker must be joined before the capability API returns"
    );
}

fn compile_source_error(source: &str) -> String {
    match AgentRunner::from_source(source, AgentConfig::default()) {
        Ok(_) => panic!("expected compile failure for malformed host payload"),
        Err(error) => error.to_string(),
    }
}

fn assert_compile_rejects_non_bytes(source: &str, payload: &str) {
    let message = compile_source_error(source);
    assert!(
        message.contains("expected bytes") || message.contains("no host function"),
        "payload {payload} should be rejected as bytes, got {message}"
    );
}

fn run_cap_source(
    fixture: &Fixture,
    filesystem: Option<Arc<FilesystemCapability>>,
    processes: Option<Arc<ProcessCapability>>,
    artifacts: Option<Arc<ArtifactCapability>>,
    source: &str,
) -> VmValue {
    let host = AgentHostBridges {
        lifecycle: Some(Arc::new(fixture.lifecycle.clone())),
        capability_owner: Some(fixture.owner.clone()),
        filesystem,
        processes,
        artifacts,
        ..AgentHostBridges::default()
    };
    AgentRunner::from_source(source, AgentConfig::default())
        .expect("compile")
        .with_host(host)
        .run_with_context(VmValue::map(vec![]))
        .expect("run")
}

fn envelope_error_code(value: &VmValue) -> String {
    let VmValue::Map(fields) = value else {
        panic!("expected map envelope, got {value:?}");
    };
    assert_eq!(
        fields.get(&VmValue::string("ok")),
        Some(&VmValue::Bool(false)),
        "expected typed failure, got {value:?}"
    );
    let error = envelope_error(fields.get(&VmValue::string("error")));
    match error.get(&VmValue::string("code")) {
        Some(VmValue::String(code)) => code.to_string(),
        other => panic!("expected error code string, got {other:?}"),
    }
}

fn envelope_option(value: Option<&VmValue>) -> Option<&VmValue> {
    let value = value.expect("missing declared Option field");
    match rustscript_vm::option::payload(value).expect("invalid Option carrier") {
        (true, Some(payload)) => Some(payload),
        (false, None) => None,
        _ => panic!("expected an Option with a non-unit payload, got {value:?}"),
    }
}

fn envelope_error(value: Option<&VmValue>) -> &rustscript_vm::VmMap {
    let Some(VmValue::Map(error)) = envelope_option(value) else {
        panic!("expected Some(error), got {value:?}");
    };
    error
}

fn pid_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

fn wait_until_pid_gone(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if !pid_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !pid_alive(pid)
}

#[test]
fn forged_and_cross_owner_tokens_are_rejected_before_fs_effect() {
    let fixture = Fixture::new("forged");
    fs::write(fixture.root.join("secret.txt"), b"keep").expect("write");
    let fs_cap = fixture.filesystem();
    let error = fs_cap
        .metadata("forged-token", "secret.txt")
        .expect_err("forged token");
    assert_eq!(error_code(&error), "token_unknown");
    assert!(
        !error
            .message()
            .contains(fixture.root.to_string_lossy().as_ref())
    );

    let other = CapabilityOwner::new("profile-b", "session-b", "run-b").expect("other");
    let other_lifecycle = CapabilityLifecycle::builder()
        .owner(other.clone())
        .registry_identity("registry-a")
        .workspace(&fixture.root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 4096,
            max_summary_bytes: 256,
        })
        .deadline_ms(60_000)
        .clock(ScriptedClock::new(1_000) as Arc<dyn LifecycleClock>)
        .tokens(SequenceIssuer::new() as Arc<dyn TokenIssuer>)
        .durable(MemoryDurable::new() as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAll) as Arc<dyn ApprovalGate>)
        .generation(1)
        .build()
        .expect("other lifecycle");
    let foreign = token_of(
        other_lifecycle
            .prepare(&other, {
                let mut meta = metadata("call-x", CapabilityRisk::Read);
                meta.run_id = "run-b".to_string();
                meta
            })
            .expect("foreign prepare"),
    );
    let error = fs_cap
        .metadata(&foreign, "secret.txt")
        .expect_err("cross-owner token");
    assert!(
        error_code(&error) == "owner_mismatch" || error_code(&error) == "token_unknown",
        "unexpected {}",
        error_code(&error)
    );
}

#[test]
fn read_token_cannot_escalate_to_write() {
    let fixture = Fixture::new("escalate");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let error = fs_cap
        .write_atomic(&token, "out.txt", "", b"hello")
        .expect_err("read token must not write");
    assert_eq!(error_code(&error), "approval_ceiling");
    assert!(!fixture.root.join("out.txt").exists());
}

#[test]
fn traversal_and_symlink_escape_are_denied() {
    let fixture = Fixture::new("escape");
    let outside = fixture
        .root
        .parent()
        .unwrap()
        .join(format!("outside-secret-{}", std::process::id()));
    fs::write(&outside, b"outside-secret").expect("outside");
    fs::create_dir(fixture.root.join("nested")).expect("nested");
    std::os::unix::fs::symlink(&outside, fixture.root.join("link.txt")).expect("file symlink");
    std::os::unix::fs::symlink(
        outside.parent().unwrap(),
        fixture.root.join("nested/outside-dir"),
    )
    .expect("dir symlink");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    for path in [
        "../outside.txt",
        "/tmp/outside.txt",
        "nested/../../outside.txt",
        "link.txt",
        "nested/outside-dir",
    ] {
        let error = fs_cap.metadata(&token, path).expect_err("escape must fail");
        assert_eq!(error_code(&error), "path_denied", "path {path}");
        assert!(!error.message().contains("outside-secret"));
        assert!(!error.message().contains(outside.to_string_lossy().as_ref()));
        let error = fs_cap
            .read_range(&token, path, 0, 16)
            .expect_err("read escape must fail");
        assert_eq!(error_code(&error), "path_denied", "read {path}");
    }
    let _ = fs::remove_file(&outside);
}

#[test]
fn read_write_and_list_respect_explicit_bounds() {
    let fixture = Fixture::new("bounds");
    fs::write(fixture.root.join("big.txt"), vec![b'a'; 80]).expect("big");
    fs::create_dir(fixture.root.join("dir")).expect("dir");
    for name in ["a", "b", "c"] {
        fs::write(fixture.root.join("dir").join(name), name.as_bytes()).expect("entry");
    }
    let fs_cap = fixture.filesystem();
    let read_token = fixture.token(CapabilityRisk::Read);
    let error = fs_cap
        .read_range(&read_token, "big.txt", 0, 128)
        .expect_err("oversize read");
    assert_eq!(error_code(&error), "budget_exceeded");

    let window = fs_cap
        .read_range(&read_token, "big.txt", 10, 8)
        .expect("windowed read");
    assert_eq!(window.bytes, b"aaaaaaaa");
    assert_eq!(window.offset, 10);
    assert!(window.truncated);

    let listed = fs_cap.list(&read_token, "dir", 0, 2).expect("list");
    assert_eq!(listed.entries.len(), 2);
    assert!(listed.truncated);
    assert_eq!(listed.next_cursor, 2);

    let write_token = fixture.token(CapabilityRisk::Write);
    let error = fs_cap
        .write_atomic(&write_token, "too-big.txt", "", &[b'x'; 80])
        .expect_err("oversize write");
    assert_eq!(error_code(&error), "budget_exceeded");
    assert!(!fixture.root.join("too-big.txt").exists());
}

#[test]
fn atomic_write_rejects_cas_mismatch_and_symlink_race() {
    let fixture = Fixture::new("cas");
    fs::write(fixture.root.join("target.txt"), b"old").expect("seed");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Write);
    let error = fs_cap
        .write_atomic(&token, "target.txt", "sha256:deadbeef", b"new")
        .expect_err("bad hash");
    assert_eq!(error_code(&error), "cas_mismatch");
    assert_eq!(
        fs::read(fixture.root.join("target.txt")).expect("unchanged"),
        b"old"
    );

    let current = fs_cap
        .read_range(&fixture.token(CapabilityRisk::Read), "target.txt", 0, 64)
        .expect("read current");
    let ok = fs_cap
        .write_atomic(&token, "target.txt", &current.hash.expect("hash"), b"new")
        .expect("cas write");
    assert_eq!(ok.len, 3);
    assert_eq!(
        fs::read(fixture.root.join("target.txt")).expect("replaced"),
        b"new"
    );

    let outside = fixture
        .root
        .parent()
        .unwrap()
        .join(format!("cas-outside-{}", std::process::id()));
    fs::write(&outside, b"outside").expect("outside");
    std::os::unix::fs::symlink(&outside, fixture.root.join("racy.txt")).expect("symlink");
    let error = fs_cap
        .write_atomic(&token, "racy.txt", "", b"replacement")
        .expect_err("symlink race");
    assert_eq!(error_code(&error), "path_denied");
    assert_eq!(fs::read(&outside).expect("outside intact"), b"outside");
    let _ = fs::remove_file(&outside);
}

#[test]
fn atomic_write_unconditional_sentinel_overwrites_and_reports_publication() {
    let fixture = Fixture::new("uncond");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Write);
    let created = fs_cap
        .write_atomic(&token, "fresh.txt", "*", b"hello")
        .expect("create");
    assert_eq!(created.len, 5);
    assert!(created.durable);
    assert!(created.staging_cleaned);
    assert_eq!(
        fs::read(fixture.root.join("fresh.txt")).expect("created"),
        b"hello"
    );

    fs::write(fixture.root.join("target.txt"), b"old").expect("seed");
    let replaced = fs_cap
        .write_atomic(&token, "target.txt", "*", b"new!")
        .expect("overwrite");
    assert_eq!(replaced.len, 4);
    assert!(replaced.durable);
    assert!(replaced.staging_cleaned);
    assert_eq!(
        fs::read(fixture.root.join("target.txt")).expect("replaced"),
        b"new!"
    );
}

#[test]
fn process_spawn_is_isolated_by_owner_and_rejects_forged_handles() {
    let fixture = Fixture::new("proc-own");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/echo".to_string(), "hello-cap".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 2_000,
                stdout_limit: 64,
                stderr_limit: 64,
                total_limit: 64,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn");
    let polled = processes
        .wait(&token, &spawned.handle, Some(2_000))
        .expect("wait");
    assert!(polled.stdout.contains("hello-cap") || polled.exit_code == Some(0));

    let error = processes
        .poll(&token, "forged-handle", 0, 16)
        .expect_err("forged handle");
    assert_eq!(error_code(&error), "process_not_found");

    let other = Fixture::new("proc-other");
    let other_token = other.token(CapabilityRisk::Execute);
    let error = other
        .processes()
        .poll(&other_token, &spawned.handle, 0, 16)
        .expect_err("cross-owner handle");
    assert!(
        error_code(&error) == "process_not_found" || error_code(&error) == "owner_mismatch",
        "{}",
        error_code(&error)
    );
}

#[test]
fn process_deadline_and_cancel_apply_before_and_during_execution() {
    let fixture = Fixture::new("proc-ctrl");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    fixture.clock.set_now_ms(60_000);
    let error = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 30_000,
                stdout_limit: 32,
                stderr_limit: 32,
                total_limit: 32,
                ..ProcessLimits::default()
            },
        )
        .expect_err("deadline before spawn");
    assert_eq!(error_code(&error), "deadline_elapsed");

    fixture.clock.set_now_ms(1_000);
    let live = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &live,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 30_000,
                stdout_limit: 32,
                stderr_limit: 32,
                total_limit: 32,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn sleep");
    let pid = spawned.pid;
    fixture.cancel.cancel();
    let error = processes
        .wait(&live, &spawned.handle, Some(2_000))
        .expect_err("cancelled during wait");
    assert_eq!(error_code(&error), "cancelled");
    assert!(
        pid_alive(pid),
        "wait cancellation must leave pid {pid} alive"
    );
    processes.cancel_all();
    assert!(
        wait_until_pid_gone(pid, Duration::from_secs(2)),
        "explicit cleanup left pid {pid} alive"
    );
}

#[test]
fn process_output_is_truncated_and_handles_clean_up_on_drop() {
    let fixture = Fixture::new("proc-out");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "printf '%200s' | tr ' ' x".to_string(),
            ],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 2_000,
                stdout_limit: 16,
                stderr_limit: 16,
                total_limit: 16,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn oversized output");
    let snapshot = processes
        .wait(&token, &spawned.handle, Some(2_000))
        .expect("wait oversized output");
    assert!(snapshot.truncated);
    assert!(snapshot.stdout.len() <= 16);

    let live = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 30_000,
                stdout_limit: 8,
                stderr_limit: 8,
                total_limit: 8,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn live");
    let pid = live.pid;
    drop(processes);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if fs::read_to_string(format!("/proc/{pid}/status")).is_err() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("dropped process capability left pid {pid} alive");
}

#[test]
fn process_spawn_stdin_and_log_cursors_are_owner_scoped() {
    let fixture = Fixture::new("proc-list");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/cat".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 2_000,
                stdout_limit: 64,
                stderr_limit: 64,
                total_limit: 64,
                stdin_limit: 64,
                log_limit: 64,
                close_after_initial: false,
            },
        )
        .expect("spawn");
    let wrote = processes
        .write_stdin(&token, &spawned.handle, b"hello-cursor\n", None)
        .expect("write");
    assert_stdin_workers_joined(&processes);
    assert_eq!(wrote, 13);
    processes
        .close_stdin(&token, &spawned.handle)
        .expect("close");
    let snapshot = processes
        .wait(&token, &spawned.handle, Some(2_000))
        .expect("wait");
    assert!(snapshot.stdout.contains("hello-cursor"));
    assert_eq!(snapshot.stdout_cursor.offset, 0);
    assert!(snapshot.stdout_cursor.next_offset > 0);
    assert!(snapshot.stdout_cursor.eof);
    let log = processes.log(&token, &spawned.handle, 0, 64).expect("log");
    assert_eq!(log.stdout_cursor.offset, 0);
    processes.kill(&token, &spawned.handle).expect("kill");
}

#[test]
fn process_log_limit_truncates_each_stream_and_advances_offsets() {
    let fixture = Fixture::new("proc-log-limit");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &[
                "/usr/bin/printf".to_string(),
                "%s".to_string(),
                "0123456789ABCDEF".to_string(),
            ],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 2_000,
                stdout_limit: 64,
                stderr_limit: 64,
                total_limit: 64,
                stdin_limit: 64,
                log_limit: 64,
                close_after_initial: false,
            },
        )
        .expect("spawn");
    let waited = processes
        .wait(&token, &spawned.handle, Some(2_000))
        .expect("wait");
    assert!(!waited.running);
    let first = processes
        .log(&token, &spawned.handle, 0, 4)
        .expect("log first");
    assert_eq!(first.stdout, "0123");
    assert_eq!(first.stdout_cursor.offset, 0);
    assert_eq!(first.stdout_cursor.next_offset, 4);
    assert!(first.stdout_cursor.truncated);
    assert!(!first.stdout_cursor.eof);
    let second = processes
        .log(&token, &spawned.handle, first.stdout_cursor.next_offset, 4)
        .expect("log second");
    assert_eq!(second.stdout, "4567");
    assert_eq!(second.stdout_cursor.offset, 4);
    assert_eq!(second.stdout_cursor.next_offset, 8);
    processes.kill(&token, &spawned.handle).expect("kill");
}

#[test]
fn process_write_timeout_caps_a_full_pipe() {
    let fixture = Fixture::new("proc-write-timeout");
    let processes = fixture.processes_with(ProcessLimits {
        timeout_ms: 5_000,
        stdout_limit: 64 * 1024,
        stderr_limit: 64 * 1024,
        total_limit: 64 * 1024,
        stdin_limit: 2 * 1024 * 1024,
        log_limit: 64 * 1024,
        ..ProcessLimits::default()
    });
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                stdout_limit: 64 * 1024,
                stderr_limit: 64 * 1024,
                total_limit: 64 * 1024,
                stdin_limit: 2 * 1024 * 1024,
                log_limit: 64 * 1024,
                close_after_initial: false,
            },
        )
        .expect("spawn");
    let started = Instant::now();
    let error = processes
        .write_stdin(&token, &spawned.handle, &vec![b'x'; 1024 * 1024], Some(80))
        .expect_err("full pipe write");
    assert_stdin_workers_joined(&processes);
    let elapsed = started.elapsed();
    assert_eq!(error_code(&error), "deadline_elapsed");
    assert!(
        elapsed < Duration::from_millis(800),
        "timed write blocked for {elapsed:?}"
    );
    processes.kill(&token, &spawned.handle).expect("kill");
    assert!(wait_until_pid_gone(spawned.pid, Duration::from_secs(2)));
}

#[test]
fn process_spawn_with_stdin_writes_before_return() {
    let fixture = Fixture::new("proc-spawn-stdin");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn_with(
            &token,
            &["/bin/cat".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 2_000,
                stdout_limit: 64,
                stderr_limit: 64,
                total_limit: 64,
                stdin_limit: 64,
                log_limit: 64,
                close_after_initial: true,
            },
            Some(b"from-spawn\n"),
        )
        .expect("spawn_with");
    assert_stdin_workers_joined(&processes);
    processes
        .close_stdin(&token, &spawned.handle)
        .expect("close");
    let snapshot = processes
        .wait(&token, &spawned.handle, Some(2_000))
        .expect("wait");
    assert!(snapshot.stdout.contains("from-spawn"));
    assert_eq!(
        processes.table_len(),
        0,
        "a foreground wait's final snapshot must retire its handle-less record"
    );
    let error = processes
        .kill(&token, &spawned.handle)
        .expect_err("a retired foreground record has no later operation to serve");
    assert_eq!(error_code(&error), "process_not_found");
}

#[test]
fn dropping_execution_lease_reaps_token_owned_process() {
    let fixture = Fixture::new("lease-reap");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let lease = fixture.lifecycle.lease(&token).expect("lease");
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 30_000,
                stdout_limit: 8,
                stderr_limit: 8,
                total_limit: 8,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn");
    let pid = spawned.pid;
    assert!(pid_alive(pid));
    drop(lease);
    assert!(
        wait_until_pid_gone(pid, Duration::from_secs(2)),
        "dropping the execution lease left pid {pid} alive"
    );
}

#[test]
fn artifact_put_get_and_reference_enforce_quota_and_ownership() {
    let fixture = Fixture::new("arts");
    let artifacts = fixture.artifacts(ArtifactLimits {
        max_object_bytes: 16,
        max_total_bytes: 24,
        max_objects: 2,
    });
    let write = fixture.token(CapabilityRisk::Write);
    let first = artifacts
        .put(&write, b"one", &json!({"kind": "log"}))
        .expect("put one");
    let got = artifacts
        .get(&fixture.token(CapabilityRisk::Read), &first.id)
        .expect("get");
    assert_eq!(got, b"one");
    let referred = artifacts
        .reference(&fixture.token(CapabilityRisk::Read), &first.id)
        .expect("reference");
    assert_eq!(referred.id, first.id);
    assert_eq!(referred.len, 3);

    let error = artifacts
        .put(&write, &[b'z'; 32], &json!({}))
        .expect_err("object quota");
    assert_eq!(error_code(&error), "artifact_too_large");

    artifacts
        .put(&write, b"two-bytes!!", &json!({}))
        .expect("put two");
    let error = artifacts
        .put(&write, b"three", &json!({}))
        .expect_err("store quota");
    assert!(
        error_code(&error) == "artifact_store_exhausted" || error_code(&error) == "artifact_quota",
        "{}",
        error_code(&error)
    );

    let other = Fixture::new("arts-other");
    let error = other
        .artifacts(ArtifactLimits {
            max_object_bytes: 16,
            max_total_bytes: 24,
            max_objects: 2,
        })
        .get(&other.token(CapabilityRisk::Read), &first.id)
        .expect_err("cross-owner artifact");
    assert!(
        error_code(&error) == "artifact_not_found" || error_code(&error) == "owner_mismatch",
        "{}",
        error_code(&error)
    );
}

#[test]
fn read_token_cannot_put_generic_artifact_but_can_publish_one_result() {
    let fixture = Fixture::new("result-pub");
    let artifacts = fixture.artifacts(ArtifactLimits {
        max_object_bytes: 16,
        max_total_bytes: 32,
        max_objects: 2,
    });
    let read = fixture.token(CapabilityRisk::Read);
    let denied = artifacts
        .put(&read, b"nope", &json!({}))
        .expect_err("read token must not use generic put");
    assert_eq!(error_code(&denied), "approval_ceiling");

    let malformed = artifacts
        .put_result(&read, b"ok", &json!("not-an-object"))
        .expect_err("non-object metadata");
    assert_eq!(error_code(&malformed), "invalid_request");

    let unknown = artifacts
        .put_result(&read, b"ok", &json!({"purpose": "result"}))
        .expect_err("unknown metadata field");
    assert_eq!(error_code(&unknown), "invalid_request");

    for metadata in [
        json!({"kind":"process_output"}),
        json!({"encoding":"labeled-utf8"}),
    ] {
        let denied = artifacts
            .put_result(&read, b"payload", &metadata)
            .expect_err("legacy labels remain forbidden");
        assert_eq!(error_code(&denied), "invalid_request");
    }
    let foreign_owner =
        CapabilityOwner::new("foreign-profile", "foreign-session", "foreign-run").unwrap();
    let foreign_store = ArtifactCapability::new(
        fixture.lifecycle.clone(),
        foreign_owner,
        default_artifact_limits(),
    )
    .unwrap();
    let denied = foreign_store
        .put_result(&read, b"payload", &json!({}))
        .expect_err("result publication cannot cross owners");
    assert_eq!(error_code(&denied), "owner_mismatch");

    let mismatched = artifacts
        .put_result(&read, b"ok", &json!({"call_id": "other-call"}))
        .expect_err("mismatched call_id");
    assert_eq!(error_code(&mismatched), "invalid_request");

    let published = artifacts
        .put_result(&read, b"payload", &json!({}))
        .expect("valid result publication");
    assert_eq!(published.len, 7);
    assert_eq!(published.metadata["run"], json!("run-a"));
    assert_eq!(published.metadata["call_id"], json!("call-1"));

    let second = artifacts
        .put_result(&read, b"again", &json!({}))
        .expect_err("second result");
    assert_eq!(error_code(&second), "artifact_already_published");

    let quota = fixture.artifacts(ArtifactLimits {
        max_object_bytes: 4,
        max_total_bytes: 4,
        max_objects: 1,
    });
    let read2 = fixture.token(CapabilityRisk::Read);
    let exhausted = quota
        .put_result(&read2, b"too-big", &json!({}))
        .expect_err("quota");
    assert_eq!(error_code(&exhausted), "artifact_too_large");
}

#[test]
fn clock_monotonic_ms_requires_read_token_and_cannot_be_forged() {
    let fixture = Fixture::new("clock");
    fixture.clock.set_now_ms(4_000);
    let read = fixture.token(CapabilityRisk::Read);
    let host = AgentHostBridges {
        lifecycle: Some(Arc::new(fixture.lifecycle.clone())),
        capability_owner: Some(fixture.owner.clone()),
        filesystem: Some(Arc::new(fixture.filesystem())),
        ..AgentHostBridges::default()
    };
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::clock_monotonic_ms("{read}")
        }}
    "#
    );
    let result = AgentRunner::from_source(&source, AgentConfig::default())
        .expect("compile")
        .with_host(host)
        .run_with_context(VmValue::map(vec![]))
        .expect("run");
    let json = match result {
        VmValue::Map(fields) => fields,
        other => panic!("expected map, got {other:?}"),
    };
    match json.get(&VmValue::string("ms")) {
        Some(VmValue::Int(ms)) => assert_eq!(*ms, 4_000),
        other => panic!("expected host clock ms, got {other:?}"),
    }

    let forged = r#"
        pub fn run(input: map) -> map {
            cap::clock_monotonic_ms("forged-token")
        }
    "#;
    let denied = run_cap_source(&fixture, None, None, None, forged);
    assert_ne!(envelope_error_code(&denied), "");
}

#[test]
fn host_catalog_registers_cap_functions_with_typed_bounds() {
    let catalog = rustscript_agent::agent_host_catalog();
    let names: Vec<&str> = catalog
        .functions()
        .iter()
        .map(|schema| schema.name.as_str())
        .collect();
    for required in [
        "cap::fs_metadata",
        "cap::fs_read_range",
        "cap::fs_list",
        "cap::fs_write_atomic",
        "cap::process_spawn",
        "cap::process_poll",
        "cap::process_wait",
        "cap::process_log",
        "cap::process_write",
        "cap::process_close",
        "cap::process_kill",
        "cap::artifact_put",
        "cap::artifact_put_result",
        "cap::artifact_get",
        "cap::artifact_reference",
        "cap::clock_monotonic_ms",
    ] {
        assert!(
            names.contains(&required),
            "missing host function {required}; have {names:?}"
        );
    }
    let metadata = catalog
        .functions()
        .iter()
        .find(|schema| schema.name == "cap::fs_metadata")
        .expect("fs_metadata schema");
    assert_eq!(metadata.params.len(), 2);
    assert!(matches!(metadata.params[0].ty, HostTypeSchema::String));
    match &metadata.return_type {
        HostTypeSchema::Named { name, fields } => {
            assert_eq!(name, "AgentFsMetadataResult");
            assert!(fields.iter().any(|field| field.name == "ok"));
            assert!(fields.iter().any(|field| field.name == "kind"));
        }
        other => panic!("cap::fs_metadata must return AgentFsMetadataResult, got {other:?}"),
    }
}

#[test]
fn host_cap_envelope_rejects_invalid_types_without_host_paths() {
    let fixture = Fixture::new("host-env");
    fs::write(fixture.root.join("ok.txt"), b"hello").expect("seed");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let host = AgentHostBridges {
        lifecycle: Some(Arc::new(fixture.lifecycle.clone())),
        capability_owner: Some(fixture.owner.clone()),
        filesystem: Some(Arc::new(fs_cap)),
        processes: Some(Arc::new(fixture.processes())),
        artifacts: Some(Arc::new(fixture.artifacts(ArtifactLimits {
            max_object_bytes: 32,
            max_total_bytes: 64,
            max_objects: 4,
        }))),
        ..AgentHostBridges::default()
    };
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::fs_metadata("{token}", "../escape")
        }}
    "#
    );
    let result = AgentRunner::from_source(&source, AgentConfig::default())
        .expect("compile")
        .with_host(host)
        .run_with_context(VmValue::map(vec![]));
    match result {
        Ok(VmValue::Map(fields)) => {
            let ok = fields.get(&VmValue::string("ok")).expect("ok");
            assert_eq!(ok, &VmValue::Bool(false));
            let error = fields.get(&VmValue::string("error")).expect("error");
            let VmValue::Map(error) = error else {
                panic!("expected error map");
            };
            let message = error
                .get(&VmValue::string("message"))
                .and_then(|value| match value {
                    VmValue::String(text) => Some(text.as_str()),
                    _ => None,
                })
                .unwrap_or("");
            assert!(!message.contains(fixture.root.to_string_lossy().as_ref()));
        }
        Ok(other) => panic!("expected map envelope, got {other:?}"),
        Err(error) => panic!("expected envelope, got run error {error}"),
    }
}

#[test]
fn committed_token_is_rejected_by_cap_primitives() {
    let fixture = Fixture::new("committed");
    fs::write(fixture.root.join("secret.txt"), b"keep").expect("seed");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    fixture
        .lifecycle
        .commit(
            &fixture.owner,
            &token,
            json!({"ok": true, "content": "done"}),
        )
        .expect("commit");
    let error = fs_cap
        .read_range(&token, "secret.txt", 0, 4)
        .expect_err("committed");
    assert_eq!(error_code(&error), "duplicate_close");
}

#[test]
fn generation_after_recover_rejects_old_process_handles_and_kills_pid() {
    let fixture = Fixture::new("recover-gen");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 30_000,
                stdout_limit: 8,
                stderr_limit: 8,
                total_limit: 8,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn");
    assert!(pid_alive(spawned.pid));
    let recovered = fixture.lifecycle.recover_open_tokens().expect("recover");
    assert_eq!(recovered.len(), 1);
    let error = processes
        .wait(&token, &spawned.handle, Some(1_000))
        .expect_err("interrupted");
    assert_eq!(error_code(&error), "interrupted");
    assert!(wait_until_pid_gone(spawned.pid, Duration::from_secs(2)));
    let fresh = fixture.token(CapabilityRisk::Execute);
    let error = processes
        .poll(&fresh, &spawned.handle, 0, 8)
        .expect_err("stale generation");
    assert_eq!(error_code(&error), "process_not_found");
}

#[test]
fn listing_enumeration_is_bounded_and_overflow_safe() {
    let fixture = Fixture::new("list-bound");
    fs::create_dir(fixture.root.join("dir")).expect("dir");
    for name in ["a", "b", "c"] {
        fs::write(fixture.root.join("dir").join(name), name.as_bytes()).expect("entry");
    }
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let listed = fs_cap.list(&token, "dir", 0, 2).expect("page");
    assert_eq!(listed.entries.len(), 2);
    assert!(listed.truncated);
    let overflow = fs_cap
        .list(&token, "dir", u64::MAX, 2)
        .expect("overflow cursor");
    assert!(overflow.entries.is_empty());
    assert!(!overflow.truncated);
}

#[test]
fn listing_paginates_by_cursor_without_materializing_directory() {
    let fixture = Fixture::new("list-pages");
    fs::create_dir(fixture.root.join("dir")).expect("dir");
    let mut expected = Vec::new();
    for index in 0..12 {
        let name = format!("f{index:02}");
        fs::write(fixture.root.join("dir").join(&name), name.as_bytes()).expect("entry");
        expected.push(name);
    }
    expected.sort();
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let mut cursor = 0_u64;
    let mut seen = Vec::new();
    let mut pages = 0_usize;
    loop {
        let page = fs_cap.list(&token, "dir", cursor, 2).expect("bounded page");
        pages += 1;
        assert!(
            page.entries.len() <= 2,
            "page must respect limit=2, got {}",
            page.entries.len()
        );
        assert!(
            pages <= 8,
            "cursor pagination must finish without a global directory dump"
        );
        for entry in &page.entries {
            seen.push(entry.name.clone());
        }
        if !page.truncated {
            break;
        }
        assert_eq!(page.entries.len(), 2);
        assert!(page.next_cursor > cursor);
        cursor = page.next_cursor;
    }
    let mut ordered = seen.clone();
    ordered.sort();
    assert_eq!(ordered, expected);
    assert_eq!(seen.len(), expected.len());
    let overflow = fs_cap
        .list(&token, "dir", u64::MAX, 2)
        .expect("overflow cursor");
    assert!(overflow.entries.is_empty());
    assert!(!overflow.truncated);
    let huge = fs_cap
        .list(&token, "dir", 1 << 40, 2)
        .expect("very large cursor");
    assert!(huge.entries.is_empty());
    assert!(!huge.truncated);
}

#[test]
fn concurrent_cas_writers_serialize_to_one_success() {
    let fixture = Fixture::new("cas-race");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Write);
    fs_cap
        .write_atomic(&token, "race.txt", "", b"seed")
        .expect("create");
    let current = fixture
        .filesystem()
        .read_range(&fixture.token(CapabilityRisk::Read), "race.txt", 0, 64)
        .expect("hash");
    let expected = current.hash.expect("hash");
    let left = fs_cap.clone();
    let right = fs_cap.clone();
    let expected_left = expected.clone();
    let expected_right = expected;
    let token_left = token.clone();
    let token_right = token.clone();
    let first =
        thread::spawn(move || left.write_atomic(&token_left, "race.txt", &expected_left, b"left"));
    let second = thread::spawn(move || {
        right.write_atomic(&token_right, "race.txt", &expected_right, b"right")
    });
    let results = [first.join().expect("left"), second.join().expect("right")];
    let wins = results.iter().filter(|result| result.is_ok()).count();
    let losses = results
        .iter()
        .filter(|result| {
            result
                .as_ref()
                .err()
                .is_some_and(|error| error_code(error) == "cas_mismatch")
        })
        .count();
    assert_eq!(wins, 1);
    assert_eq!(losses, 1);
    let body = fs::read(fixture.root.join("race.txt")).expect("body");
    assert!(body == b"left" || body == b"right");

    let create_left = fs_cap.clone();
    let create_right = fs_cap.clone();
    let token_a = token.clone();
    let token_b = token;
    let first = thread::spawn(move || create_left.write_atomic(&token_a, "absent.txt", "", b"one"));
    let second =
        thread::spawn(move || create_right.write_atomic(&token_b, "absent.txt", "", b"two"));
    let results = [first.join().expect("a"), second.join().expect("b")];
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| result
                .as_ref()
                .err()
                .is_some_and(|error| error_code(error) == "cas_mismatch"))
            .count(),
        1
    );
}

#[test]
fn frozen_workspace_root_does_not_follow_replacement_tree() {
    let fixture = Fixture::new("frozen-root");
    fs::write(fixture.root.join("marker.txt"), b"admitted").expect("seed");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let old = fixture.root.with_extension("admitted");
    fs::rename(&fixture.root, &old).expect("rename admitted");
    fs::create_dir(&fixture.root).expect("replacement dir");
    fs::write(fixture.root.join("marker.txt"), b"replacement").expect("replacement");
    let result = fs_cap.read_range(&token, "marker.txt", 0, 16);
    let _ = fs::remove_dir_all(&old);
    match result {
        Ok(read) => assert_eq!(read.bytes, b"admitted"),
        Err(error) => {
            assert_eq!(error_code(&error), "path_denied");
            assert!(!error.message().contains("replacement"));
        }
    }
}

#[test]
fn read_range_permits_window_from_file_larger_than_default_ceiling() {
    let fixture = Fixture::new("large-range");
    let size = 8 * 1024 * 1024 + 32;
    let mut body = vec![0u8; size];
    body[16..24].copy_from_slice(b"windowed");
    fs::write(fixture.root.join("huge.bin"), &body).expect("huge");
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let window = fs_cap
        .read_range(&token, "huge.bin", 16, 8)
        .expect("bounded window");
    assert_eq!(window.bytes, b"windowed");
    assert_eq!(window.offset, 16);
    assert!(window.truncated);
    assert_eq!(window.bytes.len(), 8);
}

#[test]
fn read_range_of_sparse_file_beyond_64mib_stays_bounded() {
    use std::os::unix::fs::FileExt;
    let fixture = Fixture::new("sparse-range");
    let offset = 64 * 1024 * 1024 + 4096;
    let path = fixture.root.join("huge.bin");
    let file = fs::File::create(&path).expect("create sparse");
    file.set_len(offset + 16).expect("sparse size");
    file.write_at(b"windowed", offset)
        .expect("poke high offset");
    drop(file);
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let window = fs_cap
        .read_range(&token, "huge.bin", offset, 8)
        .expect("bounded high-offset window");
    assert_eq!(window.bytes, b"windowed");
    assert_eq!(window.offset, offset);
    assert!(window.truncated);
    let hash = window.hash.expect("range identity");
    assert!(
        hash.starts_with("range:"),
        "range read must use a range/version identity, got {hash}"
    );
    assert!(
        !hash.starts_with("sha256:"),
        "must not label a bounded window as a whole-file hash: {hash}"
    );
}

#[test]
fn host_process_ceilings_clamp_caller_timeout() {
    let fixture = Fixture::new("host-ceil");
    let processes = fixture.processes_with(ProcessLimits {
        timeout_ms: 80,
        stdout_limit: 32,
        stderr_limit: 32,
        total_limit: 32,
        stdin_limit: 8,
        log_limit: 16,
        ..ProcessLimits::default()
    });
    let token = fixture.token(CapabilityRisk::Execute);
    let started = Instant::now();
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "5".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 30_000,
                stdout_limit: 64 * 1024,
                stderr_limit: 64 * 1024,
                total_limit: 64 * 1024,
                stdin_limit: 64 * 1024,
                log_limit: 64 * 1024,
                close_after_initial: false,
            },
        )
        .expect("spawn");
    let snapshot = processes
        .wait(&token, &spawned.handle, Some(5_000))
        .expect("wait");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!snapshot.running);
    let error = processes
        .write_stdin(&token, &spawned.handle, &[0; 16], None)
        .expect_err("stdin ceiling");
    assert_eq!(error_code(&error), "budget_exceeded");
}

#[test]
fn host_binary_round_trips_fs_and_artifact_bytes() {
    let fixture = Fixture::new("binary");
    let payload = vec![0xff, 0x00, 0xfe, b'A'];
    fs::write(fixture.root.join("bin.dat"), &payload).expect("bin");
    let fs_cap = fixture.filesystem();
    let artifacts = fixture.artifacts(ArtifactLimits {
        max_object_bytes: 32,
        max_total_bytes: 64,
        max_objects: 4,
    });
    let read_token = fixture.token(CapabilityRisk::Read);
    let write_token = fixture.token(CapabilityRisk::Write);
    let host = AgentHostBridges {
        lifecycle: Some(Arc::new(fixture.lifecycle.clone())),
        capability_owner: Some(fixture.owner.clone()),
        filesystem: Some(Arc::new(fs_cap)),
        processes: Some(Arc::new(fixture.processes())),
        artifacts: Some(Arc::new(artifacts)),
        ..AgentHostBridges::default()
    };
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            let read = cap::fs_read_range("{read_token}", "bin.dat", 0, 8);
            let payload: bytes = read.bytes;
            let put: AgentArtifactRef = cap::artifact_put("{write_token}", payload, "{{}}");
            cap::artifact_get("{read_token}", put.id)
        }}
    "#
    );
    let result = AgentRunner::from_source(&source, AgentConfig::default())
        .expect("compile")
        .with_host(host)
        .run_with_context(VmValue::map(vec![]))
        .expect("run");
    let VmValue::Map(fields) = result else {
        panic!("expected map");
    };
    match fields.get(&VmValue::string("bytes")) {
        Some(VmValue::Bytes(bytes)) => assert_eq!(bytes.as_ref(), payload.as_slice()),
        other => panic!("expected lossless bytes, got {other:?}"),
    }
}

#[test]
fn host_negative_offset_cannot_read_byte_zero() {
    let fixture = Fixture::new("neg-off");
    fs::write(fixture.root.join("bin.dat"), b"ABC").expect("seed");
    let fs_cap = Arc::new(fixture.filesystem());
    let token = fixture.token(CapabilityRisk::Read);
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::fs_read_range("{token}", "bin.dat", -1, 1)
        }}
    "#
    );
    let result = run_cap_source(
        &fixture,
        Some(Arc::clone(&fs_cap)),
        Some(Arc::new(fixture.processes())),
        None,
        &source,
    );
    assert_eq!(envelope_error_code(&result), "invalid_request");
    let VmValue::Map(fields) = &result else {
        panic!("expected read result, got {result:?}");
    };
    let Some(VmValue::Bytes(bytes)) = fields.get(&VmValue::string("bytes")) else {
        panic!("expected declared bytes field, got {result:?}");
    };
    assert!(
        bytes.is_empty(),
        "negative offset must not return file bytes"
    );
}

#[test]
fn host_malformed_write_payload_does_not_create_or_modify_file() {
    let fixture = Fixture::new("bad-write");
    let path = fixture.root.join("out.bin");
    fs::write(&path, b"keep").expect("seed");
    let token = fixture.token(CapabilityRisk::Write);
    for payload in ["{}", r#""hello""#, "1"] {
        let source = format!(
            r#"
            pub fn run(input: map) -> map {{
                cap::fs_write_atomic("{token}", "out.bin", "", {payload})
            }}
        "#
        );
        assert_compile_rejects_non_bytes(&source, payload);
        assert_eq!(
            fs::read(&path).expect("unchanged"),
            b"keep",
            "payload {payload}"
        );
    }
    assert!(!fixture.root.join("created.bin").exists());
    let create = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::fs_write_atomic("{token}", "created.bin", "", {{}})
        }}
    "#
    );
    assert_compile_rejects_non_bytes(&create, "{}");
    assert!(!fixture.root.join("created.bin").exists());
}

#[test]
fn host_malformed_process_and_artifact_values_fail_without_effects() {
    let fixture = Fixture::new("bad-cap-vals");
    let artifacts = Arc::new(fixture.artifacts(ArtifactLimits {
        max_object_bytes: 32,
        max_total_bytes: 64,
        max_objects: 4,
    }));
    let processes = Arc::new(fixture.processes());
    let write = fixture.token(CapabilityRisk::Write);
    let execute = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &execute,
            &["/bin/cat".to_string()],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect("spawn");

    let put = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::artifact_put("{write}", {{}}, {{}})
        }}
    "#
    );
    assert_compile_rejects_non_bytes(&put, "{}");

    let stdin = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::process_write("{execute}", "{}", {{}}, 0)
        }}
    "#,
        spawned.handle
    );
    assert_compile_rejects_non_bytes(&stdin, "{}");

    let spawn = r#"
        use bytes;
        pub fn run(input: map) -> map {
            cap::process_spawn(input.token, input.argv, "", [], {timeout_ms: -1}, bytes::from_utf8(""))
        }
    "#;
    let spawn_host = AgentHostBridges {
        lifecycle: Some(Arc::new(fixture.lifecycle.clone())),
        capability_owner: Some(fixture.owner.clone()),
        processes: Some(Arc::clone(&processes)),
        artifacts: Some(artifacts),
        ..AgentHostBridges::default()
    };
    let spawn_result = AgentRunner::from_source(spawn, AgentConfig::default())
        .expect("compile")
        .with_host(spawn_host)
        .run_with_context(VmValue::map(vec![
            (VmValue::string("token"), VmValue::string(&execute)),
            (
                VmValue::string("argv"),
                VmValue::array(vec![VmValue::string("/bin/true")]),
            ),
        ]))
        .expect("run");
    assert_eq!(envelope_error_code(&spawn_result), "invalid_request");

    processes.kill(&execute, &spawned.handle).expect("kill");
}

#[test]
fn zero_limit_pagination_is_invalid_and_cannot_loop() {
    let fixture = Fixture::new("zero-limit");
    fs::create_dir(fixture.root.join("dir")).expect("dir");
    for name in ["a", "b", "c"] {
        fs::write(fixture.root.join("dir").join(name), name.as_bytes()).expect("entry");
    }
    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let error = fs_cap
        .list(&token, "dir", 0, 0)
        .expect_err("zero list limit");
    assert_eq!(error_code(&error), "invalid_request");
    let error = fs_cap
        .read_range(&token, "dir/a", 0, 0)
        .expect_err("zero read limit");
    assert_eq!(error_code(&error), "invalid_request");

    let processes = fixture.processes();
    let execute = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &execute,
            &["/bin/echo".to_string(), "hello".to_string()],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect("spawn");
    let _ = processes
        .wait(&execute, &spawned.handle, Some(5_000))
        .expect("wait");
    let error = processes
        .log(&execute, &spawned.handle, 0, 0)
        .expect_err("zero log limit");
    assert_eq!(error_code(&error), "invalid_request");
    let error = processes
        .poll(&execute, &spawned.handle, 0, 0)
        .expect_err("zero poll limit");
    assert_eq!(error_code(&error), "invalid_request");

    let host_fs = Arc::new(fixture.filesystem());
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::fs_list("{token}", "dir", 0, 0)
        }}
    "#
    );
    let result = run_cap_source(
        &fixture,
        Some(host_fs),
        Some(Arc::new(fixture.processes())),
        None,
        &source,
    );
    assert_eq!(envelope_error_code(&result), "invalid_request");
    if let VmValue::Map(fields) = &result {
        assert_ne!(
            (
                fields.get(&VmValue::string("truncated")),
                envelope_option(fields.get(&VmValue::string("next_cursor"))),
                fields.get(&VmValue::string("cursor"))
            ),
            (
                Some(&VmValue::Bool(true)),
                Some(&VmValue::Int(0)),
                Some(&VmValue::Int(0))
            ),
            "clients must not receive truncated=true with an unchanged cursor"
        );
    }

    let mut cursor = 0_u64;
    let mut pages = 0_usize;
    loop {
        pages += 1;
        assert!(pages <= 8, "pagination must not loop");
        let page = fs_cap.list(&token, "dir", cursor, 2).expect("page");
        if page.truncated {
            assert_ne!(
                page.next_cursor, cursor,
                "truncated pages must advance next_cursor"
            );
            cursor = page.next_cursor;
            continue;
        }
        break;
    }
}

#[test]
fn system_clock_monotonic_ms_is_instant_origin_not_unix_wall_clock() {
    let clock = SystemClock;
    let ms = clock.monotonic_ms().expect("monotonic");
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("unix")
        .as_millis() as u64;
    assert!(
        ms < unix / 1_000,
        "monotonic {ms} must not be unix wall {unix}"
    );
    let later = clock.monotonic_ms().expect("later");
    assert!(later >= ms);
}

struct OverflowClock;

impl LifecycleClock for OverflowClock {
    fn now_ms(&self) -> u64 {
        1_000
    }

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn monotonic_ms(&self) -> Option<u64> {
        None
    }
}

#[test]
fn cap_clock_monotonic_ms_overflow_is_fail_closed() {
    let root = tmp_root("clock-overflow");
    let owner = owner();
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-a")
        .workspace(&root)
        .limits(LifecycleLimits {
            max_tool_calls: 32,
            max_output_bytes: 64 * 1024,
            max_summary_bytes: 256,
        })
        .deadline_ms(60_000)
        .clock(Arc::new(OverflowClock) as Arc<dyn LifecycleClock>)
        .tokens(SequenceIssuer::new() as Arc<dyn TokenIssuer>)
        .durable(MemoryDurable::new() as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(AllowAll) as Arc<dyn ApprovalGate>)
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .generation(1)
        .build()
        .expect("lifecycle");
    let token = token_of(
        lifecycle
            .prepare(&owner, metadata("call-overflow", CapabilityRisk::Read))
            .expect("prepare"),
    );
    let host = AgentHostBridges {
        lifecycle: Some(Arc::new(lifecycle)),
        capability_owner: Some(owner),
        ..AgentHostBridges::default()
    };
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::clock_monotonic_ms("{token}")
        }}
    "#
    );
    let result = AgentRunner::from_source(&source, AgentConfig::default())
        .expect("compile")
        .with_host(host)
        .run_with_context(VmValue::map(vec![]))
        .expect("run");
    assert_eq!(envelope_error_code(&result), "internal_error");
    let _ = fs::remove_dir_all(&root);
}

struct FailCommitDurable;

impl DurableToolLifecycle for FailCommitDurable {
    fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn prepare_parent(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn replay_result(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(None)
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn commit_result(&self, _call_id: &str, _result: &Value) -> Result<Value, LifecycleError> {
        Err(LifecycleError::ResultCommitFailed(
            "injected result failure".to_string(),
        ))
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}

fn artifact_lifecycle(
    root: &Path,
    durable: Arc<dyn DurableToolLifecycle>,
) -> (CapabilityLifecycle, CapabilityOwner) {
    let owner = owner();
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry-a")
        .workspace(root)
        .limits(LifecycleLimits {
            max_tool_calls: 32,
            max_output_bytes: 64 * 1024,
            max_summary_bytes: 256,
        })
        .deadline_ms(60_000)
        .clock(ScriptedClock::new(1_000) as Arc<dyn LifecycleClock>)
        .tokens(SequenceIssuer::new() as Arc<dyn TokenIssuer>)
        .durable(durable)
        .approval(Arc::new(AllowAll) as Arc<dyn ApprovalGate>)
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn CancellationFlag>)
        .generation(1)
        .build()
        .expect("lifecycle");
    (lifecycle, owner)
}

fn default_artifact_limits() -> ArtifactLimits {
    ArtifactLimits {
        max_object_bytes: 1024,
        max_total_bytes: 4096,
        max_objects: 8,
    }
}

#[test]
fn result_artifact_is_retracted_on_commit_storage_failure() {
    let root = tmp_root("artifact-commit-fail");
    let (lifecycle, owner) = artifact_lifecycle(&root, Arc::new(FailCommitDurable));
    let token = token_of(
        lifecycle
            .prepare(&owner, metadata("call-art-fail", CapabilityRisk::Read))
            .expect("prepare"),
    );
    let artifacts =
        ArtifactCapability::new(lifecycle.clone(), owner.clone(), default_artifact_limits())
            .expect("artifacts");
    let published = artifacts
        .put_result(&token, b"payload", &json!({}))
        .expect("put");
    assert_eq!(artifacts.stored_len(), 1);
    let error = lifecycle
        .commit(&owner, &token, json!({"ok": true, "content": "done"}))
        .expect_err("commit storage");
    assert!(matches!(error, LifecycleError::ResultCommitFailed(_)));
    assert!(artifacts.stored(&published.id).is_none());
    assert_eq!(artifacts.stored_len(), 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn result_artifact_is_retracted_on_interrupt_and_reservation_is_released() {
    let fixture = Fixture::new("artifact-interrupt");
    // The total quota exactly fits the first payload. A retained charge would
    // reject the republish below.
    let artifacts = fixture.artifacts(ArtifactLimits {
        max_object_bytes: 1024,
        max_total_bytes: 7,
        max_objects: 8,
    });
    let token = fixture.token(CapabilityRisk::Read);
    let published = artifacts
        .put_result(&token, b"payload", &json!({}))
        .expect("put");
    assert!(artifacts.stored(&published.id).is_some());
    fixture.lifecycle.recover_open_tokens().expect("recover");
    assert!(artifacts.stored(&published.id).is_none());
    assert_eq!(artifacts.stored_len(), 0);
    // The quota charge was released with the object, so the next call can
    // publish again under the same store limits.
    let token2 = fixture.token(CapabilityRisk::Read);
    let again = artifacts
        .put_result(&token2, b"again", &json!({}))
        .expect("republish");
    assert!(artifacts.stored(&again.id).is_some());
}

#[test]
fn result_artifact_is_retracted_on_cancel_after_publication() {
    let fixture = Fixture::new("artifact-cancel");
    let artifacts = fixture.artifacts(default_artifact_limits());
    let token = fixture.token(CapabilityRisk::Read);
    let published = artifacts
        .put_result(&token, b"payload", &json!({}))
        .expect("put");
    fixture.cancel.cancel();
    let error = fixture
        .lifecycle
        .commit(
            &fixture.owner,
            &token,
            json!({"ok": true, "content": "done"}),
        )
        .expect_err("cancelled");
    assert!(matches!(error, LifecycleError::Cancelled));
    assert!(artifacts.stored(&published.id).is_none());
    assert_eq!(artifacts.stored_len(), 0);
}

#[test]
fn result_artifact_is_retracted_on_deadline_after_publication() {
    let fixture = Fixture::new("artifact-deadline");
    let artifacts = fixture.artifacts(default_artifact_limits());
    let token = fixture.token(CapabilityRisk::Read);
    let published = artifacts
        .put_result(&token, b"payload", &json!({}))
        .expect("put");
    fixture.clock.set_now_ms(60_000);
    let error = fixture
        .lifecycle
        .commit(
            &fixture.owner,
            &token,
            json!({"ok": true, "content": "done"}),
        )
        .expect_err("deadline elapsed");
    assert!(matches!(error, LifecycleError::DeadlineElapsed));
    assert!(artifacts.stored(&published.id).is_none());
    assert_eq!(artifacts.stored_len(), 0);
}

#[test]
fn result_artifact_survives_cancel_after_publication_in_mcp_retention_mode() {
    let fixture = Fixture::with_policy(
        "artifact-cancel-mcp",
        PublishedTokenPolicy::RetainForSettlement,
    );
    let artifacts = fixture.artifacts(default_artifact_limits());
    let token = fixture.token(CapabilityRisk::Read);
    let published = artifacts
        .put_result(&token, b"payload", &json!({}))
        .expect("put");
    fixture.cancel.cancel();
    fixture
        .lifecycle
        .commit(
            &fixture.owner,
            &token,
            json!({"ok": true, "content": "done"}),
        )
        .expect("a retained published artifact still settles after a late cancellation");
    assert!(artifacts.stored(&published.id).is_some());
    assert_eq!(artifacts.stored_len(), 1);
}

#[test]
fn successful_commit_retains_result_artifact_for_replay() {
    let fixture = Fixture::new("artifact-keep");
    let artifacts = fixture.artifacts(default_artifact_limits());
    let token = fixture.token(CapabilityRisk::Read);
    let published = artifacts
        .put_result(&token, b"keep-me", &json!({}))
        .expect("put");
    fixture
        .lifecycle
        .commit(
            &fixture.owner,
            &token,
            json!({"ok": true, "content": "done"}),
        )
        .expect("commit");
    let (bytes, _) = artifacts.stored(&published.id).expect("retained");
    assert_eq!(bytes, b"keep-me");
    fixture.lifecycle.recover_open_tokens().expect("recover");
    let (bytes, _) = artifacts.stored(&published.id).expect("still retained");
    assert_eq!(bytes, b"keep-me");
}

#[test]
fn concurrent_result_artifacts_roll_back_only_the_unpublished_call() {
    let fixture = Fixture::new("artifact-concurrent");
    let artifacts = Arc::new(fixture.artifacts(default_artifact_limits()));
    let token_ok = fixture.token(CapabilityRisk::Read);
    let token_fail = fixture.token(CapabilityRisk::Read);
    let artifacts_ok = Arc::clone(&artifacts);
    let token_ok_clone = token_ok.clone();
    thread::spawn(move || {
        artifacts_ok
            .put_result(&token_ok_clone, b"ok-payload", &json!({}))
            .expect("put ok");
    })
    .join()
    .expect("publisher ok");
    assert_eq!(artifacts.stored_len(), 1);

    fixture
        .lifecycle
        .commit(
            &fixture.owner,
            &token_ok,
            json!({"ok": true, "content": "done"}),
        )
        .expect("commit ok");
    fixture.cancel.cancel();
    let unpublished = artifacts
        .put_result(&token_fail, b"fail-payload", &json!({}))
        .expect_err("cancellation before publication must add no artifact");
    assert_eq!(error_code(&unpublished), "cancelled");
    assert_eq!(artifacts.stored_len(), 1);
}

#[cfg(unix)]
#[test]
fn list_omits_non_utf8_names() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let fixture = Fixture::new("list-non-utf8");
    fs::create_dir(fixture.root.join("dir")).expect("dir");
    fs::write(fixture.root.join("dir").join("keep.txt"), "ok").expect("keep");
    fs::write(
        fixture
            .root
            .join("dir")
            .join(OsString::from_vec(vec![0xff, 0x80])),
        "secret",
    )
    .expect("invalid name");
    let listed = fixture
        .filesystem()
        .list(&fixture.token(CapabilityRisk::Read), "dir", 0, 4)
        .expect("list");
    assert!(listed.entries.iter().any(|entry| entry.name == "keep.txt"));
    assert!(
        listed
            .entries
            .iter()
            .all(|entry| !entry.name.contains('\u{FFFD}')),
        "replacement-character names must not be listed: {:?}",
        listed
            .entries
            .iter()
            .map(|entry| &entry.name)
            .collect::<Vec<_>>()
    );
}

#[cfg(unix)]
#[test]
fn list_examination_budget_counts_non_utf8_slots() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let fixture = Fixture::new("list-exam-slots");
    fs::create_dir(fixture.root.join("dir")).expect("dir");
    fs::write(
        fixture
            .root
            .join("dir")
            .join(OsString::from_vec(vec![0xff, 0x80])),
        "secret",
    )
    .expect("invalid-a");
    fs::write(
        fixture
            .root
            .join("dir")
            .join(OsString::from_vec(vec![0xff, 0x81])),
        "secret",
    )
    .expect("invalid-b");
    fs::write(fixture.root.join("dir").join("keep.txt"), "ok").expect("keep");

    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let mut cursor = 0_u64;
    let mut pages = 0_usize;
    let mut seen_keep = false;
    loop {
        pages += 1;
        assert!(pages <= 8, "pagination must not loop");
        let page = fs_cap.list(&token, "dir", cursor, 1).expect("page");
        let examined = page.next_cursor.saturating_sub(page.cursor);
        assert!(
            examined <= 1,
            "limit must bound physical dirents examined, got examined={examined} page={page:?}"
        );
        assert!(
            page.entries.len() <= 1,
            "page must not emit more names than the examination budget"
        );
        assert!(
            page.entries
                .iter()
                .all(|entry| !entry.name.contains('\u{FFFD}')),
            "lossy names must not be listed: {:?}",
            page.entries
                .iter()
                .map(|entry| &entry.name)
                .collect::<Vec<_>>()
        );
        assert!(
            !page.entries.iter().any(|entry| entry.name == "secret"),
            "invalid-byte contents must not leak through the name slot"
        );
        if page.entries.iter().any(|entry| entry.name == "keep.txt") {
            seen_keep = true;
        }
        if page.truncated {
            assert_ne!(
                page.next_cursor, cursor,
                "truncated pages must advance next_cursor"
            );
            cursor = page.next_cursor;
            continue;
        }
        break;
    }
    assert!(seen_keep, "valid keep.txt must remain reachable by cursor");

    let host_fs = Arc::new(fixture.filesystem());
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::fs_list("{token}", "dir", 0, 1)
        }}
    "#
    );
    let result = run_cap_source(&fixture, Some(host_fs), None, None, &source);
    let VmValue::Map(fields) = &result else {
        panic!("expected list envelope, got {result:?}");
    };
    assert_eq!(
        fields.get(&VmValue::string("ok")),
        Some(&VmValue::Bool(true))
    );
    let Some(VmValue::Int(next_cursor)) =
        envelope_option(fields.get(&VmValue::string("next_cursor")))
    else {
        panic!("expected next_cursor, got {result:?}");
    };
    assert!(
        *next_cursor <= 1,
        "host list must charge examined slots, got {result:?}"
    );
    if let Some(VmValue::Array(entries)) = fields.get(&VmValue::string("entries")) {
        for entry in entries.iter() {
            let VmValue::Map(entry) = entry else {
                panic!("expected entry map, got {entry:?}");
            };
            if let Some(VmValue::String(name)) = entry.get(&VmValue::string("name")) {
                assert!(
                    !name.contains('\u{FFFD}'),
                    "host list must not expose lossy names: {name}"
                );
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn list_consumed_non_utf8_only_page_advances_next_cursor() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let fixture = Fixture::new("list-non-utf8-only");
    fs::create_dir(fixture.root.join("dir")).expect("dir");
    fs::write(
        fixture
            .root
            .join("dir")
            .join(OsString::from_vec(vec![0xff, 0x80])),
        "secret",
    )
    .expect("invalid name");
    let listed = fixture
        .filesystem()
        .list(&fixture.token(CapabilityRisk::Read), "dir", 0, 1)
        .expect("list");
    assert!(
        listed.entries.is_empty(),
        "omitted invalid-byte names must not appear: {:?}",
        listed.entries
    );
    assert!(
        listed.next_cursor > listed.cursor,
        "consumed-but-omitted dirents must advance next_cursor: {listed:?}"
    );
    assert!(
        !listed.truncated,
        "a single consumed-omitted dirent must not claim leftover pages: {listed:?}"
    );
}

#[cfg(unix)]
#[test]
fn list_rejects_regular_hardlinks_and_preserves_dirs_and_files() {
    let fixture = Fixture::new("list-hardlink");
    fs::create_dir(fixture.root.join("keep-dir")).expect("dir");
    fs::write(fixture.root.join("keep.txt"), "ok").expect("keep");
    let outside = fixture.root.parent().unwrap().join(format!(
        "outside-shared-{}-{}",
        std::process::id(),
        NEXT_CAP_TMP.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&outside, "shared").expect("outside");
    fs::hard_link(&outside, fixture.root.join("linked")).expect("hard link");

    let fs_cap = fixture.filesystem();
    let token = fixture.token(CapabilityRisk::Read);
    let error = fs_cap
        .list(&token, "", 0, 4)
        .expect_err("listing a regular hardlink must fail");
    assert_eq!(error_code(&error), "path_denied");
    assert_eq!(
        error.message(),
        "regular files with multiple hard links are not permitted"
    );

    let nested = fixture.root.join("keep-dir");
    fs::write(nested.join("inner.txt"), "inner").expect("inner");
    let listed = fs_cap
        .list(&token, "keep-dir", 0, 4)
        .expect("ordinary directory listing must succeed");
    assert!(
        listed
            .entries
            .iter()
            .any(|entry| entry.name == "inner.txt" && entry.file_type == "file")
    );
    assert!(
        listed.entries.iter().all(|entry| entry.name != "linked"),
        "hardlinked names must not leak through a nested listing: {:?}",
        listed.entries
    );

    let host_fs = Arc::new(fixture.filesystem());
    let source = format!(
        r#"
        pub fn run(input: map) -> map {{
            cap::fs_list("{token}", "", 0, 4)
        }}
    "#
    );
    let result = run_cap_source(&fixture, Some(host_fs), None, None, &source);
    assert_eq!(envelope_error_code(&result), "path_denied");
    let VmValue::Map(fields) = &result else {
        panic!("expected map envelope, got {result:?}");
    };
    let error = envelope_error(fields.get(&VmValue::string("error")));
    assert_eq!(
        error.get(&VmValue::string("message")),
        Some(&VmValue::string(
            "regular files with multiple hard links are not permitted"
        ))
    );
    let _ = fs::remove_file(&outside);
}

#[test]
fn process_wait_own_timeout_sets_deadline_elapsed_and_keeps_running() {
    let fixture = Fixture::new("proc-wait-deadline");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 30_000,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn sleep");
    let snapshot = processes
        .wait(&token, &spawned.handle, Some(80))
        .expect("wait timeout");
    assert!(
        snapshot.deadline_elapsed,
        "wait timeout must set deadline_elapsed"
    );
    assert!(
        snapshot.running,
        "wait timeout must preserve the running snapshot"
    );
    assert!(!snapshot.cancelled);
    assert_eq!(processes.table_len(), 1);
    assert!(
        fs::read_to_string(format!("/proc/{}/status", spawned.pid)).is_ok(),
        "child must still be alive after wait timeout"
    );
    processes.kill(&token, &spawned.handle).expect("kill");
}

#[test]
fn process_spawn_initial_stdin_epipe_does_not_fail() {
    let fixture = Fixture::new("proc-stdin-epipe");
    let processes = fixture.processes();
    for i in 0..16 {
        let token = fixture.token(CapabilityRisk::Execute);
        let payload = format!("payload-{i}\n");
        let spawned = processes
            .spawn_with(
                &token,
                &["/bin/true".to_string()],
                "",
                &[],
                ProcessLimits {
                    timeout_ms: 2_000,
                    stdin_limit: 4_096,
                    ..ProcessLimits::default()
                },
                Some(payload.as_bytes()),
            )
            .unwrap_or_else(|error| panic!("spawn {i} failed: {error:?}"));
        let snapshot = processes
            .wait(&token, &spawned.handle, Some(2_000))
            .expect("wait true");
        assert!(!snapshot.running, "iteration {i} still running");
        assert_eq!(snapshot.exit_code, Some(0));
        assert!(!snapshot.deadline_elapsed);
        assert!(!snapshot.cancelled);
    }
}

#[test]
fn process_write_completion_wins_when_cancelled_after_worker_finishes() {
    let fixture = Fixture::new("proc-write-complete-cancel");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/cat".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                stdin_limit: 64,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn");
    processes.set_before_write_cycle_hook(Arc::new({
        let cancel = Arc::clone(&fixture.cancel);
        move || {
            thread::sleep(Duration::from_millis(30));
            cancel.cancel();
        }
    }));
    let wrote = processes
        .write_stdin(&token, &spawned.handle, b"hello\n", Some(2_000))
        .expect("completed write should win at cancel");
    assert_stdin_workers_joined(&processes);
    assert_eq!(wrote, 6);
    processes.cancel_all();
}

#[test]
fn process_write_to_exited_child_is_stdin_closed() {
    let fixture = Fixture::new("proc-write-epipe");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/true".to_string()],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect("spawn");
    let snapshot = processes
        .wait(&token, &spawned.handle, Some(2_000))
        .expect("wait true");
    assert!(!snapshot.running);
    let error = processes
        .write_stdin(&token, &spawned.handle, b"late\n", Some(1_000))
        .expect_err("write after exit");
    assert_stdin_workers_joined(&processes);
    assert!(
        error_code(&error) == "stdin_closed" || error_code(&error) == "process_failed",
        "EPIPE after exit, got {}",
        error_code(&error)
    );
}

#[test]
fn process_write_full_pipe_timeout_returns_within_cleanup_timeout() {
    let fixture = Fixture::new("proc-write-cleanup");
    let processes = fixture.processes_with(ProcessLimits {
        timeout_ms: 5_000,
        stdin_limit: 2 * 1024 * 1024,
        ..ProcessLimits::default()
    });
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                stdin_limit: 2 * 1024 * 1024,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn");
    let started = Instant::now();
    let error = processes
        .write_stdin(&token, &spawned.handle, &vec![b'x'; 1024 * 1024], Some(50))
        .expect_err("full pipe timeout");
    assert_stdin_workers_joined(&processes);
    let elapsed = started.elapsed();
    assert_eq!(error_code(&error), "deadline_elapsed");
    assert!(
        elapsed < Duration::from_secs(3),
        "timed write cleanup hung: {elapsed:?}"
    );
    assert!(pid_alive(spawned.pid), "timeout must not kill the child");
    processes.kill(&token, &spawned.handle).expect("kill");
}

#[test]
fn process_spawn_close_after_initial_delivers_slow_reader_payload() {
    let fixture = Fixture::new("proc-close-after-initial");
    let processes = fixture.processes_with(ProcessLimits {
        timeout_ms: 15_000,
        stdin_limit: 256 * 1024,
        stdout_limit: 8 * 1024,
        ..ProcessLimits::default()
    });
    let token = fixture.token(CapabilityRisk::Execute);
    let payload = vec![b'A'; 128 * 1024];
    let spawned = processes
        .spawn_with(
            &token,
            &[
                "/usr/bin/python3".to_string(),
                "-c".to_string(),
                "import sys,time\ntime.sleep(0.05)\nsys.stdout.write(str(len(sys.stdin.buffer.read())))".to_string(),
            ],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 15_000,
                stdin_limit: 256 * 1024,
                stdout_limit: 8 * 1024,
                close_after_initial: true,
                ..ProcessLimits::default()
            },
            Some(&payload),
        )
        .expect("spawn");
    assert_stdin_workers_joined(&processes);
    let snapshot = processes
        .wait(&token, &spawned.handle, Some(15_000))
        .expect("wait");
    assert!(!snapshot.running);
    assert_eq!(snapshot.exit_code, Some(0));
    assert_eq!(snapshot.stdout, payload.len().to_string());
}

#[test]
fn process_write_cancel_during_full_pipe_joins_stdin_worker() {
    let fixture = Fixture::new("proc-write-cancel-join");
    let processes = fixture.processes_with(ProcessLimits {
        timeout_ms: 5_000,
        stdin_limit: 2 * 1024 * 1024,
        ..ProcessLimits::default()
    });
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                stdin_limit: 2 * 1024 * 1024,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn");
    processes.set_write_blocked_hook(Arc::new({
        let cancel = Arc::clone(&fixture.cancel);
        move || cancel.cancel()
    }));
    let error = processes
        .write_stdin(
            &token,
            &spawned.handle,
            &vec![b'x'; 1024 * 1024],
            Some(2_000),
        )
        .expect_err("cancelled write");
    assert_stdin_workers_joined(&processes);
    assert_eq!(error_code(&error), "cancelled");
    assert!(pid_alive(spawned.pid), "cancel must not kill the child");
    processes.cancel_all();
}

#[test]
fn process_write_close_race_joins_stdin_worker() {
    let fixture = Fixture::new("proc-write-close-race");
    let processes = fixture.processes_with(ProcessLimits {
        timeout_ms: 5_000,
        stdin_limit: 2 * 1024 * 1024,
        ..ProcessLimits::default()
    });
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &["/bin/sleep".to_string(), "30".to_string()],
            "",
            &[],
            ProcessLimits {
                timeout_ms: 5_000,
                stdin_limit: 2 * 1024 * 1024,
                ..ProcessLimits::default()
            },
        )
        .expect("spawn");
    processes.set_write_blocked_hook(Arc::new({
        let processes = processes.clone();
        let token = token.clone();
        let handle = spawned.handle.clone();
        move || {
            let _ = processes.close_stdin(&token, &handle);
        }
    }));
    let _ = processes.write_stdin(
        &token,
        &spawned.handle,
        &vec![b'x'; 1024 * 1024],
        Some(2_000),
    );
    assert_stdin_workers_joined(&processes);
    processes.kill(&token, &spawned.handle).expect("kill");
}

#[test]
fn process_shutdown_all_refuses_spawn_before_os_create() {
    let fixture = Fixture::new("proc-close-before");
    let processes = fixture.processes();
    let ready = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    processes.set_before_os_spawn_hook({
        let ready = Arc::clone(&ready);
        let release = Arc::clone(&release);
        Arc::new(move || {
            ready.wait();
            release.wait();
        })
    });
    let spawned = {
        let processes = processes.clone();
        let token = fixture.token(CapabilityRisk::Execute);
        thread::spawn(move || {
            processes.spawn(
                &token,
                &["/bin/sleep".to_string(), "30".to_string()],
                "",
                &[],
                ProcessLimits {
                    timeout_ms: 5_000,
                    ..ProcessLimits::default()
                },
            )
        })
    };
    ready.wait();
    processes.shutdown_all();
    release.wait();
    let error = spawned
        .join()
        .expect("spawn thread")
        .expect_err("closing fence must refuse spawn");
    assert_eq!(error_code(&error), "capability_unavailable");
    assert_eq!(processes.table_len(), 0);
}

#[test]
fn process_shutdown_all_terminates_uncommitted_os_process() {
    let fixture = Fixture::new("proc-close-after");
    let processes = fixture.processes();
    let ready = Arc::new(std::sync::Barrier::new(2));
    let release = Arc::new(std::sync::Barrier::new(2));
    processes.set_after_os_spawn_hook({
        let ready = Arc::clone(&ready);
        let release = Arc::clone(&release);
        Arc::new(move || {
            ready.wait();
            release.wait();
        })
    });
    let spawned = {
        let processes = processes.clone();
        let token = fixture.token(CapabilityRisk::Execute);
        thread::spawn(move || {
            processes.spawn(
                &token,
                &["/bin/sleep".to_string(), "30".to_string()],
                "",
                &[],
                ProcessLimits {
                    timeout_ms: 5_000,
                    ..ProcessLimits::default()
                },
            )
        })
    };
    ready.wait();
    processes.shutdown_all();
    release.wait();
    let error = spawned
        .join()
        .expect("spawn thread")
        .expect_err("uncommitted handle must not insert after close");
    assert_eq!(error_code(&error), "capability_unavailable");
    // The OS spawn really happened, so the converted record stays owned by the
    // closing table until its reap/drain proof; it is never silently dropped.
    assert_eq!(
        processes.table_len(),
        1,
        "a converted child must keep a visible owner until cleanup proof"
    );
    let retained_pids = processes.live_pids();
    assert_eq!(
        processes.shutdown_all_within(std::time::Instant::now() + Duration::from_secs(2)),
        rustscript_agent::capabilities::ProcessCleanupProof::Clean,
        "a later cleanup must prove the retained converted record"
    );
    assert_eq!(processes.table_len(), 0);
    assert!(
        retained_pids
            .into_iter()
            .all(|pid| !Path::new(&format!("/proc/{pid}")).exists()),
        "the retained converted child must be reaped"
    );
    let later = processes.spawn(
        &fixture.token(CapabilityRisk::Execute),
        &["/bin/echo".to_string(), "late".to_string()],
        "",
        &[],
        ProcessLimits::default(),
    );
    assert!(later.is_err(), "closing is irreversible");
}

#[cfg(target_os = "linux")]
#[test]
fn process_write_to_exited_child_with_retained_reader_is_stdin_closed() {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let fixture = Fixture::new("proc-write-retained-reader");
    let processes = fixture.processes();
    let token = fixture.token(CapabilityRisk::Execute);
    let spawned = processes
        .spawn(
            &token,
            &[
                "/bin/sh".to_string(),
                "-c".to_string(),
                "read line".to_string(),
            ],
            "",
            &[],
            ProcessLimits::default(),
        )
        .expect("spawn shell blocked on read");
    let zero_outcome = processes.write_stdin(&token, &spawned.handle, b"", Some(1_000));
    let fd_path = format!("/proc/{}/fd/0", spawned.pid);
    let mut held_reader = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&fd_path)
    {
        Ok(reader) => reader,
        Err(error) => {
            let _ = processes.kill(&token, &spawned.handle);
            panic!("setup: open retained reader {fd_path}: {error:?}");
        }
    };
    let raw_fd = held_reader.as_raw_fd();
    let fd_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    let fl_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFL) };
    let is_cloexec = fd_flags >= 0 && (fd_flags & libc::FD_CLOEXEC) != 0;
    let is_nonblock = fl_flags >= 0 && (fl_flags & libc::O_NONBLOCK) != 0;
    let live_outcome = processes.write_stdin(&token, &spawned.handle, b"\n", Some(1_000));
    let snapshot_outcome = processes.wait(&token, &spawned.handle, Some(2_000));
    let late_outcome = processes.write_stdin(&token, &spawned.handle, b"late\n", Some(1_000));
    let late_record = match &late_outcome {
        Ok(count) => format!("Ok({count})"),
        Err(error) => format!("Err({})", error_code(error)),
    };
    let workers_after_late = processes.active_stdin_workers();
    let read_outcome = {
        let mut buffer = [0u8; 16];
        held_reader.read(&mut buffer)
    };
    let read_record = match &read_outcome {
        Ok(0) => "Ok(0)-EOF".to_string(),
        Ok(count) => format!("Ok({count})-BYTES"),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => "WouldBlock".to_string(),
        Err(error) => format!("Err({:?})", error.kind()),
    };
    drop(held_reader);
    let dropped_outcome = processes.write_stdin(&token, &spawned.handle, b"late\n", Some(1_000));
    let dropped_record = match &dropped_outcome {
        Ok(count) => format!("Ok({count})"),
        Err(error) => format!("Err({})", error_code(error)),
    };
    let workers_after_drop = processes.active_stdin_workers();
    let _ = processes.kill(&token, &spawned.handle);
    let workers_final = processes.active_stdin_workers();
    println!(
        "RETAINED late={late_record} read={read_record} dropped={dropped_record} exit=Some(0)"
    );
    assert_stdin_workers_joined(&processes);
    assert_eq!(workers_after_late, 0, "late write must join worker");
    assert_eq!(workers_after_drop, 0, "dropped write must join worker");
    assert_eq!(workers_final, 0, "kill must leave no stdin worker");
    assert!(is_cloexec, "retained reader must be CLOEXEC");
    assert!(is_nonblock, "retained reader must be NONBLOCK");
    match zero_outcome {
        Ok(count) => assert_eq!(count, 0, "zero-byte write must stay Ok(0)"),
        Err(error) => panic!(
            "zero-byte write must stay Ok(0), got {}",
            error_code(&error)
        ),
    }
    match live_outcome {
        Ok(count) => assert_eq!(count, 1, "live newline must report one accepted byte"),
        Err(error) => panic!(
            "live newline must be accepted while running, got {}",
            error_code(&error)
        ),
    }
    let snapshot = match snapshot_outcome {
        Ok(snapshot) => snapshot,
        Err(error) => panic!("wait for shell exit failed: {}", error_code(&error)),
    };
    assert!(!snapshot.running, "shell must be nonrunning after wait");
    assert_eq!(snapshot.exit_code, Some(0), "shell must exit 0");
    assert!(
        !snapshot.deadline_elapsed && !snapshot.cancelled,
        "exit must not set deadline/cancel"
    );
    match late_outcome {
        Ok(count) => panic!(
            "meaningful native RED: retained reader masked EPIPE, late write Ok({count}) read={read_record} dropped={dropped_record}"
        ),
        Err(error) => assert_eq!(
            error_code(&error),
            "stdin_closed",
            "retained late write must be stdin_closed, got {} read={read_record} dropped={dropped_record}",
            error_code(&error)
        ),
    }
    match read_outcome {
        Ok(0) => {}
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(count) => panic!(
            "rejected write delivered payload: retained reader read Ok({count}) late={late_record}"
        ),
        Err(error) => panic!(
            "retained reader read must be WouldBlock or EOF, got {:?} late={late_record}",
            error.kind()
        ),
    }
    match dropped_outcome {
        Ok(count) => {
            panic!("dropped reader write must stay Err, got Ok({count}) late={late_record}")
        }
        Err(error) => assert!(
            error_code(&error) == "stdin_closed" || error_code(&error) == "process_failed",
            "dropped write unexpected {} late={late_record}",
            error_code(&error)
        ),
    }
}
