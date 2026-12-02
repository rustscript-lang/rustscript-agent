//! Real two-process Gateway harness for the ACP delegation acceptance work.
//!
//! The parent test never opens the SQLite store and never reopens the service
//! in-process. It spawns two independent OS processes that each boot the
//! production Gateway router (`build_agent_gateway_app`), the production
//! durable store, and the bundled RSS agent loop against one private Agent home
//! and database. The loopback bearer is a per-test synthetic value passed only
//! through the child environment. The fixture model is the existing
//! `ScriptedProvider`; its requests are appended to a transcript file so the
//! parent can inspect exactly what the second process put on the model wire.
//!
//! This file currently proves the transport/restart control: two real runs are
//! admitted over HTTP and completed by the first Gateway process; the Gateway
//! is stopped and reaped and its listener is closed; a second Gateway process
//! on the same private home/store admits a third distinct run on the same RSS
//! session, and its actual model input contains both prior turns in order.
//!
//! The provider override installed by `AgentService::inject_provider_host` is
//! consumed by exactly one worker, so each run asks the child over the private
//! stdin/stdout control pipe to install the model script prepared for that run
//! key and waits for the matching acknowledgement before admitting HTTP.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::serve;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::header::{ACCEPT, AUTHORIZATION, HOST};
use hyper_util::rt::TokioIo;
use rustscript_agent::config::ProviderProfile;
use rustscript_agent::config_file::{AgentPaths, ConfigFileError};
use rustscript_agent::{
    AgentGatewayConfig, AgentGatewayState, AgentProviderHost, ConfigFile, RunCancellation,
    ScriptedProvider, build_agent_gateway_app,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CHILD_ENTRY: &str = "gateway_harness_child_entry";
const SPEC_ENV: &str = "RSS_ACP_DELEGATION_E2E_CHILD_SPEC";
const TOKEN_ENV: &str = "RSS_ACP_DELEGATION_E2E_CHILD_TOKEN";

const FIRST_PROMPT_MARKER: &str = "first-turn-prompt-marker-7f3c";
const FIRST_ANSWER_MARKER: &str = "first-turn-answer-marker-91ab";
const SECOND_PROMPT_MARKER: &str = "second-turn-prompt-marker-2d58";
const SECOND_ANSWER_MARKER: &str = "second-turn-answer-marker-4e60";
const THIRD_PROMPT_MARKER: &str = "third-turn-prompt-marker-5a17";
const THIRD_ANSWER_MARKER: &str = "third-turn-answer-marker-8c33";

/// The child Gateway compiles the bundled RSS program at startup, which is
/// CPU-bound and stretches on a loaded host. The bound is still finite and
/// unchanged in kind: past it the startup wrapper drops the guard, which
/// reclaims the exact child inside the same independent reclamation window used
/// everywhere else. It was raised from 300 s after a measured 317 s cold start
/// on this 8-core host; the reclamation budget itself is untouched.
const READY_BUDGET: Duration = Duration::from_secs(900);
const RUN_BUDGET: Duration = Duration::from_secs(120);
const HTTP_BUDGET: Duration = Duration::from_secs(240);
const REAP_BUDGET: Duration = Duration::from_secs(30);
/// Bounded wait for the child's explicit provider-install acknowledgement. The
/// child either installs the exact script for the requested run key or reports
/// a refusal; silence is a failure, never an assumed success.
const ACK_BUDGET: Duration = Duration::from_secs(30);
/// One independent, absolute reclamation window for an owned child. A startup
/// timeout and a normal stop timeout both hand the guard here instead of
/// waiting without a bound, and every later attempt (explicit or `Drop`)
/// shares the same one instead of stacking fresh windows or forced signals.
const RECLAIM_BUDGET: Duration = Duration::from_secs(5);
const RECLAIM_POLL: Duration = Duration::from_millis(25);
/// The fixed number of `/proc/<pid>/stat` rereads that the fallback used to
/// allow before it abandoned a child whose command line had already gone. Linux
/// clears the argument vector in `exit_mm` and only later publishes `Z` in
/// `exit_notify`, so this count could be exhausted while the exact child was
/// still alive. It is kept only as the threshold the regression must outlive;
/// the fallback itself now runs under `RECLAIM_BUDGET`.
#[cfg(unix)]
const FORMER_EXIT_RACE_REREADS: usize = 8;

// TODO(harness): per-request connect/read deadlines are fixed per `request`
// and are not yet folded into the remaining run deadline; that needs a larger
// transport refactor and is out of scope for this test hardening.

fn lease_tmp() -> PathBuf {
    let base = std::env::var_os("RUSTSCRIPT_AGENT_TEST_TMPDIR")
        .expect("RUSTSCRIPT_AGENT_TEST_TMPDIR must point into the assigned lease tmp");
    let base = PathBuf::from(base);
    assert!(
        base.is_dir(),
        "the assigned lease tmp directory must exist before the fixture starts"
    );
    base
}

fn text_response(text: &str) -> Value {
    json!({
        "text": text,
        "tool_calls": [],
        "usage": { "input_tokens": 1, "output_tokens": 1, "total_tokens": 2 },
        "reasoning": "",
        "stop_reason": "stop"
    })
}

/// One model turn prepared by the parent before the child process starts. Only
/// the `key` crosses the control pipe; the child resolves the answer and its
/// private transcript path from this profile, so the control pipe never carries
/// model content or credentials.
#[derive(Clone)]
struct FixtureRun {
    key: String,
    answer: Value,
    acp_call: Option<Value>,
    output_budget: Option<u64>,
}

impl FixtureRun {
    fn new(label: &str, answer_marker: &str) -> Self {
        Self {
            key: format!("{label}-{}", uuid::Uuid::new_v4().simple()),
            answer: text_response(answer_marker),
            acp_call: None,
            output_budget: None,
        }
    }
}

/// A control line the child wrote on its stdout. Lines that are not fixture
/// control objects (the libtest report, for example) are ignored by the parent.
fn fixture_control_line(line: &str) -> Option<Value> {
    let value: Value = serde_json::from_str(line.trim()).ok()?;
    value.get("fixture")?;
    Some(value)
}

fn acknowledge_control(payload: Value) {
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{payload}").expect("write fixture control acknowledgement");
    stdout
        .flush()
        .expect("flush fixture control acknowledgement");
}

/// Child side of the per-run install handshake. The command carries only the
/// run key; the answer and transcript path come from the private spec the
/// parent wrote before spawning this process.
fn install_fixture_provider(state: &AgentGatewayState, runs: &[Value], key: &str) {
    let Some(run) = runs.iter().find(|run| run["key"].as_str() == Some(key)) else {
        acknowledge_control(json!({
            "fixture": "provider-install-refused",
            "run_key": key,
            "reason": "unknown_run_key",
        }));
        return;
    };
    let transcript_path = run["transcript_path"]
        .as_str()
        .expect("prepared run transcript path");
    if let Some(budget) = run["output_budget"].as_u64() {
        let limits = rustscript_agent::config::RunLimits::new(
            8,
            8,
            budget,
            Path::new(transcript_path)
                .parent()
                .unwrap()
                .join("workspace"),
        )
        .expect("fixture limits");
        state
            .service()
            .set_run_limits(limits)
            .expect("apply fixture run limits before admission");
    }
    let scripted = ScriptedProvider::new();
    scripted.push_ok(run["answer"].clone());
    let recorder = RecordingProvider {
        inner: scripted,
        acp_call: run["acp_call"]
            .as_object()
            .map(|object| Value::Object(object.clone())),
        turn: Mutex::new(0),
        transcript: Mutex::new(
            fs::File::create(transcript_path).expect("create provider transcript"),
        ),
    };
    state
        .service()
        .inject_provider_host(std::sync::Arc::new(recorder));
    acknowledge_control(json!({
        "fixture": "provider-installed",
        "run_key": key,
    }));
}

/// The model transport used by the child Gateway. It records the actual request
/// before delegating to the stock scripted provider, so the parent can assert
/// on the second process's model input even though that input never crosses the
/// process boundary as a test-owned object.
struct RecordingProvider {
    inner: ScriptedProvider,
    acp_call: Option<Value>,
    turn: Mutex<u32>,
    transcript: Mutex<fs::File>,
}

impl AgentProviderHost for RecordingProvider {
    fn call(&self, request: &Value, cancellation: &RunCancellation) -> Value {
        {
            let mut transcript = self.transcript.lock().expect("transcript lock");
            writeln!(transcript, "{}", json!({ "request": request }))
                .expect("append provider transcript");
            transcript.flush().expect("flush provider transcript");
        }
        let Some(call) = self.acp_call.as_ref() else {
            return self.inner.call(request, cancellation);
        };
        let mut turn = self.turn.lock().expect("fixture turn lock");
        *turn += 1;
        let response = match *turn {
            1 => {
                assert!(
                    request["tools"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|tool| tool["name"] == "delegate_acp"),
                    "configured ACP descriptor missing from actual model request"
                );
                json!({"text":"","reasoning":"","stop_reason":"tool_calls","tool_calls":[call]})
            }
            2 => {
                let block = acp_result(request, call["id"].as_str().unwrap());
                text_response(&format!(
                    "runner saw {}: {}",
                    block["result"]["status"].as_str().unwrap(),
                    block["content"].as_str().unwrap()
                ))
            }
            _ => panic!("unexpected provider turn in ACP fixture"),
        };
        json!({"ok":true,"response":response,"error":{}})
    }
}

/// One private Agent home + workspace + SQLite database, shared by both the
/// first and the restarted Gateway process.
struct GatewayFixture {
    root: PathBuf,
    home: PathBuf,
    workspace: PathBuf,
    db_path: PathBuf,
}

impl GatewayFixture {
    fn new(label: &str) -> Self {
        let root = lease_tmp().join(format!(
            "acp-delegation-e2e-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let home = root.join("home");
        let workspace = root.join("workspace");
        fs::create_dir_all(&home).expect("create private Agent home");
        fs::create_dir_all(&workspace).expect("create trusted workspace");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
                .expect("private fixture root mode");
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700))
                .expect("private Agent home mode");
            fs::set_permissions(&workspace, fs::Permissions::from_mode(0o700))
                .expect("private workspace mode");
        }
        let config = format!(
            "version: 1\nmodel:\n  provider: local-test\n  model: synthetic\nproviders:\n  local-test:\n    protocol: codex-responses\n    base_url: https://127.0.0.1:1\nworkspaces:\n  allowed_roots:\n    - '{workspace}'\n  default: '{workspace}'\n  named:\n    project: '{workspace}'\n",
            workspace = workspace.display()
        );
        let config_path = home.join("config.yaml");
        fs::write(&config_path, config).expect("write trusted workspace policy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
                .expect("private config mode");
        }
        Self {
            db_path: root.join("gateway.sqlite3"),
            root,
            home,
            workspace,
        }
    }
}

impl Drop for GatewayFixture {
    fn drop(&mut self) {
        // A failing fixture is preserved for inspection, but unwinding must
        // never perform diagnostic I/O that could block or panic again.
        if std::thread::panicking() {
            return;
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Owns one spawned harness child from the instant `spawn` returns. Every
/// early return, panic, or startup deadline between spawn and readiness runs
/// this guard's drop, which reclaims the exact process inside one finite
/// window instead of leaving an orphan Gateway or blocking forever.
struct ChildGuard {
    child: Child,
    pid: u32,
    reaped: Option<ExitStatus>,
    /// Opened by the first forced stop. An explicit reclamation and a later
    /// `Drop` fallback share this one window and its single signal attempt
    /// instead of stacking fresh ones.
    reclaim: Option<ReclaimWindow>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            pid: child.id(),
            child,
            reaped: None,
            reclaim: None,
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn stdin_mut(&mut self) -> &mut std::process::ChildStdin {
        self.child.stdin.as_mut().expect("child stdin")
    }

    fn take_stdin(&mut self) -> Option<std::process::ChildStdin> {
        self.child.stdin.take()
    }

    fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.stdout.take()
    }

    /// Polls the exact owned child without taking ownership. An observed exit
    /// was already reaped by `try_wait`, so the guard must never signal that
    /// pid again. An interrupted poll is reported to the caller, whose own
    /// deadline decides whether to retry; the guard itself never blocks.
    fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        if let Some(status) = self.reaped {
            return Ok(Some(status));
        }
        let status = self.child.try_wait()?;
        if let Some(status) = status {
            self.reaped = Some(status);
        }
        Ok(status)
    }

    /// Signals and reaps the exact owned child inside one finite, absolute
    /// window and reports how reclamation concluded.
    ///
    /// A natural exit can win the race with the signal, so the bounded
    /// observation below, not the `kill` result, decides whether this parent
    /// reaped the child. Only an observed terminal status marks the guard
    /// reaped; a failed or incomplete reclamation keeps the handle, the pid,
    /// and the reason instead of pretending success. Every later entry opens
    /// no new window and sends no second signal.
    fn terminate(&mut self) -> Result<Reclaim, ReclaimError> {
        if let Some(status) = self.reaped {
            return Ok(Reclaim::AlreadyExited(status));
        }
        match self.try_wait() {
            Ok(Some(status)) => return Ok(Reclaim::AlreadyExited(status)),
            Ok(None) => {}
            // EINTR leaves the terminal state unknown but still owned, so a
            // signal is safe and the bounded observation below stays the
            // authority.
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            // Do not signal a pid whose live ownership can no longer be proven
            // by an observation; report the reclamation error instead.
            Err(error) => {
                return Err(ReclaimError {
                    pid: self.pid,
                    signal_error: None,
                    poll_error: Some(error),
                });
            }
        }
        let pid = self.pid;
        let window = self
            .reclaim
            .get_or_insert_with(|| ReclaimWindow::new(Instant::now(), RECLAIM_BUDGET));
        let outcome = window.reclaim(pid, &mut self.child)?;
        let status = match &outcome {
            Reclaim::AlreadyExited(status) | Reclaim::Signalled { status, .. } => *status,
        };
        // A terminal state was observed by `try_wait`, which already reaped it.
        self.reaped = Some(status);
        Ok(outcome)
    }
}

/// The one absolute reclamation window for an owned child. It is opened by the
/// first forced stop, so an explicit timeout and a later `Drop` share one
/// deadline and at most one forced signal instead of stacking fresh attempts.
struct ReclaimWindow {
    deadline: Instant,
    /// Set before the first forced signal, so even a failed `kill` is never
    /// retried by a later entry.
    signal_attempted: bool,
}

impl ReclaimWindow {
    fn new(now: Instant, budget: Duration) -> Self {
        Self {
            deadline: now + budget,
            signal_attempted: false,
        }
    }

    /// Signals and observes the target until the shared deadline. The first
    /// entry performs exactly one forced signal attempt; a repeated entry
    /// never signals again and never waits past the original window. A spent
    /// window performs only the single non-blocking observation inside
    /// `reclaim_until_terminal`.
    fn reclaim<T: ReclaimTarget>(
        &mut self,
        pid: u32,
        target: &mut T,
    ) -> Result<Reclaim, ReclaimError> {
        let mut signal_error = None;
        let mut signalled = false;
        if !self.signal_attempted {
            self.signal_attempted = true;
            signalled = true;
            signal_error = target.signal().err();
        }
        let status = match reclaim_until_terminal(pid, self.deadline, || target.wait()) {
            Ok(status) => status,
            Err(mut error) => {
                error.signal_error = signal_error;
                return Err(error);
            }
        };
        Ok(if signalled {
            Reclaim::Signalled {
                status,
                signal_error,
            }
        } else {
            Reclaim::AlreadyExited(status)
        })
    }
}

/// The two actions reclamation needs from an owned child: one forced signal and
/// one non-blocking terminal observation. A test double can drive the same
/// state machine when a real child cannot be held in a failing window.
trait ReclaimTarget {
    fn signal(&mut self) -> std::io::Result<()>;
    fn wait(&mut self) -> std::io::Result<Option<ExitStatus>>;
}

impl ReclaimTarget for Child {
    fn signal(&mut self) -> std::io::Result<()> {
        self.kill()
    }

    fn wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.try_wait()
    }
}

/// How a successful reclamation concluded: an exit observed without a signal,
/// or a signal (possibly failed) followed by an observed terminal state.
#[derive(Debug)]
enum Reclaim {
    AlreadyExited(ExitStatus),
    Signalled {
        status: ExitStatus,
        signal_error: Option<std::io::Error>,
    },
}

impl std::fmt::Display for Reclaim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyExited(status) => write!(f, "already exited with {status}"),
            Self::Signalled {
                status,
                signal_error: Some(error),
            } => write!(f, "signalled despite {error}, then exited with {status}"),
            Self::Signalled {
                status,
                signal_error: None,
            } => write!(f, "signalled, then exited with {status}"),
        }
    }
}

/// A bounded reclamation that could not observe a terminal state. The guard
/// stays unreaped and keeps its child handle; `Drop` retries only inside the
/// same absolute window.
#[derive(Debug)]
struct ReclaimError {
    pid: u32,
    signal_error: Option<std::io::Error>,
    poll_error: Option<std::io::Error>,
}

impl std::fmt::Display for ReclaimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "child {} did not reach a terminal state before the cleanup deadline",
            self.pid
        )?;
        if let Some(error) = &self.signal_error {
            write!(f, "; signal failed: {error}")?;
        }
        if let Some(error) = &self.poll_error {
            write!(f, "; last wait error: {error}")?;
        }
        Ok(())
    }
}

/// Observes the exact child until it reports a terminal status or the shared
/// absolute deadline passes. Errors are retained for the failure report but do
/// not end the observation early: only a real terminal state or the deadline
/// concludes reclamation.
fn reclaim_until_terminal<F>(
    pid: u32,
    deadline: Instant,
    mut observe: F,
) -> Result<ExitStatus, ReclaimError>
where
    F: FnMut() -> std::io::Result<Option<ExitStatus>>,
{
    let mut poll_error;
    loop {
        match observe() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => poll_error = None,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                poll_error = Some(error);
            }
            Err(error) => poll_error = Some(error),
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(ReclaimError {
                pid,
                signal_error: None,
                poll_error,
            });
        }
        std::thread::sleep(RECLAIM_POLL.min(deadline - now));
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.reaped.is_some() {
            return;
        }
        // Never panic or write diagnostics while unwinding, and never mark an
        // unreclaimed child as reaped: the bounded failure is simply retried
        // inside the same window, which cannot signal a second time.
        let _ = self.terminate();
    }
}

/// The kernel facts the safety net needs from one `/proc/<pid>/stat` read.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
struct ProcStat {
    state: char,
    ppid: u32,
    start_time: u64,
}

/// One `/proc/<pid>/stat` read. `None` when the pid is gone or its record is
/// unreadable. Identity is deliberately not validated here so the caller can
/// compare the fields itself.
#[cfg(unix)]
fn read_proc_stat(pid: u32) -> Option<ProcStat> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    // Fields after `comm` begin at field 3; `starttime` is field 22, i.e. the
    // 20th whitespace field of the remainder.
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() < 20 {
        return None;
    }
    Some(ProcStat {
        state: fields[0].chars().next()?,
        ppid: fields[1].parse().ok()?,
        start_time: fields[19].parse().ok()?,
    })
}

/// One identity-proofed observation of the exact child. Only a child that still
/// shows its harness command line may be signalled; a terminal child and one
/// whose command line is already gone may only be waited for.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExactChild {
    /// Proven this exact child and still running the harness entry.
    Live,
    /// Proven this exact child with no command line text left: the kernel
    /// clears the argument vector during exit, before the terminal state is
    /// published, so waiting for it is the only safe action.
    NoCommandLine,
    /// Proven this exact child, already terminal: reap it without a signal.
    Zombie,
    /// Gone, or the pid no longer provably belongs to this child.
    Lost,
}

/// Spawn identity captured immediately after `spawn`, before any readiness
/// work. It lets the negative control prove which exact OS process the owning
/// guard had to reap, and lets an independent outer reclaimer refuse to signal
/// a pid that no longer matches this identity.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
struct ChildIdentity {
    pid: u32,
    start_time: u64,
}

#[cfg(unix)]
impl ChildIdentity {
    fn capture(pid: u32) -> Option<Self> {
        Some(Self {
            pid,
            start_time: read_proc_stat(pid)?.start_time,
        })
    }

    fn write_witness(&self, path: &Path) {
        fs::write(
            path,
            json!({ "pid": self.pid, "start_time": self.start_time }).to_string(),
        )
        .expect("record the spawned child identity witness");
    }

    fn read_witness(path: &Path) -> Option<Self> {
        let witness: Value = serde_json::from_str(&fs::read_to_string(path).ok()?).ok()?;
        Some(Self {
            pid: u32::try_from(witness["pid"].as_u64()?).ok()?,
            start_time: witness["start_time"].as_u64()?,
        })
    }

    /// This exact child's state, accepted only while the observation is
    /// provably this child (`pid`, spawn start time, and parent must all
    /// match). Anything else is `Lost`: the fallback then touches nothing.
    fn exact_state(&self) -> ExactChild {
        self.exact_state_observed(&mut || {})
    }

    /// `exact_state` with one test-only control point between the identity stat
    /// and the command-line read. The exit-race regression makes the exact
    /// child terminate inside precisely that window through this hook.
    fn exact_state_observed(&self, after_first_stat: &mut dyn FnMut()) -> ExactChild {
        let Some(stat) = self.matching_stat() else {
            return ExactChild::Lost;
        };
        after_first_stat();
        if stat.state == 'Z' {
            return ExactChild::Zombie;
        }
        let Ok(cmdline) = fs::read(format!("/proc/{}/cmdline", self.pid)) else {
            return ExactChild::Lost;
        };
        if String::from_utf8_lossy(&cmdline).contains(CHILD_ENTRY) {
            return ExactChild::Live;
        }
        if cmdline.iter().all(|byte| *byte == 0) {
            // The kernel empties the argument vector in `exit_mm` before
            // `exit_notify` publishes `Z`, and an empty argument vector reads
            // as no text at all. Neither carries a command line any more, so
            // this exact child may only be waited for, never signalled.
            return ExactChild::NoCommandLine;
        }
        // A readable command line naming another program means this pid is no
        // longer the harness child.
        ExactChild::Lost
    }

    /// One `/proc` stat of this pid, accepted only while it is provably this
    /// exact child: the parent and spawn start time must both still match.
    fn matching_stat(&self) -> Option<ProcStat> {
        let stat = read_proc_stat(self.pid)?;
        (stat.ppid == std::process::id() && stat.start_time == self.start_time).then_some(stat)
    }

    /// Independent outer safety net for the negative control. The identity
    /// observation decides both safety and whether a signal is needed: only a
    /// still-running exact child that still shows its harness command line is
    /// signalled, while an exact child that is already terminal, or whose
    /// command line is already gone, is only waited for. Anything that lost the
    /// identity proof is left untouched. One absolute `RECLAIM_BUDGET` deadline
    /// bounds the observation and every later wait.
    fn reclaim_if_exact(&self) {
        self.reclaim_if_exact_observed(&mut || {}, &mut |_| {}, &mut |_| {});
    }

    /// `reclaim_if_exact` with test-only hooks: the observation control point,
    /// a record of every signal attempt, and the state seen by each bounded
    /// wait attempt. A regression can therefore prove that a terminal or
    /// command-line-free child is reaped without a signal, that the wait
    /// outlives the former fixed re-read count, that it ends at the one
    /// deadline when the exact child never terminates, and that a window spent
    /// by an observation is refused before any signal or wait starts.
    fn reclaim_if_exact_observed(
        &self,
        after_first_stat: &mut dyn FnMut(),
        record_signal: &mut dyn FnMut(libc::pid_t),
        on_wait: &mut dyn FnMut(char),
    ) {
        self.reclaim_if_exact_with_clock(
            &|| Instant::now(),
            after_first_stat,
            record_signal,
            on_wait,
        );
    }

    /// The same safety net with an injected monotonic clock. The deadline is
    /// still created here, before the identity observation, so a regression
    /// cannot reopen the window after the observation has run; the regression
    /// clock only makes that exact boundary reachable without a real wait.
    fn reclaim_if_exact_with_clock(
        &self,
        clock: &dyn Fn() -> Instant,
        after_first_stat: &mut dyn FnMut(),
        record_signal: &mut dyn FnMut(libc::pid_t),
        on_wait: &mut dyn FnMut(char),
    ) {
        let pid = self.pid as libc::pid_t;
        // Opened before the identity observation, so the observation and every
        // wait below share one window instead of stacking fresh ones.
        let deadline = clock() + RECLAIM_BUDGET;
        let observed = self.exact_state_observed(after_first_stat);
        // The identity observation is fallback work itself: once it has spent
        // the shared window, no signal or wait may start.
        if clock() >= deadline {
            return;
        }
        match observed {
            ExactChild::Lost => return,
            ExactChild::Zombie | ExactChild::NoCommandLine => {}
            ExactChild::Live => {
                // The identity observation above (pid, spawn start time,
                // parent, and the harness command line) is what makes this
                // signal safe; a bare cached pid is not. This is the only
                // signal this safety net ever attempts.
                record_signal(pid);
                // A slow recorder must not hide a window that expired during
                // it: this last check, not the callback, decides the syscall.
                if clock() >= deadline {
                    return;
                }
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
        }
        loop {
            // Never begin a fresh identity re-read or a new poll once the
            // window has expired; the last observation stays authoritative.
            if clock() >= deadline {
                return;
            }
            // Re-prove the identity immediately before every non-blocking
            // wait, so a pid that is gone or no longer provably this child is
            // never waited for. A matching non-terminal child is still a
            // candidate: it needs no extra poll-for-`Z` round and no second
            // budget.
            let Some(stat) = self.matching_stat() else {
                return;
            };
            on_wait(stat.state);
            // The observation above may have consumed the remaining window;
            // this check sits next to the syscall so no wait starts after it.
            if clock() >= deadline {
                return;
            }
            let mut status = 0;
            let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if waited == pid {
                return;
            }
            if waited < 0 {
                // EINTR keeps the same deadline; any other failure means this
                // pid is not an unreaped child of ours, so there is nothing
                // more this safety net may do.
                let interrupted =
                    std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted;
                if !interrupted {
                    return;
                }
            }
            let now = clock();
            if now >= deadline {
                return;
            }
            std::thread::sleep(RECLAIM_POLL.min(deadline - now));
        }
    }
}

/// The exact child-entry process before readiness has been admitted. The
/// guard is the only owner of the OS process from `spawn` onward.
struct HarnessChild {
    guard: ChildGuard,
    token: String,
    ready_path: PathBuf,
    stderr_path: PathBuf,
}

fn spawn_harness_child(
    fixture: &GatewayFixture,
    label: &str,
    db_path: &Path,
    ready_path: &Path,
    runs: &[FixtureRun],
    hold_before_ready_ms: u64,
) -> HarnessChild {
    let run_specs: Vec<Value> = runs
        .iter()
        .map(|run| {
            json!({
                "key": run.key,
                "answer": run.answer,
                "acp_call": run.acp_call,
                "output_budget": run.output_budget,
                "transcript_path": fixture
                    .root
                    .join(format!("transcript-{label}-{}.jsonl", run.key))
                    .to_string_lossy(),
            })
        })
        .collect();
    let spec_path = fixture.root.join(format!("spec-{label}.json"));
    fs::write(
        &spec_path,
        json!({
            "db_path": db_path.to_string_lossy(),
            "workspace_home": fixture.home.to_string_lossy(),
            "ready_path": ready_path.to_string_lossy(),
            "runs": run_specs,
            "run_timeout_ms": if fixture.root.join("publication-deadline").exists() {
                75_000
            } else {
                RUN_BUDGET.as_millis() as u64
            },
            "hold_before_ready_ms": hold_before_ready_ms,
        })
        .to_string(),
    )
    .expect("write child Gateway spec");

    let token = format!("rss-acp-e2e-{}", uuid::Uuid::new_v4().simple());
    let stderr_path = fixture.root.join(format!("stderr-{label}.log"));
    let stderr = fs::File::create(&stderr_path).expect("create child stderr log");
    let assigned_tmp = lease_tmp();

    let exe = std::env::current_exe().expect("current test executable");
    let mut command = Command::new(exe);
    command
        .args(["--exact", CHILD_ENTRY, "--ignored", "--nocapture"])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &fixture.home)
        .env("TMPDIR", &assigned_tmp)
        .env("TMP", &assigned_tmp)
        .env("TEMP", &assigned_tmp)
        .env("TEST_TMPDIR", &assigned_tmp)
        .env("RUSTSCRIPT_AGENT_TEST_TMP", &assigned_tmp)
        .env("RUSTSCRIPT_AGENT_TEST_TMPDIR", &assigned_tmp)
        .env(SPEC_ENV, &spec_path)
        .env(TOKEN_ENV, &token)
        .current_dir(&fixture.workspace)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr));
    let child = command.spawn().expect("Gateway harness child must spawn");
    // Ownership moves to the guard before any readiness work can fail.
    let guard = ChildGuard::new(child);
    // Record the exact spawn identity before the readiness wait, so the
    // negative control can prove which process the owner had to reap even when
    // the failure path unwinds. The write is fallible, so it runs only after
    // the guard owns the process; its failure still reclaims that process.
    #[cfg(unix)]
    if let Some(identity) = ChildIdentity::capture(guard.pid()) {
        identity.write_witness(&fixture.root.join(format!("identity-{label}.json")));
    }
    HarnessChild {
        guard,
        token,
        ready_path: ready_path.to_path_buf(),
        stderr_path,
    }
}

/// Starts `cat` with empty `argv[0]` and no operands. While its stdin pipe
/// remains open, the exact live child has no command-line text, just like the
/// wait-only exit window. Start it directly: `execve` from a libtest worker
/// thread can temporarily expose the old thread-group leader as `Z` under the
/// same PID, before the new program takes over.
#[cfg(unix)]
fn spawn_empty_cmdline_child(fixture: &GatewayFixture) -> (ChildGuard, ChildIdentity) {
    use std::os::unix::process::CommandExt;

    let assigned_tmp = lease_tmp();
    let cat = ["/bin/cat", "/usr/bin/cat"]
        .into_iter()
        .find(|path| Path::new(path).is_file())
        .expect("the empty-command-line control requires cat");
    let cat = fs::canonicalize(cat).expect("resolve the cat executable");
    let child = Command::new(&cat)
        .arg0("")
        .env_clear()
        .env("TMPDIR", &assigned_tmp)
        .env("TMP", &assigned_tmp)
        .env("TEMP", &assigned_tmp)
        .env("TEST_TMPDIR", &assigned_tmp)
        .env("RUSTSCRIPT_AGENT_TEST_TMP", &assigned_tmp)
        .env("RUSTSCRIPT_AGENT_TEST_TMPDIR", &assigned_tmp)
        .current_dir(&fixture.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the empty-command-line helper must spawn");
    let mut guard = ChildGuard::new(child);
    let identity = ChildIdentity::capture(guard.pid())
        .expect("the empty-command-line helper must have a spawn identity");
    // `spawn` may return before Linux switches `/proc` to the new image.
    // Confirm the image as well as the exact child's empty command line before
    // the reclaim controls take their first observation.
    let deadline = Instant::now() + RECLAIM_BUDGET;
    let exe_path = format!("/proc/{}/exe", identity.pid);
    loop {
        assert!(
            guard
                .try_wait()
                .expect("the empty-command-line helper must be pollable")
                .is_none(),
            "the helper must be live with stdin still open"
        );
        if fs::read_link(&exe_path).is_ok_and(|exe| exe == cat)
            && identity.exact_state() == ExactChild::NoCommandLine
        {
            return (guard, identity);
        }
        let now = Instant::now();
        assert!(
            now < deadline,
            "the helper must start with no command-line text"
        );
        std::thread::sleep(RECLAIM_POLL.min(deadline - now));
    }
}

/// A startup that never produced a usable listener. The retained guard is the
/// only owner of the exact child: the shared startup wrapper drops it while
/// unwinding, or the caller inspects it before dropping it itself.
struct StartFailure {
    reason: String,
    pid: u32,
    status: Option<ExitStatus>,
    ready_path: PathBuf,
    stderr_path: PathBuf,
    /// Boxed so the startup error variant stays small; the box still drops the
    /// guard (and thus reclaims) on every unwind path.
    guard: Box<ChildGuard>,
}

impl std::fmt::Display for StartFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = match self.status {
            Some(status) => status.to_string(),
            None => "still running".to_string(),
        };
        write!(
            f,
            "Gateway harness child {} (pid {}) was not admitted: {} [{}]\n{}",
            self.ready_path.display(),
            self.pid,
            self.reason,
            status,
            fs::read_to_string(&self.stderr_path).unwrap_or_default()
        )
    }
}

/// A real Gateway OS process: the current test executable re-entered at one
/// exact ignored child test. The parent drives it only over loopback HTTP.
struct GatewayProcess {
    child: ChildGuard,
    address: SocketAddr,
    token: String,
    stderr_path: PathBuf,
    /// Fixture-only control channel: the child writes one JSON object per line
    /// on stdout; the parent waits for the acknowledgement that matches the
    /// exact run key it asked the child to install.
    control: tokio::sync::mpsc::UnboundedReceiver<String>,
}

impl std::fmt::Debug for GatewayProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "GatewayProcess {{ pid: {}, address: {} }}",
            self.child.pid(),
            self.address
        )
    }
}

impl GatewayProcess {
    fn start(fixture: &GatewayFixture, label: &str, runs: &[FixtureRun]) -> Self {
        Self::start_bounded(fixture, label, runs, READY_BUDGET, 0)
    }

    /// The single startup failure wrapper. The ordinary tests use the
    /// production-size readiness budget; the negative control uses a short
    /// observation clock so the real child is still alive and unready. Both
    /// enter the same `Err => panic!` unwind, and that unwind drops the guard,
    /// which is the only reclaimer of the exact child.
    fn start_bounded(
        fixture: &GatewayFixture,
        label: &str,
        runs: &[FixtureRun],
        budget: Duration,
        hold_before_ready_ms: u64,
    ) -> Self {
        let ready_path = fixture.root.join(format!("ready-{label}.json"));
        match Self::start_with_budget_at(
            fixture,
            label,
            runs,
            ready_path,
            fixture.db_path.clone(),
            budget,
            hold_before_ready_ms,
        ) {
            Ok(process) => process,
            Err(failure) => panic!("{failure}"),
        }
    }

    /// Bounded readiness wait used by the ordinary tests and by the startup
    /// failure controls. The returned guard always owns the exact child; on
    /// failure the caller can inspect it instead of losing it to a panic.
    fn start_with_budget_at(
        fixture: &GatewayFixture,
        label: &str,
        runs: &[FixtureRun],
        ready_path: PathBuf,
        db_path: PathBuf,
        budget: Duration,
        hold_before_ready_ms: u64,
    ) -> Result<Self, StartFailure> {
        let launch = spawn_harness_child(
            fixture,
            label,
            &db_path,
            &ready_path,
            runs,
            hold_before_ready_ms,
        );
        let HarnessChild {
            mut guard,
            token,
            ready_path,
            stderr_path,
        } = launch;
        let pid = guard.pid();
        // Drain the child's control channel from the moment the pipe exists, so
        // an acknowledgement can never block the child on a full pipe.
        let stdout = guard
            .take_stdout()
            .expect("the Gateway harness child must have a control stdout pipe");
        let (control_tx, control) = tokio::sync::mpsc::unbounded_channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(line) => {
                        if control_tx.send(line).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        let deadline = Instant::now() + budget;
        loop {
            match guard.try_wait() {
                Ok(Some(status)) => {
                    return Err(StartFailure {
                        reason: format!("exited before publishing readiness ({status})"),
                        pid,
                        status: Some(status),
                        ready_path,
                        stderr_path,
                        guard: Box::new(guard),
                    });
                }
                Ok(None) => {}
                // An interrupted poll is not an exit: keep observing until the
                // startup deadline below, which bounds this loop.
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(StartFailure {
                        reason: format!("could not poll the child: {error}"),
                        pid,
                        status: None,
                        ready_path,
                        stderr_path,
                        guard: Box::new(guard),
                    });
                }
            }
            if let Ok(text) = fs::read_to_string(&ready_path)
                && let Ok(ready) = serde_json::from_str::<Value>(&text)
                && let Some(address) = ready.get("address").and_then(Value::as_str)
                && let Ok(address) = SocketAddr::from_str(address)
            {
                return Ok(Self {
                    child: guard,
                    address,
                    token,
                    stderr_path,
                    control,
                });
            }
            if Instant::now() >= deadline {
                return Err(StartFailure {
                    reason: format!("published no usable readiness within {budget:?}"),
                    pid,
                    status: None,
                    ready_path,
                    stderr_path,
                    guard: Box::new(guard),
                });
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    async fn health(&self) -> (u16, Value) {
        let deadline = Instant::now() + READY_BUDGET;
        loop {
            if let Ok(response) = self.request("GET", "/health/detailed", None).await {
                return response;
            }
            assert!(
                Instant::now() < deadline,
                "Gateway harness health did not become available: {}",
                self.stderr()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> std::io::Result<(u16, Value)> {
        let mut stream =
            tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(self.address))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out")
                })??;
        let body = body.map(Value::to_string).unwrap_or_default();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            self.address,
            self.token,
            body.len()
        );
        stream.write_all(request.as_bytes()).await?;
        let mut response = Vec::new();
        tokio::time::timeout(HTTP_BUDGET, stream.read_to_end(&mut response))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "response timed out")
            })??;
        let response = String::from_utf8(response)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let (headers, body) = response.split_once("\r\n\r\n").ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "missing HTTP headers")
        })?;
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid HTTP status")
            })?;
        let body = serde_json::from_str(body.trim())
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        Ok((status, body))
    }

    /// Installs the model script for exactly one prepared run key on the child
    /// and waits for the child's explicit acknowledgement of that same key.
    ///
    /// The production override is one-shot, so every admission has to be
    /// preceded by this handshake. An empty, refused, mismatched, or missing
    /// acknowledgement fails the fixture instead of admitting a run whose
    /// model call would silently fall back to the real transport.
    async fn install_run_provider(&mut self, key: &str) {
        assert!(
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "the fixture run key must be a non-empty control token"
        );
        {
            let stdin = self.child.stdin_mut();
            writeln!(stdin, "install-provider {key}").expect("send provider install command");
            stdin.flush().expect("flush provider install command");
        }
        let deadline = Instant::now() + ACK_BUDGET;
        loop {
            assert!(
                Instant::now() < deadline,
                "the child did not acknowledge provider {key} within {ACK_BUDGET:?}: {}",
                self.stderr()
            );
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, self.control.recv()).await {
                Ok(Some(line)) => {
                    let Some(ack) = fixture_control_line(&line) else {
                        continue;
                    };
                    match ack["fixture"].as_str() {
                        Some("provider-installed") => {
                            let acked = ack["run_key"].as_str().unwrap_or("");
                            assert!(
                                !acked.is_empty(),
                                "the child sent an empty provider-install acknowledgement"
                            );
                            assert_eq!(
                                acked, key,
                                "the child acknowledged a different run key than the one requested"
                            );
                            return;
                        }
                        Some("provider-install-refused") => panic!(
                            "the child refused the provider install for {key}: {}",
                            ack["reason"].as_str().unwrap_or("unspecified")
                        ),
                        _ => panic!("the child sent an unusable provider-install acknowledgement"),
                    }
                }
                Ok(None) => {
                    panic!("the child control channel closed before acknowledging provider {key}")
                }
                Err(_) => continue,
            }
        }
    }

    /// Reads this run's SSE stream until its own terminal event. The HTTP/1.1
    /// transfer framing is decoded by hyper, then only complete `data:` JSON
    /// objects are trusted; a string assembled across chunks or a terminal for
    /// another run id can never satisfy the observation. Connect, request,
    /// read, and the optional `after_seq` continuation share one absolute
    /// deadline.
    async fn observe_terminal(&self, run_id: &str, budget: Duration) -> SseFrame {
        let deadline = Instant::now() + budget;
        let mut after_seq: Option<u64> = None;
        let mut last_outcome = "no complete SSE event was observed".to_string();
        loop {
            assert!(
                Instant::now() < deadline,
                "run {run_id} did not publish its terminal event within {budget:?}: {last_outcome}"
            );
            match self.read_sse_to_terminal(run_id, after_seq, deadline).await {
                Ok(SseOutcome::Terminal(frame)) => return frame,
                Ok(SseOutcome::Ended { last_seq }) => {
                    after_seq = last_seq.or(after_seq);
                    last_outcome = format!(
                        "the event stream ended at seq {after_seq:?} without this run's terminal"
                    );
                }
                Err(reason) => last_outcome = reason,
            }
            let pause =
                Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now()));
            tokio::time::sleep(pause).await;
        }
    }

    async fn read_sse_to_terminal(
        &self,
        run_id: &str,
        after_seq: Option<u64>,
        deadline: Instant,
    ) -> Result<SseOutcome, String> {
        let stream =
            tokio::time::timeout(remaining_until(deadline)?, TcpStream::connect(self.address))
                .await
                .map_err(|_| "SSE connect hit the shared deadline".to_string())?
                .map_err(|error| format!("SSE connect failed: {error}"))?;
        let (mut sender, connection) = tokio::time::timeout(
            remaining_until(deadline)?,
            hyper::client::conn::http1::handshake(TokioIo::new(stream)),
        )
        .await
        .map_err(|_| "SSE handshake hit the shared deadline".to_string())?
        .map_err(|error| format!("SSE handshake failed: {error}"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });

        let path = match after_seq {
            Some(seq) => format!("/v1/runs/{run_id}/events?after_seq={seq}"),
            None => format!("/v1/runs/{run_id}/events"),
        };
        let request = Request::builder()
            .method("GET")
            .uri(format!("http://{}{path}", self.address))
            .header(HOST, self.address.to_string())
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
            .header(ACCEPT, "text/event-stream")
            .body(Full::new(Bytes::new()))
            .map_err(|error| format!("build SSE request: {error}"))?;
        let mut response =
            tokio::time::timeout(remaining_until(deadline)?, sender.send_request(request))
                .await
                .map_err(|_| "SSE response headers hit the shared deadline".to_string())?
                .map_err(|error| format!("SSE request failed: {error}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "SSE endpoint returned status {}",
                response.status()
            ));
        }

        let mut buffer: Vec<u8> = Vec::new();
        let mut last_seq = after_seq;
        loop {
            let chunk =
                match tokio::time::timeout(remaining_until(deadline)?, response.body_mut().frame())
                    .await
                {
                    Err(_) => return Err("SSE read hit the shared deadline".to_string()),
                    Ok(None) => return Ok(SseOutcome::Ended { last_seq }),
                    Ok(Some(Err(error))) => return Err(format!("SSE body failed: {error}")),
                    Ok(Some(Ok(frame))) => frame,
                };
            let Some(data) = chunk.data_ref() else {
                continue;
            };
            buffer.extend_from_slice(data);
            while let Some(raw) = take_sse_event(&mut buffer) {
                let Some(frame) = parse_sse_frame(&raw) else {
                    continue;
                };
                if frame.run_id != run_id {
                    return Err("SSE stream delivered an event for a different run".to_string());
                }
                last_seq = Some(frame.seq);
                if frame.is_terminal() {
                    return Ok(SseOutcome::Terminal(frame));
                }
            }
        }
    }

    /// Graceful stop through the child's stdin control channel, bounded wait,
    /// and an explicit proof that the process is gone and its listener closed.
    fn stop_and_reap(mut self) {
        {
            let stdin = self.child.stdin_mut();
            writeln!(stdin, "shutdown").expect("send shutdown to the Gateway harness");
            stdin.flush().expect("flush shutdown");
        }
        drop(self.child.take_stdin());

        let deadline = Instant::now() + REAP_BUDGET;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    assert!(
                        status.success(),
                        "Gateway harness did not exit cleanly ({status}): {}",
                        self.stderr()
                    );
                    break;
                }
                Ok(None) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => panic!("could not poll the Gateway harness child: {error}"),
            }
            if Instant::now() >= deadline {
                // A normal stop timeout hands the exact child to the same
                // finite cleanup window the startup failure uses, then fails;
                // the guard is reaped here, so its `Drop` cannot start a
                // second window.
                let reclaim = self.child.terminate();
                let detail = match &reclaim {
                    Ok(outcome) => outcome.to_string(),
                    Err(error) => error.to_string(),
                };
                panic!(
                    "Gateway harness did not stop within {REAP_BUDGET:?} ({detail}): {}",
                    self.stderr()
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        let listener_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let refused =
                std::net::TcpStream::connect_timeout(&self.address, Duration::from_millis(200))
                    .is_err();
            if refused {
                return;
            }
            assert!(
                Instant::now() < listener_deadline,
                "the stopped Gateway listener at {} is still accepting connections",
                self.address
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// One complete event decoded from the SSE `data:` payload. Only the fields
/// the fixture needs for correlation are retained; the rest of the payload is
/// not interpreted.
#[derive(Debug)]
struct SseFrame {
    event: String,
    run_id: String,
    seq: u64,
    output: String,
    /// Static failure text published with a non-completed terminal, kept only
    /// for fixture diagnostics; successful terminals leave it empty.
    error: String,
}

impl SseFrame {
    fn is_terminal(&self) -> bool {
        matches!(
            self.event.as_str(),
            "run.completed" | "run.cancelled" | "run.failed"
        )
    }
}

enum SseOutcome {
    Terminal(SseFrame),
    Ended { last_seq: Option<u64> },
}

fn remaining_until(deadline: Instant) -> Result<Duration, String> {
    let now = Instant::now();
    if now >= deadline {
        Err("the shared SSE deadline elapsed".to_string())
    } else {
        Ok(deadline - now)
    }
}

/// Removes one complete SSE event from the front of `buffer`. Both LF and CRLF
/// event separators are accepted, so a frame is only handed out once its
/// terminating blank line has actually arrived.
fn take_sse_event(buffer: &mut Vec<u8>) -> Option<String> {
    let lf = buffer.windows(2).position(|window| window == b"\n\n");
    let crlf = buffer.windows(4).position(|window| window == b"\r\n\r\n");
    let (end, delimiter_len) = match (lf, crlf) {
        (None, None) => return None,
        (Some(end), None) => (end, 2),
        (None, Some(end)) => (end, 4),
        (Some(lf_end), Some(crlf_end)) if lf_end <= crlf_end => (lf_end, 2),
        (Some(_), Some(crlf_end)) => (crlf_end, 4),
    };
    let event = String::from_utf8_lossy(&buffer[..end]).into_owned();
    buffer.drain(..end + delimiter_len);
    Some(event)
}

/// Parses one SSE event, requiring the `event:` line and the JSON payload's own
/// `event`, `run_id`, and `seq` to be present and consistent. Keepalive
/// comments and frames without a complete JSON payload yield `None`.
fn parse_sse_frame(raw: &str) -> Option<SseFrame> {
    let mut event_name: Option<&str> = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for line in raw.lines() {
        if line.starts_with(':') {
            continue;
        }
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event_name = Some(value),
            "data" => data_lines.push(value),
            _ => {}
        }
    }
    let event_name = event_name?;
    let payload: Value = serde_json::from_str(&data_lines.join("\n")).ok()?;
    let event = payload.get("event")?.as_str()?;
    if event != event_name {
        return None;
    }
    Some(SseFrame {
        event: event.to_string(),
        run_id: payload.get("run_id")?.as_str()?.to_string(),
        seq: payload.get("seq")?.as_u64()?,
        output: sse_output_text(&payload),
        error: payload
            .get("error_message")
            .and_then(Value::as_str)
            .or_else(|| {
                payload
                    .get("error")
                    .and_then(|error| error.get("message"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("")
            .to_string(),
    })
}

/// Extracts the run's final assistant text from either published terminal
/// shape: the provider-step branch carries `output.text`, while the plain
/// message branch carries `output.message.content`.
fn sse_output_text(payload: &Value) -> String {
    let output = payload.get("output");
    if let Some(text) = output
        .and_then(|output| output.get("text"))
        .and_then(Value::as_str)
    {
        return text.to_string();
    }
    match output
        .and_then(|output| output.get("message"))
        .and_then(|message| message.get("content"))
    {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter(|block| block["type"] == json!("text"))
            .filter_map(|block| block["text"].as_str())
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn transcript_requests(fixture: &GatewayFixture, label: &str, run_key: &str) -> Vec<Value> {
    let path = fixture
        .root
        .join(format!("transcript-{label}-{run_key}.jsonl"));
    let file = fs::File::open(&path).expect("provider transcript must exist");
    BufReader::new(file)
        .lines()
        .map(|line| {
            let line = line.expect("read provider transcript line");
            serde_json::from_str::<Value>(&line).expect("parse provider transcript line")
        })
        .collect()
}

fn acp_result<'a>(request: &'a Value, call_id: &str) -> &'a Value {
    let matches = request["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|message| message["content"].as_array())
        .flatten()
        .filter(|block| block["type"] == "tool_result" && block["tool_call_id"] == call_id)
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "expected one result bound to the current ACP call"
    );
    matches[0]
}

fn message_text(message: &Value) -> String {
    message["content"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|block| block["type"] == "text")
        .filter_map(|block| block["text"].as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The ordered user turns that reached the model in one actual request.
fn user_prompt_texts(request: &Value) -> Vec<String> {
    request["messages"]
        .as_array()
        .map(|messages| {
            messages
                .iter()
                .filter(|message| message["role"] == json!("user"))
                .map(message_text)
                .collect()
        })
        .unwrap_or_default()
}

async fn create_session(process: &GatewayProcess, session_id: &str) {
    let (status, created) = process
        .request(
            "POST",
            "/api/sessions",
            Some(&json!({ "session_id": session_id, "source": "http" })),
        )
        .await
        .expect("create session request");
    assert_eq!(status, 201, "session creation: {created}");
    assert_eq!(created["session"]["id"], json!(session_id));
}

async fn bind_workspace(process: &GatewayProcess, session_id: &str) {
    let (status, bound) = process
        .request(
            "POST",
            &format!("/v1/sessions/{session_id}/workspace"),
            Some(&json!({ "workspace": "name:project" })),
        )
        .await
        .expect("bind workspace request");
    assert_eq!(status, 200, "workspace binding: {bound}");
    assert_eq!(
        bound["session"]["workspace"]["selector"],
        json!("name:project")
    );
}

async fn admit_run(process: &GatewayProcess, session_id: &str, prompt: &str) -> String {
    let (status, run) = process
        .request(
            "POST",
            "/v1/runs",
            Some(&json!({ "session_id": session_id, "input": { "message": prompt } })),
        )
        .await
        .expect("admit run request");
    assert_eq!(status, 202, "run admission: {run}");
    run["run_id"].as_str().expect("admitted run id").to_string()
}

/// Boots the exact child entry as a real Gateway OS process. The child owns the
/// production router, the production SQLite store, and the bundled RSS loop.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawned as a real Gateway harness process by the parent test"]
async fn gateway_harness_child_entry() {
    let Ok(spec_path) = std::env::var(SPEC_ENV) else {
        return;
    };
    let spec: Value =
        serde_json::from_str(&fs::read_to_string(&spec_path).expect("read child Gateway spec"))
            .expect("parse child Gateway spec");
    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
    rustscript_agent::acp::set_relay_executable_for_test(PathBuf::from(env!(
        "CARGO_BIN_EXE_rustscript-agent"
    )));
    let token = std::env::var(TOKEN_ENV).expect("child synthetic bearer");
    let db_path = spec["db_path"].as_str().expect("child db path");
    let workspace_home = spec["workspace_home"].as_str().expect("child home");
    let ready_path = spec["ready_path"].as_str().expect("child ready path");
    let runs_spec = spec["runs"]
        .as_array()
        .cloned()
        .expect("child run profiles");
    let run_timeout_ms = spec["run_timeout_ms"].as_u64().unwrap_or(90_000);
    // Test-only startup control: hold after the listener is bound and before
    // readiness is published or the stdin control thread exists. It makes the
    // "spawned but not ready" ownership window deterministic without touching
    // production code.
    let hold_before_ready_ms = spec["hold_before_ready_ms"].as_u64().unwrap_or(0);

    let mut config = AgentGatewayConfig {
        bearer_token: Some(token),
        run_timeout: Duration::from_millis(run_timeout_ms),
        ..AgentGatewayConfig::default()
    };
    // Mirror the production gateway's source selection request exactly: load
    // the same home config.yaml, derive `config_present`/`config_source`/
    // compaction from that one snapshot, and admit the decision through the
    // RSS source policy. The test never names a checkout entry or compiles a
    // file source; with this fixture the policy selects the embedded
    // `bundled:coding` resource, which `/health/detailed` must report as
    // `source.kind == "bundled"`.
    let workspace_home = Path::new(workspace_home);
    let paths = AgentPaths::from_home(workspace_home)
        .expect("resolve the production Agent home for the child");
    let loaded_config = match ConfigFile::load(paths.config_path()) {
        Ok(config) => Some(config),
        Err(ConfigFileError::MissingFile { .. }) => None,
        Err(_) => panic!("the child fixture config.yaml could not be loaded"),
    };
    if let Some(loaded) = &loaded_config {
        config.approvals = loaded.approvals.clone();
    }
    let config_present = loaded_config.is_some();
    let config_source = loaded_config
        .as_ref()
        .map(|config| config.agent.source.clone());
    let compaction_settings = loaded_config
        .as_ref()
        .map(|config| config.compaction.clone())
        .unwrap_or_default();
    let mut selection = serde_json::Map::new();
    selection.insert("config_present".to_string(), Value::Bool(config_present));
    if let Some(source) = config_source {
        selection.insert("config_source".to_string(), Value::String(source));
    }
    let state = AgentGatewayState::with_agent_selection_and_compaction(
        config,
        Value::Object(selection),
        Some(Path::new(db_path)),
        compaction_settings,
    )
    .expect("the production bundled RSS selection must compile against the durable store")
    .with_workspace_home(workspace_home);
    // The provider override is one-shot, so the child installs a fresh scripted
    // host only when the parent asks for a specific prepared run key and then
    // acknowledges exactly that key. Nothing is installed at startup: a run
    // admitted without this handshake must fall back to the real transport.
    if let Some(loaded) = loaded_config
        .as_ref()
        .filter(|loaded| !loaded.acp_harnesses.is_empty())
    {
        let policy = rustscript_agent::service::acp_session_pins::AcpDelegationPolicy::install(
            loaded,
            state.persistence().expect("durable fixture store"),
            state.service(),
        )
        .expect("validate configured ACP harness")
        .map(std::sync::Arc::new);
        state
            .service()
            .install_acp_delegation(policy)
            .expect("install ACP policy");
    }
    state
        .service()
        .set_provider_profile(ProviderProfile::builtin("local-agent").expect("local-agent profile"))
        .expect("install the local-agent provider profile");

    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
    if loaded_config.as_ref().is_some_and(|loaded| {
        loaded
            .acp_harnesses
            .iter()
            .any(|harness| harness.forward_rss_tools || harness.forward_rss_actions)
    }) {
        use rustscript_agent::mcp::{
            ToolProfile,
            executor::{McpToolExecutor, McpToolExecutorConfig},
        };
        // The cold MCP guest compile can take longer than the race budget.
        // Warm its real dispatch cache before admitting the timed run.
        let config = McpToolExecutorConfig::new(std::env::current_dir().unwrap())
            .with_profile(ToolProfile::ReadOnly);
        drop(McpToolExecutor::new(config).expect("warm the MCP dispatch cache"));
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind real loopback Gateway listener");
    let address = listener.local_addr().expect("child listener address");
    if hold_before_ready_ms > 0 {
        std::thread::sleep(Duration::from_millis(hold_before_ready_ms));
    }
    fs::write(
        ready_path,
        json!({ "address": address.to_string(), "pid": std::process::id() }).to_string(),
    )
    .expect("publish child readiness");

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let control_state = state.clone();
    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
    let control_root = workspace_home.parent().unwrap().to_path_buf();
    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
    let runtime = tokio::runtime::Handle::current();
    std::thread::spawn(move || {
        #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
        let _runtime = runtime.enter();
        let mut line = String::new();
        loop {
            line.clear();
            match std::io::stdin().lock().read_line(&mut line) {
                Ok(0) => {
                    let _ = shutdown_tx.send(());
                    return;
                }
                Ok(_) => {
                    let command = line.trim();
                    if command == "shutdown" {
                        let _ = shutdown_tx.send(());
                        return;
                    }
                    if let Some(key) = command.strip_prefix("install-provider ") {
                        install_fixture_provider(&control_state, &runs_spec, key.trim());
                    }
                    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
                    if command == "observe-acp-quota" {
                        let policy = control_state.service().acp_delegation().unwrap();
                        acknowledge_control(json!({
                            "fixture": "acp-quota",
                            "available": policy.available_processes(),
                        }));
                    }
                    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
                    if let Some(run) = command.strip_prefix("arm-publication ") {
                        arm_publication_race(&control_state, run, &control_root);
                    }
                    #[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
                    if let Some(run) = command.strip_prefix("revoke-workspace ") {
                        assert!(control_state.service().revoke_run_workspace_authority(run));
                    }
                }
                Err(_) => {
                    let _ = shutdown_tx.send(());
                    return;
                }
            }
        }
    });

    let app = build_agent_gateway_app(state.clone());
    serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = shutdown_rx.await;
    })
    .await
    .expect("real Gateway router must serve until shutdown");

    // Test control channel: the parent writes `shutdown` to stdin, which drops
    // the oneshot and ends the graceful serve future, then this child stops
    // admission, cancels/joins the owned service workers, and exits 0. The
    // standalone harness does not exercise the stock binary's SIGINT
    // registration/orchestration path.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match state.service().shutdown().await {
            Ok(()) => break,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "Gateway service did not shut down after the router stopped: {error}"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
    drop(state);
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn arm_publication_race(state: &AgentGatewayState, run: &str, root: &Path) {
    let bridges = state
        .service()
        .capability_host_bridges(run)
        .unwrap()
        .unwrap();
    let lifecycle = bridges.lifecycle.unwrap();
    let seen = lifecycle.arm_delegated_cancel_gate_for_test();
    let cancel_seen = root.join("publication-cancel-seen");
    tokio::runtime::Handle::current().spawn(async move {
        if tokio::time::timeout(Duration::from_secs(95), seen)
            .await
            .is_ok_and(|seen| seen.is_ok())
        {
            fs::write(cancel_seen, []).unwrap();
        }
    });
    let entered = root.join("publication-entered");
    let release = root.join("publication-release");
    let first = std::sync::atomic::AtomicBool::new(true);
    lifecycle.inject_publisher_copy_observer_for_test(std::sync::Arc::new(move || {
        if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            fs::write(&entered, []).unwrap();
            let deadline = Instant::now() + Duration::from_secs(90);
            while !release.exists() {
                assert!(
                    Instant::now() < deadline,
                    "publication gate was not released"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }));
    let spawned = root.join("publication-process-spawned");
    bridges
        .processes
        .unwrap()
        .set_after_os_spawn_hook(std::sync::Arc::new(move || {
            fs::write(&spawned, []).unwrap();
        }));
    fs::write(root.join("publication-armed"), []).unwrap();
}

#[cfg(target_os = "linux")]
#[path = "fixtures/acp_policy/build.rs"]
mod acp_fixture;

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn configured_acp_is_exposed_to_the_admitted_rss_model() {
    let fixture = GatewayFixture::new("acp");
    let peer = fixture.root.join("acp-peer");
    acp_fixture::compile_policy_agent(&peer);
    let config = fixture.home.join("config.yaml");
    writeln!(
        fs::OpenOptions::new().append(true).open(config).unwrap(),
        "acp_harnesses:\n  - id: fixture\n    command: {}",
        json!(peer),
    )
    .unwrap();
    let turn = FixtureRun::new("schema", "schema-checked");
    let mut gateway = GatewayProcess::start(&fixture, "acp", std::slice::from_ref(&turn));
    let session_id = "acp-schema-session";
    create_session(&gateway, session_id).await;
    bind_workspace(&gateway, session_id).await;
    gateway.install_run_provider(&turn.key).await;
    let run_id = admit_run(&gateway, session_id, "Check the configured tool catalog.").await;
    let terminal = gateway.observe_terminal(&run_id, HTTP_BUDGET).await;
    gateway.stop_and_reap();
    assert_eq!(terminal.event, "run.completed");
    let requests = transcript_requests(&fixture, "acp", &turn.key);
    assert_eq!(requests.len(), 1);
    let tools = requests[0]["request"]["tools"]
        .as_array()
        .expect("model tool array");
    let delegate = tools.iter().find(|tool| tool["name"] == "delegate_acp");
    assert!(
        delegate.is_some(),
        "configured ACP descriptor missing from actual model request"
    );
    assert_eq!(
        model_tool_schema(delegate.unwrap())["additionalProperties"],
        false
    );
}

#[cfg(target_os = "linux")]
fn model_tool_schema(tool: &Value) -> Value {
    tool.get("schema")
        .or_else(|| tool.get("input_schema"))
        .cloned()
        .or_else(|| {
            tool["schema_json"]
                .as_str()
                .and_then(|raw| serde_json::from_str(raw).ok())
        })
        .expect("actual model schema")
}

#[cfg(target_os = "linux")]
fn configure_acp(fixture: &GatewayFixture, extra: &[&str]) {
    let peer = fixture.root.join("acp-peer");
    acp_fixture::compile_policy_agent(&peer);
    let mut args = vec![
        json!("--spawn-log"),
        json!(fixture.root.join("spawns")),
        json!("--events"),
        json!(fixture.root.join("events")),
        json!("--store"),
        json!(fixture.root.join("child-store")),
        json!("--caps"),
        json!(fixture.root.join("caps")),
        json!("--reply"),
        json!("external-reply"),
        json!("--replay"),
        json!("history-replay-excluded"),
    ];
    args.extend(extra.iter().map(|arg| json!(arg)));
    writeln!(
        fs::OpenOptions::new().append(true).open(fixture.home.join("config.yaml")).unwrap(),
        "approvals:\n  process: allow\n  reviewer: auto\nacp_harnesses:\n  - id: fixture\n    command: {}\n    args: {}",
        json!(peer), json!(args),
    ).unwrap();
}

#[cfg(target_os = "linux")]
fn delegation_turn(label: &str, task: &str) -> FixtureRun {
    let mut turn = FixtureRun::new(label, "unused ACP fixture answer");
    turn.acp_call = Some(json!({
        "id": format!("acp-call-{}", turn.key),
        "name": "delegate_acp",
        "arguments": {"harness_id": "fixture", "task": task},
    }));
    turn
}

#[cfg(target_os = "linux")]
fn peer_spawns(fixture: &GatewayFixture) -> usize {
    fs::read_to_string(fixture.root.join("spawns"))
        .unwrap_or_default()
        .lines()
        .count()
}

#[cfg(target_os = "linux")]
fn peer_events(fixture: &GatewayFixture) -> Vec<Value> {
    fs::read_to_string(fixture.root.join("events"))
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).expect("parse peer phase"))
        .collect()
}

#[cfg(target_os = "linux")]
async fn decide_delegation(
    gateway: &GatewayProcess,
    fixture: &GatewayFixture,
    run_id: &str,
    turn: &FixtureRun,
    expected_spawns: usize,
    decision: &str,
    continued: bool,
) {
    let call = turn.acp_call.as_ref().unwrap();
    let call_id = call["id"].as_str().unwrap();
    let list_path = format!("/v1/runs/{run_id}/approvals");
    let deadline = Instant::now() + Duration::from_secs(40);
    let approval = loop {
        let (status, list) =
            tokio::time::timeout_at(deadline.into(), gateway.request("GET", &list_path, None))
                .await
                .expect("approval deadline")
                .expect("list approvals");
        assert_eq!(status, 200, "run ended before the manual ACP challenge");
        assert_eq!(list["run_id"], run_id);
        let items = list["approvals"].as_array().unwrap();
        if let Some(row) = items.first() {
            assert_eq!(items.len(), 1);
            break row.clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(approval["run_id"], run_id);
    assert_eq!(approval["tool_name"], "delegate_acp");
    assert_eq!(
        approval["approval_id"],
        format!("acp-delegation:{run_id}:{call_id}")
    );
    let preview = approval["preview"].as_str().unwrap();
    assert!(preview.contains(call["arguments"]["task"].as_str().unwrap()));
    assert!(preview.contains(if continued {
        "continue the bound external session"
    } else {
        "create a new external session"
    }));
    assert_eq!(
        peer_spawns(fixture),
        expected_spawns,
        "the peer launched before approval"
    );
    let path = format!("{list_path}/{}", approval["approval_id"].as_str().unwrap());
    let (status, _) = gateway
        .request("POST", &path, Some(&json!({"decision":decision})))
        .await
        .expect("resolve real HTTP approval");
    assert_eq!(status, 200);
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread")]
async fn approved_delegation_reads_through_run_bound_mcp() {
    approved_delegation_mcp(false).await;
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread")]
async fn delegated_mcp_can_discover_and_invoke_on_separate_relays() {
    approved_delegation_mcp(true).await;
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn approved_delegation_mcp(split: bool) {
    let fixture = GatewayFixture::new("approved-acp-mcp");
    configure_acp(&fixture, if split { &["--split-mcp"] } else { &[] });
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(fixture.home.join("config.yaml"))
        .unwrap();
    writeln!(config, "    forward_rss_tools: true").unwrap();
    let marker = format!("private-fixture-{}", uuid::Uuid::new_v4());
    let native_write = fixture.workspace.join("native-write-forbidden.txt");
    assert!(!native_write.exists());
    fs::write(fixture.root.join("outside-marker.txt"), "out of scope").unwrap();
    fs::write(fixture.workspace.join("mcp-marker.txt"), &marker).unwrap();
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as UnixAddress, UnixStream};
    let cases = ["session/new", "session/resume", "session/load"];
    let turns = ["mcp-new", "mcp-resume", "mcp-load"]
        .map(|label| delegation_turn(label, "exercise the configured RSS tools"));
    let mut gateway = GatewayProcess::start(&fixture, "mcp-read", &turns);
    let session = "approved-acp-mcp";
    create_session(&gateway, session).await;
    bind_workspace(&gateway, session).await;
    let mut external = Value::Null;
    let mut addresses = std::collections::HashSet::new();
    for (i, (method, turn)) in cases.into_iter().zip(&turns).enumerate() {
        if method == "session/load" {
            fs::write(fixture.root.join("caps"), "load").unwrap();
        }
        let previous = peer_events(&fixture).len();
        gateway.install_run_provider(&turn.key).await;
        let run = admit_run(&gateway, session, "Delegate the fixture operation").await;
        decide_delegation(&gateway, &fixture, &run, turn, i, "approved", i != 0).await;
        let terminal = gateway.observe_terminal(&run, HTTP_BUDGET).await;
        let events = peer_events(&fixture);
        let current = &events[previous..];
        let setup = current
            .iter()
            .find(|event| event["event"] == method)
            .unwrap();
        let declarations = setup["data"]["params"]["mcpServers"].as_array().unwrap();
        assert_eq!(declarations.len(), 1, "host MCP declaration missing");
        let address = declarations[0]["args"][1].as_str().unwrap();
        assert!(
            addresses.insert(address.to_string()),
            "returning turn reused a relay"
        );
        if i == 0 {
            external = setup["data"]["sessionId"].clone();
            assert!(external.is_string());
        } else {
            assert_eq!(setup["data"]["params"]["sessionId"], external);
        }
        if split {
            let phase = |name: &str| {
                current
                    .iter()
                    .position(|row| row["event"] == name)
                    .unwrap_or_else(|| panic!("missing {name}: {current:?}"))
            };
            let discovery = phase("mcp/discovery_closed");
            assert!(phase("mcp/warmup_closed") < discovery);
            assert_eq!(
                current[discovery]["data"],
                json!(["read_file", "search_files"])
            );
            assert!(discovery < phase("session/prompt"));
            let probe = phase("mcp/post_execution_connect");
            assert!(phase("mcp/round_trip") < probe);
            assert!(probe < phase("session/prompt_responding"));
            let receipt = &current[probe]["data"];
            assert_eq!(
                receipt["outcome"], "connection_refused",
                "{method}: the execution relay must refuse a same-group Unix connection before the ACP prompt replies: {receipt}"
            );
        }
        assert_eq!(terminal.event, "run.completed", "{}", terminal.error);
        assert!(
            terminal.output.contains(&marker),
            "{}; events: {current:?}",
            terminal.output
        );
        assert_latest_peer_reaped(&fixture);
        for id in [
            "forged-read-permission",
            "native-fs",
            "native-fs-write",
            "native-terminal",
        ] {
            let reply = current
                .iter()
                .find(|event| {
                    event["event"] == "host/callback_response" && event["data"]["id"] == id
                })
                .expect("host answered the native callback");
            if id == "forged-read-permission" {
                assert_eq!(reply["data"]["result"]["outcome"]["outcome"], "cancelled");
            } else {
                assert_eq!(reply["data"]["error"]["code"], -32601);
            }
        }
        assert!(
            !native_write.exists(),
            "native ACP write created a file in the bound workspace"
        );
        assert!(!fixture.workspace.join("forbidden.txt").exists());
        for address in &addresses {
            assert!(
                UnixStream::connect_addr(&UnixAddress::from_abstract_name(address).unwrap())
                    .is_err(),
                "finished relay still accepts connections"
            );
        }
    }
    gateway.stop_and_reap();
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_during_discovery_handoff_closes_relay_before_execution() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixStream};

    let fixture = GatewayFixture::new("acp-handoff-cancel");
    configure_acp(&fixture, &["--split-mcp", "--hold-discovery"]);
    let config = fixture.home.join("config.yaml");
    // Authorize the fixture write up front so an uncancelled delegation could
    // change the file without waiting on a second approval.
    let text = fs::read_to_string(&config)
        .unwrap()
        .replace("process: allow", "write: allow\n  process: allow");
    fs::write(config, format!("{text}    forward_rss_actions: true\n")).unwrap();
    let target = fixture.workspace.join("handoff.txt");
    fs::write(&target, b"before discovery").unwrap();
    let turn = delegation_turn("handoff-cancel", "write after discovery");
    let mut gateway = GatewayProcess::start(&fixture, "handoff", std::slice::from_ref(&turn));
    let session = "acp-handoff-cancel";
    create_session(&gateway, session).await;
    bind_workspace(&gateway, session).await;
    gateway.install_run_provider(&turn.key).await;
    let run = admit_run(&gateway, session, "Delegate the handoff fixture").await;
    decide_delegation(&gateway, &fixture, &run, &turn, 0, "approved", false).await;

    let catalog = lifecycle_peer_receipt(&fixture, "discovery-handoff").await;
    assert!(catalog.as_array().unwrap().contains(&json!("write_file")));
    let events = peer_events(&fixture);
    let setup = events
        .iter()
        .find(|row| row["event"] == "session/new")
        .unwrap();
    let name = setup["data"]["params"]["mcpServers"][0]["args"][1]
        .as_str()
        .unwrap();
    let address = SocketAddr::from_abstract_name(name).unwrap();
    let pid = latest_peer_pid(&fixture);
    assert!(Path::new(&format!("/proc/{pid}")).exists());
    assert_eq!(fs::read(&target).unwrap(), b"before discovery");

    let (status, body) = gateway
        .request("POST", &format!("/v1/runs/{run}/stop"), None)
        .await
        .expect("stop RSS run while ACP setup is gated after discovery");
    assert_eq!(status, 200);
    assert_eq!(body, json!({"run_id":run,"status":"stopping"}));
    fs::write(fixture.root.join("release-discovery"), []).unwrap();

    let terminal = gateway.observe_terminal(&run, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.cancelled", "{}", terminal.error);
    assert!(
        peer_events(&fixture)
            .iter()
            .all(|row| row["event"] != "session/prompt"),
        "the Gateway dispatched an execution prompt after discovery cancellation"
    );
    assert_eq!(fs::read(&target).unwrap(), b"before discovery");
    assert_latest_peer_reaped(&fixture);
    assert_eq!(
        UnixStream::connect_addr(&address)
            .expect_err("cancelled relay still accepts connections")
            .kind(),
        std::io::ErrorKind::ConnectionRefused
    );
    gateway.stop_and_reap();
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread")]
async fn delegated_terminal_requires_its_own_http_decision() {
    let fixture = GatewayFixture::new("approved-acp-terminal");
    configure_acp(&fixture, &[]);
    let config = fixture.home.join("config.yaml");
    let text = fs::read_to_string(&config)
        .unwrap()
        .replace("process: allow", "process: ask")
        .replace("reviewer: auto", "reviewer: user");
    fs::write(
        &config,
        format!("{text}    forward_rss_tools: true\n    forward_rss_actions: true\n"),
    )
    .unwrap();
    let turn = delegation_turn("terminal-approval", "exercise terminal approval");
    let mut gateway = GatewayProcess::start(&fixture, "mcp-terminal", std::slice::from_ref(&turn));
    let session = "approved-acp-terminal";
    create_session(&gateway, session).await;
    bind_workspace(&gateway, session).await;
    gateway.install_run_provider(&turn.key).await;
    let run = admit_run(&gateway, session, "Delegate the terminal probe").await;
    fs::write(fixture.workspace.join("terminal-source.txt"), "terminal-ok").unwrap();
    let outside = fixture.root.join("outside-action.txt");
    fs::write(&outside, b"outside sentinel").unwrap();
    let proof = fixture.workspace.join("terminal-proof.txt");
    assert!(!proof.exists());
    decide_delegation(&gateway, &fixture, &run, &turn, 0, "approved", false).await;
    let list_path = format!("/v1/runs/{run}/approvals");
    let mut ids = std::collections::HashSet::new();
    for (i, expected) in [
        "terminal",
        "terminal",
        "process",
        "write_file",
        "write_file",
        "patch",
        "write_file",
    ]
    .into_iter()
    .enumerate()
    {
        let action = tokio::time::timeout(Duration::from_secs(90), async {
            loop {
                let (status, list) = gateway.request("GET", &list_path, None).await.unwrap();
                assert_eq!(status, 200);
                if let Some(action) = list["approvals"].as_array().and_then(|items| items.first()) {
                    break action.clone();
                }
                assert!(
                    !peer_events(&fixture)
                        .iter()
                        .any(|e| e["event"] == "mcp/round_trip"),
                    "no pending {expected}: {:?}",
                    peer_events(&fixture)
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "approval publication for {expected} timed out: {:?}",
                peer_events(&fixture)
            )
        });
        assert_eq!(action["tool_name"], expected);
        let id = action["approval_id"].as_str().unwrap();
        assert!(id.starts_with(&format!("guardian-approval:{run}:acp-action:")));
        assert!(ids.insert(id.to_string()));
        let preview = action["preview"].as_str().unwrap();
        if i == 0 {
            let details: Value =
                serde_json::from_str(preview.strip_prefix("terminal ").unwrap()).unwrap();
            assert_eq!(details["program"], "/usr/bin/cp");
            assert_eq!(
                details["argv"],
                json!(["/usr/bin/cp", "<redacted>", "<redacted>"])
            );
            assert!(!proof.exists(), "terminal acted before its own approval");
        }
        let written = fixture.workspace.join("acp-written.txt");
        assert!(!fixture.workspace.join("denied.txt").exists());
        if i == 4 {
            assert!(!written.exists(), "write ran before its approval");
        }
        if i == 5 {
            assert_eq!(
                fs::read(written).unwrap(),
                b"before patch",
                "patch ran before its approval"
            );
        }
        let decision = if i == 3 { "denied" } else { "approved" };
        let (status, _) = gateway
            .request(
                "POST",
                &format!("{list_path}/{id}"),
                Some(&json!({"decision":decision})),
            )
            .await
            .unwrap();
        assert_eq!(status, 200);
    }
    let terminal = gateway.observe_terminal(&run, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.completed", "{}", terminal.error);
    assert!(
        terminal
            .output
            .contains("terminal finished; process exited; after patch"),
        "{}",
        terminal.output
    );
    assert_eq!(fs::read(&proof).unwrap(), b"terminal-ok");
    assert_eq!(
        fs::read(fixture.workspace.join("acp-written.txt")).unwrap(),
        b"after patch"
    );
    assert!(!fixture.workspace.join("denied.txt").exists());
    assert_eq!(fs::read(outside).unwrap(), b"outside sentinel");
    assert_latest_peer_reaped(&fixture);
    gateway.stop_and_reap();
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn process_lifecycle_fixture(label: &str) -> GatewayFixture {
    let fixture = GatewayFixture::new(label);
    configure_acp(&fixture, &[]);
    let config = fixture.home.join("config.yaml");
    let text = fs::read_to_string(&config)
        .unwrap()
        .replace("process: allow", "process: ask")
        .replace("reviewer: auto", "reviewer: user");
    fs::write(&config, format!("{text}    forward_rss_actions: true\n")).unwrap();
    fs::write(
        fixture.workspace.join("process-lifecycle.txt"),
        b"eleven-byte",
    )
    .unwrap();
    fixture
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn lifecycle_approve(gateway: &GatewayProcess, run: &str, tool: &str, details: Value) {
    let list_path = format!("/v1/runs/{run}/approvals");
    let row = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let (status, body) = gateway.request("GET", &list_path, None).await.unwrap();
            assert_eq!(status, 200, "{tool}: {body}");
            assert_eq!(body["run_id"], run);
            let rows = body["approvals"].as_array().unwrap();
            if let Some(row) = rows.first() {
                assert_eq!(rows.len(), 1);
                break row.clone();
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing lifecycle approval: {tool}; {}", gateway.stderr()));
    assert_eq!(row["run_id"], run);
    assert_eq!(row["tool_name"], tool);
    let preview: Value = serde_json::from_str(
        row["preview"]
            .as_str()
            .unwrap()
            .strip_prefix(&format!("{tool} "))
            .unwrap(),
    )
    .unwrap();
    for (key, value) in details.as_object().unwrap() {
        assert_eq!(&preview[key], value, "{tool} approval field {key}");
    }
    let id = row["approval_id"].as_str().unwrap();
    assert!(id.starts_with(&format!("guardian-approval:{run}:acp-action:")));
    let (status, body) = gateway
        .request(
            "POST",
            &format!("{list_path}/{id}"),
            Some(&json!({"decision":"approved"})),
        )
        .await
        .unwrap();
    assert_eq!(status, 200, "{tool} approval acknowledgement: {body}");
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn lifecycle_peer_receipt(fixture: &GatewayFixture, name: &str) -> Value {
    let path = fixture.root.join(name);
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Ok(bytes) = fs::read(&path)
                && let Ok(receipt) = serde_json::from_slice(&bytes)
            {
                break receipt;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing {name}: {:?}", peer_events(fixture)))
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn assert_lifecycle_binding_resumed(fixture: &GatewayFixture) {
    let events = peer_events(fixture);
    let setups = events
        .iter()
        .filter(|event| {
            matches!(
                event["event"].as_str(),
                Some("session/new" | "session/resume" | "session/load")
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(setups.len(), 2);
    let [first, second] = setups.as_slice() else {
        unreachable!()
    };
    assert_eq!(first["event"], "session/new");
    assert_eq!(second["event"], "session/resume");
    let id = first["data"]["sessionId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .unwrap();
    assert_eq!(second["data"]["params"]["sessionId"], id);
    assert_eq!(
        first["data"]["params"]["cwd"],
        second["data"]["params"]["cwd"]
    );
    let relay_address = |setup: &Value| {
        let servers = setup["data"]["params"]["mcpServers"].as_array().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0]["name"], "rustscript-delegated");
        servers[0]["args"][1].as_str().unwrap().to_string()
    };
    assert_ne!(relay_address(first), relay_address(second));
    let prompts = events
        .iter()
        .filter(|event| event["event"] == "session/prompt")
        .collect::<Vec<_>>();
    assert_eq!(prompts.len(), 2);
    assert!(prompts.iter().all(|event| event["data"]["sessionId"] == id));
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn finish_lifecycle_process(
    gateway: &GatewayProcess,
    fixture: &GatewayFixture,
    run: &str,
    phase: &str,
) -> Value {
    lifecycle_approve(
        gateway,
        run,
        "terminal",
        json!({"program":"/usr/bin/wc","background":true}),
    )
    .await;
    let receipt = lifecycle_peer_receipt(fixture, &format!("{phase}-process-receipt")).await;
    let handle = receipt["process_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .unwrap();
    lifecycle_approve(
        gateway,
        run,
        "process",
        json!({"operation":"wait","process_id":handle}),
    )
    .await;
    let terminal = gateway.observe_terminal(run, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.completed", "{}", terminal.error);
    assert!(
        terminal
            .output
            .contains(&format!("{phase} process control completed")),
        "{}",
        terminal.output
    );
    assert_latest_peer_reaped(fixture);
    receipt
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_process_handle_expires_across_turns() {
    let session = "delegated-process-handle-scope";
    let fixture = process_lifecycle_fixture(session);
    let turns = ["first", "stale"]
        .map(|phase| delegation_turn(phase, &format!("process lifecycle {phase}")));
    let mut gateway = GatewayProcess::start(&fixture, session, &turns);
    create_session(&gateway, session).await;
    bind_workspace(&gateway, session).await;
    gateway.install_run_provider(&turns[0].key).await;
    let first_run = admit_run(&gateway, session, "Start the first process control").await;
    decide_delegation(
        &gateway, &fixture, &first_run, &turns[0], 0, "approved", false,
    )
    .await;
    let first = finish_lifecycle_process(&gateway, &fixture, &first_run, "first").await;

    gateway.install_run_provider(&turns[1].key).await;
    let next_run = admit_run(&gateway, session, "Check the previous process handle").await;
    assert_ne!(first_run, next_run);
    decide_delegation(
        &gateway, &fixture, &next_run, &turns[1], 1, "approved", true,
    )
    .await;
    let refusals = lifecycle_peer_receipt(&fixture, "stale-process-replies").await;
    let rows = refusals.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for (row, (id, action)) in rows.iter().zip([(3, "wait"), (4, "log")]) {
        assert_eq!(row["action"], action);
        assert_eq!(row["handle"], first["process_id"]);
        assert_eq!(row["reply"]["id"], id);
        let result = &row["reply"]["result"];
        assert_eq!(result["isError"], true);
        assert_eq!(
            result["_meta"]["org.rustscript/error_code"],
            "process_not_found"
        );
        assert_eq!(result["structuredContent"], json!({}));
    }
    assert_lifecycle_binding_resumed(&fixture);
    let (status, body) = gateway
        .request("GET", &format!("/v1/runs/{next_run}/approvals"), None)
        .await
        .unwrap();
    assert_eq!(status, 200);
    assert_eq!(
        body["approvals"],
        json!([]),
        "stale handles must fail before action approval"
    );
    fs::write(fixture.root.join("allow-fresh-process"), []).unwrap();
    let fresh = finish_lifecycle_process(&gateway, &fixture, &next_run, "stale").await;
    assert_ne!(first["process_id"], fresh["process_id"]);

    let (status, history) = gateway
        .request("GET", &format!("/api/sessions/{session}/messages"), None)
        .await
        .unwrap();
    assert_eq!(status, 200);
    let first_actions: Vec<_> = history["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|message| {
            message["run_id"] == first_run && message["metadata"]["acp_action"] == true
        })
        .collect();
    for tool in ["terminal", "process"] {
        assert!(first_actions.iter().any(|message| message["name"] == tool));
    }
    let requests = transcript_requests(&fixture, session, &turns[1].key);
    let first_request = &requests.first().expect("second turn reached the model")["request"];
    let prompts: Vec<_> = user_prompt_texts(first_request)
        .into_iter()
        .filter(|text| !text.is_empty())
        .map(|text| serde_json::from_str::<Value>(&text).expect("Gateway user input envelope"))
        .collect();
    assert_eq!(
        prompts,
        [
            json!({"message": "Start the first process control"}),
            json!({"message": "Check the previous process handle"})
        ]
    );
    for request in requests {
        let wire = request["request"]["messages"].to_string();
        for message in &first_actions {
            let call_id = message["tool_call_id"].as_str().unwrap();
            assert!(
                !wire.contains(call_id),
                "ACP action leaked into model history"
            );
        }
    }
    println!(
        "process handle: same ACP binding, fresh relay, old wait/log=process_not_found before action approval, same-turn waits=2"
    );
    gateway.stop_and_reap();
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn available_acp_slots(gateway: &mut GatewayProcess) -> u64 {
    let stdin = gateway.child.stdin_mut();
    writeln!(stdin, "observe-acp-quota").unwrap();
    stdin.flush().unwrap();
    tokio::time::timeout(ACK_BUDGET, async {
        loop {
            let line = gateway
                .control
                .recv()
                .await
                .expect("Gateway observation channel");
            if let Some(ack) = fixture_control_line(&line)
                && ack["fixture"] == "acp-quota"
            {
                break ack["available"].as_u64().expect("available quota count");
            }
        }
    })
    .await
    .expect("Gateway quota observation")
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
fn live_lifecycle_child(parent: u32) -> (u32, ProcStat) {
    let mut matches = fs::read_dir("/proc").unwrap().filter_map(|entry| {
        let pid = entry.ok()?.file_name().to_str()?.parse().ok()?;
        let stat = read_proc_stat(pid)?;
        if stat.ppid != parent || stat.state == 'Z' {
            return None;
        }
        let argv = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        (argv == b"/usr/bin/sleep\x00300\x00").then_some((pid, stat))
    });
    let child = matches
        .next()
        .expect("live background sleep owned by this Gateway");
    assert!(matches.next().is_none(), "more than one matching child");
    child
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_relay_close_reaps_published_background_process() {
    let session = "delegated-relay-reaps-background";
    let fixture = process_lifecycle_fixture(session);
    let turns = ["close", "recovery"]
        .map(|phase| delegation_turn(phase, &format!("process lifecycle {phase}")));
    let mut gateway = GatewayProcess::start(&fixture, session, &turns);
    create_session(&gateway, session).await;
    bind_workspace(&gateway, session).await;
    let baseline = available_acp_slots(&mut gateway).await;
    assert_eq!(
        baseline,
        rustscript_agent::service::acp_session_pins::MAX_ACTIVE_PROCESSES as u64
    );
    gateway.install_run_provider(&turns[0].key).await;
    let run = admit_run(&gateway, session, "Start the relay cleanup fixture").await;
    decide_delegation(&gateway, &fixture, &run, &turns[0], 0, "approved", false).await;
    lifecycle_approve(
        &gateway,
        &run,
        "terminal",
        json!({"program":"/usr/bin/sleep","background":true}),
    )
    .await;
    let started = lifecycle_peer_receipt(&fixture, "close-process-receipt").await;
    assert!(
        started["process_id"]
            .as_str()
            .is_some_and(|id| !id.is_empty())
    );
    let (pid, identity) = live_lifecycle_child(gateway.child.pid());
    assert_eq!(available_acp_slots(&mut gateway).await, baseline - 1);
    let before = read_proc_stat(pid).expect("child still live immediately before relay close");
    assert_eq!(before.start_time, identity.start_time);
    assert_eq!(before.ppid, identity.ppid);
    assert_ne!(before.state, 'Z');
    let close_requested = Instant::now();
    fs::write(fixture.root.join("close-process-relay"), []).unwrap();
    let relay = lifecycle_peer_receipt(&fixture, "process-relay-closed").await;
    assert_eq!(relay["signal"], libc::SIGKILL);
    let relay_pid = relay["pid"].as_u64().unwrap();
    assert!(!Path::new(&format!("/proc/{relay_pid}")).exists());
    tokio::time::timeout_at((close_requested + Duration::from_secs(6)).into(), async {
        loop {
            match fs::read_to_string(format!("/proc/{pid}/stat")) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                Ok(_)
                    if read_proc_stat(pid)
                        .is_some_and(|stat| stat.start_time != identity.start_time) =>
                {
                    break;
                }
                Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Err(error) => panic!("observe background child {pid}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "relay closed but background child {pid} was not reaped: {:?}",
            read_proc_stat(pid)
        )
    });
    let reap_elapsed = close_requested.elapsed();
    let peer_pid = latest_peer_pid(&fixture) as u32;
    assert!(read_proc_stat(peer_pid).is_some_and(|stat| stat.state != 'Z'));
    assert!(
        !peer_events(&fixture)
            .iter()
            .any(|event| event["event"] == "mcp/round_trip")
    );
    assert_eq!(
        available_acp_slots(&mut gateway).await,
        baseline - 1,
        "ACP prompt still owns its quota after the relay has reclaimed the child"
    );
    fs::write(fixture.root.join("finish-process-prompt"), []).unwrap();
    let terminal = gateway.observe_terminal(&run, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.completed", "{}", terminal.error);
    assert!(
        terminal.output.contains("relay closure observed"),
        "{}",
        terminal.output
    );
    assert_latest_peer_reaped(&fixture);
    assert_eq!(available_acp_slots(&mut gateway).await, baseline);

    gateway.install_run_provider(&turns[1].key).await;
    let next = admit_run(
        &gateway,
        session,
        "Use the same binding after relay cleanup",
    )
    .await;
    assert_ne!(run, next);
    decide_delegation(&gateway, &fixture, &next, &turns[1], 1, "approved", true).await;
    finish_lifecycle_process(&gateway, &fixture, &next, "recovery").await;
    assert_lifecycle_binding_resumed(&fixture);
    assert_eq!(available_acp_slots(&mut gateway).await, baseline);
    println!(
        "relay cleanup: native child pid={pid} start={} reaped in {reap_elapsed:?}, quota {baseline}->{}->{}->{baseline}, same-binding approved recovery completed",
        identity.start_time,
        baseline - 1,
        baseline - 1
    );
    gateway.stop_and_reap();
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
async fn publication_race(scenario: &str) {
    let fixture = GatewayFixture::new(scenario);
    configure_acp(&fixture, &[]);
    let config = fixture.home.join("config.yaml");
    let text = fs::read_to_string(&config)
        .unwrap()
        .replace("process: allow", "process: ask")
        .replace("reviewer: auto", "reviewer: user");
    fs::write(&config, format!("{text}    forward_rss_actions: true\n")).unwrap();
    if scenario == "deadline" {
        fs::write(fixture.root.join("publication-deadline"), []).unwrap();
    }
    let target = fixture.workspace.join("publication.txt");
    fs::write(&target, b"original bytes").unwrap();
    let turn = delegation_turn(scenario, &format!("publication race {scenario}"));
    let mut gateway = GatewayProcess::start(&fixture, scenario, std::slice::from_ref(&turn));
    let session = "publication-race";
    create_session(&gateway, session).await;
    bind_workspace(&gateway, session).await;
    gateway.install_run_provider(&turn.key).await;
    let run = admit_run(&gateway, session, "Delegate the publication fixture").await;
    let send_control = |gateway: &mut GatewayProcess, command: &str| {
        let stdin = gateway.child.stdin_mut();
        writeln!(stdin, "{command} {run}").unwrap();
        stdin.flush().unwrap();
    };
    let wait_marker = |name: &'static str| {
        let marker = fixture.root.join(name);
        async move {
            let budget = if name == "publication-cancel-seen" && scenario == "deadline" {
                Duration::from_secs(85)
            } else {
                Duration::from_secs(45)
            };
            tokio::time::timeout(budget, async move {
                while !marker.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("missing fixture observation {name}"));
        }
    };
    send_control(&mut gateway, "arm-publication");
    wait_marker("publication-armed").await;
    decide_delegation(&gateway, &fixture, &run, &turn, 0, "approved", false).await;

    let list_path = format!("/v1/runs/{run}/approvals");
    let action = tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            let (status, list) = gateway.request("GET", &list_path, None).await.unwrap();
            assert_eq!(status, 200);
            if let Some(action) = list["approvals"].as_array().unwrap().first() {
                break action.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("delegated action must request its own HTTP approval");
    assert_eq!(
        action["tool_name"],
        if scenario == "relay" {
            "terminal"
        } else {
            "write_file"
        }
    );
    let id = action["approval_id"].as_str().unwrap();
    assert!(id.starts_with(&format!("guardian-approval:{run}:acp-action:")));
    let (status, _) = gateway
        .request(
            "POST",
            &format!("{list_path}/{id}"),
            Some(&json!({"decision":"approved"})),
        )
        .await
        .unwrap();
    assert_eq!(status, 200);
    wait_marker("publication-entered").await;
    assert_eq!(fs::read(&target).unwrap(), b"original bytes");
    assert!(!fixture.root.join("publication-process-spawned").exists());
    if scenario == "revoke" {
        send_control(&mut gateway, "revoke-workspace");
    }
    wait_marker("publication-cancel-seen").await;
    fs::write(fixture.root.join("publication-release"), []).unwrap();
    let terminal = gateway.observe_terminal(&run, HTTP_BUDGET).await;
    assert_eq!(
        fs::read(&target).unwrap(),
        b"original bytes",
        "{scenario}: first publication changed the file after stop"
    );
    assert!(
        !fixture.root.join("publication-process-spawned").exists(),
        "{scenario}: first publication spawned a native child after stop"
    );
    assert!(matches!(
        terminal.event.as_str(),
        "run.completed" | "run.cancelled" | "run.failed"
    ));
    assert_latest_peer_reaped(&fixture);
    gateway.stop_and_reap();
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_mcp_cancellation_refuses_first_write() {
    publication_race("cancel").await;
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_workspace_revocation_refuses_first_write() {
    publication_race("revoke").await;
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_relay_stop_refuses_first_spawn() {
    publication_race("relay").await;
}

#[cfg(all(target_os = "linux", feature = "workspace-io-fault"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delegated_deadline_refuses_first_write() {
    publication_race("deadline").await;
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn gateway_restarts_between_three_approved_rss_delegations() {
    let fixture = GatewayFixture::new("approved-acp-restart");
    configure_acp(&fixture, &["--hold-task", "hold this prompt"]);
    let session_id = "approved-acp-restart";
    let tasks = [
        "Store a private benign history marker 9a7c",
        "Continue with the next operation",
        "Continue after restart",
    ];
    let turns = [
        delegation_turn("first", tasks[0]),
        delegation_turn("second", tasks[1]),
        delegation_turn("third", tasks[2]),
    ];
    let mut run_ids = std::collections::HashSet::new();
    let mut gateway_pids = std::collections::HashSet::new();
    let controls = [
        delegation_turn("deny", "denied benign task"),
        delegation_turn("load", "load-only benign task"),
        delegation_turn("stop", "hold this prompt"),
        delegation_turn("after-stop", "confirm unknown outcome remains fenced"),
        delegation_turn(
            "fresh-after-stop",
            "use a clean main session after cancellation",
        ),
    ];
    let mut invalid = delegation_turn("extra-argument", "invalid input should not launch");
    let mut budgets = [
        delegation_turn("budget-below", "under minimum"),
        delegation_turn("budget-equal", "at minimum"),
        delegation_turn("budget-above", "above minimum"),
    ];
    for (index, turn) in budgets.iter_mut().enumerate() {
        let call = turn.acp_call.as_ref().unwrap();
        let minimal = json!({
            "type":"tool_result", "tool_call_id":call["id"], "name":"delegate_acp",
            "content":"", "is_error":false, "error":{}, "truncated":true,
            "result":{"harness_id":"fixture","status":"completed","text":"","stop_reason":"end_turn","truncated":true},
        });
        turn.output_budget =
            Some(u64::try_from(minimal.to_string().len()).unwrap() + [0, 1, 5][index] - 1);
    }
    invalid.acp_call.as_mut().unwrap()["arguments"]["cwd"] = json!("untrusted");
    for (label, indices) in [("first", 0..2), ("second", 2..3)] {
        let mut profiles = turns[indices.clone()].iter().collect::<Vec<_>>();
        if label == "second" {
            profiles.extend(controls.iter());
            profiles.push(&invalid);
            profiles.extend(budgets.iter());
        }
        let profiles = profiles.into_iter().cloned().collect::<Vec<_>>();
        let mut gateway = GatewayProcess::start(&fixture, label, &profiles);
        assert!(
            gateway_pids.insert(gateway.child.pid()),
            "Gateway did not change PID"
        );
        let (status, health) = gateway.health().await;
        assert_eq!(status, 200);
        assert_bundled_source(&health, label);
        if indices.start == 0 {
            create_session(&gateway, session_id).await;
            bind_workspace(&gateway, session_id).await;
        } else {
            let (status, reopened) = gateway
                .request("GET", &format!("/api/sessions/{session_id}"), None)
                .await
                .unwrap();
            assert_eq!(status, 200);
            assert_persisted_workspace(&reopened, &fixture);
        }
        for index in indices {
            let turn = &turns[index];
            gateway.install_run_provider(&turn.key).await;
            let run_id = admit_run(
                &gateway,
                session_id,
                &format!("Delegate requested round {}", index + 1),
            )
            .await;
            assert!(run_ids.insert(run_id.clone()));
            decide_delegation(
                &gateway,
                &fixture,
                &run_id,
                turn,
                index,
                "approved",
                index != 0,
            )
            .await;
            let terminal = gateway.observe_terminal(&run_id, HTTP_BUDGET).await;
            assert_eq!(
                terminal.event, "run.completed",
                "delegation run failed: {}",
                terminal.error
            );
            let expected = format!("ctx={index};reply=external-reply");
            assert_eq!(terminal.output, format!("runner saw completed: {expected}"));
            let requests = transcript_requests(&fixture, label, &turn.key);
            assert_eq!(
                requests.len(),
                2,
                "one tool selection and one feedback turn"
            );
            let call_id = turn.acp_call.as_ref().unwrap()["id"].as_str().unwrap();
            let block = acp_result(&requests[1]["request"], call_id);
            assert_eq!(block["content"], expected);
            assert_eq!(
                block["result"],
                json!({"harness_id":"fixture", "status":"completed", "text":expected, "stop_reason":"end_turn", "truncated":false})
            );
            assert_eq!(peer_spawns(&fixture), index + 1);
            assert_latest_peer_reaped(&fixture);
        }
        if label == "second" {
            assert_three_peer_rounds(&fixture, tasks);
            let fresh_session = "acp-fresh-after-cancellation";
            exercise_acp_controls(
                &mut gateway,
                &fixture,
                session_id,
                fresh_session,
                &controls,
                &invalid,
            )
            .await;
            exercise_acp_budgets(&mut gateway, &fixture, fresh_session, &budgets).await;
        }
        gateway.stop_and_reap();
    }
    assert_eq!(run_ids.len(), 3);
    assert_eq!(gateway_pids.len(), 2);
    println!(
        "ACP restart: Gateway processes=2 runs=3 approvals=3 child launches=3 new=1 resume_ack=2 prompt=3 same_external_id=true current_call_feedback=3"
    );
}

#[cfg(target_os = "linux")]
fn assert_three_peer_rounds(fixture: &GatewayFixture, tasks: [&str; 3]) {
    let events = peer_events(fixture);
    let by_name = |name: &str| {
        events
            .iter()
            .filter(|event| event["event"] == name)
            .collect::<Vec<_>>()
    };
    let created = by_name("session/new");
    let recovered = by_name("session/resume");
    let accepted = by_name("setup_responded");
    let prompts = by_name("session/prompt");
    assert_eq!(
        (
            created.len(),
            recovered.len(),
            accepted.len(),
            prompts.len()
        ),
        (1, 2, 2, 3)
    );
    assert!(
        accepted
            .iter()
            .all(|event| event["data"]["method"] == "session/resume")
    );
    assert!(by_name("session/load").is_empty());
    let external_id = created[0]["data"]["sessionId"]
        .as_str()
        .expect("one external ID");
    for event in recovered {
        assert!(
            event["data"]["params"]["sessionId"] == external_id,
            "restore changed external identity"
        );
    }
    for (index, event) in prompts.into_iter().enumerate() {
        assert!(
            event["data"]["sessionId"] == external_id,
            "prompt changed external identity"
        );
        assert_eq!(
            event["data"]["prompt"],
            json!([{"type":"text", "text":tasks[index]}])
        );
    }
    let spawned = by_name("process/spawn");
    let eof = by_name("stdin/eof");
    assert_eq!(spawned.len(), 3);
    assert_eq!(eof.len(), 3);
    let pids = spawned
        .iter()
        .map(|event| event["data"]["pid"].as_u64().unwrap())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(pids.len(), 3);
    assert_eq!(
        eof.iter()
            .map(|event| event["data"]["pid"].as_u64().unwrap())
            .collect::<std::collections::HashSet<_>>(),
        pids
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn gateway_restart_preserves_session_history_for_the_next_model_turn() {
    let fixture = GatewayFixture::new("restart");
    let session_id = format!(
        "acp-delegation-e2e-session-{}",
        uuid::Uuid::new_v4().simple()
    );
    let prompts = [
        format!("{FIRST_PROMPT_MARKER}: note the durable first turn."),
        format!("{SECOND_PROMPT_MARKER}: continue from the durable session."),
        format!("{THIRD_PROMPT_MARKER}: continue after the Gateway restart."),
    ];
    let prompt_markers = [
        FIRST_PROMPT_MARKER,
        SECOND_PROMPT_MARKER,
        THIRD_PROMPT_MARKER,
    ];
    let answer_markers = [
        FIRST_ANSWER_MARKER,
        SECOND_ANSWER_MARKER,
        THIRD_ANSWER_MARKER,
    ];
    let turns = [
        FixtureRun::new("turn1", FIRST_ANSWER_MARKER),
        FixtureRun::new("turn2", SECOND_ANSWER_MARKER),
        FixtureRun::new("turn3", THIRD_ANSWER_MARKER),
    ];

    // ---- First Gateway OS process: create/bind the session, run turns 1-2. ----
    let mut first = GatewayProcess::start(&fixture, "first", &turns[..2]);
    let (status, health) = first.health().await;
    assert_eq!(status, 200, "first Gateway health: {health}");
    assert_eq!(health["status"], json!("ok"));
    assert_bundled_source(&health, "first");

    create_session(&first, &session_id).await;
    bind_workspace(&first, &session_id).await;

    let mut first_runs = Vec::new();
    for index in 0..2 {
        // The one-shot provider override is installed for this exact run key
        // and acknowledged before the parent admits the real HTTP run.
        first.install_run_provider(&turns[index].key).await;
        let run_id = admit_run(&first, &session_id, &prompts[index]).await;
        let terminal = first.observe_terminal(&run_id, HTTP_BUDGET).await;
        assert_eq!(
            terminal.event,
            "run.completed",
            "turn {} must complete (event {}, error {:?}): {terminal:?}",
            index + 1,
            terminal.event,
            terminal.error
        );
        assert_eq!(
            terminal.run_id,
            run_id,
            "turn {} terminal must belong to its own run",
            index + 1
        );
        assert!(
            terminal.output.contains(answer_markers[index]),
            "turn {} terminal must carry its own fixture answer",
            index + 1
        );
        for (other, marker) in answer_markers.iter().enumerate() {
            if other != index {
                assert!(
                    !terminal.output.contains(marker),
                    "turn {} terminal must not carry another turn's answer",
                    index + 1
                );
            }
        }
        first_runs.push(run_id);
    }
    assert_ne!(
        first_runs[0], first_runs[1],
        "the two runs in one Gateway process must be distinct real run ids"
    );

    // Each turn's own transcript holds exactly one actual provider request;
    // the ordered user turns and the absent future answer are checked per run.
    for index in 0..2 {
        let requests = transcript_requests(&fixture, "first", &turns[index].key);
        assert_eq!(
            requests.len(),
            1,
            "turn {} must make exactly one provider call: {requests:?}",
            index + 1
        );
        let request = &requests[0]["request"];
        assert_eq!(request["provider"], json!("local-agent"));
        assert_eq!(
            request["tools"]
                .as_array()
                .unwrap()
                .iter()
                .map(|tool| tool["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "read_file",
                "search_files",
                "write_file",
                "patch",
                "terminal",
                "process"
            ]
        );
        let wire = request.to_string();
        assert!(
            !wire.contains(answer_markers[index]),
            "turn {} must not see its own future answer: {request}",
            index + 1
        );
        let user_texts = user_prompt_texts(request);
        assert_eq!(
            user_texts.len(),
            index + 1,
            "turn {} must carry exactly its expected user history: {request}",
            index + 1
        );
        for (position, text) in user_texts.iter().enumerate() {
            assert!(
                text.contains(prompt_markers[position]),
                "turn {} must carry user turn {} in order: {request}",
                index + 1,
                position + 1
            );
        }
    }

    // Stop the exact first OS process, reap it, and prove its listener closed.
    first.stop_and_reap();

    // ---- Second Gateway OS process: same home/store, new run on the session. ----
    let mut second = GatewayProcess::start(&fixture, "second", &turns[2..]);
    let (status, health) = second.health().await;
    assert_eq!(status, 200, "second Gateway health: {health}");
    assert_bundled_source(&health, "second");

    let (status, reopened_session) = second
        .request("GET", &format!("/api/sessions/{session_id}"), None)
        .await
        .expect("reopened session readback");
    assert_eq!(status, 200, "reopened session: {reopened_session}");
    assert_persisted_workspace(&reopened_session, &fixture);

    // Both earlier terminals are readable from the fresh process over real SSE,
    // and each replays only its own run's answer.
    for index in 0..2 {
        let terminal = second
            .observe_terminal(&first_runs[index], HTTP_BUDGET)
            .await;
        assert_eq!(
            terminal.event,
            "run.completed",
            "run {} must still be terminal after the restart (event {}, error {:?}): {terminal:?}",
            index + 1,
            terminal.event,
            terminal.error
        );
        assert_eq!(
            terminal.run_id,
            first_runs[index],
            "run {} terminal must keep its own run id after the restart",
            index + 1
        );
        assert!(
            terminal.output.contains(answer_markers[index]),
            "run {} output must survive the restart",
            index + 1
        );
        for (other, marker) in answer_markers.iter().enumerate() {
            if other != index {
                assert!(
                    !terminal.output.contains(marker),
                    "run {} terminal must not carry another turn's answer after the restart",
                    index + 1
                );
            }
        }
    }

    second.install_run_provider(&turns[2].key).await;
    let third_run = admit_run(&second, &session_id, &prompts[2]).await;
    assert!(
        first_runs.iter().all(|run| run != &third_run),
        "the restarted Gateway must admit a distinct real run id"
    );
    let third_terminal = second.observe_terminal(&third_run, HTTP_BUDGET).await;
    assert_eq!(
        third_terminal.event, "run.completed",
        "the third turn must complete (event {}, error {:?}): {third_terminal:?}",
        third_terminal.event, third_terminal.error
    );
    assert_eq!(third_terminal.run_id, third_run);
    assert!(
        third_terminal.output.contains(THIRD_ANSWER_MARKER),
        "the third turn terminal must carry its own fixture answer"
    );
    for marker in [FIRST_ANSWER_MARKER, SECOND_ANSWER_MARKER] {
        assert!(
            !third_terminal.output.contains(marker),
            "the third terminal must not carry an earlier turn's answer"
        );
    }

    // The decisive control: the second Gateway's actual third-run input carries
    // both distinct earlier user turns and both persisted assistant answers in
    // order, plus the new prompt, and nothing of its own future answer.
    let third_requests = transcript_requests(&fixture, "second", &turns[2].key);
    assert_eq!(
        third_requests.len(),
        1,
        "the third turn must make exactly one provider call: {third_requests:?}"
    );
    let third_request = &third_requests[0]["request"];
    let third_wire = third_request.to_string();
    assert!(
        !third_wire.contains(THIRD_ANSWER_MARKER),
        "the third model input must not already contain its own future answer: {third_request}"
    );
    for marker in [FIRST_ANSWER_MARKER, SECOND_ANSWER_MARKER] {
        assert!(
            third_wire.contains(marker),
            "the third model input must include the earlier assistant record: {third_request}"
        );
    }
    let third_user_texts = user_prompt_texts(third_request);
    assert_eq!(
        third_user_texts.len(),
        3,
        "three persisted user turns must reach the third model call: {third_request}"
    );
    for (position, text) in third_user_texts.iter().enumerate() {
        assert!(
            text.contains(prompt_markers[position]),
            "the third model input must carry user turn {} in order: {third_request}",
            position + 1
        );
    }

    let (status, messages) = second
        .request("GET", &format!("/api/sessions/{session_id}/messages"), None)
        .await
        .expect("second Gateway session messages");
    assert_eq!(status, 200, "second session messages: {messages}");
    let user_messages: Vec<&Value> = messages["data"]
        .as_array()
        .expect("session message list")
        .iter()
        .filter(|message| message["role"] == json!("user"))
        .collect();
    assert_eq!(
        user_messages.len(),
        3,
        "all three user turns must be persisted: {messages}"
    );
    for (position, message) in user_messages.iter().enumerate() {
        assert!(
            message_text(message).contains(prompt_markers[position]),
            "durable user turn {} must keep its order",
            position + 1
        );
    }

    second.stop_and_reap();
}

/// Independent outer safety net for the startup negative control. It only
/// signals a pid still proven to be the exact child spawned by this test
/// (spawn start time, parent, and child entry), never a recycled cached pid,
/// and it waits for that child as well. It is dropped during unwinding, after
/// the owner's reclamation assertion had its chance.
#[cfg(unix)]
struct WitnessedChildReclaimer {
    identity: Option<ChildIdentity>,
}

#[cfg(unix)]
impl Drop for WitnessedChildReclaimer {
    fn drop(&mut self) {
        if let Some(identity) = self.identity {
            identity.reclaim_if_exact();
        }
    }
}

#[cfg(unix)]
fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else if let Some(text) = payload.downcast_ref::<&'static str>() {
        (*text).to_string()
    } else {
        "<non-string panic payload>".to_string()
    }
}

/// Startup failure control: a real child that never publishes usable
/// readiness must still be reclaimed by its owning guard. The test never calls
/// `terminate` itself: it enters the ordinary `GatewayProcess::start` failure
/// wrapper with a short observation clock, lets the wrapper's unwind drop the
/// guard, and then proves the exact spawned pid was reaped. A killed but
/// unreaped (zombie) child would still be visible under `/proc`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn gateway_startup_failure_reclaims_the_real_child() {
    let fixture = GatewayFixture::new("startup-failure");

    // ---- Case 1: owner-driven reclamation through the startup wrapper. ----
    //
    // The child holds 120 s after binding its listener and before publishing
    // readiness, so the short observation clock expires while the exact
    // process is alive and unready; no stdin control thread exists yet, so
    // closing stdin could not stop it either. The wrapper panics exactly as
    // `GatewayProcess::start` does; only the guard's `Drop` may reclaim it.
    let blocked_ready = fixture.root.join("ready-blocked.json");
    let identity_path = fixture.root.join("identity-blocked.json");
    let observe = Duration::from_secs(5);
    let started = Instant::now();
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _unready = GatewayProcess::start_bounded(&fixture, "blocked", &[], observe, 120_000);
    }));
    let elapsed = started.elapsed();
    // Read the witness written right after spawn, then arm the independent
    // reclaimer before asserting: a regressed owner `Drop` must fail this test
    // without leaking the exact child.
    let outer = WitnessedChildReclaimer {
        identity: ChildIdentity::read_witness(&identity_path),
    };
    let failure = panic_text(
        unwound.expect_err("a child that never publishes readiness must fail the startup wrapper"),
    );
    assert!(
        failure.contains("published no usable readiness"),
        "the observation clock, not an early exit, must reject startup: {failure}"
    );
    assert!(
        failure.contains("still running"),
        "the unready child must still be alive at the startup deadline: {failure}"
    );
    assert!(
        elapsed >= observe,
        "the observation clock must actually elapse before startup is rejected"
    );
    assert!(
        elapsed < observe + RECLAIM_BUDGET + Duration::from_secs(2),
        "startup rejection and owner reclamation must share one bounded cleanup window: {elapsed:?}"
    );
    let identity = *outer
        .identity
        .as_ref()
        .expect("the spawn identity witness must be recorded before the guard unwinds");
    assert!(
        !Path::new(&format!("/proc/{}", identity.pid)).exists(),
        "the parent must have reaped the exact unready child (pid {}); a live or zombie process would still appear under /proc",
        identity.pid
    );
    assert!(
        !blocked_ready.exists(),
        "the child must not have published readiness before owner reclamation"
    );

    // ---- Case 2: invalid readiness is never admitted. ----
    //
    // A pre-seeded readiness file that names no listener must not produce a
    // process. The child cannot open its durable store, so it exits before
    // publishing anything; the parent observes that real natural exit and has
    // already reaped it without any signal.
    let invalid_ready = fixture.root.join("ready-invalid.json");
    let invalid_body = br#"{"address":"not-a-socket-address"}"#;
    fs::write(&invalid_ready, invalid_body).expect("seed invalid readiness");
    let broken_db = fixture
        .root
        .join("missing-database-directory/gateway.sqlite3");
    let failure = GatewayProcess::start_with_budget_at(
        &fixture,
        "invalid-ready",
        &[],
        invalid_ready.clone(),
        broken_db,
        READY_BUDGET,
        0,
    )
    .expect_err("invalid readiness must never be admitted");
    assert_eq!(
        failure.guard.pid(),
        failure.pid,
        "the retained guard must own the exact inspected child"
    );
    let status = failure
        .status
        .expect("the child must have exited before readiness");
    assert!(
        !status.success(),
        "a child that cannot open its store must exit unsuccessfully: {status}"
    );
    assert!(
        !Path::new(&format!("/proc/{}", failure.pid)).exists(),
        "the exited child pid {} must already be reaped",
        failure.pid
    );
    assert_eq!(
        fs::read(&invalid_ready).expect("invalid readiness readback"),
        invalid_body,
        "the child must not replace or accept invalid readiness"
    );

    // ---- Case 3: the bounded observation itself is a real wall-clock bound. ----
    //
    // A real child stuck in an unobservable kernel state cannot be produced
    // portably, so this one narrow path uses a test double: an observer that
    // never reports a terminal state. Every real-child case above still drives
    // the production reclamation path.
    let fake_pid = u32::MAX - 1;
    let window = Duration::from_millis(150);
    let wait_started = Instant::now();
    let error = reclaim_until_terminal(fake_pid, wait_started + window, || Ok(None))
        .expect_err("an observation that never reaches a terminal state must hit its deadline");
    let waited = wait_started.elapsed();
    assert!(
        waited >= window,
        "the bounded observation must consume its window before failing: {waited:?}"
    );
    assert!(
        waited < window + Duration::from_secs(1),
        "the bounded observation must not extend into a second cleanup window: {waited:?}"
    );
    assert!(
        error.to_string().contains("did not reach a terminal state"),
        "the deadline failure must be reported as a reclamation error: {error}"
    );

    // EINTR is not a terminal state: the observer is retried, and a real
    // terminal status still concludes reclamation.
    use std::os::unix::process::ExitStatusExt;
    let status = ExitStatus::from_raw(0);
    let mut polls = 0;
    let observed =
        reclaim_until_terminal(fake_pid, Instant::now() + Duration::from_secs(1), || {
            polls += 1;
            if polls < 3 {
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            } else {
                Ok(Some(status))
            }
        })
        .expect("interrupted observations must be retried");
    assert_eq!(observed, status);
    assert_eq!(
        polls, 3,
        "interrupted polls must not be mistaken for an exit"
    );

    // ---- Case 4: one forced signal for the whole reclamation window. ----
    //
    // A real child always dies to the first SIGKILL, so the failing window is
    // driven through the same state machine with a controllable target: its
    // signal fails once and its wait never reports a terminal state. The
    // explicit stop consumes the window; the retry a `Drop` performs must
    // neither signal again nor wait again.
    struct UnreclaimedTarget {
        signals: usize,
        observations: usize,
    }

    impl ReclaimTarget for UnreclaimedTarget {
        fn signal(&mut self) -> std::io::Result<()> {
            self.signals += 1;
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        }

        fn wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            self.observations += 1;
            Ok(None)
        }
    }

    let mut target = UnreclaimedTarget {
        signals: 0,
        observations: 0,
    };
    let mut window = ReclaimWindow::new(Instant::now(), Duration::from_millis(150));
    let error = window
        .reclaim(fake_pid, &mut target)
        .expect_err("an unobservable target must exhaust the cleanup window");
    assert!(
        error.signal_error.is_some(),
        "the failed signal must be reported: {error}"
    );
    assert_eq!(
        target.signals, 1,
        "the explicit forced stop must signal exactly once"
    );
    let observations_before_retry = target.observations;
    let retry = window
        .reclaim(fake_pid, &mut target)
        .expect_err("a spent window must not report an unobserved child as reaped");
    assert_eq!(
        target.signals, 1,
        "the retry a `Drop` performs must never signal a second time"
    );
    assert_eq!(
        target.observations - observations_before_retry,
        1,
        "the retry must not start a second wait beyond one non-blocking check"
    );
    assert!(
        retry.signal_error.is_none(),
        "the retry must not claim a new signal attempt: {retry}"
    );

    // ---- Case 5: the outer net reaps an exact child that already exited. ----
    //
    // A real harness child is spawned and killed before it can publish
    // readiness, but deliberately left unreaped by its owner, so `/proc` shows
    // the exact child as a zombie with an empty command line. The outer net
    // must recognise that state and reap that one pid instead of signalling a
    // process that has already terminated.
    let zombie_ready = fixture.root.join("ready-zombie.json");
    let HarnessChild { mut guard, .. } =
        spawn_harness_child(&fixture, "zombie", &fixture.db_path, &zombie_ready, &[], 0);
    let zombie_identity = ChildIdentity::read_witness(&fixture.root.join("identity-zombie.json"))
        .expect("the zombie control needs the spawn identity witness");
    let zombie_pid = guard.pid() as libc::pid_t;
    unsafe {
        libc::kill(zombie_pid, libc::SIGKILL);
    }
    let zombie_deadline = Instant::now() + RECLAIM_BUDGET;
    while zombie_identity.exact_state() != ExactChild::Zombie {
        assert!(
            Instant::now() < zombie_deadline,
            "the killed child must become a zombie of this parent"
        );
        std::thread::sleep(RECLAIM_POLL);
    }
    assert!(
        fs::read(format!("/proc/{zombie_pid}/cmdline")).is_ok_and(|cmdline| cmdline.is_empty()),
        "a zombie is exactly the state where the command line is empty"
    );
    zombie_identity.reclaim_if_exact();
    assert!(
        !Path::new(&format!("/proc/{zombie_pid}")).exists(),
        "the outer net must reap the exact exited child instead of signalling it"
    );
    // The retained owner handle observes the now-reaped pid through `try_wait`
    // and must report the failure instead of claiming a fresh signal or reap.
    assert!(
        guard.terminate().is_err(),
        "a child reaped elsewhere must not be reported as reaped by its owner"
    );

    // ---- Case 6: an exit between the identity stat and the command-line ----
    // read is still reaped, without a signal.
    //
    // The child is alive when the identity stat is taken and exits through the
    // hook before the command-line read. That window used to read as a lost
    // identity (empty `cmdline` against a pre-exit stat), so the outer net
    // skipped `waitpid` and left the zombie unreaped. The bounded re-read must
    // observe the same exact child in `Z` and reclaim it by waiting only.
    let exiting_ready = fixture.root.join("ready-exiting.json");
    let HarnessChild { mut guard, .. } = spawn_harness_child(
        &fixture,
        "exiting",
        &fixture.db_path,
        &exiting_ready,
        &[],
        0,
    );
    let exiting_pid = guard.pid();
    let exiting_identity = ChildIdentity::read_witness(&fixture.root.join("identity-exiting.json"))
        .expect("the exit-race control needs the spawn identity witness");
    assert_eq!(
        exiting_identity.pid, exiting_pid,
        "the witness must describe the exact spawned child"
    );
    assert_ne!(
        read_proc_stat(exiting_pid).map(|stat| stat.state),
        Some('Z'),
        "the exit-race child must still be running when its identity stat is taken"
    );
    let mut hook_calls = 0usize;
    let mut saw_empty_cmdline = false;
    let mut saw_matching_zombie = false;
    let mut after_first_stat = || {
        hook_calls += 1;
        unsafe {
            libc::kill(exiting_pid as libc::pid_t, libc::SIGKILL);
        }
        let deadline = Instant::now() + RECLAIM_BUDGET;
        loop {
            let zombie = read_proc_stat(exiting_pid).is_some_and(|stat| {
                stat.state == 'Z'
                    && stat.ppid == std::process::id()
                    && stat.start_time == exiting_identity.start_time
            });
            if zombie {
                saw_matching_zombie = true;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        saw_empty_cmdline = fs::read(format!("/proc/{exiting_pid}/cmdline"))
            .is_ok_and(|cmdline| cmdline.is_empty());
    };
    let mut signalled = 0usize;
    let mut record_signal = |_pid: libc::pid_t| signalled += 1;
    let mut counted_waits = 0usize;
    let mut count_wait = |_state: char| counted_waits += 1;
    exiting_identity.reclaim_if_exact_observed(
        &mut after_first_stat,
        &mut record_signal,
        &mut count_wait,
    );
    assert!(
        counted_waits > 0,
        "the outer net must wait for the exact child it just observed"
    );
    assert_eq!(
        hook_calls, 1,
        "the exit-race hook must run exactly once, between the identity stat and the command-line read"
    );
    assert!(
        saw_matching_zombie,
        "the exact child must be a zombie of this parent once the hook has killed it"
    );
    assert!(
        saw_empty_cmdline,
        "the exited child must be observed with an empty command line"
    );
    assert_eq!(
        signalled, 0,
        "an exact child that already exited must be reaped, never signalled"
    );
    assert!(
        !Path::new(&format!("/proc/{exiting_pid}")).exists(),
        "the outer net must wait/reap the exact exited child (pid {exiting_pid})"
    );
    assert!(
        guard.terminate().is_err(),
        "a child reaped by the outer net must not be reported as reaped by its owner"
    );

    // ---- Case 7: an identity that no longer matches is refused. ----
    //
    // The same observation order is armed with a witness whose spawn start time
    // cannot match the live child, so the stat identity proof fails before the
    // command-line read. The safety net must neither signal nor wait.
    let mismatch_ready = fixture.root.join("ready-mismatch.json");
    let HarnessChild { mut guard, .. } = spawn_harness_child(
        &fixture,
        "mismatch",
        &fixture.db_path,
        &mismatch_ready,
        &[],
        0,
    );
    let mismatch_pid = guard.pid();
    let real_identity = ChildIdentity::read_witness(&fixture.root.join("identity-mismatch.json"))
        .expect("the mismatch control needs the spawn identity witness");
    assert_eq!(real_identity.pid, mismatch_pid);
    let wrong_identity = ChildIdentity {
        pid: real_identity.pid,
        start_time: real_identity.start_time.saturating_add(1),
    };
    let mut reached_cmdline = false;
    let mut after_first_stat = || reached_cmdline = true;
    let mut signalled = 0usize;
    let mut record_signal = |_pid: libc::pid_t| signalled += 1;
    let mut waited = 0usize;
    let mut count_wait = |_state: char| waited += 1;
    wrong_identity.reclaim_if_exact_observed(
        &mut after_first_stat,
        &mut record_signal,
        &mut count_wait,
    );
    assert!(
        !reached_cmdline,
        "a stat failing the parent/start-time proof must be refused before the command-line read"
    );
    assert_eq!(signalled, 0, "a refused identity must never be signalled");
    assert_eq!(
        waited, 0,
        "a refused identity must never be waited for, not even once"
    );
    assert!(
        Path::new(&format!("/proc/{mismatch_pid}")).exists(),
        "a refused identity must leave the live child untouched"
    );
    assert!(
        guard
            .try_wait()
            .expect("the refused child must still be pollable")
            .is_none(),
        "the refused child must still be running and owned by this test"
    );
    guard
        .terminate()
        .expect("the owner must still reap its own live child");
    assert!(
        !Path::new(&format!("/proc/{mismatch_pid}")).exists(),
        "owner reclamation must remove the mismatched child"
    );

    // ---- Case 8: a live exact child with no command-line text is waited for
    // past the removed fixed re-read count, then reaped without a signal. ----
    //
    // Linux clears the argument vector in `exit_mm` and publishes `Z` only
    // later in `exit_notify`, so a fixed number of stat re-reads can run out
    // while the exact child is still alive. That transient cannot be held open
    // on demand, so this control uses the same kernel observation in its
    // reproducible form: a real child starts with empty `argv[0]` and blocks
    // on its stdin pipe. `/proc`
    // really reports a live non-`Z` child with no command-line text, and only
    // closing that pipe ends it.
    let (mut free_child, free_identity) = spawn_empty_cmdline_child(&fixture);
    let free_pid = free_child.pid();
    assert_eq!(
        free_identity.pid, free_pid,
        "the witness must describe the exact spawned child"
    );
    let mut free_stdin = Some(
        free_child
            .take_stdin()
            .expect("the helper owns its stdin pipe"),
    );
    let mut observed_states = Vec::new();
    let mut on_wait = |state: char| {
        observed_states.push(state);
        if observed_states.len() == FORMER_EXIT_RACE_REREADS + 2 {
            // Release the blocked child only after strictly more wait attempts
            // than the removed re-read budget ever made.
            free_stdin = None;
        }
    };
    let mut signalled = 0usize;
    let mut record_signal = |_pid: libc::pid_t| signalled += 1;
    let started = Instant::now();
    free_identity.reclaim_if_exact_observed(&mut || {}, &mut record_signal, &mut on_wait);
    let elapsed = started.elapsed();
    assert_eq!(
        signalled, 0,
        "a child without command-line text must be waited for, never signalled"
    );
    assert!(
        observed_states.len() > FORMER_EXIT_RACE_REREADS,
        "the fallback must keep waiting past the former {FORMER_EXIT_RACE_REREADS}-read give-up: {observed_states:?}"
    );
    assert!(
        observed_states
            .iter()
            .take(FORMER_EXIT_RACE_REREADS + 1)
            .all(|state| *state != 'Z'),
        "the exact child must stay non-terminal across more observations than the removed budget: {observed_states:?}"
    );
    assert!(
        !Path::new(&format!("/proc/{free_pid}")).exists(),
        "the fallback must reap the exact command-line-free child once it ends (pid {free_pid})"
    );
    assert!(
        elapsed < RECLAIM_BUDGET + Duration::from_secs(2),
        "the wait must stay inside its one absolute window: {elapsed:?}"
    );
    assert!(
        free_child.terminate().is_err(),
        "a child reaped by the outer net must not be reported as reaped by its owner"
    );

    // ---- Case 9: a matching child that never terminates still ends the wait
    // at the one absolute deadline. ----
    //
    // Same real observation, but the stdin pipe stays open, so the exact child
    // is still alive and non-terminal when the window expires. The wait must
    // return at that original deadline, not start another one, and must leave
    // the live child to its owner.
    let (mut stuck_child, stuck_identity) = spawn_empty_cmdline_child(&fixture);
    let stuck_pid = stuck_child.pid();
    let mut stuck_states = 0usize;
    let mut on_wait = |state: char| {
        assert_ne!(
            state, 'Z',
            "the stuck child must not become terminal during the window"
        );
        stuck_states += 1;
    };
    let started = Instant::now();
    stuck_identity.reclaim_if_exact_observed(&mut || {}, &mut |_| {}, &mut on_wait);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= RECLAIM_BUDGET,
        "a matching wait that never completes must consume the whole window before returning: {elapsed:?}"
    );
    assert!(
        elapsed < RECLAIM_BUDGET + Duration::from_secs(2),
        "a matching wait must return at the original window instead of starting another: {elapsed:?}"
    );
    assert!(
        stuck_states > FORMER_EXIT_RACE_REREADS,
        "the wait must observe the matching child repeatedly instead of giving up: {stuck_states}"
    );
    assert!(
        Path::new(&format!("/proc/{stuck_pid}")).exists(),
        "the deadline path must leave the still-running exact child to its owner (pid {stuck_pid})"
    );
    stuck_child
        .terminate()
        .expect("the owner must still reap its own live child after the deadline path");
    assert!(
        !Path::new(&format!("/proc/{stuck_pid}")).exists(),
        "owner reclamation must remove the timed-out child"
    );
}

/// Deterministic proof that the outer fallback never signals once its single
/// window is spent: the identity observation of a still-live exact child
/// advances the test-only monotonic clock to exactly the entry deadline, and
/// the only trustworthy refutation of a signal is that the process is still
/// alive and owned afterwards. This control also rejects a window opened
/// after the observation, which would land a full budget later.
#[cfg(unix)]
#[test]
fn gateway_fallback_refuses_sigkill_after_live_deadline() {
    use std::cell::Cell;
    use std::os::unix::process::CommandExt;

    let tick = Cell::new(Instant::now());
    let clock = || tick.get();

    // ---- Live at the first observation, window already spent. ----
    //
    // The identity stat still proves a live child of this test; the observation
    // hook then advances the clock to exactly the entry deadline. Signalling
    // here used to be reachable, and the only trustworthy refutation is that
    // the exact process is still alive and owned afterwards. Had the deadline
    // been opened after the observation, it would land a full budget later,
    // so this control also rejects a deferred window.
    //
    // `argv[0]` carries the harness entry so the identity proof sees `Live`,
    // while `/bin/sleep` keeps this control cheap enough not to compete with
    // the real-gateway cases for CPU.
    let mut live_command = Command::new("/bin/sleep");
    live_command
        .arg0(CHILD_ENTRY)
        .arg("60")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut live_child = ChildGuard::new(
        live_command
            .spawn()
            .expect("the deadline control needs a real live child"),
    );
    let live_pid = live_child.pid();
    let live_identity = ChildIdentity::capture(live_pid)
        .expect("the live deadline child must have a spawn identity");
    assert_eq!(live_identity.pid, live_pid);
    tick.set(Instant::now());
    let mut spend_the_window = || tick.set(tick.get() + RECLAIM_BUDGET);
    let mut signalled = 0usize;
    let mut record_signal = |_pid: libc::pid_t| signalled += 1;
    live_identity.reclaim_if_exact_with_clock(
        &clock,
        &mut spend_the_window,
        &mut record_signal,
        &mut |_state| {},
    );
    assert_eq!(
        signalled, 0,
        "an observation that spent the window must not record a signal attempt"
    );
    assert_eq!(
        live_child
            .try_wait()
            .expect("the live exact child must still be pollable"),
        None,
        "a window spent by the identity observation must never reach SIGKILL"
    );
    assert!(
        Path::new(&format!("/proc/{live_pid}")).exists(),
        "the exact child must still be alive and owned after the refused fallback (pid {live_pid})"
    );
    live_child
        .terminate()
        .expect("the owner must reap its still-live child after the refused fallback");
    assert!(
        !Path::new(&format!("/proc/{live_pid}")).exists(),
        "owner reclamation must remove the live child (pid {live_pid})"
    );
}

/// Deterministic proof that the outer fallback never waits once its single
/// window is spent: the first awaitable observation of a real zombie advances
/// the test-only monotonic clock to exactly the deadline, and the zombie must
/// stay unreaped under `/proc` until its exact owner collects it. A window
/// opened after the observation would remain unexpired and the `WNOHANG` wait
/// would reap it.
#[cfg(unix)]
#[test]
fn gateway_fallback_refuses_waitpid_after_wait_only_deadline() {
    use std::cell::Cell;

    let fixture = GatewayFixture::new("fallback-wait-only-deadline");
    let tick = Cell::new(Instant::now());
    let clock = || tick.get();

    // ---- A matched wait-only child at the expired boundary. ----
    //
    // The exact child has really exited and is a zombie of this test. The
    // first awaitable observation consumes the window, so the fallback must
    // return without reaping it: the zombie is still under `/proc`, and its
    // owner performs the only reap. A deferred window would stay unexpired
    // here, and the WNOHANG wait would reap the zombie immediately.
    let (mut zombie_child, zombie_identity) = spawn_empty_cmdline_child(&fixture);
    let zombie_pid = zombie_child.pid();
    drop(
        zombie_child
            .take_stdin()
            .expect("the helper owns its stdin pipe"),
    );
    let zombie_deadline = Instant::now() + RECLAIM_BUDGET;
    loop {
        let zombie = read_proc_stat(zombie_pid).is_some_and(|stat| {
            stat.state == 'Z'
                && stat.ppid == std::process::id()
                && stat.start_time == zombie_identity.start_time
        });
        if zombie {
            break;
        }
        assert!(
            Instant::now() < zombie_deadline,
            "the released helper must become a zombie of this test"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    tick.set(Instant::now());
    let mut awaited_states = Vec::new();
    let mut first_observation_spends = |state: char| {
        awaited_states.push(state);
        tick.set(tick.get() + RECLAIM_BUDGET);
    };
    zombie_identity.reclaim_if_exact_with_clock(
        &clock,
        &mut || {},
        &mut |_| {},
        &mut first_observation_spends,
    );
    assert_eq!(
        awaited_states,
        vec!['Z'],
        "the fallback must observe the exact zombie once before the window expires"
    );
    let stat = read_proc_stat(zombie_pid)
        .expect("the zombie must stay unreaped when the fallback returns at the deadline");
    assert_eq!(
        stat.state, 'Z',
        "the exact child must still be terminal-but-unreaped after the refused wait"
    );
    assert!(
        Path::new(&format!("/proc/{zombie_pid}")).exists(),
        "the expired fallback must not reap the zombie it had not yet waited for (pid {zombie_pid})"
    );
    let status = zombie_child
        .try_wait()
        .expect("the retained owner must still be able to reap its zombie")
        .expect("the zombie must still be held by its owner");
    assert!(
        status.success(),
        "the helper exits cleanly on stdin EOF: {status}"
    );
    assert!(
        !Path::new(&format!("/proc/{zombie_pid}")).exists(),
        "owner reclamation must remove the wait-only child (pid {zombie_pid})"
    );
}

/// `/health/detailed` publishes `{"source": {"kind", "hash",
/// "deprecated_override"}}` from the installed runner's native metadata. Both
/// real processes must report the bundled kind they actually compiled.
fn assert_bundled_source(health: &Value, which: &str) {
    let source = health.get("source").unwrap_or_else(|| {
        panic!("the {which} Gateway health must publish source facts: {health}")
    });
    assert_eq!(
        source["kind"],
        json!("bundled"),
        "the {which} Gateway must run the embedded bundled RSS resource: {health}"
    );
    assert!(
        source["hash"].as_str().is_some_and(|hash| !hash.is_empty()),
        "the {which} Gateway must report the installed runner snapshot digest: {health}"
    );
    assert_eq!(
        source["deprecated_override"],
        json!(false),
        "the bundled selection must not be a deprecated override: {health}"
    );
}

fn assert_persisted_workspace(session: &Value, fixture: &GatewayFixture) {
    let workspace = &session["session"]["workspace"];
    assert_eq!(
        workspace["selector"],
        json!("name:project"),
        "the trusted workspace binding must survive the restart: {session}"
    );
    let canonical = workspace["canonical_path"]
        .as_str()
        .expect("persisted canonical workspace path");
    assert_eq!(
        Path::new(canonical),
        fixture.workspace.as_path(),
        "the reopened binding must resolve to the same trusted workspace"
    );
}

#[cfg(target_os = "linux")]
fn latest_peer_pid(fixture: &GatewayFixture) -> u64 {
    peer_events(fixture)
        .iter()
        .rev()
        .find(|event| event["event"] == "process/spawn")
        .and_then(|event| event["data"]["pid"].as_u64())
        .expect("observed real ACP peer PID")
}

#[cfg(target_os = "linux")]
fn assert_latest_peer_reaped(fixture: &GatewayFixture) {
    let pid = latest_peer_pid(fixture);
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "ACP peer still exists after the result"
    );
}

#[cfg(target_os = "linux")]
async fn exercise_acp_controls(
    gateway: &mut GatewayProcess,
    fixture: &GatewayFixture,
    session: &str,
    fresh_session: &str,
    controls: &[FixtureRun; 5],
    invalid: &FixtureRun,
) {
    gateway.install_run_provider(&controls[0].key).await;
    let denied = admit_run(gateway, session, "Deny this call at the human challenge").await;
    decide_delegation(gateway, fixture, &denied, &controls[0], 3, "denied", true).await;
    let terminal = gateway.observe_terminal(&denied, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.completed");
    assert_eq!(terminal.output, "runner saw denied: ");
    assert_eq!(peer_spawns(fixture), 3);

    gateway.install_run_provider(&invalid.key).await;
    let wrong = admit_run(gateway, session, "Send an additional untrusted argument").await;
    let terminal = gateway.observe_terminal(&wrong, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.failed");
    assert!(
        terminal.error.contains("acp_arguments_invalid"),
        "wrong rejection: {}",
        terminal.error
    );
    assert_eq!(peer_spawns(fixture), 3);

    fs::write(fixture.root.join("caps"), "load").expect("select fixture load-only capability");
    gateway.install_run_provider(&controls[1].key).await;
    let loaded = admit_run(gateway, session, "Continue with load-only capability").await;
    decide_delegation(gateway, fixture, &loaded, &controls[1], 3, "approved", true).await;
    let terminal = gateway.observe_terminal(&loaded, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.completed");
    assert_eq!(
        terminal.output,
        "runner saw completed: ctx=3;reply=external-reply"
    );
    let loaded_requests = transcript_requests(fixture, "second", &controls[1].key);
    let result = acp_result(
        &loaded_requests[1]["request"],
        controls[1].acp_call.as_ref().unwrap()["id"]
            .as_str()
            .unwrap(),
    );
    assert!(!result.to_string().contains("history-replay-excluded"));
    assert_eq!(
        peer_events(fixture)
            .iter()
            .filter(|event| event["event"] == "session/load")
            .count(),
        1
    );
    assert_latest_peer_reaped(fixture);

    gateway.install_run_provider(&controls[2].key).await;
    let stopped = admit_run(gateway, session, "Stop a pending external prompt").await;
    decide_delegation(
        gateway,
        fixture,
        &stopped,
        &controls[2],
        4,
        "approved",
        true,
    )
    .await;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if peer_events(fixture).iter().any(|event| {
            event["event"] == "session/prompt"
                && event["data"]["prompt"][0]["text"] == "hold this prompt"
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "peer never reached the held prompt"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let pid = latest_peer_pid(fixture);
    assert!(
        Path::new(&format!("/proc/{pid}")).exists(),
        "stopped peer must actually be alive"
    );
    let (status, _) = gateway
        .request("POST", &format!("/v1/runs/{stopped}/stop"), None)
        .await
        .expect("stop live parent run");
    assert_eq!(status, 200);
    assert_eq!(
        gateway.observe_terminal(&stopped, HTTP_BUDGET).await.event,
        "run.cancelled"
    );
    assert_latest_peer_reaped(fixture);
    assert_eq!(peer_spawns(fixture), 5);

    gateway.install_run_provider(&controls[3].key).await;
    let fenced = admit_run(gateway, session, "Refuse reuse of the interrupted pin").await;
    decide_delegation(gateway, fixture, &fenced, &controls[3], 5, "approved", true).await;
    let terminal = gateway.observe_terminal(&fenced, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.completed");
    let requests = transcript_requests(fixture, "second", &controls[3].key);
    let block = acp_result(
        &requests[1]["request"],
        controls[3].acp_call.as_ref().unwrap()["id"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(block["error"]["code"], "acp_session_indeterminate");
    assert_eq!(peer_spawns(fixture), 5);

    create_session(gateway, fresh_session).await;
    bind_workspace(gateway, fresh_session).await;
    gateway.install_run_provider(&controls[4].key).await;
    let fresh = admit_run(gateway, fresh_session, "Use a clean main session").await;
    decide_delegation(gateway, fixture, &fresh, &controls[4], 5, "approved", false).await;
    let terminal = gateway.observe_terminal(&fresh, HTTP_BUDGET).await;
    assert_eq!(terminal.event, "run.completed");
    assert_eq!(
        terminal.output,
        "runner saw completed: ctx=0;reply=external-reply"
    );
    assert_eq!(peer_spawns(fixture), 6);
    assert_latest_peer_reaped(fixture);
    println!(
        "ACP controls: denied_zero_spawn=true extra_argument_rejected=true load_replay_excluded=true stopped_peer_reaped=true interrupted_pin_fenced=true fresh_session_completed=true"
    );
}

#[cfg(target_os = "linux")]
async fn exercise_acp_budgets(
    gateway: &mut GatewayProcess,
    fixture: &GatewayFixture,
    session: &str,
    runs: &[FixtureRun; 3],
) {
    for (index, turn) in runs.iter().enumerate() {
        let prior_spawns = 6 + index.saturating_sub(1);
        gateway.install_run_provider(&turn.key).await;
        let run_id = admit_run(gateway, session, "Exercise the admitted result budget").await;
        if index == 0 {
            let terminal = gateway.observe_terminal(&run_id, HTTP_BUDGET).await;
            assert_eq!(terminal.event, "run.failed");
            assert!(terminal.error.contains("acp_delegation_budget"));
            assert_eq!(peer_spawns(fixture), prior_spawns);
            continue;
        }
        decide_delegation(
            gateway,
            fixture,
            &run_id,
            turn,
            prior_spawns,
            "approved",
            true,
        )
        .await;
        let terminal = gateway.observe_terminal(&run_id, HTTP_BUDGET).await;
        assert_eq!(terminal.event, "run.completed");
        let requests = transcript_requests(fixture, "second", &turn.key);
        let block = acp_result(
            &requests[1]["request"],
            turn.acp_call.as_ref().unwrap()["id"].as_str().unwrap(),
        );
        assert!(block.to_string().len() <= turn.output_budget.unwrap() as usize);
        assert_eq!(block["result"]["text"], if index == 1 { "" } else { "ct" });
        assert_eq!(block["result"]["truncated"], true);
        assert_eq!(peer_spawns(fixture), prior_spawns + 1);
        assert_latest_peer_reaped(fixture);
    }
    println!(
        "ACP result budgets: below_minimum_zero_spawn=true minimum_empty_prefix=true above_minimum_bounded_prefix=true"
    );
}
