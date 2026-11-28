//! Stable ACP v1 proxy transport.
//!
//! The public `rustscript-agent acp proxy` process serves ordinary ACP v1 to a
//! client and drives one downstream ACP harness process. It is a two-role
//! facade: an `Agent` connection toward the client and a `Client` connection
//! toward the harness, joined by SDK dispatch/response routing. The local
//! transport adapter bounds byte and request admission; the SDK owns JSON-RPC.
//!
//! # Ordering
//!
//! Every forwarded request selects the SDK's ordered response callback before
//! it is published. The callback only records the typed result and enqueues a
//! constant-sized ticket; the single bridge task answers the pending
//! responder. A peer response therefore always reaches the destination before
//! a later inbound notification that the peer wrote after it, in both
//! directions. The callback never waits for network I/O or later messages.
//!
//! # Shutdown
//!
//! One absolute deadline starts at the first shutdown cause (client EOF, a
//! termination signal, an observed driver failure, or a readiness failure) and
//! is published to the supervising task immediately, independently of the
//! later request to close the downstream stdin. Shutdown is explicit:
//!
//! 1. admission closes (handlers and bridge refuse new forwarded work);
//! 2. the traffic accepted before the cause is fenced and forwarded in wire
//!    order, so queued permission answers and notifications are not overtaken
//!    by synthetic cancellations or settlement fallbacks;
//! 3. every live session is cancelled once. A `session/new`, `session/load`
//!    or `session/resume` whose successful completion is processed during
//!    shutdown is registered and cancelled, then refused with the fixed
//!    correlated `proxy_shutting_down` error: the SDK notification route only
//!    admits a cancellation to its queue and cannot prove the harness
//!    application received it;
//! 4. in-flight requests settle at their own queued `Settle` events until the
//!    registry is empty or the shared settle deadline expires. One finite
//!    producer-side cutoff then freezes both queues: remaining entries receive
//!    one fixed typed error in acceptance order, and a callback that loses the
//!    cutoff race cannot install a result outside its event;
//! 5. the downstream close request lets the SDK close the harness stdin, and
//!    the upstream foreground returns success so the SDK's physical finish
//!    contract drains and flushes the client-facing sink.
//!
//! The proxy owns both bridge queue receivers for the whole supervisor run;
//! the client-facing foreground and the bridge only borrow them. The
//! supervisor owns the two connection drivers. Both drivers are released
//! downstream-first, so the owned harness group is escalated before either
//! backlog can be disposed, even when a foreground returned early from its own
//! deadline check. A clean semantic cause is reported as a clean disposition
//! only when the client-facing driver returned success, was not forced down by
//! the hard deadline, and left no accepted prefix queued or pending; a
//! returned transport error, an abandoned prefix, or a forced drop is the fixed
//! transport failure. Accepted work and fallbacks run in small batches that
//! yield, so a continuously ready queue cannot starve either the supervisor or
//! the deadline check. A startup that never reaches the bridge seals both
//! producer directions before it settles and samples the residual queues;
//! there is no bridge consumer that could drain an event dispatched after that
//! snapshot.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_client_protocol::v1::{ConnectionTo, Responder};
use agent_client_protocol::{
    Agent, CONNECTION_TERMINATED_REASON, Client, ConnectionTermination, Error, UntypedMessage,
    is_incoming_transport_closed,
};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::yield_now;
use tokio::time::{Instant, sleep_until, timeout};

use super::config::AcpProxyConfig;
#[path = "wire.rs"]
mod wire;
use wire::{ChildIo, HarnessChild, Peer, WirePolicy, bounded_transport};

/// Bound on waiting for the downstream connection to become usable. This is a
/// startup bound, not a shutdown grace period.
const HARNESS_READY_TIMEOUT: Duration = Duration::from_secs(15);
/// Absolute budget from the first shutdown cause until the proxy must be
/// gone. Every phase shares this deadline.
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);
/// Part of [`SHUTDOWN_BUDGET`] the bridge may spend waiting for settlements
/// from the harness before it falls back to fixed errors.
const SHUTDOWN_SETTLE_BUDGET: Duration = Duration::from_secs(3);
/// Number of queued events one pump pass forwards before yielding to the
/// supervisor and re-checking the absolute deadline.
const QUEUE_BATCH: usize = 32;
/// Reason used when the proxy stops admitting work before it reaches the peer.
const PROXY_SHUTTING_DOWN_REASON: &str = "proxy_shutting_down";
const RUSTSCRIPT_MCP_NAME: &str = "rustscript-tools";
// ACP v1 has no session-close operation; keep live IDs until proxy shutdown.
const MAX_LIVE_SESSIONS: usize = 32;

/// Clean ways the proxy itself stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyDisposition {
    /// The client closed its input; the owned harness was terminated.
    ClientEof,
    /// A termination signal arrived; the owned harness was terminated.
    Signal,
}

/// Fixed proxy failures. No variant carries peer-provided text, so the CLI can
/// print the code without ever surfacing a harness stderr tail or argv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcpProxyError {
    /// The downstream harness stopped while the proxy was serving.
    HarnessExited,
    /// The downstream connection could not be established or readied.
    HarnessUnavailable,
    /// A protocol/transport failure while the client side was still active.
    Transport,
}

impl AcpProxyError {
    /// Stable diagnostic code suitable for stderr.
    pub const fn code(self) -> &'static str {
        match self {
            Self::HarnessExited => "acp_harness_exited",
            Self::HarnessUnavailable => "acp_harness_unavailable",
            Self::Transport => "acp_proxy_failed",
        }
    }
}

impl std::fmt::Display for AcpProxyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for AcpProxyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminationCause {
    ClientEof,
    Signal,
    HarnessExited,
    HarnessUnavailable,
    Transport,
}

/// Why the bridge itself stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BridgeFailure {
    HarnessClosed,
    Transport,
}

impl BridgeFailure {
    fn cause(self) -> TerminationCause {
        match self {
            Self::HarnessClosed => TerminationCause::HarnessExited,
            Self::Transport => TerminationCause::Transport,
        }
    }
}

#[derive(Clone, Copy)]
struct ShutdownState {
    cause: TerminationCause,
    started: Instant,
}

/// The first shutdown cause plus the one absolute deadline every phase shares.
///
/// The deadline and the downstream-close request travel on separate watches:
/// the supervisor must observe the deadline the instant the cause is claimed,
/// while the harness must stay writable until accepted traffic and
/// cancellations have been forwarded. Claiming therefore records the deadline
/// immediately, and only [`Self::publish_close`] asks the drivers to wind down.
#[derive(Clone)]
struct Shutdown {
    state: Arc<Mutex<Option<ShutdownState>>>,
    deadline: watch::Sender<Option<Instant>>,
    close: watch::Sender<bool>,
    /// Set when shutdown stopped before the frozen prefix was fully delivered.
    /// A residual is never reported as a clean disposition.
    residual: Arc<AtomicBool>,
}

impl Shutdown {
    fn new() -> Self {
        let (deadline, _receiver) = watch::channel(None);
        let (close, _receiver) = watch::channel(false);
        Self {
            state: Arc::new(Mutex::new(None)),
            deadline,
            close,
            residual: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Claim the first cause and publish its absolute deadline to the
    /// supervisor immediately. The downstream close request is deliberately
    /// not part of this step.
    fn claim(&self, cause: TerminationCause) -> bool {
        let started = {
            let mut slot = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if slot.is_some() {
                return false;
            }
            let started = Instant::now();
            *slot = Some(ShutdownState { cause, started });
            started
        };
        self.deadline.send_replace(Some(started + SHUTDOWN_BUDGET));
        true
    }

    /// Ask both drivers to stop accepting traffic and drain. This is the only
    /// signal that lets the downstream foreground close the harness stdin.
    fn publish_close(&self) {
        self.close.send_replace(true);
    }

    /// Record the first cause and request the downstream close. Used when a
    /// whole driver has already finished, so no settlement can be forwarded.
    fn request(&self, cause: TerminationCause) -> bool {
        let claimed = self.claim(cause);
        self.publish_close();
        claimed
    }

    fn state(&self) -> Option<ShutdownState> {
        *self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn cause(&self) -> Option<TerminationCause> {
        self.state().map(|state| state.cause)
    }

    fn is_closing(&self) -> bool {
        self.state().is_some()
    }

    /// The instant after which the bridge must stop waiting for settlements.
    fn drain_deadline(&self) -> Instant {
        let started = self
            .state()
            .map(|state| state.started)
            .unwrap_or_else(Instant::now);
        started + SHUTDOWN_SETTLE_BUDGET
    }

    /// The absolute instant at which every driver is dropped.
    fn hard_deadline(&self) -> Instant {
        let started = self
            .state()
            .map(|state| state.started)
            .unwrap_or_else(Instant::now);
        started + SHUTDOWN_BUDGET
    }

    fn subscribe_deadline(&self) -> watch::Receiver<Option<Instant>> {
        self.deadline.subscribe()
    }

    fn subscribe_close(&self) -> watch::Receiver<bool> {
        self.close.subscribe()
    }

    /// Record that shutdown stopped with accepted work still queued or pending.
    fn record_residual(&self, residual: bool) {
        if residual {
            self.residual.store(true, Ordering::Release);
        }
    }

    /// Whether any accepted prefix was abandoned instead of settled.
    fn residual(&self) -> bool {
        self.residual.load(Ordering::Acquire)
    }
}

/// One predicate over an absolute shutdown deadline.
///
/// Production compares only the monotonic clock. Unit tests can force this
/// predicate after an upstream poll has already started, so a deadline
/// crossing is exercised deterministically without sleeping on wall time.
fn deadline_reached(stop: Instant) -> bool {
    #[cfg(test)]
    if test_deadline::passed() {
        return true;
    }
    Instant::now() >= stop
}

#[cfg(test)]
mod test_deadline {
    use std::cell::Cell;

    thread_local! {
        static PASSED: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn passed() -> bool {
        PASSED.with(Cell::get)
    }

    pub(super) fn set(passed: bool) {
        PASSED.with(|flag| flag.set(passed));
    }

    /// Resets the thread-local crossing when the owning test unwinds.
    pub(super) struct ResetOnDrop;

    impl Drop for ResetOnDrop {
        fn drop(&mut self) {
            set(false);
        }
    }

    pub(super) fn reset_on_drop() -> ResetOnDrop {
        set(false);
        ResetOnDrop
    }
}

/// One accepted request whose responder is owned by the bridge until exactly
/// one terminal outcome is delivered.
struct PendingEntry {
    method: String,
    /// `session/load` and `session/resume` name the session in the request;
    /// their v1 responses carry no session id.
    requested_session: Option<String>,
    direction: Direction,
    setup_slot: Option<SessionSlot>,
    /// Test-only count of selection visits. Production builds do not carry
    /// it; the traversal tests use it to prove a sweep never probes an entry
    /// of the opposite direction or re-visits one it already selected.
    #[cfg(test)]
    visits: AtomicU64,
    state: Mutex<PendingState>,
}

struct PendingState {
    outcome: Option<Result<Value, Error>>,
    responder: Option<Responder<Value>>,
    finalized: bool,
}

impl PendingEntry {
    fn new(
        method: String,
        requested_session: Option<String>,
        direction: Direction,
        responder: Responder<Value>,
    ) -> Self {
        Self {
            method,
            requested_session,
            direction,
            setup_slot: None,
            #[cfg(test)]
            visits: AtomicU64::new(0),
            state: Mutex::new(PendingState {
                outcome: None,
                responder: Some(responder),
                finalized: false,
            }),
        }
    }

    /// Test-only observation hook for ordered-map selection. Called once per
    /// entry the sweep actually visits, so a test can distinguish a bounded
    /// front-of-map walk from a full-map filter.
    #[cfg(test)]
    fn record_visit(&self) {
        self.visits.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(not(test))]
    fn record_visit(&self) {}

    #[cfg(test)]
    fn visit_count(&self) -> u64 {
        self.visits.load(Ordering::Relaxed)
    }

    /// Record the typed peer result. Returns `false` when a shutdown sweep
    /// already finalized the entry, so a late response cannot duplicate it.
    fn complete(&self, result: Result<Value, Error>) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.finalized || state.outcome.is_some() {
            return false;
        }
        state.outcome = Some(result);
        true
    }

    /// True when the recorded outcome is the SDK's own clean-EOF failure for a
    /// request the client can no longer answer. That failure must not be
    /// forwarded before shutdown's synthetic cancellations.
    fn is_clean_eof_failure(&self) -> bool {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        matches!(&state.outcome, Some(Err(error)) if is_incoming_transport_closed(error))
    }

    /// Remove the one outcome and responder, substituting `fallback` only when
    /// no peer result was recorded. The entry can be finalized once.
    fn finalize(&self, fallback: Error) -> Option<(Result<Value, Error>, Responder<Value>)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.finalized {
            return None;
        }
        state.finalized = true;
        if state.outcome.is_none() {
            state.outcome = Some(Err(fallback));
        }
        let outcome = state.outcome.take()?;
        let responder = state.responder.take()?;
        Some((outcome, responder))
    }

    /// Take the responder and install the fixed fallback unconditionally.
    ///
    /// Used by the post-cutoff sweep: a recorded outcome whose `Settle` event
    /// was not part of the frozen prefix must not be delivered as if it had
    /// been, so the sweep never consults `outcome`.
    fn finalize_fallback(
        &self,
        fallback: Error,
    ) -> Option<(Result<Value, Error>, Responder<Value>)> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.finalized {
            return None;
        }
        state.finalized = true;
        let responder = state.responder.take()?;
        Some((Err(fallback), responder))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// The request travels harness -> client; its responder writes to the
    /// harness.
    ToClient,
    /// The request travels client -> harness; its responder writes to the
    /// client.
    ToHarness,
}

/// Every accepted forwarded request, keyed by ticket inside one ordered map
/// per direction. Only the bridge removes entries, so the final enqueue cannot
/// be missed by a racing counter. Tickets are globally monotonic, so iterating
/// one direction's map is acceptance order for that direction.
#[derive(Default)]
struct PendingRegistry {
    next_id: AtomicU64,
    entries: Mutex<PendingEntries>,
}

#[derive(Default)]
struct PendingEntries {
    to_client: BTreeMap<u64, Arc<PendingEntry>>,
    to_harness: BTreeMap<u64, Arc<PendingEntry>>,
}

impl PendingEntries {
    fn by_direction_mut(&mut self, direction: Direction) -> &mut BTreeMap<u64, Arc<PendingEntry>> {
        match direction {
            Direction::ToClient => &mut self.to_client,
            Direction::ToHarness => &mut self.to_harness,
        }
    }
}

/// One finalized request on its way back to the peer that asked.
type PendingDelivery = (Arc<PendingEntry>, Result<Value, Error>, Responder<Value>);

impl PendingRegistry {
    fn insert(&self, entry: PendingEntry) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let direction = entry.direction;
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .by_direction_mut(direction)
            .insert(id, Arc::new(entry));
        id
    }

    fn get(&self, id: u64) -> Option<Arc<PendingEntry>> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries
            .to_client
            .get(&id)
            .or_else(|| entries.to_harness.get(&id))
            .cloned()
    }

    /// Take the entry and its single outcome. `fallback` runs only when no
    /// peer result was recorded before the cutoff.
    fn deliver(&self, id: u64, fallback: impl FnOnce(&str) -> Error) -> Option<PendingDelivery> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = match entries.to_client.remove(&id) {
            Some(entry) => entry,
            None => entries.to_harness.remove(&id)?,
        };
        let (outcome, responder) = entry.finalize(fallback(&entry.method))?;
        Some((entry, outcome, responder))
    }

    /// Remove at most `limit` entries travelling in `direction`, in acceptance
    /// order, and give each one the fixed fallback.
    ///
    /// This is the unordered sweep used only after the producer-side cutoff:
    /// it deliberately does not read a recorded peer outcome, because a result
    /// may only be delivered at its own queued `Settle` event. The sweep walks
    /// only `direction`'s ordered map, so a batch visits at most `limit`
    /// eligible entries regardless of how large the opposite backlog is, and
    /// removal is logarithmic per selected ticket.
    fn take_direction_batch(
        &self,
        direction: Direction,
        limit: usize,
        fallback: impl Fn(&str) -> Error,
    ) -> Vec<PendingDelivery> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let map = entries.by_direction_mut(direction);
        let ids: Vec<u64> = map
            .iter()
            .take(limit)
            .map(|(id, entry)| {
                entry.record_visit();
                *id
            })
            .collect();
        ids.into_iter()
            .filter_map(|id| {
                let entry = map.remove(&id)?;
                let (outcome, responder) = entry.finalize_fallback(fallback(&entry.method))?;
                Some((entry, outcome, responder))
            })
            .collect()
    }

    fn is_empty(&self) -> bool {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        entries.to_client.is_empty() && entries.to_harness.is_empty()
    }
}

/// The single linearization point shared by every queue producer and the
/// shutdown cutoff.
///
/// Peer dispatch handlers and ordered response callbacks append while holding
/// this lock, and [`Self::freeze`] appends the two `Fence` markers while
/// holding it. The markers therefore split each queue exactly into the prefix
/// accepted before the cutoff and everything published after it. A callback
/// that loses the race does not record its result at all, so the fixed sweep
/// is the only possible answer for that ticket.
#[derive(Clone)]
struct Publication {
    state: Arc<Mutex<PublicationState>>,
    pending: Arc<PendingRegistry>,
    wire: WirePolicy,
    to_downstream: mpsc::UnboundedSender<ToDownstream>,
    to_upstream: mpsc::UnboundedSender<ToUpstream>,
}

#[derive(Default)]
struct PublicationState {
    frozen: bool,
    fence: u64,
}

impl Publication {
    fn new(
        pending: Arc<PendingRegistry>,
        to_downstream: mpsc::UnboundedSender<ToDownstream>,
        to_upstream: mpsc::UnboundedSender<ToUpstream>,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(PublicationState::default())),
            pending,
            wire: WirePolicy::default(),
            to_downstream,
            to_upstream,
        }
    }

    /// Append one admitted event unless the cutoff already froze the prefix.
    /// On refusal the event is handed back so a request can still be answered
    /// with a fixed typed error.
    fn admit_to_downstream(&self, event: ToDownstream) -> Result<(), ToDownstream> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.frozen {
            return Err(event);
        }
        self.to_downstream.send(event).map_err(|error| error.0)
    }

    fn admit_to_upstream(&self, event: ToUpstream) -> Result<(), ToUpstream> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.frozen {
            return Err(event);
        }
        self.to_upstream.send(event).map_err(|error| error.0)
    }

    /// Record a peer result and publish its ordered `Settle` ticket as one
    /// step. A callback that arrives after the cutoff is ignored: its ticket
    /// cannot be part of the frozen prefix, so the fixed fallback owns it.
    /// The frozen check and the ticket append happen under the same lock as
    /// [`Self::freeze`], so a losing callback can neither install a result nor
    /// append an event behind the marker.
    fn complete_upstream(&self, id: u64, result: Result<Value, Error>) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.frozen {
            return;
        }
        if let Some(entry) = self.pending.get(id)
            && entry.complete(result)
        {
            let _ = self.to_upstream.send(ToUpstream::Settle { id });
        }
    }

    fn complete_downstream(&self, id: u64, result: Result<Value, Error>) {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.frozen {
            return;
        }
        if let Some(entry) = self.pending.get(id)
            && entry.complete(result)
        {
            let _ = self.to_downstream.send(ToDownstream::Settle { id });
        }
    }

    /// Close both producer directions without appending wire-order markers.
    ///
    /// Readiness exits never establish a bridge consumer, so no drain can
    /// consume a `Fence` event. Sealing still uses the same linearization lock
    /// as every admission and completion callback: an event that loses the
    /// race is handed back to its producer, and the following residual
    /// snapshot is final.
    fn seal(&self) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::seal_locked(&mut state)
    }

    /// The one cutoff primitive shared by the readiness seal and the ordered
    /// bridge freeze. Returns `false` when a cutoff already happened.
    fn seal_locked(state: &mut PublicationState) -> bool {
        if state.frozen {
            return false;
        }
        state.frozen = true;
        true
    }

    /// Close the accepted prefixes and return the marker id, or `None` when a
    /// cutoff already happened.
    fn freeze(&self) -> Option<u64> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !Self::seal_locked(&mut state) {
            return None;
        }
        state.fence += 1;
        let fence = state.fence;
        // Both markers are appended under the same lock, so a producer cannot
        // slip an event into either queue between the two freezes.
        let _ = self.to_downstream.send(ToDownstream::Fence { id: fence });
        let _ = self.to_upstream.send(ToUpstream::Fence { id: fence });
        Some(fence)
    }
}

/// Session IDs observed in successful `session/new`, `session/load`, and
/// `session/resume` responses. Shutdown uses them to cancel active downstream
/// sessions before closing the downstream stdin, and a session is cancelled at
/// most once even when its setup succeeds during shutdown.
#[derive(Clone, Default)]
struct SessionRegistry {
    buckets: Arc<Mutex<SessionBuckets>>,
}

#[derive(Default)]
struct SessionBuckets {
    live: HashSet<String>,
    reserved_new: usize,
    reserved_named: HashMap<String, usize>,
    cancelled: HashSet<String>,
    /// Sessions observed live and not yet marked for cancellation, in stable
    /// id order. A cancellation consumes from this set instead of rescanning
    /// `live`, so already-cancelled sessions are never replayed.
    outstanding: BTreeSet<String>,
    /// Test-only count of sessions examined by `begin_cancellations`. A
    /// bounded consume visits exactly the ids it returns.
    #[cfg(test)]
    scanned: u64,
}

/// Held by an in-flight setup until its terminal answer. Failure to publish,
/// peer error, and shutdown fallback all release via the same ownership path.
struct SessionSlot {
    registry: SessionRegistry,
    name: Option<String>,
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        let mut buckets = self
            .registry
            .buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(name) = &self.name {
            // A successful setup already made this name live and released
            // the shared reservation for all setups using that name.
            if let Some(count) = buckets.reserved_named.get_mut(name) {
                *count -= 1;
                if *count == 0 {
                    buckets.reserved_named.remove(name);
                }
            }
        } else {
            buckets.reserved_new -= 1;
        }
    }
}

impl SessionRegistry {
    fn reserve(&self, name: Option<&str>) -> Result<Option<SessionSlot>, ()> {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let slot = || SessionSlot {
            registry: self.clone(),
            name: name.map(str::to_owned),
        };
        if let Some(name) = name {
            if buckets.live.contains(name) {
                return Ok(None);
            }
            if let Some(count) = buckets.reserved_named.get_mut(name) {
                *count += 1;
                return Ok(Some(slot()));
            }
        }
        if buckets.live.len() + buckets.reserved_new + buckets.reserved_named.len()
            >= MAX_LIVE_SESSIONS
        {
            return Err(());
        }
        if let Some(name) = name {
            buckets.reserved_named.insert(name.to_owned(), 1);
        } else {
            buckets.reserved_new += 1;
        }
        Ok(Some(slot()))
    }

    /// Record a successfully answered session setup request.
    ///
    /// `session/new` carries the assigned id in the response. The v1
    /// `session/load` and `session/resume` responses carry no id, so the
    /// request's own `sessionId` names the live session. Returns the observed
    /// id for a setup method so the caller can cancel it before reporting the
    /// success during shutdown; non-setup responses return `None`.
    fn observe(
        &self,
        method: &str,
        requested_session: Option<&str>,
        result: &Value,
    ) -> Option<String> {
        let session_id = match method {
            "session/new" => result
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_owned),
            "session/load" | "session/resume" => requested_session.map(str::to_owned),
            _ => None,
        }?;
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        buckets.reserved_named.remove(&session_id);
        if buckets.live.insert(session_id.clone()) && !buckets.cancelled.contains(&session_id) {
            buckets.outstanding.insert(session_id.clone());
        }
        Some(session_id)
    }

    /// Mark `session_id` as cancelled. Returns `false` when it already was, so
    /// a synthetic cancellation is sent exactly once.
    fn begin_cancel(&self, session_id: &str) -> bool {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buckets.cancelled.insert(session_id.to_owned()) {
            buckets.outstanding.remove(session_id);
            true
        } else {
            false
        }
    }

    /// Consume up to `limit` outstanding sessions and return them.
    ///
    /// The outstanding set is drained, not filtered: a batch examines only the
    /// ids it removes, so already-cancelled sessions are never rescanned and a
    /// poll costs at most [`QUEUE_BATCH`] logarithmic removals. An id observed
    /// again after its cancellation is not re-inserted, so a repeated
    /// successful setup cannot re-arm a second synthetic cancellation.
    fn begin_cancellations(&self, limit: usize) -> Vec<String> {
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut ids = Vec::with_capacity(limit.min(buckets.outstanding.len()));
        for _ in 0..limit {
            let Some(session_id) = buckets.outstanding.pop_first() else {
                break;
            };
            #[cfg(test)]
            {
                buckets.scanned += 1;
            }
            if buckets.cancelled.insert(session_id.clone()) {
                ids.push(session_id);
            }
        }
        ids
    }

    #[cfg(test)]
    fn scanned(&self) -> u64 {
        self.buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .scanned
    }
}

/// One inbound request or notification queued for forwarding.
enum Inbound {
    Request(UntypedMessage, Box<Responder<Value>>),
    Notification(UntypedMessage),
}

/// Ordered client-to-harness traffic: messages as received, plus the ticket of
/// a request the harness sent upstream whose response is now known, plus the
/// one producer-side marker that freezes the accepted prefix during shutdown.
enum ToDownstream {
    Message(Inbound),
    Settle {
        id: u64,
    },
    /// Inserted while holding the [`Publication`] lock, so every event an
    /// admitted producer appended before the cutoff is in front of it and no
    /// event published after the cutoff can be.
    Fence {
        id: u64,
    },
    /// Test-only undispatched event. Its drop counts as backlog disposal, so a
    /// regression can observe queue lifetime without owning the receiver.
    #[cfg(test)]
    #[allow(dead_code)]
    Sentinel(test_queue::Sentinel),
}

#[cfg(test)]
mod test_queue {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Test-only undispatched event. A counting sentinel records disposal of
    /// the tail backlog; an arming sentinel also marks the injected hard
    /// deadline as reached, from inside the driver's own poll.
    pub(super) struct Sentinel {
        drops: Arc<AtomicUsize>,
        arm_deadline: bool,
    }

    impl Sentinel {
        pub(super) fn counting(drops: Arc<AtomicUsize>) -> Self {
            Self {
                drops,
                arm_deadline: false,
            }
        }

        pub(super) fn arming(drops: Arc<AtomicUsize>) -> Self {
            Self {
                drops,
                arm_deadline: true,
            }
        }
    }

    impl Drop for Sentinel {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Release);
            if self.arm_deadline {
                super::test_deadline::set(true);
            }
        }
    }
}

/// Ordered harness-to-client traffic: messages as received, plus the ticket of
/// a request the client sent downstream whose response is now known, plus the
/// same cutoff marker.
enum ToUpstream {
    Message(Inbound),
    Settle { id: u64 },
    Fence { id: u64 },
}

/// What handling one queued event did.
enum Handled {
    Continue,
    /// The queue reached the producer-side cutoff marker for this direction.
    Fence(u64),
}

/// Run the public ACP proxy over this process's stdin/stdout.
pub async fn run_proxy(config: AcpProxyConfig) -> Result<ProxyDisposition, AcpProxyError> {
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let (downstream_ready_tx, downstream_ready_rx) = oneshot::channel();
    let shutdown = Shutdown::new();
    let pending = Arc::new(PendingRegistry::default());
    let sessions = SessionRegistry::default();
    let upstream_watch: Arc<Mutex<Option<ConnectionTo<Client>>>> = Arc::new(Mutex::new(None));
    let downstream_ready_seen = Arc::new(AtomicBool::new(false));

    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let upstream_request_admission = shutdown.clone();
    let upstream_requests = publication.clone();
    let upstream_notification_admission = shutdown.clone();
    let upstream_notifications = publication.clone();
    // SDK Lines retains the cooperative finish contract. Unblock avoids
    // waiting for a synchronous host stdin read at proxy exit.
    let upstream_transport = bounded_transport(
        blocking::Unblock::new(std::io::stdout()),
        blocking::Unblock::new(std::io::stdin()),
        shutdown.clone(),
        TerminationCause::Transport,
        publication.wire.clone(),
        Peer::Client,
    );
    let read_only = config.read_only();
    let upstream = Agent
        .v1()
        .on_close({
            let wire = publication.wire.clone();
            let shutdown = shutdown.clone();
            async move |_| {
                wire.close_cause(Peer::Client, &shutdown, TerminationCause::Transport);
                Ok(())
            }
        })
        .on_receive_request(
            async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                if upstream_request_admission.is_closing() {
                    // Stop new admission: no work may start after shutdown.
                    let _ =
                        responder.respond_with_result(Err(shutting_down_error(request.method())));
                    return Ok(());
                }
                if let Err(event) = upstream_requests.admit_to_downstream(ToDownstream::Message(
                    Inbound::Request(request, Box::new(responder)),
                )) && let ToDownstream::Message(Inbound::Request(request, responder)) = event
                {
                    // Only a cutoff can refuse admission; answer instead of
                    // dropping the responder.
                    let _ =
                        responder.respond_with_result(Err(shutting_down_error(request.method())));
                }
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |notification: UntypedMessage, _cx| {
                if upstream_notification_admission.is_closing() {
                    return Ok(());
                }
                let notification = upstream_notifications
                    .wire
                    .track_notice(Peer::Client, notification);
                let _ = upstream_notifications.admit_to_downstream(ToDownstream::Message(
                    Inbound::Notification(notification),
                ));
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(upstream_transport, {
            let shutdown = shutdown.clone();
            let pending = Arc::clone(&pending);
            let sessions = sessions.clone();
            let upstream_watch = Arc::clone(&upstream_watch);
            let publication = publication.clone();
            // Borrow the queues instead of moving them in: the supervisor
            // keeps ownership so a foreground that returns inside its own poll
            // cannot dispose accepted work before the harness is escalated.
            let to_downstream = &mut to_downstream_rx;
            let to_upstream = &mut to_upstream_rx;
            async move |upstream: ConnectionTo<Client>| {
                *upstream_watch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(upstream.clone());
                // The foreground always returns success: every semantic
                // failure is already recorded in `shutdown`, and the SDK must
                // be allowed to drain the fixed typed outcomes it just
                // accepted before the driver terminates. The fixed diagnostic
                // is selected outside the SDK, from the recorded cause.
                let _ = drive_upstream(
                    upstream,
                    downstream_ready_rx,
                    to_downstream,
                    to_upstream,
                    shutdown.clone(),
                    pending,
                    sessions,
                    publication,
                    read_only,
                )
                .await;
                Ok(())
            }
        });

    let downstream_request_admission = shutdown.clone();
    let downstream_requests = publication.clone();
    let downstream_notifications = publication.clone();
    let downstream_builder = Client
        .v1()
        .on_close({
            let wire = publication.wire.clone();
            let shutdown = shutdown.clone();
            async move |_| {
                wire.close_cause(Peer::Harness, &shutdown, TerminationCause::HarnessExited);
                Ok(())
            }
        })
        .on_receive_request(
            async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                if downstream_request_admission.is_closing() {
                    let _ =
                        responder.respond_with_result(Err(shutting_down_error(request.method())));
                    return Ok(());
                }
                if let Err(event) = downstream_requests.admit_to_upstream(ToUpstream::Message(
                    Inbound::Request(request, Box::new(responder)),
                )) && let ToUpstream::Message(Inbound::Request(request, responder)) = event
                {
                    let _ =
                        responder.respond_with_result(Err(shutting_down_error(request.method())));
                }
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |notification: UntypedMessage, _cx| {
                // Harness-to-client updates describe work the client already
                // started. They are part of the accepted prefix and stay in
                // wire order with the responses that follow them, so shutdown
                // must not drop one merely because the cause was claimed.
                let notification = downstream_notifications
                    .wire
                    .track_notice(Peer::Harness, notification);
                let _ = downstream_notifications
                    .admit_to_upstream(ToUpstream::Message(Inbound::Notification(notification)));
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        );
    let downstream = {
        let shutdown = shutdown.clone();
        let downstream_ready_seen = Arc::clone(&downstream_ready_seen);
        async move {
            let (child, stdin, stdout) =
                HarnessChild::spawn(&config).map_err(|_| Error::internal_error())?;
            let harness = bounded_transport(
                ChildIo(stdin),
                ChildIo(stdout),
                shutdown.clone(),
                TerminationCause::HarnessExited,
                publication.wire.clone(),
                Peer::Harness,
            );
            let driver = downstream_builder.connect_with(harness, async move |downstream| {
                downstream_ready_seen.store(true, Ordering::Release);
                let _ = downstream_ready_tx.send(downstream.clone());
                downstream_until_terminated(downstream, shutdown).await
            });
            child.supervise(driver).await
        }
    };

    // The two bridge queues stay in this scope, outside both drivers. A
    // driver's foreground may return early when the hard deadline fires inside
    // one of its own polls; keeping the receivers here means neither backlog
    // can be disposed before the supervisor escalates the harness.
    let mut deadline = shutdown.subscribe_deadline();
    supervise_connections(
        upstream,
        downstream,
        shutdown,
        &upstream_watch,
        &downstream_ready_seen,
        wait_for_hard_deadline(&mut deadline),
    )
    .await
}

/// Drive both connection drivers and both shutdown signals to completion.
///
/// The caller owns the two bridge queue receivers for the whole call; the
/// client-facing foreground only borrows them. The drivers are boxed and
/// observed as whole futures, so a connection that finishes before its
/// foreground published still releases the other side. The hard deadline is
/// an explicit future so tests can cross it deterministically while an
/// upstream poll is already in flight.
async fn supervise_connections<U, D, F, EU, ED>(
    upstream: U,
    downstream: D,
    shutdown: Shutdown,
    upstream_watch: &Mutex<Option<ConnectionTo<Client>>>,
    downstream_ready_seen: &AtomicBool,
    deadline: F,
) -> Result<ProxyDisposition, AcpProxyError>
where
    U: std::future::Future<Output = Result<(), EU>>,
    D: std::future::Future<Output = Result<(), ED>>,
    F: std::future::Future<Output = ()>,
{
    let mut upstream = Box::pin(upstream);
    let mut downstream = Box::pin(downstream);
    let mut deadline = Box::pin(deadline);
    let mut upstream_done = false;
    let mut downstream_done = false;
    let mut upstream_forced_drop = false;
    // `None` until the client-facing driver finishes; `Some(true)` only when
    // that driver reported success after draining, flushing, and closing the
    // physical writer. An error or a forced drop must never be reported as a
    // clean exit.
    let mut upstream_drained: Option<bool> = None;

    loop {
        if upstream_done && downstream_done {
            break;
        }
        tokio::select! {
            biased;
            result = &mut upstream, if !upstream_done => {
                upstream_done = true;
                upstream_drained = Some(result.is_ok());
                let cause = match upstream_watch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .as_ref()
                {
                    Some(connection)
                        if connection.is_incoming_closed()
                            || matches!(
                                connection.termination(),
                                Some(ConnectionTermination::IncomingClosed)
                            ) =>
                    {
                        TerminationCause::ClientEof
                    }
                    _ => TerminationCause::Transport,
                };
                shutdown.request(cause);
            }
            result = &mut downstream, if !downstream_done => {
                downstream_done = true;
                let _ = result;
                // A connection that never reached its foreground never served
                // the harness; report the readiness failure, not a peer exit.
                let cause = if downstream_ready_seen.load(Ordering::Acquire) {
                    TerminationCause::HarnessExited
                } else {
                    TerminationCause::HarnessUnavailable
                };
                shutdown.request(cause);
            }
            _ = &mut deadline => {
                // The physical flush did not complete in the shared budget.
                // Remember that even though the semantic cause may be clean,
                // the proxy cannot claim that its accepted output drained.
                upstream_forced_drop = !upstream_done;
                // Falls through to `release_drivers`, which escalates the
                // owned harness group before either bridge backlog is dropped.
                break;
            }
        }
    }

    // Explicitly release whichever driver is still running before returning:
    // the downstream release is the owned-harness escalation path and happens
    // first, while the caller still owns the bridge queues. A foreground that
    // already returned cannot dispose them, because it only borrowed them.
    release_drivers(upstream, downstream);

    let cause = shutdown.cause().unwrap_or(TerminationCause::Transport);
    match cause {
        TerminationCause::HarnessExited => Err(AcpProxyError::HarnessExited),
        TerminationCause::HarnessUnavailable => Err(AcpProxyError::HarnessUnavailable),
        TerminationCause::Transport => Err(AcpProxyError::Transport),
        // A clean semantic cause is only a clean exit when the client-facing
        // driver returned success: that is the SDK's physical drain/flush/close
        // contract, the shutdown left no accepted prefix behind, and no driver
        // was forced down by the hard deadline. Anything else is a fixed
        // transport failure, even for a clean cause.
        TerminationCause::ClientEof
            if upstream_drained == Some(true) && !upstream_forced_drop && !shutdown.residual() =>
        {
            Ok(ProxyDisposition::ClientEof)
        }
        TerminationCause::Signal
            if upstream_drained == Some(true) && !upstream_forced_drop && !shutdown.residual() =>
        {
            Ok(ProxyDisposition::Signal)
        }
        TerminationCause::ClientEof | TerminationCause::Signal => Err(AcpProxyError::Transport),
    }
}

/// Release both connection drivers on supervisor exit.
///
/// The downstream future owns the child guard for the spawned harness;
/// its `Drop` synchronously kills the owned process group. The downstream
/// future is therefore released before the client-facing driver, so the
/// harness group is escalated while the client-facing future (and the bridge
/// queues it owns) still exist. This is the only driver destruction path; no
/// cleanup task or deferred guard owns the child handle.
fn release_drivers<U, D>(upstream: U, downstream: D) {
    drop(downstream);
    drop(upstream);
}

/// Bridge plus both connection handles, the ordered output queues, and their
/// one publication/cutoff gate.
struct Bridge<'a> {
    upstream: &'a ConnectionTo<Client>,
    downstream: &'a ConnectionTo<Agent>,
    pending: Arc<PendingRegistry>,
    publication: Publication,
    sessions: SessionRegistry,
    shutdown: Shutdown,
    mcp: Mutex<SessionMcpCapabilities>,
}

struct PendingSessionMcp {
    request: UntypedMessage,
    responder: Box<Responder<Value>>,
    declaration: Pin<Box<dyn Future<Output = Result<Value, Error>> + Send>>,
}

#[allow(clippy::too_many_arguments)]
async fn drive_upstream(
    upstream: ConnectionTo<Client>,
    downstream_ready: oneshot::Receiver<ConnectionTo<Agent>>,
    to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
    to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
    shutdown: Shutdown,
    pending: Arc<PendingRegistry>,
    sessions: SessionRegistry,
    publication: Publication,
    read_only: bool,
) -> Result<(), BridgeFailure> {
    let mut close_rx = shutdown.subscribe_close();
    let signal = wait_for_shutdown_signal();
    tokio::pin!(signal);

    // The readiness budget is fixed at startup and independent of the first
    // shutdown claim. A client EOF or termination signal observed while the
    // harness is still starting must win immediately, and every request the
    // client already queued gets its fixed typed failure instead of being
    // dropped with its responder.
    let readiness = timeout(HARNESS_READY_TIMEOUT, downstream_ready);
    tokio::pin!(readiness);
    let downstream = tokio::select! {
        biased;
        _ = wait_for_close(&mut close_rx) => {
            // A supervisor-observed driver failure already recorded the
            // cause; admission is closed, so only queued work remains.
            seal_and_settle_unready(&publication, &shutdown, to_downstream, to_upstream).await;
            return Ok(());
        }
        _ = upstream.incoming_closed() => {
            shutdown.claim(TerminationCause::ClientEof);
            seal_and_settle_unready(&publication, &shutdown, to_downstream, to_upstream).await;
            return Ok(());
        }
        _ = &mut signal => {
            shutdown.claim(TerminationCause::Signal);
            seal_and_settle_unready(&publication, &shutdown, to_downstream, to_upstream).await;
            return Ok(());
        }
        ready = &mut readiness => {
            match ready {
                Ok(Ok(downstream)) => downstream,
                // The transport either failed before its foreground or
                // exceeded the bounded startup wait.
                Ok(Err(_)) | Err(_) => {
                    shutdown.claim(TerminationCause::HarnessUnavailable);
                    seal_and_settle_unready(&publication, &shutdown, to_downstream, to_upstream)
                        .await;
                    return Ok(());
                }
            }
        }
    };

    let bridge = Bridge {
        upstream: &upstream,
        downstream: &downstream,
        pending,
        publication,
        sessions,
        shutdown: shutdown.clone(),
        mcp: Mutex::default(),
    };
    let mut downstream_terminated = Box::pin(downstream.terminated());
    let mut failure = None;
    // Hold just the head setup request during filesystem validation. Keep
    // handling harness traffic and shutdown without reordering the downstream FIFO.
    let mut validating: Option<PendingSessionMcp> = None;

    loop {
        tokio::select! {
            biased;
            _ = wait_for_close(&mut close_rx) => {
                // The supervisor observed a whole-driver failure, or the
                // harness closed in its own foreground.
                break;
            }
            _ = &mut downstream_terminated => {
                shutdown.claim(TerminationCause::HarnessExited);
                break;
            }
            _ = upstream.incoming_closed() => {
                // Clean client EOF means every accepted frame has already been
                // dispatched into the queues; the fence runs in `finish`.
                shutdown.claim(TerminationCause::ClientEof);
                break;
            }
            _ = &mut signal => {
                shutdown.claim(TerminationCause::Signal);
                break;
            }
            declaration = async { validating.as_mut().unwrap().declaration.as_mut().await }, if validating.is_some() => {
                let PendingSessionMcp { mut request, responder, .. } = validating.take().unwrap();
                let method = request.method().to_owned();
                match declaration {
                    Ok(declaration) => {
                        // List shape and name were checked before starting I/O.
                        match request.params.get_mut("mcpServers") {
                            Some(Value::Array(servers)) => servers.push(declaration),
                            _ => request.params["mcpServers"] = Value::Array(vec![declaration]),
                        }
                        bridge.forward_request_downstream(request, *responder, method);
                    }
                    Err(error) => {
                        let _ = responder.respond_with_result(Err(error));
                    }
                }
            }
            event = to_downstream.recv(), if validating.is_none() => {
                match event {
                    Some(ToDownstream::Message(Inbound::Request(request, responder)))
                        if !shutdown.is_closing() && bridge.injects_mcp(request.method()) =>
                    {
                        match session_mcp_workspace(&request) {
                            Ok(cwd) => {
                                let declaration = Box::pin(session_mcp_declaration(
                                    cwd, read_only, request.method().to_owned(),
                                ));
                                validating = Some(PendingSessionMcp { request, responder, declaration });
                            }
                            Err(error) => {
                                let _ = responder.respond_with_result(Err(error));
                            }
                        }
                    }
                    Some(event) => {
                        if bridge.handle_to_downstream(event).is_err() {
                            failure = Some(BridgeFailure::HarnessClosed);
                            break;
                        }
                    }
                    None => {
                        shutdown.claim(TerminationCause::Transport);
                        break;
                    }
                }
            }
            event = to_upstream.recv() => {
                match event {
                    Some(event) => {
                        if bridge.handle_to_upstream(event).is_err() {
                            failure = Some(BridgeFailure::Transport);
                            break;
                        }
                    }
                    None => {
                        shutdown.claim(TerminationCause::Transport);
                        break;
                    }
                }
            }
        }
    }

    if let Some(failure) = failure {
        // Record the semantic cause before the phases consult the deadline,
        // but keep the foreground successful so the SDK can still drain the
        // typed outcomes accepted above.
        shutdown.claim(failure.cause());
    }
    if let Some(PendingSessionMcp {
        request, responder, ..
    }) = validating.take()
    {
        let _ = responder.respond_with_result(Err(shutting_down_error(request.method())));
    }
    let residual = bridge.finish(to_downstream, to_upstream).await;
    shutdown.record_residual(residual);
    Ok(())
}

/// Seal both producer directions and settle the accepted client-to-harness
/// prefix when the harness never became usable.
///
/// This is the only readiness-exit path, shared by client EOF, a termination
/// signal, a supervisor-observed driver close, and failed or timed-out
/// readiness. Sealing happens before the drain and the residual snapshot, so
/// the snapshot is final: a downstream notification or completion callback
/// that is dispatched afterwards loses admission under the same lock instead
/// of appending an event no bridge consumer will ever drain. A request already
/// queued below the seal still receives exactly one fixed typed refusal; work
/// the drain cannot finish before the deadline stays queued and is recorded as
/// residual.
async fn seal_and_settle_unready(
    publication: &Publication,
    shutdown: &Shutdown,
    to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
    to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
) {
    publication.seal();
    settle_unready(to_downstream, shutdown.hard_deadline()).await;
    shutdown.record_residual(!to_downstream.is_empty() || !to_upstream.is_empty());
    shutdown.publish_close();
}

/// Answer every request the client already queued while the harness was never
/// usable. Notifications are dropped; each responder gets one fixed, typed
/// failure rather than being released by a drop guard.
///
/// The drain runs in bounded batches that yield, because a client may have
/// queued an arbitrarily large accepted prefix before the harness failed to
/// start, and the first absolute deadline must stay observable.
async fn settle_unready(to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>, stop: Instant) {
    loop {
        let mut progressed = false;
        for _ in 0..QUEUE_BATCH {
            if deadline_reached(stop) {
                return;
            }
            match to_downstream.try_recv() {
                Ok(ToDownstream::Message(Inbound::Request(request, responder))) => {
                    let _ =
                        responder.respond_with_result(Err(shutting_down_error(request.method())));
                    progressed = true;
                }
                Ok(_) => progressed = true,
                Err(_) => break,
            }
        }
        if !progressed {
            return;
        }
        yield_now().await;
    }
}

impl Bridge<'_> {
    fn injects_mcp(&self, method: &str) -> bool {
        match method {
            "session/new" => true,
            "session/load" | "session/resume" => {
                let caps = self.mcp.lock().unwrap_or_else(|error| error.into_inner());
                if method == "session/load" {
                    caps.load
                } else {
                    caps.resume
                }
            }
            _ => false,
        }
    }

    fn handle_to_downstream(&self, event: ToDownstream) -> Result<Handled, Error> {
        match event {
            ToDownstream::Message(Inbound::Request(request, responder)) => {
                let responder = *responder;
                let method = request.method().to_owned();
                self.forward_request_downstream(request, responder, method);
                Ok(Handled::Continue)
            }
            ToDownstream::Message(Inbound::Notification(notification)) => self
                .downstream
                .send_notification_to(Agent, notification)
                .map(|()| Handled::Continue),
            ToDownstream::Settle { id } => {
                self.deliver_to_downstream(id);
                Ok(Handled::Continue)
            }
            ToDownstream::Fence { id } => Ok(Handled::Fence(id)),
            #[cfg(test)]
            ToDownstream::Sentinel(_) => Ok(Handled::Continue),
        }
    }

    fn handle_to_upstream(&self, event: ToUpstream) -> Result<Handled, Error> {
        match event {
            ToUpstream::Message(Inbound::Request(request, responder)) => {
                let responder = *responder;
                let method = request.method().to_owned();
                if self.shutdown.is_closing() {
                    let _ = responder.respond_with_result(Err(shutting_down_error(&method)));
                    return Ok(Handled::Continue);
                }
                self.forward_request_upstream(request, responder, method);
                Ok(Handled::Continue)
            }
            ToUpstream::Message(Inbound::Notification(notification)) => self
                .upstream
                .send_notification_to(Client, notification)
                .map(|()| Handled::Continue),
            ToUpstream::Settle { id } => {
                self.deliver_to_upstream(id);
                Ok(Handled::Continue)
            }
            ToUpstream::Fence { id } => Ok(Handled::Fence(id)),
        }
    }

    /// Publish a client request downstream with ordered response selection.
    fn forward_request_downstream(
        &self,
        request: UntypedMessage,
        responder: Responder<Value>,
        method: String,
    ) {
        // Re-check admission after asynchronous validation. During shutdown
        // the queue drain also refuses requests that were never forwarded.
        if self.shutdown.is_closing() {
            let _ = responder.respond_with_result(Err(shutting_down_error(&method)));
            return;
        }
        let requested_session = requested_session_for(&method, &request);
        let setup_slot = if is_session_setup(&method) {
            match self.sessions.reserve(requested_session.as_deref()) {
                Ok(slot) => slot,
                Err(()) => {
                    let _ = responder
                        .respond_with_result(Err(typed_error(&method, "proxy_session_limit")));
                    return;
                }
            }
        } else {
            None
        };
        let prepared = self
            .downstream
            .prepare_request_to(Agent, request)
            .forwarded_from(&responder);
        self.publication
            .wire
            .expect_reply(Peer::Harness, prepared.raw_id(), responder.raw_id());
        let mut entry =
            PendingEntry::new(method, requested_session, Direction::ToHarness, responder);
        entry.setup_slot = setup_slot;
        let id = self.pending.insert(entry);
        let settlement = UpstreamSettlement {
            id,
            publication: self.publication.clone(),
        };
        if prepared
            .on_receiving_result(move |result| {
                settlement.complete(result);
                std::future::ready(Ok(()))
            })
            .is_err()
            && let Some((_, outcome, responder)) =
                self.pending.deliver(id, connection_terminated_error)
        {
            // Registration failed, so the request was never published and no
            // callback will run. Answer here, still inside bridge order.
            let _ = responder.respond_with_result(outcome);
        }
    }

    /// Publish a harness request upstream with ordered response selection.
    fn forward_request_upstream(
        &self,
        request: UntypedMessage,
        responder: Responder<Value>,
        method: String,
    ) {
        let prepared = self
            .upstream
            .prepare_request_to(Client, request)
            .forwarded_from(&responder);
        self.publication
            .wire
            .expect_reply(Peer::Client, prepared.raw_id(), responder.raw_id());
        let id = self.pending.insert(PendingEntry::new(
            method,
            None,
            Direction::ToClient,
            responder,
        ));
        let settlement = DownstreamSettlement {
            id,
            publication: self.publication.clone(),
        };
        if prepared
            .on_receiving_result(move |result| {
                settlement.complete(result);
                std::future::ready(Ok(()))
            })
            .is_err()
            && let Some((_, outcome, responder)) =
                self.pending.deliver(id, connection_terminated_error)
        {
            let _ = responder.respond_with_result(outcome);
        }
    }

    fn deliver_to_downstream(&self, id: u64) {
        // When the client-facing input has closed, the SDK fails every request
        // the harness sent to it with a clean-EOF error. That automatic
        // failure is not a client decision, and forwarding it before the
        // synthetic session cancellation would let the harness treat a
        // permission request as denied and finish the prompt. Leave the entry
        // pending; the shutdown sweep answers it after the cancellations. A
        // genuine answer the client already gave is still delivered in order.
        if self.upstream.is_incoming_closed()
            && self.shutdown.is_closing()
            && self
                .pending
                .get(id)
                .is_some_and(|entry| entry.is_clean_eof_failure())
        {
            return;
        }
        if let Some((_, outcome, responder)) = self.pending.deliver(id, shutting_down_error) {
            let _ = responder.respond_with_result(outcome);
        }
    }

    fn deliver_to_upstream(&self, id: u64) {
        if let Some(delivery) = self.pending.deliver(id, connection_terminated_error) {
            self.answer_client_request(delivery);
        }
    }

    /// Answer a request that travelled harness -> client.
    ///
    /// A successful session setup observed here is registered before any
    /// answer. If its completion is processed after the first shutdown cause,
    /// the client receives the fixed `proxy_shutting_down` refusal instead of
    /// a success it could no longer account for: the SDK's notification route
    /// only proves queue admission, not that the harness application received
    /// the cancellation. The observed session id is still tracked, and the
    /// cancellation is attempted exactly once, ordered after the accepted
    /// client-to-harness prefix.
    fn answer_client_request(&self, delivery: PendingDelivery) {
        let (entry, outcome, responder) = delivery;
        let mut outcome = outcome;
        if let Ok(result) = &outcome {
            if entry.method == "initialize" {
                let mut caps = self.mcp.lock().unwrap_or_else(|error| error.into_inner());
                *caps = SessionMcpCapabilities::from_initialize(result);
            }
            let observed =
                self.sessions
                    .observe(&entry.method, entry.requested_session.as_deref(), result);
            if self.shutdown.is_closing() && is_session_setup(&entry.method) {
                if let Some(session_id) = observed
                    && self.sessions.begin_cancel(&session_id)
                {
                    let _ = self.send_session_cancel(&session_id);
                }
                outcome = Err(shutting_down_error(&entry.method));
            }
        }
        let _ = responder.respond_with_result(outcome);
    }

    /// Cancel every session observed so far, at most once per session.
    ///
    /// Called only after the accepted client-to-harness prefix has been
    /// forwarded, never from the cause handler, so a synthetic cancellation
    /// cannot overtake a queued permission answer or a client notification.
    /// The sweep copies at most [`QUEUE_BATCH`] ids per poll and yields, so a
    /// very large session set cannot delay the absolute deadline.
    async fn cancel_registered_sessions(&self, stop: Instant) {
        loop {
            let ids = self.sessions.begin_cancellations(QUEUE_BATCH);
            if ids.is_empty() {
                return;
            }
            for session_id in &ids {
                let _ = self.send_session_cancel(session_id);
            }
            if deadline_reached(stop) {
                return;
            }
            yield_now().await;
        }
    }

    fn send_session_cancel(&self, session_id: &str) -> bool {
        let Ok(notification) = UntypedMessage::new(
            "session/cancel",
            serde_json::json!({ "sessionId": session_id }),
        ) else {
            return false;
        };
        self.downstream
            .send_notification_to(Agent, notification)
            .is_ok()
    }

    /// Run the explicit shutdown phases. The physical flush is not a phase
    /// here: it is the SDK's finish contract for the client-facing connection,
    /// which runs after this foreground returns success.
    ///
    /// Returns `true` when the frozen prefix was not fully delivered, either
    /// because the hard deadline stopped a phase or because a request is still
    /// pending. The supervisor must not report that as a clean exit.
    async fn finish(
        &self,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
    ) -> bool {
        let hard_deadline = self.shutdown.hard_deadline();
        // Phase 1: fence the client-to-harness traffic accepted before the
        // cause, in wire order. A queued permission answer therefore reaches
        // the harness before the synthetic cancellation below.
        self.pump_downstream(to_downstream, hard_deadline).await;
        // Phase 2: cancellation follows that accepted prefix, once per live
        // session.
        self.cancel_registered_sessions(hard_deadline).await;
        // Phase 3: settle accepted in-flight requests at their own queued
        // events until the settle budget expires, then freeze one finite
        // producer-side cutoff and answer whatever remains with fixed errors.
        self.settle_pending(to_downstream, to_upstream).await;
        // Phase 4: let the downstream foreground close the harness stdin. The
        // SDK drains the downstream sink before that driver returns.
        self.shutdown.publish_close();
        // The queues were frozen in phase 3, so they cannot grow here. Any
        // entry still present, or any ticket still unanswered, is an accepted
        // prefix the deadline abandoned.
        !to_downstream.is_empty() || !to_upstream.is_empty() || !self.pending.is_empty()
    }

    async fn settle_pending(
        &self,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
    ) {
        let settle_deadline = self
            .shutdown
            .drain_deadline()
            .min(self.shutdown.hard_deadline());
        let mut terminated = Box::pin(self.downstream.terminated());

        loop {
            self.pump_both(to_downstream, to_upstream, settle_deadline)
                .await;
            self.cancel_registered_sessions(settle_deadline).await;
            if self.pending.is_empty() || deadline_reached(settle_deadline) {
                break;
            }
            tokio::select! {
                biased;
                _ = &mut terminated => break,
                _ = sleep_until(settle_deadline) => break,
                event = to_downstream.recv() => {
                    if let Some(event) = event {
                        let _ = self.handle_to_downstream(event);
                    }
                }
                event = to_upstream.recv() => {
                    if let Some(event) = event {
                        let _ = self.handle_to_upstream(event);
                    }
                }
            }
        }

        self.final_cutoff(to_downstream, to_upstream).await;
    }

    /// Freeze both ordered queues at one producer-side marker and process the
    /// resulting prefix to its end.
    ///
    /// Every producer that can append an event holds the same publication
    /// lock, and this method appends both `Fence` markers under it. The
    /// prefix is therefore finite and exactly the traffic accepted before the
    /// cutoff; a response callback that loses the race is not recorded at all
    /// and is owned by the fixed fallback sweep. Events are still processed in
    /// FIFO order, so a real peer result is only delivered at its own queued
    /// `Settle` event.
    async fn final_cutoff(
        &self,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
    ) {
        let hard_deadline = self.shutdown.hard_deadline();
        let Some(fence) = self.publication.freeze() else {
            return;
        };
        // The client-to-harness direction first: cancellations and refusal
        // answers generated while processing the other prefix must not
        // overtake an accepted permission answer or client notification.
        let _downstream_complete = self
            .drain_downstream_to_fence(to_downstream, fence, hard_deadline)
            .await;
        if deadline_reached(hard_deadline) {
            return;
        }
        self.cancel_registered_sessions(hard_deadline).await;
        if deadline_reached(hard_deadline) {
            return;
        }
        // Even when the harness sink is already unwritable, the client-facing
        // direction must still be drained in order: its older updates are not
        // made obsolete by a failed downstream write.
        let _ = self
            .drain_upstream_to_fence(to_upstream, fence, hard_deadline)
            .await;
        self.cancel_registered_sessions(hard_deadline).await;
        if deadline_reached(hard_deadline) {
            return;
        }
        // Only tickets whose `Settle` event was not part of the frozen prefix
        // remain. They receive one fixed, correlated failure in acceptance
        // order; the sweep never consults a recorded outcome, so it can neither
        // overtake an older notification nor deliver the same request twice.
        self.settle_remaining(Direction::ToClient, shutting_down_error, hard_deadline)
            .await;
        self.settle_remaining(
            Direction::ToHarness,
            connection_terminated_error,
            hard_deadline,
        )
        .await;
        self.cancel_registered_sessions(hard_deadline).await;
    }

    async fn settle_remaining(
        &self,
        direction: Direction,
        fallback: fn(&str) -> Error,
        stop: Instant,
    ) {
        loop {
            if deadline_reached(stop) {
                return;
            }
            let deliveries = self
                .pending
                .take_direction_batch(direction, QUEUE_BATCH, fallback);
            if deliveries.is_empty() {
                return;
            }
            for delivery in deliveries {
                match direction {
                    Direction::ToClient => self.answer_client_request(delivery),
                    Direction::ToHarness => {
                        let (_, outcome, responder) = delivery;
                        let _ = responder.respond_with_result(outcome);
                    }
                }
            }
            yield_now().await;
        }
    }

    async fn pump_both(
        &self,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
        stop: Instant,
    ) {
        loop {
            if deadline_reached(stop) {
                return;
            }
            // Alternate one bounded batch per direction instead of draining
            // one queue to a sampled-empty state before looking at the other.
            let downstream = self.batch_downstream(to_downstream, stop);
            let upstream = self.batch_upstream(to_upstream, stop);
            if matches!(downstream, Batch::Idle) && matches!(upstream, Batch::Idle) {
                return;
            }
            yield_now().await;
        }
    }

    /// Forward every already-queued client-to-harness event in bounded
    /// batches, preserving wire order.
    async fn pump_downstream(
        &self,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        stop: Instant,
    ) {
        loop {
            if matches!(self.batch_downstream(to_downstream, stop), Batch::Idle) {
                return;
            }
            yield_now().await;
        }
    }

    /// Process one bounded batch of client-to-harness events.
    fn batch_downstream(
        &self,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        stop: Instant,
    ) -> Batch {
        for _ in 0..QUEUE_BATCH {
            if deadline_reached(stop) {
                return Batch::Idle;
            }
            match to_downstream.try_recv() {
                Ok(event) => {
                    if let Ok(Handled::Fence(_)) = self.handle_to_downstream(event) {
                        return Batch::Idle;
                    }
                }
                Err(_) => return Batch::Idle,
            }
        }
        Batch::Progressed
    }

    /// Process one bounded batch of harness-to-client events.
    fn batch_upstream(
        &self,
        to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
        stop: Instant,
    ) -> Batch {
        for _ in 0..QUEUE_BATCH {
            if deadline_reached(stop) {
                return Batch::Idle;
            }
            match to_upstream.try_recv() {
                Ok(event) => {
                    if let Ok(Handled::Fence(_)) = self.handle_to_upstream(event) {
                        return Batch::Idle;
                    }
                }
                Err(_) => return Batch::Idle,
            }
        }
        Batch::Progressed
    }

    /// Process the frozen client-to-harness prefix through its marker.
    async fn drain_downstream_to_fence(
        &self,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        fence: u64,
        stop: Instant,
    ) -> bool {
        loop {
            for _ in 0..QUEUE_BATCH {
                if deadline_reached(stop) {
                    return false;
                }
                match to_downstream.try_recv() {
                    Ok(event) => {
                        let Ok(handled) = self.handle_to_downstream(event) else {
                            return false;
                        };
                        if let Handled::Fence(id) = handled {
                            return id == fence;
                        }
                    }
                    Err(_) => return false,
                }
            }
            yield_now().await;
        }
    }

    /// Process the frozen harness-to-client prefix through its marker.
    async fn drain_upstream_to_fence(
        &self,
        to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
        fence: u64,
        stop: Instant,
    ) -> bool {
        loop {
            for _ in 0..QUEUE_BATCH {
                if deadline_reached(stop) {
                    return false;
                }
                match to_upstream.try_recv() {
                    Ok(event) => {
                        let Ok(handled) = self.handle_to_upstream(event) else {
                            return false;
                        };
                        if let Handled::Fence(id) = handled {
                            return id == fence;
                        }
                    }
                    Err(_) => return false,
                }
            }
            yield_now().await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Batch {
    Idle,
    Progressed,
}

/// The ordered response callback's only work: record the typed result and
/// enqueue a constant-sized ticket. It never waits for the bridge.
struct UpstreamSettlement {
    id: u64,
    publication: Publication,
}

impl UpstreamSettlement {
    fn complete(self, result: Result<Value, Error>) {
        self.publication.complete_upstream(self.id, result);
    }
}

/// The same ordered contract for a request the harness sent to the client.
struct DownstreamSettlement {
    id: u64,
    publication: Publication,
}

impl DownstreamSettlement {
    fn complete(self, result: Result<Value, Error>) {
        self.publication.complete_downstream(self.id, result);
    }
}

async fn downstream_until_terminated(
    downstream: ConnectionTo<Agent>,
    shutdown: Shutdown,
) -> Result<(), Error> {
    let mut close_rx = shutdown.subscribe_close();
    tokio::select! {
        biased;
        _ = wait_for_close(&mut close_rx) => Ok(()),
        _ = downstream.incoming_closed() => {
            // Publishing lets the bridge drain traffic already queued before
            // the harness closed, including typed failures for requests still
            // pending downstream.
            shutdown.request(TerminationCause::HarnessExited);
            Ok(())
        }
    }
}

/// Wait until the downstream close has been requested.
///
/// Checking the stored value first makes a close published before this
/// receiver subscribed observable instead of waiting for a later change.
async fn wait_for_close(close: &mut watch::Receiver<bool>) {
    loop {
        if *close.borrow_and_update() {
            return;
        }
        if close.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Wait until the first shutdown cause publishes the absolute hard deadline.
async fn wait_for_hard_deadline(deadline: &mut watch::Receiver<Option<Instant>>) {
    loop {
        // Copy the instant out before awaiting: a `watch::Ref` held across an
        // await would keep the watch value's read lock and block the claim.
        let at = *deadline.borrow_and_update();
        if let Some(at) = at {
            sleep_until(at).await;
            return;
        }
        if deadline.changed().await.is_err() {
            std::future::pending::<()>().await;
            return;
        }
    }
}

fn requested_session_for(method: &str, request: &UntypedMessage) -> Option<String> {
    if !matches!(method, "session/load" | "session/resume") {
        return None;
    }
    request
        .params()
        .get("sessionId")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Methods whose success creates or addresses a live downstream session. A
/// completion of one of these processed after shutdown is refused, because the
/// proxy cannot prove the harness application saw the cancellation.
fn is_session_setup(method: &str) -> bool {
    matches!(method, "session/new" | "session/load" | "session/resume")
}

#[derive(Default)]
struct SessionMcpCapabilities {
    load: bool,
    resume: bool,
}

impl SessionMcpCapabilities {
    fn from_initialize(result: &Value) -> Self {
        let caps = &result["agentCapabilities"];
        Self {
            load: caps["loadSession"].as_bool() == Some(true),
            // A v1 resume capability is an optional object, not a boolean.
            resume: caps["sessionCapabilities"]["resume"].is_object(),
        }
    }
}

fn session_mcp_workspace(request: &UntypedMessage) -> Result<PathBuf, Error> {
    let method = request.method();
    // Match the locked v1 types: null is empty for every setup, but only
    // resume allows omission. Never parse/re-encode a caller declaration.
    match request.params.get("mcpServers") {
        Some(Value::Array(servers)) => {
            if servers.iter().any(|server| {
                server.get("name").and_then(Value::as_str) == Some(RUSTSCRIPT_MCP_NAME)
            }) {
                return Err(session_mcp_error(method, "mcp_server_name_conflict"));
            }
        }
        Some(Value::Null) => {}
        None if method == "session/resume" => {}
        _ => return Err(session_mcp_error(method, "invalid_mcp_servers")),
    }
    request.params["cwd"]
        .as_str()
        .map(Path::new)
        .filter(|cwd| cwd.is_absolute())
        .map(Path::to_path_buf)
        .ok_or_else(|| session_mcp_error(method, "invalid_workspace"))
}

async fn session_mcp_declaration(
    cwd: PathBuf,
    read_only: bool,
    method: String,
) -> Result<Value, Error> {
    // Use the same independent blocking executor as the stdio endpoints.
    // Tokio runtime shutdown must not wait for path I/O to return.
    blocking::unblock(move || {
        let workspace = cwd.canonicalize().ok().filter(|path| path.is_dir());
        let workspace = workspace
            .as_deref()
            .and_then(Path::to_str)
            .ok_or_else(|| session_mcp_error(&method, "invalid_workspace"))?;
        let exe = std::env::current_exe()
            .ok()
            .filter(|path| path.is_absolute());
        let exe = exe.as_deref().and_then(Path::to_str).ok_or_else(|| {
            Error::internal_error().data(serde_json::json!({
                "method": method, "reason": "mcp_executable_unavailable",
            }))
        })?;
        let mut args = vec!["tools", "serve", "--stdio", "--workspace", workspace];
        if read_only {
            args.push("--read-only");
        }
        Ok(serde_json::json!({
            "name": RUSTSCRIPT_MCP_NAME, "command": exe, "args": args, "env": [],
        }))
    })
    .await
}

fn session_mcp_error(method: &str, reason: &'static str) -> Error {
    Error::invalid_params().data(serde_json::json!({ "method": method, "reason": reason }))
}

/// Fixed, sanitized JSON-RPC error for a request the peer never answered.
fn connection_terminated_error(method: &str) -> Error {
    typed_error(method, CONNECTION_TERMINATED_REASON)
}

/// Fixed, sanitized JSON-RPC error for work the proxy refused to admit.
fn shutting_down_error(method: &str) -> Error {
    typed_error(method, PROXY_SHUTTING_DOWN_REASON)
}

fn typed_error(method: &str, reason: &'static str) -> Error {
    // Both values stay inside this process; the CLI maps the cause to a fixed
    // code and never prints the peer's text.
    Error::internal_error().data(serde_json::json!({
        "method": method,
        "reason": reason,
    }))
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let Ok(mut terminate) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        else {
            let _ = tokio::signal::ctrl_c().await;
            return;
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_client_protocol::{
        Channel, RawJsonRpcId, RawJsonRpcMessage, RawJsonRpcResponse, TransportFrame,
    };
    use futures_util::StreamExt as _;
    use std::time::Duration;

    /// One owned proxy-side agent connection plus its raw peer endpoint.
    struct OwnedUpstream {
        connection: ConnectionTo<Client>,
        peer: Channel,
        queued: mpsc::UnboundedReceiver<ToDownstream>,
        task: tokio::task::JoinHandle<Result<(), Error>>,
    }

    /// A proxy-side `Agent` connection over a raw [`Channel`]. The peer keeps
    /// the raw endpoint so the test can write requests and read the exact
    /// outgoing frame order, without a second protocol implementation.
    async fn owned_upstream() -> OwnedUpstream {
        let (proxy_channel, peer) = Channel::duplex();
        let (connection_tx, connection_rx) = oneshot::channel();
        let (queued_tx, queued) = mpsc::unbounded_channel();
        let task = tokio::spawn(
            Agent
                .v1()
                .on_receive_request(
                    async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                        let _ = queued_tx.send(ToDownstream::Message(Inbound::Request(
                            request,
                            Box::new(responder),
                        )));
                        Ok(())
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .on_receive_notification(
                    async move |_notification: UntypedMessage, _cx| Ok(()),
                    agent_client_protocol::on_receive_notification!(),
                )
                .connect_with(proxy_channel, async move |connection| {
                    let _ = connection_tx.send(connection);
                    std::future::pending::<Result<(), Error>>().await
                }),
        );
        let connection = connection_rx.await.expect("upstream foreground ran");
        OwnedUpstream {
            connection,
            peer,
            queued,
            task,
        }
    }

    /// The downstream half a [`Bridge`] requires.
    struct OwnedDownstream {
        connection: ConnectionTo<Agent>,
        peer: Channel,
        queued: mpsc::UnboundedReceiver<ToDownstream>,
        task: tokio::task::JoinHandle<Result<(), Error>>,
    }

    async fn owned_downstream() -> OwnedDownstream {
        let (proxy_channel, peer) = Channel::duplex();
        let (connection_tx, connection_rx) = oneshot::channel();
        let (queued_tx, queued) = mpsc::unbounded_channel();
        let task = tokio::spawn(
            Client
                .v1()
                .on_receive_request(
                    async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                        let _ = queued_tx.send(ToDownstream::Message(Inbound::Request(
                            request,
                            Box::new(responder),
                        )));
                        Ok(())
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .on_receive_notification(
                    async move |_notification: UntypedMessage, _cx| Ok(()),
                    agent_client_protocol::on_receive_notification!(),
                )
                .connect_with(
                    proxy_channel,
                    async move |connection: ConnectionTo<Agent>| {
                        let _ = connection_tx.send(connection);
                        std::future::pending::<Result<(), Error>>().await
                    },
                ),
        );
        let connection = connection_rx.await.expect("downstream foreground ran");
        OwnedDownstream {
            connection,
            peer,
            queued,
            task,
        }
    }

    /// Send one raw request to the proxy-side agent connection and take the
    /// responder the real dispatch handler queued.
    async fn send_raw_request(
        upstream: &mut OwnedUpstream,
        id: i64,
        method: &str,
    ) -> Responder<Value> {
        upstream
            .peer
            .tx
            .unbounded_send(TransportFrame::Single(
                RawJsonRpcMessage::request(method.to_owned(), serde_json::json!({}), id)
                    .expect("raw request"),
            ))
            .expect("peer open");
        let ToDownstream::Message(Inbound::Request(_, responder)) = upstream
            .queued
            .recv()
            .await
            .expect("dispatch queued the request")
        else {
            panic!("expected a dispatched request");
        };
        *responder
    }

    fn update_message(text: &str) -> UntypedMessage {
        UntypedMessage::new(
            "session/update",
            serde_json::json!({
                "sessionId": "fixture",
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "content": { "type": "text", "text": text }
                }
            }),
        )
        .expect("session/update notification")
    }

    fn response_result(frame: &TransportFrame) -> Option<(&RawJsonRpcId, &Value)> {
        match frame {
            TransportFrame::Single(RawJsonRpcMessage::Response(RawJsonRpcResponse::Result {
                id,
                result,
            })) => Some((id, result)),
            _ => None,
        }
    }

    fn response_error(
        frame: &TransportFrame,
    ) -> Option<(&RawJsonRpcId, &agent_client_protocol::RawJsonRpcError)> {
        match frame {
            TransportFrame::Single(RawJsonRpcMessage::Response(RawJsonRpcResponse::Error {
                id,
                error,
            })) => Some((id, error)),
            _ => None,
        }
    }

    async fn next_frame(peer: &mut Channel) -> TransportFrame {
        tokio::time::timeout(Duration::from_secs(2), peer.rx.next())
            .await
            .expect("proxy emitted the expected frame")
            .expect("peer still open")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cutoff_keeps_reverse_acceptance_results_at_their_fifo_events() {
        let mut upstream = owned_upstream().await;
        let downstream = owned_downstream().await;
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);
        let upstream_connection = upstream.connection.clone();
        let downstream_connection = downstream.connection.clone();
        let bridge = Bridge {
            upstream: &upstream_connection,
            downstream: &downstream_connection,
            pending: Arc::clone(&pending),
            publication: publication.clone(),
            sessions: SessionRegistry::default(),
            shutdown: shutdown.clone(),
            mcp: Mutex::default(),
        };

        // Acceptance order is A then B; the peer answers B then A.
        let responder_a = send_raw_request(&mut upstream, 1, "fixture/a").await;
        let responder_b = send_raw_request(&mut upstream, 2, "fixture/b").await;
        let a = pending.insert(PendingEntry::new(
            "fixture/a".to_owned(),
            None,
            Direction::ToHarness,
            responder_a,
        ));
        let b = pending.insert(PendingEntry::new(
            "fixture/b".to_owned(),
            None,
            Direction::ToHarness,
            responder_b,
        ));
        assert!(a < b, "tickets must follow acceptance order");

        // An older ordinary update, then the two results in reverse order.
        assert!(
            publication
                .admit_to_upstream(ToUpstream::Message(Inbound::Notification(update_message(
                    "older-update"
                ))))
                .is_ok(),
            "update admitted before the cutoff"
        );
        publication.complete_upstream(b, Ok(serde_json::json!({ "which": "b" })));
        publication.complete_upstream(a, Ok(serde_json::json!({ "which": "a" })));

        bridge
            .final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx)
            .await;

        let first = next_frame(&mut upstream.peer).await;
        match &first {
            TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
                assert_eq!(&*notification.method, "session/update");
            }
            other => panic!("expected the older update first, got {other:?}"),
        }
        let second = next_frame(&mut upstream.peer).await;
        let (id_b, result_b) =
            response_result(&second).expect("second frame answers B in its own event");
        assert_eq!(id_b, &RawJsonRpcId::Number(2));
        assert_eq!(result_b, &serde_json::json!({ "which": "b" }));
        let third = next_frame(&mut upstream.peer).await;
        let (id_a, result_a) =
            response_result(&third).expect("third frame answers A in its own event");
        assert_eq!(id_a, &RawJsonRpcId::Number(1));
        assert_eq!(result_a, &serde_json::json!({ "which": "a" }));

        upstream.task.abort();
        downstream.task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cutoff_late_publication_loses_to_one_ordered_fixed_fallback() {
        let mut upstream = owned_upstream().await;
        let downstream = owned_downstream().await;
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);
        let upstream_connection = upstream.connection.clone();
        let downstream_connection = downstream.connection.clone();
        let bridge = Bridge {
            upstream: &upstream_connection,
            downstream: &downstream_connection,
            pending: Arc::clone(&pending),
            publication: publication.clone(),
            sessions: SessionRegistry::default(),
            shutdown: shutdown.clone(),
            mcp: Mutex::default(),
        };

        let responder_a = send_raw_request(&mut upstream, 1, "fixture/a").await;
        let responder_b = send_raw_request(&mut upstream, 2, "fixture/b").await;
        let a = pending.insert(PendingEntry::new(
            "fixture/a".to_owned(),
            None,
            Direction::ToHarness,
            responder_a,
        ));
        let b = pending.insert(PendingEntry::new(
            "fixture/b".to_owned(),
            None,
            Direction::ToHarness,
            responder_b,
        ));

        assert!(
            publication
                .admit_to_upstream(ToUpstream::Message(Inbound::Notification(update_message(
                    "older-update"
                ))))
                .is_ok(),
            "update admitted before the cutoff"
        );
        publication.complete_upstream(b, Ok(serde_json::json!({ "which": "b" })));
        // More than one batch of accepted downstream traffic keeps the cutoff
        // suspended between batches while A's result is published into the
        // opposite queue. The fence was already appended, so that publication
        // cannot join the prefix.
        for _ in 0..(QUEUE_BATCH * 2) {
            assert!(
                to_downstream_tx
                    .send(ToDownstream::Settle { id: u64::MAX })
                    .is_ok(),
                "downstream queue open"
            );
        }
        let late = async {
            publication.complete_upstream(a, Ok(serde_json::json!({ "which": "a" })));
        };
        tokio::join!(
            bridge.final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx),
            late
        );

        let first = next_frame(&mut upstream.peer).await;
        match &first {
            TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
                assert_eq!(&*notification.method, "session/update");
            }
            other => panic!("expected the older update first, got {other:?}"),
        }
        let second = next_frame(&mut upstream.peer).await;
        let (id_b, result_b) =
            response_result(&second).expect("the prefix result answers B at its event");
        assert_eq!(id_b, &RawJsonRpcId::Number(2));
        assert_eq!(result_b, &serde_json::json!({ "which": "b" }));
        let third = next_frame(&mut upstream.peer).await;
        let (id_a, error_a) =
            response_error(&third).expect("the late publication gets the fixed fallback");
        assert_eq!(id_a, &RawJsonRpcId::Number(1));
        let data_a = error_a.data.value().expect("fallback error carries data");
        assert_eq!(data_a["method"], serde_json::json!("fixture/a"));
        assert_eq!(
            data_a["reason"],
            serde_json::json!(CONNECTION_TERMINATED_REASON)
        );
        // No fourth frame: exactly one terminal outcome, and no result extracted
        // ahead of the older notification or a later settlement.
        let extra = tokio::time::timeout(Duration::from_millis(100), upstream.peer.rx.next()).await;
        assert!(
            extra.is_err() || extra.expect("poll").is_none(),
            "a late publication must not produce a second outcome"
        );

        upstream.task.abort();
        downstream.task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cutoff_does_not_extract_a_recorded_result_outside_its_event() {
        let mut upstream = owned_upstream().await;
        let downstream = owned_downstream().await;
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);
        let upstream_connection = upstream.connection.clone();
        let downstream_connection = downstream.connection.clone();
        let bridge = Bridge {
            upstream: &upstream_connection,
            downstream: &downstream_connection,
            pending: Arc::clone(&pending),
            publication: publication.clone(),
            sessions: SessionRegistry::default(),
            shutdown: shutdown.clone(),
            mcp: Mutex::default(),
        };

        let responder_a = send_raw_request(&mut upstream, 1, "fixture/a").await;
        let responder_b = send_raw_request(&mut upstream, 2, "fixture/b").await;
        let a = pending.insert(PendingEntry::new(
            "fixture/a".to_owned(),
            None,
            Direction::ToHarness,
            responder_a,
        ));
        let b = pending.insert(PendingEntry::new(
            "fixture/b".to_owned(),
            None,
            Direction::ToHarness,
            responder_b,
        ));

        // A's result is recorded, but its ordered ticket never reaches the
        // queue before the cutoff (the callback was preempted between the two
        // steps the SDK route performs). B's ticket is queued, and an older
        // update precedes both.
        assert!(
            to_upstream_tx
                .send(ToUpstream::Message(Inbound::Notification(update_message(
                    "older-update"
                ))))
                .is_ok()
        );
        let entry_b = pending.get(b).expect("ticket b");
        assert!(entry_b.complete(Ok(serde_json::json!({ "which": "b" }))));
        assert!(to_upstream_tx.send(ToUpstream::Settle { id: b }).is_ok());
        let entry_a = pending.get(a).expect("ticket a");
        assert!(entry_a.complete(Ok(serde_json::json!({ "which": "a" }))));

        // The settle window is already over, so `finish` goes straight to the
        // cutoff, but the absolute deadline still has room.
        {
            let mut state = shutdown
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *state = Some(ShutdownState {
                cause: TerminationCause::ClientEof,
                started: Instant::now() - SHUTDOWN_SETTLE_BUDGET + Duration::from_millis(150),
            });
        }

        bridge
            .finish(&mut to_downstream_rx, &mut to_upstream_rx)
            .await;

        let first = next_frame(&mut upstream.peer).await;
        match &first {
            TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
                assert_eq!(&*notification.method, "session/update");
            }
            other => panic!("expected the older update first, got {other:?}"),
        }
        let second = next_frame(&mut upstream.peer).await;
        let (id_b, result_b) =
            response_result(&second).expect("B's real result belongs to its own event");
        assert_eq!(id_b, &RawJsonRpcId::Number(2));
        assert_eq!(result_b, &serde_json::json!({ "which": "b" }));
        let third = next_frame(&mut upstream.peer).await;
        let (id_a, error_a) = response_error(&third)
            .expect("a recorded result outside the prefix must become the fixed fallback");
        assert_eq!(id_a, &RawJsonRpcId::Number(1));
        let data_a = error_a.data.value().expect("fallback error carries data");
        assert_eq!(data_a["method"], serde_json::json!("fixture/a"));
        assert_eq!(
            data_a["reason"],
            serde_json::json!(CONNECTION_TERMINATED_REASON)
        );
        let extra = tokio::time::timeout(Duration::from_millis(100), upstream.peer.rx.next()).await;
        assert!(
            extra.is_err() || extra.expect("poll").is_none(),
            "the recorded result must not be delivered twice"
        );

        upstream.task.abort();
        downstream.task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cutoff_sweeps_the_harness_direction_with_its_own_fixed_error() {
        let upstream = owned_upstream().await;
        let mut downstream = owned_downstream().await;
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);
        let upstream_connection = upstream.connection.clone();
        let downstream_connection = downstream.connection.clone();
        let bridge = Bridge {
            upstream: &upstream_connection,
            downstream: &downstream_connection,
            pending: Arc::clone(&pending),
            publication: publication.clone(),
            sessions: SessionRegistry::default(),
            shutdown: shutdown.clone(),
            mcp: Mutex::default(),
        };

        // The harness asks the client for permission; the request is accepted
        // but its response ticket never joins the frozen prefix.
        downstream
            .peer
            .tx
            .unbounded_send(TransportFrame::Single(
                RawJsonRpcMessage::request(
                    "session/request_permission".to_owned(),
                    serde_json::json!({ "sessionId": "fixture" }),
                    7,
                )
                .expect("raw request"),
            ))
            .expect("peer open");
        let ToDownstream::Message(Inbound::Request(_, responder)) = downstream
            .queued
            .recv()
            .await
            .expect("dispatch queued the request")
        else {
            panic!("expected a dispatched request");
        };
        let id = pending.insert(PendingEntry::new(
            "session/request_permission".to_owned(),
            None,
            Direction::ToClient,
            *responder,
        ));
        assert!(pending.get(id).expect("ticket").complete(Ok(
            serde_json::json!({ "outcome": { "outcome": "selected" } })
        )));

        bridge
            .final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx)
            .await;

        let frame = next_frame(&mut downstream.peer).await;
        let (id_reply, error) =
            response_error(&frame).expect("the harness direction gets its fixed fallback");
        assert_eq!(id_reply, &RawJsonRpcId::Number(7));
        let data = error.data.value().expect("fallback error carries data");
        assert_eq!(
            data["method"],
            serde_json::json!("session/request_permission")
        );
        assert_eq!(
            data["reason"],
            serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
        );
        let extra =
            tokio::time::timeout(Duration::from_millis(100), downstream.peer.rx.next()).await;
        assert!(
            extra.is_err() || extra.expect("poll").is_none(),
            "the harness request must receive exactly one outcome"
        );

        upstream.task.abort();
        downstream.task.abort();
    }

    /// Production-shaped client-facing driver whose bridge queues stay
    /// borrowed, so a test can poll the supervisor and inspect them between
    /// polls. Admission and the upstream watch match `build_proxy`.
    #[allow(clippy::too_many_arguments)]
    async fn proxy_side_driver(
        channel: Channel,
        readiness: oneshot::Receiver<ConnectionTo<Agent>>,
        shutdown: Shutdown,
        publication: Publication,
        pending: Arc<PendingRegistry>,
        upstream_watch: Arc<Mutex<Option<ConnectionTo<Client>>>>,
        to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
        to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
    ) -> Result<(), Error> {
        let request_admission = shutdown.clone();
        let requests = publication.clone();
        let notification_admission = shutdown.clone();
        let notifications = publication.clone();
        let bridge_shutdown = shutdown.clone();
        Agent
            .v1()
            .on_receive_request(
                async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                    if request_admission.is_closing() {
                        let _ = responder
                            .respond_with_result(Err(shutting_down_error(request.method())));
                        return Ok(());
                    }
                    let _ = requests.admit_to_downstream(ToDownstream::Message(Inbound::Request(
                        request,
                        Box::new(responder),
                    )));
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |notification: UntypedMessage, _cx| {
                    if notification_admission.is_closing() {
                        return Ok(());
                    }
                    let _ = notifications.admit_to_downstream(ToDownstream::Message(
                        Inbound::Notification(notification),
                    ));
                    Ok(())
                },
                agent_client_protocol::on_receive_notification!(),
            )
            .connect_with(channel, {
                let to_downstream = &mut *to_downstream;
                let to_upstream = &mut *to_upstream;
                async move |upstream: ConnectionTo<Client>| {
                    *upstream_watch
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(upstream.clone());
                    let _ = drive_upstream(
                        upstream,
                        readiness,
                        to_downstream,
                        to_upstream,
                        bridge_shutdown,
                        pending,
                        SessionRegistry::default(),
                        publication,
                        false,
                    )
                    .await;
                    Ok(())
                }
            })
            .await
    }

    /// Build the proxy-side agent connection around [`drive_upstream`] with a
    /// controllable readiness counterpart. This tests the real bridge under a
    /// driver this test owns, without a packaged process boundary.
    async fn proxy_side(
        channel: Channel,
        readiness: oneshot::Receiver<ConnectionTo<Agent>>,
        shutdown: Shutdown,
        accepted: mpsc::UnboundedSender<()>,
    ) -> Result<(), Error> {
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let request_admission = shutdown.clone();
        let requests = publication.clone();
        let notification_admission = shutdown.clone();
        let notifications = publication.clone();
        Agent
            .v1()
            .on_receive_request(
                async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                    if request_admission.is_closing() {
                        let _ = responder
                            .respond_with_result(Err(shutting_down_error(request.method())));
                        return Ok(());
                    }
                    let _ = requests.admit_to_downstream(ToDownstream::Message(Inbound::Request(
                        request,
                        Box::new(responder),
                    )));
                    let _ = accepted.send(());
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |notification: UntypedMessage, _cx| {
                    if notification_admission.is_closing() {
                        return Ok(());
                    }
                    let _ = notifications.admit_to_downstream(ToDownstream::Message(
                        Inbound::Notification(notification),
                    ));
                    Ok(())
                },
                agent_client_protocol::on_receive_notification!(),
            )
            .connect_with(channel, {
                let shutdown_for_bridge = shutdown.clone();
                let to_downstream = &mut to_downstream_rx;
                let to_upstream = &mut to_upstream_rx;
                async move |upstream: ConnectionTo<Client>| {
                    let _ = drive_upstream(
                        upstream,
                        readiness,
                        to_downstream,
                        to_upstream,
                        shutdown_for_bridge,
                        pending,
                        SessionRegistry::default(),
                        publication,
                        false,
                    )
                    .await;
                    Ok(())
                }
            })
            .await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn readiness_failure_answers_an_already_accepted_initialize_once() {
        let (client_channel, proxy_channel) = Channel::duplex();
        let (readiness_tx, readiness_rx) = oneshot::channel();
        let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
        let shutdown = Shutdown::new();
        let proxy_shutdown = shutdown.clone();
        let proxy = tokio::spawn(proxy_side(
            proxy_channel,
            readiness_rx,
            proxy_shutdown,
            accepted_tx,
        ));

        let (response_tx, response_rx) = oneshot::channel();
        let client = tokio::spawn(Client.v1().connect_with(
            client_channel,
            async move |connection: ConnectionTo<Agent>| {
                let request =
                    UntypedMessage::new("initialize", serde_json::json!({ "protocolVersion": 1 }))?;
                let result = connection
                    .prepare_request_to(Agent, request)
                    .block_task()
                    .await;
                let _ = response_tx.send(result);
                Ok(())
            },
        ));

        // Wait until the request is inside the bridge queue, then fail
        // readiness. The failure is therefore guaranteed to find accepted work.
        accepted_rx.recv().await.expect("initialize was accepted");
        drop(readiness_tx);

        let error = response_rx
            .await
            .expect("client received a terminal outcome")
            .expect_err("readiness failure must answer with a fixed error");
        assert_eq!(error.code.value(), -32603);
        assert_eq!(
            error.data.as_ref().and_then(|data| data.get("method")),
            Some(&serde_json::json!("initialize")),
            "the typed failure must be correlated with the request id/method: {error:?}"
        );
        assert_eq!(
            error.data.as_ref().and_then(|data| data.get("reason")),
            Some(&serde_json::json!("proxy_shutting_down"))
        );
        assert_eq!(shutdown.cause(), Some(TerminationCause::HarnessUnavailable));

        tokio::time::timeout(Duration::from_secs(5), proxy)
            .await
            .expect("the bridge must finish after the readiness failure")
            .expect("proxy task")
            .expect("proxy connection");
        tokio::time::timeout(Duration::from_secs(5), client)
            .await
            .expect("the client must finish")
            .expect("client task")
            .expect("client connection");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_eof_during_readiness_is_observed_without_waiting_for_the_harness() {
        let (client_channel, proxy_channel) = Channel::duplex();
        let (readiness_tx, readiness_rx) = oneshot::channel();
        let (accepted_tx, _accepted_rx) = mpsc::unbounded_channel();
        let shutdown = Shutdown::new();
        let proxy_shutdown = shutdown.clone();
        let proxy = tokio::spawn(proxy_side(
            proxy_channel,
            readiness_rx,
            proxy_shutdown,
            accepted_tx,
        ));

        // Keep the readiness sender alive: the harness is still starting. The
        // client sends one request and closes its side immediately.
        let _readiness_tx = readiness_tx;
        let client = tokio::spawn(Client.v1().connect_with(
            client_channel,
            async move |connection: ConnectionTo<Agent>| {
                let request =
                    UntypedMessage::new("initialize", serde_json::json!({ "protocolVersion": 1 }))?;
                connection.prepare_request_to(Agent, request).detach()?;
                Ok(())
            },
        ));

        let proxy_result = tokio::time::timeout(Duration::from_secs(3), proxy)
            .await
            .expect("client EOF must be observed while readiness is still pending")
            .expect("proxy task");
        // The typed failure may not be writable to a peer that closed both
        // directions; the observed cause is what this case asserts.
        let _ = proxy_result;
        assert_eq!(shutdown.cause(), Some(TerminationCause::ClientEof));
        tokio::time::timeout(Duration::from_secs(5), client)
            .await
            .expect("the client must finish")
            .expect("client task")
            .expect("client connection");
    }

    /// Poll one driver future once without waiting for any wall clock,
    /// returning its output when it finishes in this poll. `yield_now` stays
    /// pending on its first poll, so the driver branch is always polled in the
    /// same select.
    async fn poll_once<F>(driver: &mut std::pin::Pin<Box<F>>) -> Option<F::Output>
    where
        F: std::future::Future,
    {
        tokio::select! {
            output = driver => Some(output),
            _ = tokio::task::yield_now() => None,
        }
    }

    /// A real downstream connection is already sitting in the readiness slot
    /// when the upstream driver is first polled, and a client EOF is already
    /// pending on the same poll. The biased readiness select must take EOF and
    /// seal publication. The notification buffered in the harness transport is
    /// dispatched only when the downstream driver is polled again, after the
    /// readiness branch answered the accepted request and sampled the residual
    /// queues. Producing an event there would be silently dropped on the clean
    /// exit the proxy just reported, so the seal must refuse it.
    #[tokio::test(flavor = "current_thread")]
    async fn interrupted_readiness_seals_late_downstream_dispatch() {
        let (client_channel, client_peer) = Channel::duplex();
        let (mut client_rx, client_tx) = client_peer.into_parts();
        let (harness_channel, mut harness_peer) = Channel::duplex();
        let (downstream_ready_tx, mut downstream_ready_rx) = oneshot::channel();
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        let upstream_watch: Arc<Mutex<Option<ConnectionTo<Client>>>> = Arc::new(Mutex::new(None));
        let downstream_ready_seen = Arc::new(AtomicBool::new(false));
        let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let close_at_dispatch = Arc::new(AtomicBool::new(false));

        // Prime the downstream driver first: its foreground publishes a real
        // `ConnectionTo<Agent>` and then parks on the close watch. The
        // supervisor cannot poll it again until the readiness exit publishes
        // close, after the residual snapshot.
        let downstream_requests = publication.clone();
        let downstream_request_admission = shutdown.clone();
        let downstream_notifications = publication.clone();
        let downstream_dispatch_count = Arc::clone(&dispatches);
        let downstream_close_at_dispatch = Arc::clone(&close_at_dispatch);
        let downstream_dispatch_close = shutdown.subscribe_close();
        let downstream_shutdown = shutdown.clone();
        let mut downstream = Box::pin(
            Client
                .v1()
                .on_receive_request(
                    async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                        if downstream_request_admission.is_closing() {
                            let _ = responder
                                .respond_with_result(Err(shutting_down_error(request.method())));
                            return Ok(());
                        }
                        if let Err(event) = downstream_requests.admit_to_upstream(
                            ToUpstream::Message(Inbound::Request(request, Box::new(responder))),
                        ) && let ToUpstream::Message(Inbound::Request(request, responder)) =
                            event
                        {
                            let _ = responder
                                .respond_with_result(Err(shutting_down_error(request.method())));
                        }
                        Ok(())
                    },
                    agent_client_protocol::on_receive_request!(),
                )
                .on_receive_notification(
                    async move |notification: UntypedMessage, _cx| {
                        // Production admission: the queue receiver belongs to
                        // the supervisor here, so only the publication seal can
                        // refuse this event once the readiness cutoff is
                        // claimed.
                        downstream_close_at_dispatch
                            .store(*downstream_dispatch_close.borrow(), Ordering::Release);
                        downstream_dispatch_count.fetch_add(1, Ordering::AcqRel);
                        let _ = downstream_notifications.admit_to_upstream(ToUpstream::Message(
                            Inbound::Notification(notification),
                        ));
                        Ok(())
                    },
                    agent_client_protocol::on_receive_notification!(),
                )
                .connect_with(
                    harness_channel,
                    async move |downstream: ConnectionTo<Agent>| {
                        let _ = downstream_ready_tx.send(downstream.clone());
                        downstream_until_terminated(downstream, downstream_shutdown).await
                    },
                ),
        );
        assert!(
            poll_once(&mut downstream).await.is_none(),
            "the downstream driver must park after publishing readiness"
        );
        let downstream_connection = downstream_ready_rx
            .try_recv()
            .expect("the downstream foreground published its ready connection");

        // Readiness is therefore available before the upstream driver exists;
        // the queued client request is accepted during the same first poll that
        // observes EOF, and the biased select must prefer EOF over readiness.
        let (ready_tx, ready_rx) = oneshot::channel();
        ready_tx
            .send(downstream_connection)
            .expect("the readiness receiver is still open");
        client_tx
            .unbounded_send(TransportFrame::Single(
                RawJsonRpcMessage::request(
                    "initialize".to_owned(),
                    serde_json::json!({ "protocolVersion": 1 }),
                    1,
                )
                .expect("raw request"),
            ))
            .expect("client open");
        let upstream = proxy_side_driver(
            client_channel,
            ready_rx,
            shutdown.clone(),
            publication.clone(),
            Arc::clone(&pending),
            Arc::clone(&upstream_watch),
            &mut to_downstream_rx,
            &mut to_upstream_rx,
        );
        drop(client_tx);
        harness_peer
            .tx
            .unbounded_send(TransportFrame::Single(
                RawJsonRpcMessage::notification(
                    "session/update".to_owned(),
                    serde_json::json!({
                        "sessionId": "fixture",
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "content": { "type": "text", "text": "late-after-readiness" }
                        }
                    }),
                )
                .expect("raw notification"),
            ))
            .expect("harness peer open");

        let mut downstream_poll_close = shutdown.subscribe_close();
        let downstream_after_snapshot = async move {
            wait_for_close(&mut downstream_poll_close).await;
            downstream.await
        };
        let mut supervisor = Box::pin(supervise_connections(
            upstream,
            downstream_after_snapshot,
            shutdown.clone(),
            upstream_watch.as_ref(),
            downstream_ready_seen.as_ref(),
            std::future::pending::<()>(),
        ));
        let outcome = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Some(outcome) = poll_once(&mut supervisor).await {
                    break outcome;
                }
            }
        })
        .await
        .expect("the interrupted readiness path must finish");

        assert_eq!(shutdown.cause(), Some(TerminationCause::ClientEof));
        assert_eq!(
            dispatches.load(Ordering::Acquire),
            1,
            "the buffered notification must reach the real downstream admission handler"
        );
        assert!(
            close_at_dispatch.load(Ordering::Acquire),
            "the real SDK notification handler must run after the readiness residual snapshot"
        );
        drop(supervisor);
        let late = to_upstream_rx.try_recv();
        assert!(
            !shutdown.residual(),
            "the accepted request was answered, so no residual may be recorded"
        );
        assert_eq!(outcome, Ok(ProxyDisposition::ClientEof));

        let frame = tokio::time::timeout(Duration::from_secs(2), client_rx.next())
            .await
            .expect("the accepted initialize receives exactly one outcome")
            .expect("the client receive side stays open");
        let (id, error) = response_error(&frame).expect("initialize gets the fixed typed refusal");
        assert_eq!(id, &RawJsonRpcId::Number(1));
        assert_eq!(error.code, -32603);
        let data = error.data.value().expect("refusal data");
        assert_eq!(data["method"], serde_json::json!("initialize"));
        assert_eq!(
            data["reason"],
            serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
        );

        let extra = tokio::time::timeout(Duration::from_secs(2), client_rx.next())
            .await
            .expect("the client receive side must close cleanly");
        assert!(
            extra.is_none(),
            "the accepted request must receive exactly one outcome"
        );
        let forwarded =
            tokio::time::timeout(Duration::from_millis(100), harness_peer.rx.next()).await;
        assert!(
            forwarded.is_err() || forwarded.expect("poll").is_none(),
            "the already-available readiness must not forward the queued initialize"
        );

        match late {
            Err(_) => {}
            Ok(ToUpstream::Message(Inbound::Notification(notification))) => panic!(
                "late notification appended after the empty readiness residual snapshot: {}",
                notification.method()
            ),
            Ok(_) => panic!("an unexpected event entered the supervisor-owned queue"),
        }

        // Keep both queue senders alive through the observations above.
        drop((to_downstream_tx, to_upstream_tx));
    }

    /// The same seal leaves an accepted prefix that the drain could not finish
    /// queued, so the supervisor must see a residual and refuse a clean exit.
    #[tokio::test(flavor = "current_thread")]
    async fn interrupted_readiness_seal_keeps_undrained_accepted_prefix_residual() {
        let _deadline_guard = test_deadline::reset_on_drop();
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);

        assert!(
            publication
                .admit_to_downstream(ToDownstream::Message(Inbound::Notification(
                    update_message("accepted-before-seal")
                )))
                .is_ok(),
            "the prefix must be accepted before the readiness cutoff"
        );
        // The shared budget is exhausted before the drain can settle the
        // accepted prefix; only the residual snapshot may classify that.
        test_deadline::set(true);
        seal_and_settle_unready(
            &publication,
            &shutdown,
            &mut to_downstream_rx,
            &mut to_upstream_rx,
        )
        .await;

        assert!(
            shutdown.residual(),
            "an undrained accepted prefix must be reported as residual"
        );
        assert!(
            to_downstream_rx.try_recv().is_ok(),
            "the undrained accepted event must stay queued for the supervisor"
        );
        assert!(
            publication
                .admit_to_upstream(ToUpstream::Message(Inbound::Notification(update_message(
                    "above-seal"
                ))))
                .is_err(),
            "the seal must still refuse an event dispatched after the snapshot"
        );

        drop((to_downstream_tx, to_upstream_tx));
    }

    /// What the client-to-harness queue looked like when the harness-side
    /// driver was dropped. This guard stands in for the SDK's owned child
    /// guard: the supervisor must escalate the harness before the accepted
    /// prefix is disposed.
    struct HarnessGuardProbe {
        downstream: mpsc::UnboundedSender<ToDownstream>,
        seen_closed: Arc<Mutex<Option<bool>>>,
    }

    impl Drop for HarnessGuardProbe {
        fn drop(&mut self) {
            *self
                .seen_closed
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                Some(self.downstream.is_closed());
        }
    }

    /// The deadline becomes ready while the real upstream driver is midway
    /// through a bounded shutdown pass. The accepted prefix must still be in
    /// the supervisor-owned queues when the harness guard is dropped, and the
    /// abandoned prefix must not be reported as a clean exit.
    #[tokio::test(flavor = "current_thread")]
    async fn hard_deadline_keeps_the_accepted_prefix_until_the_harness_is_escalated() {
        let _deadline_guard = test_deadline::reset_on_drop();
        let (client_channel, _client_peer) = Channel::duplex();
        let (harness_channel, _harness_peer) = Channel::duplex();
        let (downstream_ready_tx, downstream_ready_rx) = oneshot::channel();
        let (deadline_tx, deadline_rx) = oneshot::channel();
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let arm_drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tail_drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let guard_closed = Arc::new(Mutex::new(None));
        let probe = HarnessGuardProbe {
            downstream: to_downstream_tx.clone(),
            seen_closed: Arc::clone(&guard_closed),
        };
        let shutdown = Shutdown::new();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let upstream_watch: Arc<Mutex<Option<ConnectionTo<Client>>>> = Arc::new(Mutex::new(None));
        let downstream_ready_seen = Arc::new(AtomicBool::new(false));

        // The harness driver stands in for the SDK child-guard owner. It
        // publishes its connection, then stays pending until the supervisor
        // drops it.
        let downstream = Client.v1().connect_with(harness_channel, {
            async move |downstream: ConnectionTo<Agent>| {
                let _probe = probe;
                let _ = downstream_ready_tx.send(downstream);
                std::future::pending::<Result<(), Error>>().await
            }
        });

        let upstream = Agent
            .v1()
            .on_receive_request(
                async move |_request: UntypedMessage, _responder: Responder<Value>, _cx| Ok(()),
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |_notification: UntypedMessage, _cx| Ok(()),
                agent_client_protocol::on_receive_notification!(),
            )
            .connect_with(client_channel, {
                let shutdown = shutdown.clone();
                // These are borrows: `run_proxy` (here, the test body) keeps
                // ownership of both queues for the whole supervisor run.
                let to_downstream = &mut to_downstream_rx;
                let to_upstream = &mut to_upstream_rx;
                async move |upstream: ConnectionTo<Client>| {
                    let _ = drive_upstream(
                        upstream,
                        downstream_ready_rx,
                        to_downstream,
                        to_upstream,
                        shutdown,
                        pending,
                        SessionRegistry::default(),
                        publication,
                        false,
                    )
                    .await;
                    Ok(())
                }
            });

        let mut supervisor = Box::pin(supervise_connections(
            upstream,
            downstream,
            shutdown.clone(),
            upstream_watch.as_ref(),
            downstream_ready_seen.as_ref(),
            async move {
                let _ = deadline_rx.await;
            },
        ));

        // Poll once so the harness publishes its connection while the
        // client-facing driver is still waiting for readiness. The queues are
        // empty here, so nothing can be consumed in this poll.
        poll_supervisor_once(&mut supervisor).await;
        // Poll again with the close still unpublished: readiness resolves and
        // the driver settles into its bridge loop. With empty queues that loop
        // parks without dispatching anything.
        poll_supervisor_once(&mut supervisor).await;

        // Now fill the queues and let the next poll break out of the bridge
        // loop into `finish`. The first pump batch drains the notifications and
        // reaches the arming sentinel, which marks the deadline as reached from
        // inside that same upstream poll. The counting tail is the accepted
        // remainder that must survive until the harness is escalated.
        for index in 0..(QUEUE_BATCH - 1) {
            to_downstream_tx
                .send(ToDownstream::Message(Inbound::Notification(
                    update_message(&format!("queued-{index}")),
                )))
                .expect("queue open");
        }
        to_downstream_tx
            .send(ToDownstream::Sentinel(test_queue::Sentinel::arming(
                Arc::clone(&arm_drops),
            )))
            .expect("queue open");
        for _ in 0..QUEUE_BATCH {
            to_downstream_tx
                .send(ToDownstream::Sentinel(test_queue::Sentinel::counting(
                    Arc::clone(&tail_drops),
                )))
                .expect("queue open");
        }

        shutdown.claim(TerminationCause::ClientEof);
        shutdown.publish_close();

        // This poll observes the close first, enters `finish`, drains exactly
        // one pump batch, and stops because the arming sentinel crossed the
        // deadline inside the poll.
        poll_supervisor_once(&mut supervisor).await;
        assert_eq!(
            arm_drops.load(std::sync::atomic::Ordering::Acquire),
            1,
            "the poll must reach the arming sentinel inside the accepted prefix"
        );

        let _ = deadline_tx.send(());
        let result = tokio::time::timeout(Duration::from_secs(2), supervisor)
            .await
            .expect("the injected deadline must finish the supervisor");

        let closed = guard_closed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
            .expect("the harness driver was dropped");
        let disposed = tail_drops.load(std::sync::atomic::Ordering::Acquire);
        assert!(
            !closed,
            "the harness guard must be escalated while the accepted prefix is still queued \
             (disposed tail sentinels: {disposed})"
        );
        assert_eq!(
            disposed, 0,
            "the driver foreground must not dispose the supervisor-owned backlog"
        );
        assert_eq!(
            result,
            Err(AcpProxyError::Transport),
            "an accepted prefix abandoned by the deadline must not report a clean exit"
        );
        assert_eq!(shutdown.cause(), Some(TerminationCause::ClientEof));
    }

    /// Poll the supervised drivers once without waiting for any wall clock.
    /// `yield_now` stays pending on its first poll, so the supervisor branch is
    /// always polled in the same select.
    async fn poll_supervisor_once<F>(supervisor: &mut std::pin::Pin<Box<F>>)
    where
        F: std::future::Future,
    {
        tokio::select! {
            _ = supervisor => panic!("supervisor finished during setup"),
            _ = tokio::task::yield_now() => {}
        }
    }

    /// Send `count` raw requests to `peer` and collect the responders the real
    /// dispatch handler queued. The registry tests only need real responders;
    /// the traffic is never forwarded in those cases.
    async fn collect_responders(
        peer: &mut Channel,
        queued: &mut mpsc::UnboundedReceiver<ToDownstream>,
        method_prefix: &str,
        count: usize,
        first_id: i64,
    ) -> Vec<Responder<Value>> {
        for offset in 0..count {
            let id = first_id + offset as i64;
            peer.tx
                .unbounded_send(TransportFrame::Single(
                    RawJsonRpcMessage::request(
                        format!("{method_prefix}/{id}"),
                        serde_json::json!({}),
                        id,
                    )
                    .expect("raw request"),
                ))
                .expect("peer open");
        }
        let mut responders = Vec::with_capacity(count);
        for _ in 0..count {
            let ToDownstream::Message(Inbound::Request(_, responder)) =
                queued.recv().await.expect("dispatch queued the request")
            else {
                panic!("expected a dispatched request");
            };
            responders.push(*responder);
        }
        responders
    }

    fn outcome_is_recorded(entry: &PendingEntry) -> bool {
        let state = entry.state.lock().expect("pending state");
        state.outcome.is_some()
    }

    fn has_event_after_the_fence<T>(receiver: &mut mpsc::UnboundedReceiver<T>) -> bool {
        receiver.try_recv().is_ok()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_upstream_completion_after_freeze_does_not_touch_the_outcome_or_queue() {
        let mut upstream = owned_upstream().await;
        let downstream = owned_downstream().await;
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);
        let upstream_connection = upstream.connection.clone();
        let downstream_connection = downstream.connection.clone();
        let bridge = Bridge {
            upstream: &upstream_connection,
            downstream: &downstream_connection,
            pending: Arc::clone(&pending),
            publication: publication.clone(),
            sessions: SessionRegistry::default(),
            shutdown: shutdown.clone(),
            mcp: Mutex::default(),
        };

        // Both requests are accepted before the cutoff. The early result is
        // published before the freeze; the late result callback loses the
        // race while the cutoff is suspended in the opposite queue.
        let responder_early = send_raw_request(&mut upstream, 1, "fixture/early").await;
        let responder_late = send_raw_request(&mut upstream, 2, "fixture/late").await;
        let early = pending.insert(PendingEntry::new(
            "fixture/early".to_owned(),
            None,
            Direction::ToHarness,
            responder_early,
        ));
        let late = pending.insert(PendingEntry::new(
            "fixture/late".to_owned(),
            None,
            Direction::ToHarness,
            responder_late,
        ));
        let early_entry = pending.get(early).expect("early ticket");
        let late_entry = pending.get(late).expect("late ticket");

        publication.complete_upstream(early, Ok(serde_json::json!({ "which": "early" })));
        assert!(
            outcome_is_recorded(&early_entry),
            "a completion before the freeze must be recorded"
        );

        for _ in 0..(QUEUE_BATCH * 2) {
            assert!(
                to_downstream_tx
                    .send(ToDownstream::Settle { id: u64::MAX })
                    .is_ok(),
                "downstream queue open"
            );
        }
        let late_completion = async {
            publication.complete_upstream(late, Ok(serde_json::json!({ "which": "late" })));
        };
        tokio::join!(
            bridge.final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx),
            late_completion
        );

        let outcome_recorded = outcome_is_recorded(&late_entry);
        let settle_behind = has_event_after_the_fence(&mut to_upstream_rx);
        assert!(
            !outcome_recorded && !settle_behind,
            "a completion that loses the freeze race must leave the outcome slot untouched \
             and append nothing behind the marker \
             (outcome_recorded={outcome_recorded}, settle_behind={settle_behind})"
        );

        let first = next_frame(&mut upstream.peer).await;
        let (early_id, early_result) =
            response_result(&first).expect("the early result belongs to its own event");
        assert_eq!(early_id, &RawJsonRpcId::Number(1));
        assert_eq!(early_result, &serde_json::json!({ "which": "early" }));

        let second = next_frame(&mut upstream.peer).await;
        let (late_id, late_error) =
            response_error(&second).expect("the late request gets one fixed fallback");
        assert_eq!(late_id, &RawJsonRpcId::Number(2));
        let data = late_error.data.value().expect("fallback data");
        assert_eq!(data["method"], serde_json::json!("fixture/late"));
        assert_eq!(
            data["reason"],
            serde_json::json!(CONNECTION_TERMINATED_REASON)
        );
        let extra = tokio::time::timeout(Duration::from_millis(100), upstream.peer.rx.next()).await;
        assert!(
            extra.is_err() || extra.expect("poll").is_none(),
            "the late request must receive exactly one outcome"
        );

        upstream.task.abort();
        downstream.task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn late_downstream_completion_after_freeze_does_not_touch_the_outcome_or_queue() {
        let upstream = owned_upstream().await;
        let mut downstream = owned_downstream().await;
        let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(
            Arc::clone(&pending),
            to_downstream_tx.clone(),
            to_upstream_tx.clone(),
        );
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);
        let upstream_connection = upstream.connection.clone();
        let downstream_connection = downstream.connection.clone();
        let bridge = Bridge {
            upstream: &upstream_connection,
            downstream: &downstream_connection,
            pending: Arc::clone(&pending),
            publication: publication.clone(),
            sessions: SessionRegistry::default(),
            shutdown: shutdown.clone(),
            mcp: Mutex::default(),
        };

        let responders = collect_responders(
            &mut downstream.peer,
            &mut downstream.queued,
            "fixture",
            2,
            7,
        )
        .await;
        let mut responders = responders.into_iter();
        let early = pending.insert(PendingEntry::new(
            "fixture/early".to_owned(),
            None,
            Direction::ToClient,
            responders.next().expect("early responder"),
        ));
        let late = pending.insert(PendingEntry::new(
            "fixture/late".to_owned(),
            None,
            Direction::ToClient,
            responders.next().expect("late responder"),
        ));
        let early_entry = pending.get(early).expect("early ticket");
        let late_entry = pending.get(late).expect("late ticket");

        publication.complete_downstream(early, Ok(serde_json::json!({ "which": "early" })));
        assert!(
            outcome_is_recorded(&early_entry),
            "a completion before the freeze must be recorded"
        );

        // The accepted upstream prefix suspends the cutoff after `freeze`, so
        // the losing callback runs before the fixed sweep.
        for _ in 0..(QUEUE_BATCH * 2) {
            assert!(
                to_upstream_tx
                    .send(ToUpstream::Settle { id: u64::MAX })
                    .is_ok(),
                "upstream queue open"
            );
        }
        let late_completion = async {
            publication.complete_downstream(late, Ok(serde_json::json!({ "which": "late" })));
        };
        tokio::join!(
            bridge.final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx),
            late_completion
        );

        let outcome_recorded = outcome_is_recorded(&late_entry);
        let settle_behind = has_event_after_the_fence(&mut to_downstream_rx);
        assert!(
            !outcome_recorded && !settle_behind,
            "a completion that loses the freeze race must leave the outcome slot untouched \
             and append nothing behind the marker \
             (outcome_recorded={outcome_recorded}, settle_behind={settle_behind})"
        );

        let first = next_frame(&mut downstream.peer).await;
        let (early_id, early_result) =
            response_result(&first).expect("the early result belongs to its own event");
        assert_eq!(early_id, &RawJsonRpcId::Number(7));
        assert_eq!(early_result, &serde_json::json!({ "which": "early" }));

        let second = next_frame(&mut downstream.peer).await;
        let (late_id, late_error) =
            response_error(&second).expect("the late harness request gets one fixed fallback");
        assert_eq!(late_id, &RawJsonRpcId::Number(8));
        let data = late_error.data.value().expect("fallback data");
        assert_eq!(data["method"], serde_json::json!("fixture/late"));
        assert_eq!(
            data["reason"],
            serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
        );
        let extra =
            tokio::time::timeout(Duration::from_millis(100), downstream.peer.rx.next()).await;
        assert!(
            extra.is_err() || extra.expect("poll").is_none(),
            "the late harness request must receive exactly one outcome"
        );

        upstream.task.abort();
        downstream.task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direction_sweep_traverses_only_the_front_of_the_target_queue() {
        let mut upstream = owned_upstream().await;
        let pending = Arc::new(PendingRegistry::default());

        // A large opposite-direction backlog: the sweep must never probe it.
        let opposite_responders = collect_responders(
            &mut upstream.peer,
            &mut upstream.queued,
            "fixture/opposite",
            64,
            1,
        )
        .await;
        let opposite: Vec<_> = opposite_responders
            .into_iter()
            .map(|responder| {
                let id = pending.insert(PendingEntry::new(
                    "fixture/opposite".to_owned(),
                    None,
                    Direction::ToClient,
                    responder,
                ));
                pending.get(id).expect("opposite ticket")
            })
            .collect();

        // Empty target direction: no entry may be visited anywhere else.
        assert!(
            pending
                .take_direction_batch(Direction::ToHarness, 4, shutting_down_error)
                .is_empty(),
            "an empty direction has nothing to sweep"
        );
        assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

        // Mixed target: five eligible entries behind the opposite backlog.
        let target_responders = collect_responders(
            &mut upstream.peer,
            &mut upstream.queued,
            "fixture/target",
            5,
            1000,
        )
        .await;
        let target: Vec<_> = target_responders
            .into_iter()
            .map(|responder| {
                let id = pending.insert(PendingEntry::new(
                    "fixture/target".to_owned(),
                    None,
                    Direction::ToHarness,
                    responder,
                ));
                pending.get(id).expect("target ticket")
            })
            .collect();

        let first = pending.take_direction_batch(Direction::ToHarness, 3, shutting_down_error);
        assert_eq!(first.len(), 3);
        assert!(
            first
                .iter()
                .all(|(entry, _, _)| entry.direction == Direction::ToHarness),
            "a sweep must not deliver an opposite-direction entry"
        );
        assert_eq!(target[0].visit_count(), 1);
        assert_eq!(target[1].visit_count(), 1);
        assert_eq!(target[2].visit_count(), 1);
        assert_eq!(target[3].visit_count(), 0);
        assert_eq!(target[4].visit_count(), 0);
        assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

        let second = pending.take_direction_batch(Direction::ToHarness, 3, shutting_down_error);
        assert_eq!(second.len(), 2);
        assert_eq!(target[3].visit_count(), 1);
        assert_eq!(target[4].visit_count(), 1);
        assert!(
            target.iter().all(|entry| entry.visit_count() == 1),
            "no already-selected target entry may be visited again"
        );
        assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

        assert!(
            pending
                .take_direction_batch(Direction::ToHarness, 3, shutting_down_error)
                .is_empty(),
            "the exhausted target direction stays cheap"
        );
        assert!(target.iter().all(|entry| entry.visit_count() == 1));
        assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

        upstream.task.abort();
    }

    #[test]
    fn session_cancellations_consume_each_id_once_and_do_not_rescan() {
        let sessions = SessionRegistry::default();
        assert!(sessions.begin_cancellations(QUEUE_BATCH).is_empty());
        assert_eq!(sessions.scanned(), 0);

        const TOTAL: usize = QUEUE_BATCH + 9;
        let mut observed = Vec::new();
        for index in 0..TOTAL {
            let id = format!("fixture-session-{index:03}");
            assert_eq!(
                sessions
                    .observe("session/new", None, &serde_json::json!({ "sessionId": id }))
                    .as_deref(),
                Some(id.as_str())
            );
            observed.push(id);
        }
        // Re-observing a live but not-yet-cancelled id must not duplicate it
        // in the outstanding set.
        assert!(
            sessions
                .observe(
                    "session/new",
                    None,
                    &serde_json::json!({ "sessionId": observed[0] })
                )
                .is_some()
        );

        let first = sessions.begin_cancellations(QUEUE_BATCH);
        assert_eq!(first.len(), QUEUE_BATCH);
        let second = sessions.begin_cancellations(QUEUE_BATCH);
        assert_eq!(second.len(), TOTAL - QUEUE_BATCH);
        assert_eq!(
            sessions.scanned(),
            TOTAL as u64,
            "cancellation batches must examine only the ids they consume"
        );
        let mut seen = HashSet::new();
        for id in first.into_iter().chain(second) {
            assert!(seen.insert(id), "a synthetic cancellation repeated an id");
        }
        assert_eq!(seen.len(), TOTAL);

        // A repeated successful setup of an already-cancelled id must not
        // re-arm the synthetic cancellation or enqueue more traversal.
        assert!(
            sessions
                .observe(
                    "session/new",
                    None,
                    &serde_json::json!({ "sessionId": observed[0] })
                )
                .is_some()
        );
        assert!(sessions.begin_cancellations(QUEUE_BATCH).is_empty());
        assert_eq!(sessions.scanned(), TOTAL as u64);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repeated_setup_of_the_same_session_during_shutdown_cancels_once() {
        let upstream = owned_upstream().await;
        let mut downstream = owned_downstream().await;
        let (to_downstream_tx, _to_downstream_rx) = mpsc::unbounded_channel();
        let (to_upstream_tx, _to_upstream_rx) = mpsc::unbounded_channel();
        let pending = Arc::new(PendingRegistry::default());
        let publication = Publication::new(Arc::clone(&pending), to_downstream_tx, to_upstream_tx);
        let shutdown = Shutdown::new();
        shutdown.claim(TerminationCause::ClientEof);
        let sessions = SessionRegistry::default();
        let upstream_connection = upstream.connection.clone();
        let downstream_connection = downstream.connection.clone();
        let bridge = Bridge {
            upstream: &upstream_connection,
            downstream: &downstream_connection,
            pending: Arc::clone(&pending),
            publication,
            sessions: sessions.clone(),
            shutdown,
            mcp: Mutex::default(),
        };

        let responders = collect_responders(
            &mut downstream.peer,
            &mut downstream.queued,
            "fixture/setup",
            2,
            1,
        )
        .await;
        for responder in responders {
            let id = pending.insert(PendingEntry::new(
                "session/new".to_owned(),
                None,
                Direction::ToClient,
                responder,
            ));
            let entry = pending.get(id).expect("setup ticket");
            assert!(entry.complete(Ok(
                serde_json::json!({ "sessionId": "fixture-same-session" })
            )));
            let delivery = pending
                .deliver(id, shutting_down_error)
                .expect("recorded setup is deliverable");
            bridge.answer_client_request(delivery);
        }

        let mut cancellations = 0;
        let mut refusals = 0;
        for _ in 0..3 {
            let frame = next_frame(&mut downstream.peer).await;
            match &frame {
                TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
                    assert_eq!(&*notification.method, "session/cancel");
                    cancellations += 1;
                }
                TransportFrame::Single(RawJsonRpcMessage::Response(
                    RawJsonRpcResponse::Error { error, .. },
                )) => {
                    assert_eq!(error.code, -32603);
                    let data = error.data.value().expect("refusal data");
                    assert_eq!(
                        data["reason"],
                        serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
                    );
                    refusals += 1;
                }
                other => panic!("unexpected setup-shutdown frame: {other:?}"),
            }
        }
        assert_eq!(
            cancellations, 1,
            "a repeated successful setup of the same session must not re-arm a cancel"
        );
        assert_eq!(refusals, 2);
        assert!(sessions.begin_cancellations(QUEUE_BATCH).is_empty());

        upstream.task.abort();
        downstream.task.abort();
    }

    struct DropSpy {
        name: &'static str,
        order: Arc<Mutex<Vec<&'static str>>>,
    }

    impl Drop for DropSpy {
        fn drop(&mut self) {
            self.order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(self.name);
        }
    }

    #[test]
    fn supervisor_releases_the_harness_driver_before_the_client_driver() {
        let order = Arc::new(Mutex::new(Vec::new()));
        release_drivers(
            DropSpy {
                name: "upstream",
                order: Arc::clone(&order),
            },
            DropSpy {
                name: "downstream",
                order: Arc::clone(&order),
            },
        );
        assert_eq!(
            *order.lock().expect("drop order"),
            vec!["downstream", "upstream"],
            "the owned harness group must be escalated before the upstream queues are destroyed"
        );
    }
}
