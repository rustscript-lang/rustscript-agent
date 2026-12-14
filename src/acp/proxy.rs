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

#[path = "wire.rs"]
mod wire;

include!("proxy_impl.rs");

#[cfg(test)]
#[path = "proxy_tests.rs"]
mod tests;
