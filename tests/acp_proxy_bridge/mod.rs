//! Test-only inclusion of the real ACP proxy bridge source.
//!
//! The readiness and first-claim decisions live inside `run_proxy`'s foreground
//! and cannot be produced deterministically through a packaged process: a
//! missing harness fails during spawn, before a client request is guaranteed to
//! be queued. This bridge includes the shared production implementation from
//! `src/acp/proxy_impl.rs` so `drive_upstream` can be driven with a readiness
//! channel the test owns. Nothing here is reimplemented; packaged cases in
//! `tests/acp_proxy_tests.rs` still cover the observable ordering and lifecycle
//! of the shipped binary. The proxy and wire unit-test modules remain declared
//! under their library source wrappers and are not instantiated here.

pub mod config {
    pub use rustscript_agent::acp::config::*;
}

#[path = "proxy.rs"]
pub mod proxy;
