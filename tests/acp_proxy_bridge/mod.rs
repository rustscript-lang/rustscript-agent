//! Test-only inclusion of the real ACP proxy bridge source.
//!
//! The readiness and first-claim decisions live inside `run_proxy`'s foreground
//! and cannot be produced deterministically through a packaged process: a
//! missing harness fails during spawn, before a client request is guaranteed to
//! be queued. This module compiles the actual `src/acp/proxy.rs` into the
//! integration test binary so `drive_upstream` can be driven with a readiness
//! channel the test owns. Nothing here is reimplemented; the packaged cases in
//! `tests/acp_proxy_tests.rs` still cover the observable ordering and
//! lifecycle of the shipped binary.

pub mod config {
    pub use rustscript_agent::acp::config::*;
}

#[path = "../../src/acp/proxy.rs"]
pub mod proxy;
