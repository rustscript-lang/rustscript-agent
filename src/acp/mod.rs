//! Public ACP v1 transport entry point.
//!
//! `rustscript-agent acp proxy -- <harness> ...` is a transparent client-facing
//! ACP v1 agent backed by an external ACP harness. The public surface accepts
//! ordinary ACP `initialize`; the SDK's internal `proxy/initialize` role is not
//! exposed to clients. All framing, request IDs, response routing, and
//! cancellation use the official `agent-client-protocol` v1 connections.
//!
//! The delegation client is separate from the proxy and is not wired into RSS
//! yet. It exposes explicit initialize/setup/prompt/close phases so a later
//! durable scope can persist the peer-assigned session ID before prompting.

pub mod config;
pub mod delegated_client;
pub mod proxy;

pub use config::{AcpConfigError, AcpProxyConfig};
pub use delegated_client::{
    AcpAgentCapabilities, AcpCleanupObserver, AcpCleanupReport, AcpDelegationError,
    AcpDelegationLaunch, AcpPromptResult, AcpRestoreMethod, AcpStopReason, DelegatedAcpClient,
};
pub use proxy::{AcpProxyError, ProxyDisposition, run_proxy};
