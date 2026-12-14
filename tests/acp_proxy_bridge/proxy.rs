//! Include the ACP proxy implementation without its library-only unit tests.

#[path = "../../src/acp/wire_impl.rs"]
mod wire;

include!("../../src/acp/proxy_impl.rs");
