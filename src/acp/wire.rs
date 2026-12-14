//! Resource policy around the SDK's `Lines` transport. The SDK still parses,
//! dispatches, assigns forwarded IDs and correlates replies.

include!("wire_impl.rs");

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
