include!("compile.rs");

/// Compile the same fake peer for the packaged ACP transport and MCP tests.
pub fn compile_fake_agent(binary: &Path) {
    compile_fixture("fake_agent.rs", "2021", binary);
}
