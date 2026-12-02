include!("compile.rs");

/// Compile the harness used by the delegated ACP client tests.
pub fn compile_delegation_agent(binary: &Path) {
    compile_fixture("delegation_agent.rs", "2024", binary);
}
