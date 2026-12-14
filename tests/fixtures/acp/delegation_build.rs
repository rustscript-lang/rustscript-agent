include!("compile.rs");

use std::path::PathBuf;
use std::sync::OnceLock;

fn cached_delegation_agent() -> &'static PathBuf {
    static IMAGE: OnceLock<PathBuf> = OnceLock::new();
    IMAGE.get_or_init(|| {
        let directory =
            std::env::temp_dir().join(format!("acp-delegation-agent-{}", std::process::id()));
        fs::create_dir_all(&directory).expect("create cached ACP fixture directory");
        let image = directory.join("delegation_agent");
        compile_fixture("delegation_agent.rs", "2024", &image);
        image
    })
}

/// Copy the one process-local compiler image to an isolated case path.
pub fn compile_delegation_agent(binary: &Path) {
    fs::copy(cached_delegation_agent(), binary).unwrap_or_else(|error| {
        panic!(
            "copy cached delegation agent to {}: {error}",
            binary.display()
        );
    });
}
