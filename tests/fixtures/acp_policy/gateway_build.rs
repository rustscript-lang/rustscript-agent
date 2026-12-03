use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
};

#[path = "build.rs"]
mod build;

/// Each Gateway fixture keeps its own executable path and launch arguments.
/// Only the mock peer's immutable executable image is shared within libtest.
pub fn install_policy_agent(root: &Path) -> PathBuf {
    static IMAGE: OnceLock<(Vec<u8>, fs::Permissions)> = OnceLock::new();
    let (bytes, permissions) = IMAGE.get_or_init(|| {
        let build_output = root.join("acp-peer-build");
        build::compile_policy_agent(&build_output);
        let bytes = fs::read(&build_output).expect("read compiled ACP fixture peer");
        let permissions = fs::metadata(&build_output)
            .expect("stat compiled ACP fixture peer")
            .permissions();
        fs::remove_file(build_output).expect("remove temporary ACP fixture build output");
        (bytes, permissions)
    });
    let peer = root.join("acp-peer");
    fs::write(&peer, bytes).expect("write fixture-local ACP peer");
    fs::set_permissions(&peer, permissions.clone())
        .expect("make fixture-local ACP peer executable");
    peer
}
