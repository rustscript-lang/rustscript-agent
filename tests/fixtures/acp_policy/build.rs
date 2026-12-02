use std::{fs, path::Path, process::Command};

/// Compiles the policy fixture harness with the `serde_json` rlib already built
/// for this test profile. The fixture is independent of the task-1 ACP
/// fixtures, so policy tests never touch their source.
#[allow(dead_code)]
pub fn compile_policy_agent(binary: &Path) {
    let current = std::env::current_exe().expect("resolve current test executable");
    let deps = current.parent().expect("cargo deps directory");
    let serde_json = fs::read_dir(deps)
        .expect("read cargo deps directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("libserde_json-") && name.ends_with(".rlib"))
        })
        .min()
        .expect("cargo built a serde_json rlib for this test profile");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(rustc)
        .arg("--edition=2024")
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/acp_policy/policy_agent.rs"),
        )
        .arg("--extern")
        .arg(format!("serde_json={}", serde_json.display()))
        .arg("-L")
        .arg(format!("dependency={}", deps.display()))
        .arg("-o")
        .arg(binary)
        .output()
        .expect("run rustc for the policy fixture harness");
    assert!(
        output.status.success(),
        "policy fixture did not compile: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
