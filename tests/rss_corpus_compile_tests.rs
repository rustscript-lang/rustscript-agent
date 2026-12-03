//! Programmatic RSS corpus: every bundled `.rss` file must compile.
//!
//! Every discovered source compiles through the real Core compile API with a
//! real host catalog: only the three historical fixture entry files use their
//! config-fixture catalogs, everything else (including all other auth
//! contract/helper modules) uses the public production agent catalog.
//! Compile failures are fatal — there is no accepted-error path.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(feature = "config-fixture")]
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

#[cfg(feature = "config-fixture")]
use rustscript_vm::host_api::HostApiCatalog;
use rustscript_vm::{
    CompileSourceFileOptions, SourceFlavor, compile_source_at_path_with_flavor_and_options,
};

/// Exact fixture entry paths, relative to the crate root. Only these use
/// config-fixture catalogs; every other discovered source is production.
const OAUTH_FLOW_ENTRY: &str = "rss/auth/oauth_flow.rss";
const STORE_ENTRY_ENTRY: &str = "rss/auth/store_entry.rss";
const CONFIG_ENTRY_ENTRY: &str = "rss/auth/config_entry.rss";

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_rss(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|error| {
        panic!("read {}: {error}", dir.display());
    });
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_rss(&path, out);
        } else if path.extension().and_then(|ext| ext.to_str()) == Some("rss") {
            out.push(path);
        }
    }
}

fn all_rss_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_rss(&crate_root().join("rss"), &mut files);
    collect_rss(&crate_root().join("examples"), &mut files);
    files.sort();
    files
}

fn relative_rss(path: &Path) -> String {
    path.strip_prefix(crate_root())
        .unwrap_or(path)
        .display()
        .to_string()
}

#[cfg(not(feature = "config-fixture"))]
fn is_fixture_entry(relative: &str) -> bool {
    relative == OAUTH_FLOW_ENTRY || relative == STORE_ENTRY_ENTRY || relative == CONFIG_ENTRY_ENTRY
}

#[cfg(feature = "config-fixture")]
fn catalog_for(relative: &str) -> Arc<HostApiCatalog> {
    match relative {
        OAUTH_FLOW_ENTRY => rustscript_agent::config_fixture::oauth_fixture_catalog(),
        STORE_ENTRY_ENTRY => rustscript_agent::config_fixture::auth_store_fixture_catalog(),
        CONFIG_ENTRY_ENTRY => rustscript_agent::config_fixture::config_fixture_catalog(),
        _ => rustscript_agent::agent_host_catalog(),
    }
}

fn compile_rss(path: &Path, relative: &str) -> Result<(), String> {
    let source = fs::read_to_string(path).map_err(|error| format!("read {relative}: {error}"))?;
    #[cfg(feature = "config-fixture")]
    let catalog = catalog_for(relative);
    #[cfg(not(feature = "config-fixture"))]
    let catalog = rustscript_agent::agent_host_catalog();
    let options = CompileSourceFileOptions::default().with_host_api_catalog(catalog);
    compile_source_at_path_with_flavor_and_options(path, &source, SourceFlavor::RustScript, options)
        .map(|_| ())
        .map_err(|error| format!("{relative} must compile: {error}"))
}

#[test]
fn bundled_rss_corpus_compiles() {
    let files = all_rss_files();
    assert!(!files.is_empty(), "bundled RSS corpus must not be empty");

    let discovered = files.len();
    let mut entries = Vec::new();
    #[cfg(not(feature = "config-fixture"))]
    let mut omitted = Vec::new();
    for path in files {
        let relative = relative_rss(&path);
        #[cfg(not(feature = "config-fixture"))]
        if is_fixture_entry(&relative) {
            omitted.push(relative);
            continue;
        }
        entries.push((path, relative));
    }

    // The test thread and at most one scoped peer share the same queue so a
    // large source cannot leave the peer waiting on a fixed partition.
    let next = AtomicUsize::new(0);
    let worker = || {
        let mut outcomes = Vec::new();
        loop {
            let index = next.fetch_add(1, Ordering::Relaxed);
            let Some((path, relative)) = entries.get(index) else {
                break;
            };
            let result = std::panic::catch_unwind(|| compile_rss(path, relative))
                .unwrap_or_else(|_| Err(format!("{relative}: compiler worker panicked")));
            outcomes.push((index, result));
        }
        outcomes
    };
    let mut outcomes = if thread::available_parallelism().is_ok_and(|count| count.get() >= 2) {
        thread::scope(|scope| {
            let peer = scope.spawn(worker);
            let mut outcomes = worker();
            outcomes.extend(
                peer.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            );
            outcomes
        })
    } else {
        worker()
    };

    // Verify every index and report successes in discovery order after joining.
    outcomes.sort_unstable_by_key(|(index, _)| *index);
    let mut outcomes = outcomes.into_iter();
    for (expected, (_, relative)) in entries.iter().enumerate() {
        let (index, result) = outcomes
            .next()
            .unwrap_or_else(|| panic!("missing compile result for {relative}"));
        assert_eq!(index, expected, "wrong compile result index for {relative}");
        result.unwrap_or_else(|error| panic!("{error}"));
        println!("compiled {relative}");
    }
    assert!(outcomes.next().is_none(), "unexpected extra compile result");
    println!(
        "rss corpus discovered={discovered} compiled={}",
        entries.len()
    );
    #[cfg(not(feature = "config-fixture"))]
    println!("rss corpus fixture-only omitted={omitted:?}");
}
