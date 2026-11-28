//! Typed effect-ledger coverage for post-rename readback evidence.

use std::fs;
use std::sync::Arc;

use serde_json::Value;

use super::{FilesystemCapability, FilesystemLimits};
use crate::capabilities::{
    CapabilityLifecycle, CapabilityOwner, CapabilityRisk, DurableStarted, DurableToolLifecycle,
    LifecycleClock, LifecycleError, LifecycleLimits, NativeEffectStatus, NeverCancelled,
    PrepareMetadata, PrepareOutcome, SystemClock, TokenIssuer, UuidIssuer,
};

struct MemoryDurable;

impl DurableToolLifecycle for MemoryDurable {
    fn assert_active_run(&self, _run_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn prepare_parent(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn replay_result(
        &self,
        _run_id: &str,
        _call_id: &str,
        _tool_name: &str,
    ) -> Result<Option<Value>, LifecycleError> {
        Ok(None)
    }

    fn commit_started(&self, _record: &DurableStarted) -> Result<(), LifecycleError> {
        Ok(())
    }

    fn commit_result(&self, _call_id: &str, result: &Value) -> Result<Value, LifecycleError> {
        Ok(result.clone())
    }

    fn interrupt(&self, _call_id: &str) -> Result<(), LifecycleError> {
        Ok(())
    }
}

#[test]
fn indeterminate_readback_record_retains_destination_and_temp_completion_evidence() {
    let root = std::env::temp_dir().join(format!(
        "fs-ledger-evidence-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&root).expect("fixture root");
    let owner = CapabilityOwner::new("fs-ledger", "session", "run").expect("owner");
    let lifecycle = CapabilityLifecycle::builder()
        .owner(owner.clone())
        .registry_identity("registry")
        .workspace(&root)
        .limits(LifecycleLimits {
            max_tool_calls: 8,
            max_output_bytes: 8192,
            max_summary_bytes: 256,
        })
        .deadline_ms(SystemClock.now_ms().saturating_add(60_000))
        .clock(Arc::new(SystemClock) as Arc<dyn LifecycleClock>)
        .tokens(Arc::new(UuidIssuer) as Arc<dyn TokenIssuer>)
        .durable(Arc::new(MemoryDurable) as Arc<dyn DurableToolLifecycle>)
        .approval(Arc::new(crate::capabilities::AllowAllApproval)
            as Arc<dyn crate::capabilities::ApprovalGate>)
        .cancellation(Arc::new(NeverCancelled) as Arc<dyn crate::capabilities::CancellationFlag>)
        .build()
        .expect("lifecycle");
    let filesystem = FilesystemCapability::new(
        lifecycle.clone(),
        owner.clone(),
        FilesystemLimits::default(),
    )
    .expect("filesystem");
    let token = match lifecycle
        .prepare(
            &owner,
            PrepareMetadata {
                run_id: owner.run().to_string(),
                call_id: "readback-evidence".to_string(),
                tool_name: "write_file".to_string(),
                argument_digest: "digest".to_string(),
                registry_identity: "registry".to_string(),
                risk_class: CapabilityRisk::Write,
                summary: "write".to_string(),
            },
        )
        .expect("prepare")
    {
        PrepareOutcome::Execute {
            execution_token, ..
        } => execution_token,
        other => panic!("expected execute, got {other:?}"),
    };
    crate::capabilities::vm_io::confined_fs::fail_post_rename_observe_at_for_test(1);
    let error = filesystem
        .write_atomic(&token, "out.txt", "*", b"new-content\n")
        .expect_err("the injected staging readback failure must surface");
    assert_eq!(error.code(), "publication_indeterminate", "{error:?}");
    let outcome = lifecycle
        .call_native_outcome("readback-evidence")
        .expect("typed native outcome");
    assert_eq!(outcome.record.status, NativeEffectStatus::Failed);
    let evidence = outcome
        .record
        .indeterminate
        .expect("an explicit indeterminate marker");
    assert!(evidence.temp_completed);
    let destination = evidence
        .destination
        .expect("the already observed destination identity");
    assert_eq!(
        destination.file_type,
        crate::capabilities::NativeObservedFileType::File
    );
    assert!(destination.inode > 0);
    assert!(evidence.staging.is_none());
    let _ = fs::remove_dir_all(&root);
}
