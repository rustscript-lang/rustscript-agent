//! Workspace-relative confined filesystem primitives.
//!
//! These operations do not embed model-visible tool names, schemas, or result
//! formatting. Every effect requires a valid execution token.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::capabilities::vm_io::confined_fs::ConfinedPublication;
use crate::capabilities::vm_io::{
    ConfinedFileType, ConfinedFsError, ConfinedFsErrorKind, ConfinedFsLimits, ConfinedFsRoot,
    ConfinedMetadata, ConfinedObservedIdentity, ConfinedPublicationState, MAX_COMPONENT_BYTES,
    MAX_ENUM_ENTRIES, MAX_READ_BYTES, MAX_WRITE_BYTES,
};

use super::{
    confined_io::FrozenDir,
    hash::content_hash,
    lifecycle::{
        CapabilityLifecycle, NativeEffectRecord, NativeIndeterminateEvidence,
        NativeObservedFileType, NativeObservedIdentity, NativeWriteOutcome,
    },
    types::{CapabilityError, CapabilityOwner, CapabilityRisk, TokenClaims},
};

/// Explicit byte and listing ceilings for one filesystem capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FilesystemLimits {
    pub max_read_bytes: usize,
    pub max_write_bytes: usize,
    pub max_list_entries: usize,
}

impl Default for FilesystemLimits {
    fn default() -> Self {
        Self {
            max_read_bytes: 1024 * 1024,
            max_write_bytes: 1024 * 1024,
            max_list_entries: 4096,
        }
    }
}

/// Metadata for one confined workspace path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsMetadata {
    pub file_type: &'static str,
    pub len: u64,
}

/// Bounded range read of a confined regular file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsRead {
    pub bytes: Vec<u8>,
    pub offset: u64,
    pub truncated: bool,
    pub hash: Option<String>,
}

/// One directory listing entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsDirEntry {
    pub name: String,
    pub file_type: &'static str,
    pub len: u64,
}

/// Bounded directory listing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsList {
    pub entries: Vec<FsDirEntry>,
    pub cursor: u64,
    pub next_cursor: u64,
    pub truncated: bool,
}

/// Result of an atomic compare-and-swap write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FsWrite {
    pub hash: String,
    pub len: usize,
    pub durable: bool,
    pub staging_cleaned: bool,
}

type BeforeWriteHook = Arc<dyn Fn(&str, &[u8]) -> Result<(), CapabilityError> + Send + Sync>;
type AfterPublishHook = Arc<dyn Fn(&str, &[u8]) -> bool + Send + Sync>;
type BeforePublishHook = Arc<dyn Fn() + Send + Sync>;
type DuringStagingHook = Arc<dyn Fn() + Send + Sync>;

/// Confined filesystem capability bound to one lifecycle owner.
#[derive(Clone)]
pub struct FilesystemCapability {
    lifecycle: CapabilityLifecycle,
    owner: CapabilityOwner,
    limits: FilesystemLimits,
    root: Arc<ConfinedFsRoot>,
    frozen: Arc<FrozenDir>,
    workspace: Option<Arc<crate::auth::host::workspace::WorkspaceGrant>>,
    managed: Option<std::sync::Weak<crate::effects::broker::ManagedCallContext>>,
    cas_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    before_write: Arc<Mutex<Option<BeforeWriteHook>>>,
    before_publish: Arc<Mutex<Option<BeforePublishHook>>>,
    during_staging: Arc<Mutex<Option<DuringStagingHook>>>,
    after_publish: Arc<Mutex<Option<AfterPublishHook>>>,
}

impl FilesystemCapability {
    /// Constructs a filesystem capability. Limits must be positive.
    ///
    /// Opens and validates the confined workspace root once at admission.
    pub fn new(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        limits: FilesystemLimits,
    ) -> Result<Self, CapabilityError> {
        if limits.max_read_bytes == 0 || limits.max_write_bytes == 0 || limits.max_list_entries == 0
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "filesystem limits must be positive",
            ));
        }
        let root = ConfinedFsRoot::with_limits(
            lifecycle.workspace(),
            ConfinedFsLimits {
                max_read_bytes: MAX_READ_BYTES,
                max_write_bytes: limits.max_write_bytes.min(MAX_WRITE_BYTES),
                max_entries: MAX_ENUM_ENTRIES,
                max_entry_name_bytes: MAX_COMPONENT_BYTES,
                max_temp_attempts: 32,
            },
        )
        .map_err(map_fs_error)?;
        // Adopt the one retained root descriptor. Opening the workspace path a
        // second time here would leave a reachable construction-time race
        // where a replaced path could give reads and writes different trees.
        let frozen = FrozenDir::adopt(&root)?;
        Ok(Self {
            lifecycle,
            owner,
            limits,
            root: Arc::new(root),
            frozen: Arc::new(frozen),
            workspace: None,
            managed: None,
            cas_locks: Arc::new(Mutex::new(HashMap::new())),
            before_write: Arc::new(Mutex::new(None)),
            before_publish: Arc::new(Mutex::new(None)),
            during_staging: Arc::new(Mutex::new(None)),
            after_publish: Arc::new(Mutex::new(None)),
        })
    }

    /// Constructs a filesystem capability by adopting a live workspace grant.
    /// No pathname is reopened; bounded readers duplicate the retained root fd.
    pub(crate) fn new_adopted(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        limits: FilesystemLimits,
        workspace: Arc<crate::auth::host::workspace::WorkspaceGrant>,
    ) -> Result<Self, CapabilityError> {
        if limits.max_read_bytes == 0 || limits.max_write_bytes == 0 || limits.max_list_entries == 0
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "filesystem limits must be positive",
            ));
        }
        workspace
            .check()
            .map_err(|_| CapabilityError::new("workspace_denied", "workspace is unavailable"))?;
        let root = workspace
            .held()
            .root()
            .adopt(ConfinedFsLimits {
                max_read_bytes: MAX_READ_BYTES,
                max_write_bytes: limits.max_write_bytes.min(MAX_WRITE_BYTES),
                max_entries: MAX_ENUM_ENTRIES,
                max_entry_name_bytes: MAX_COMPONENT_BYTES,
                max_temp_attempts: 32,
            })
            .map_err(map_fs_error)?;
        let frozen = FrozenDir::adopt(&root)?;
        Ok(Self {
            lifecycle,
            owner,
            limits,
            root: Arc::new(root),
            frozen: Arc::new(frozen),
            workspace: Some(workspace),
            managed: None,
            cas_locks: Arc::new(Mutex::new(HashMap::new())),
            before_write: Arc::new(Mutex::new(None)),
            before_publish: Arc::new(Mutex::new(None)),
            during_staging: Arc::new(Mutex::new(None)),
            after_publish: Arc::new(Mutex::new(None)),
        })
    }

    /// Constructs a filesystem capability from one already-admitted retained
    /// workspace root. The root descriptor is adopted, never reopened from a
    /// path string, so a sibling capability built from the same root cannot
    /// observe a different directory identity.
    pub(crate) fn new_with_root(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        limits: FilesystemLimits,
        root: &Arc<ConfinedFsRoot>,
    ) -> Result<Self, CapabilityError> {
        if limits.max_read_bytes == 0 || limits.max_write_bytes == 0 || limits.max_list_entries == 0
        {
            return Err(CapabilityError::new(
                "invalid_configuration",
                "filesystem limits must be positive",
            ));
        }
        let root = root
            .adopt(ConfinedFsLimits {
                max_read_bytes: MAX_READ_BYTES,
                max_write_bytes: limits.max_write_bytes.min(MAX_WRITE_BYTES),
                max_entries: MAX_ENUM_ENTRIES,
                max_entry_name_bytes: MAX_COMPONENT_BYTES,
                max_temp_attempts: 32,
            })
            .map_err(map_fs_error)?;
        let frozen = FrozenDir::adopt(&root)?;
        Ok(Self {
            lifecycle,
            owner,
            limits,
            root: Arc::new(root),
            frozen: Arc::new(frozen),
            workspace: None,
            managed: None,
            cas_locks: Arc::new(Mutex::new(HashMap::new())),
            before_write: Arc::new(Mutex::new(None)),
            before_publish: Arc::new(Mutex::new(None)),
            during_staging: Arc::new(Mutex::new(None)),
            after_publish: Arc::new(Mutex::new(None)),
        })
    }

    pub(crate) fn new_managed(
        lifecycle: CapabilityLifecycle,
        owner: CapabilityOwner,
        limits: FilesystemLimits,
        view: Arc<ConfinedFsRoot>,
        workspace: Arc<crate::auth::host::workspace::WorkspaceGrant>,
        managed: std::sync::Weak<crate::effects::broker::ManagedCallContext>,
    ) -> Result<Self, CapabilityError> {
        let mut capability = Self::new_adopted(lifecycle, owner, limits, workspace)?;
        let root = view.adopt(view.limits()).map_err(map_fs_error)?;
        capability.frozen = Arc::new(FrozenDir::adopt(&root)?);
        capability.root = Arc::new(root);
        capability.managed = Some(managed);
        Ok(capability)
    }

    /// Installs a production-neutral pre-publish hook for tests.
    ///
    /// The hook runs after authorization and the write-size bound, immediately
    /// before the per-path CAS lock and atomic publish. It is tool-name-agnostic.
    pub fn inject_before_write(&self, hook: BeforeWriteHook) {
        *self
            .before_write
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Installs a production-neutral hook that runs inside the per-call
    /// publication fence, immediately before the atomic rename.
    ///
    /// The hook is the deterministic test seam for the publication boundary:
    /// a cancellation requested while it blocks is classified as losing to an
    /// already-started publication, and the rename that follows still settles.
    pub fn inject_before_publish(&self, hook: BeforePublishHook) {
        *self
            .before_publish
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Installs a production-neutral staging hook for tests.
    ///
    /// The hook runs once the confined temporary content is written and
    /// flushed, before synchronization and the publication boundary. It is
    /// tool-name-agnostic and never changes production behavior.
    pub fn inject_during_staging(&self, hook: DuringStagingHook) {
        *self
            .during_staging
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Installs a production-neutral post-publish hook for tests.
    ///
    /// The hook runs after confined rename/publish returns a published
    /// outcome. Returning true forces the same `publication_indeterminate`
    /// capability error produced by `ConfinedPublicationState::Indeterminate`.
    pub fn inject_after_publish(&self, hook: AfterPublishHook) {
        *self
            .after_publish
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(hook);
    }

    /// Stats a workspace-relative path without following a leaf symlink.
    pub fn metadata(&self, token: &str, path: &str) -> Result<FsMetadata, CapabilityError> {
        self.metadata_guarded(token, path, None)
    }

    /// Managed admission variant of [`Self::metadata`]. `guard` runs inside the
    /// managed operation admission and therefore inside the same linearized
    /// boundary as the token/branch/epoch checks, immediately before the
    /// confined root access. A child read uses it to re-read the pinned graph
    /// tombstone in the exact window that precedes the IO.
    pub(crate) fn metadata_guarded(
        &self,
        token: &str,
        path: &str,
        guard: Option<&(dyn Fn() -> Result<(), String> + Send + Sync)>,
    ) -> Result<FsMetadata, CapabilityError> {
        let _claims = self.authorize(token, CapabilityRisk::Read)?;
        let _operation = self.enter_managed_operation_guarded(
            &_claims,
            crate::effects::authority::ManagedNativeOperation::FsRead,
            guard,
        )?;
        self.note_native_read();
        let meta = deny_symlink(self.root.metadata(path).map_err(map_fs_error)?)?;
        Ok(FsMetadata {
            file_type: file_type_name(meta.file_type()),
            len: meta.len(),
        })
    }

    /// Reads a bounded byte range from a confined regular file.
    pub fn read_range(
        &self,
        token: &str,
        path: &str,
        offset: u64,
        limit: usize,
    ) -> Result<FsRead, CapabilityError> {
        self.read_range_guarded(token, path, offset, limit, None)
    }

    /// Managed admission variant of [`Self::read_range`]; see
    /// [`Self::metadata_guarded`] for the guard's exact position.
    pub(crate) fn read_range_guarded(
        &self,
        token: &str,
        path: &str,
        offset: u64,
        limit: usize,
        guard: Option<&(dyn Fn() -> Result<(), String> + Send + Sync)>,
    ) -> Result<FsRead, CapabilityError> {
        let _claims = self.authorize(token, CapabilityRisk::Read)?;
        let _operation = self.enter_managed_operation_guarded(
            &_claims,
            crate::effects::authority::ManagedNativeOperation::FsRead,
            guard,
        )?;
        if limit == 0 {
            return Err(CapabilityError::new(
                "invalid_request",
                "limit must be positive",
            ));
        }
        if limit > self.limits.max_read_bytes {
            return Err(CapabilityError::new(
                "budget_exceeded",
                "requested read exceeds the configured bound",
            ));
        }
        self.note_native_read();
        let meta = deny_symlink(self.root.metadata(path).map_err(map_fs_error)?)?;
        if meta.file_type() != ConfinedFileType::File {
            return Err(CapabilityError::new(
                "wrong_type",
                "path is not a regular file",
            ));
        }
        let read = self.frozen.read_range(path, offset, limit)?;
        let file_len = read.file_len;
        let truncated = offset.saturating_add(read.bytes.len() as u64) < file_len;
        let complete = offset == 0 && !truncated && (read.bytes.len() as u64) == file_len;
        Ok(FsRead {
            hash: Some(if complete {
                content_hash(&read.bytes)
            } else {
                bounded_identity(offset, read.bytes.len(), file_len)
            }),
            bytes: read.bytes,
            offset,
            truncated,
        })
    }

    /// Lists a confined directory with an explicit entry bound and cursor.
    pub fn list(
        &self,
        token: &str,
        path: &str,
        cursor: u64,
        limit: usize,
    ) -> Result<FsList, CapabilityError> {
        let _claims = self.authorize(token, CapabilityRisk::Read)?;
        let _operation = self.enter_managed_operation(
            &_claims,
            crate::effects::authority::ManagedNativeOperation::FsRead,
        )?;
        if limit == 0 {
            return Err(CapabilityError::new(
                "invalid_request",
                "limit must be positive",
            ));
        }
        if limit > self.limits.max_list_entries {
            return Err(CapabilityError::new(
                "budget_exceeded",
                "requested listing exceeds the configured bound",
            ));
        }
        if !path.is_empty() {
            self.note_native_read();
            let meta = deny_symlink(self.root.metadata(path).map_err(map_fs_error)?)?;
            if meta.file_type() != ConfinedFileType::Directory {
                return Err(CapabilityError::new(
                    "wrong_type",
                    "path is not a directory",
                ));
            }
        }
        self.note_native_read();
        let page = self.frozen.list_page(path, cursor, limit)?;
        Ok(FsList {
            entries: page
                .entries
                .into_iter()
                .map(|entry| FsDirEntry {
                    name: entry.name,
                    file_type: entry.file_type,
                    len: entry.len,
                })
                .collect(),
            next_cursor: page.next_cursor,
            truncated: page.truncated,
            cursor,
        })
    }

    /// Atomically writes a file when the expected content hash matches.
    ///
    /// An empty `expected_hash` requires the destination not to exist.
    /// The tool-name-agnostic sentinel `"*"` skips compare-and-swap and
    /// publishes create-or-replace under the same confinement policy.
    pub fn write_atomic(
        &self,
        token: &str,
        path: &str,
        expected_hash: &str,
        bytes: &[u8],
    ) -> Result<FsWrite, CapabilityError> {
        let _claims = self.authorize(token, CapabilityRisk::Write)?;
        let _operation = self.enter_managed_operation(
            &_claims,
            crate::effects::authority::ManagedNativeOperation::FsWrite,
        )?;
        if bytes.len() > self.limits.max_write_bytes {
            return Err(CapabilityError::new(
                "budget_exceeded",
                "requested write exceeds the configured bound",
            ));
        }
        if let Some(hook) = self
            .before_write
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            hook(path, bytes)?;
        }
        let lock = self.lock_for(path);
        let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if expected_hash != "*" {
            self.validate_expected_hash(path, expected_hash)?;
        }
        // The per-call publication fence is entered inside the confined write,
        // after staging and every fallible pre-publication check, immediately
        // before the destination entry is created. A cancellation that arrives
        // while the temporary is still being prepared therefore refuses the
        // rename instead of being recorded against an effect that never
        // existed.
        let permit_slot: Arc<Mutex<Option<crate::capabilities::PublicationPermit>>> =
            Arc::new(Mutex::new(None));
        let refusal: Arc<Mutex<Option<CapabilityError>>> = Arc::new(Mutex::new(None));
        let before_publish_hook = self
            .before_publish
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        #[allow(clippy::result_large_err)]
        let boundary = {
            let lifecycle = self.lifecycle.clone();
            let token = token.to_string();
            let slot = Arc::clone(&permit_slot);
            let refusal = Arc::clone(&refusal);
            Some(Box::new(move || match lifecycle.enter_publication(&token) {
                Ok(permit) => {
                    if let Some(hook) = &before_publish_hook {
                        hook();
                    }
                    *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(permit);
                    Ok(())
                }
                Err(error) => {
                    *refusal
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(CapabilityError::from(error));
                    Err(publication_refused_error())
                }
            })
                as Box<dyn FnMut() -> Result<(), ConfinedFsError> + Send>)
        };
        let publication = if let Some(managed) = &self.managed {
            let call = managed.upgrade().ok_or_else(|| {
                CapabilityError::new("managed_call_unavailable", "managed call unavailable")
            })?;
            call.accounted_write(token, path, bytes, || {
                self.write_confined(path, bytes, boundary).map_err(Box::new)
            })?
        } else {
            self.write_confined(path, bytes, boundary).map_err(Box::new)
        };
        if let Some(refusal) = refusal
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            return Err(refusal);
        }
        let permit = permit_slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        match publication {
            Ok(publication) => {
                if self.after_publish_forces_indeterminate(path, bytes) {
                    if let Some(permit) = permit {
                        permit.published_effect(NativeEffectRecord::atomic_write_indeterminate(
                            Some(write_outcome(
                                bytes,
                                publication.is_durable(),
                                publication.staging_cleaned(),
                            )),
                            NativeIndeterminateEvidence {
                                destination: None,
                                staging: None,
                                temp_completed: true,
                            },
                        ));
                    }
                    return Err(publication_indeterminate_error());
                }
                if let Some(permit) = permit {
                    permit.published_effect(NativeEffectRecord::atomic_write(write_outcome(
                        bytes,
                        publication.is_durable(),
                        publication.staging_cleaned(),
                    )));
                }
                Ok(FsWrite {
                    hash: content_hash(bytes),
                    len: bytes.len(),
                    durable: publication.is_durable(),
                    staging_cleaned: publication.staging_cleaned(),
                })
            }
            Err(error) => match error.publication_state() {
                ConfinedPublicationState::Published {
                    durable,
                    staging_cleaned,
                } => {
                    if self.after_publish_forces_indeterminate(path, bytes) {
                        if let Some(permit) = permit {
                            permit.published_effect(
                                NativeEffectRecord::atomic_write_indeterminate(
                                    Some(write_outcome(bytes, durable, staging_cleaned)),
                                    NativeIndeterminateEvidence {
                                        destination: None,
                                        staging: None,
                                        temp_completed: true,
                                    },
                                ),
                            );
                        }
                        return Err(publication_indeterminate_error());
                    }
                    if let Some(permit) = permit {
                        permit.published_effect(NativeEffectRecord::atomic_write(write_outcome(
                            bytes,
                            durable,
                            staging_cleaned,
                        )));
                    }
                    Ok(FsWrite {
                        hash: content_hash(bytes),
                        len: bytes.len(),
                        durable,
                        staging_cleaned,
                    })
                }
                ConfinedPublicationState::Indeterminate {
                    destination,
                    staging,
                } => {
                    // The rename succeeded but its post-rename readback could
                    // not classify the destination. This is an explicit
                    // failed/indeterminate outcome, never an unpublished
                    // failure that a later cancellation could roll back.
                    if let Some(permit) = permit {
                        permit.published_effect(NativeEffectRecord::atomic_write_indeterminate(
                            Some(write_outcome(bytes, false, false)),
                            NativeIndeterminateEvidence {
                                destination: destination.map(native_observed_identity),
                                staging: staging.map(native_observed_identity),
                                temp_completed: true,
                            },
                        ));
                    }
                    Err(publication_indeterminate_error())
                }
                ConfinedPublicationState::RestoredAfterExchange {
                    destination,
                    staging,
                } => {
                    // A successful exchange was followed by a proven reverse
                    // exchange that restored the destination directory. The
                    // net effect did not publish, but the irreversible
                    // exchange did cross the fence and is recorded as an
                    // explicit failed outcome instead of a NotPublished path.
                    if let Some(permit) = permit {
                        permit.published_effect(NativeEffectRecord::atomic_write_restored(
                            write_outcome(bytes, false, false),
                            NativeIndeterminateEvidence {
                                destination: destination.map(native_observed_identity),
                                staging: staging.map(native_observed_identity),
                                temp_completed: true,
                            },
                        ));
                    }
                    Err(publication_restored_error())
                }
                ConfinedPublicationState::NotPublished => Err(map_fs_error(*error)),
            },
        }
    }

    /// Runs one confined atomic write with the optional staging observation
    /// point and publication boundary. Both hooks are production-neutral: only
    /// a caller that installed a test barrier observes them.
    #[allow(clippy::result_large_err)]
    fn write_confined(
        &self,
        path: &str,
        bytes: &[u8],
        before_publish: Option<Box<dyn FnMut() -> Result<(), ConfinedFsError> + Send>>,
    ) -> Result<ConfinedPublication, ConfinedFsError> {
        let staging = self
            .during_staging
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let during_staging =
            staging.map(|hook| Box::new(move || hook()) as Box<dyn FnMut() + Send>);
        self.root
            .write_file_with_hooks(path, bytes, during_staging, before_publish)
    }

    fn validate_expected_hash(
        &self,
        path: &str,
        expected_hash: &str,
    ) -> Result<(), CapabilityError> {
        match self.root.metadata(path) {
            Ok(meta) => {
                if meta.file_type() == ConfinedFileType::Symlink {
                    return Err(CapabilityError::new(
                        "path_denied",
                        "symlinks are not followed",
                    ));
                }
                if expected_hash.is_empty() {
                    return Err(CapabilityError::new(
                        "cas_mismatch",
                        "destination already exists",
                    ));
                }
                if meta.file_type() != ConfinedFileType::File {
                    return Err(CapabilityError::new(
                        "wrong_type",
                        "destination is not a regular file",
                    ));
                }
                let current = self.root.read_file(path).map_err(map_fs_error)?;
                if content_hash(&current) != expected_hash {
                    return Err(CapabilityError::new(
                        "cas_mismatch",
                        "content hash does not match",
                    ));
                }
            }
            Err(error) if error.kind() == ConfinedFsErrorKind::NotFound => {
                if !expected_hash.is_empty() {
                    return Err(CapabilityError::new(
                        "cas_mismatch",
                        "content hash does not match",
                    ));
                }
            }
            Err(error) => return Err(map_fs_error(error)),
        }
        Ok(())
    }

    fn lock_for(&self, path: &str) -> Arc<Mutex<()>> {
        let mut locks = self
            .cas_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        locks
            .entry(path.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn enter_managed_operation(
        &self,
        claims: &TokenClaims,
        operation: crate::effects::authority::ManagedNativeOperation,
    ) -> Result<Option<crate::effects::broker::ManagedOperationEvidence>, CapabilityError> {
        self.enter_managed_operation_guarded(claims, operation, None)
    }

    fn enter_managed_operation_guarded(
        &self,
        claims: &TokenClaims,
        operation: crate::effects::authority::ManagedNativeOperation,
        guard: Option<&(dyn Fn() -> Result<(), String> + Send + Sync)>,
    ) -> Result<Option<crate::effects::broker::ManagedOperationEvidence>, CapabilityError> {
        self.managed
            .as_ref()
            .map(|managed| {
                managed
                    .upgrade()
                    .ok_or_else(|| {
                        CapabilityError::new("managed_call_unavailable", "managed call unavailable")
                    })?
                    .enter_operation_guarded(claims, operation, guard)
                    .map_err(|error| CapabilityError::new("managed_operation_denied", error))
            })
            .transpose()
    }

    /// Test-only: records one confined read actually attempted through the
    /// managed parent call (see `ManagedCallContext::native_reads`).
    fn note_native_read(&self) {
        #[cfg(test)]
        if let Some(call) = self.managed.as_ref().and_then(|managed| managed.upgrade()) {
            call.note_native_read();
        }
    }
    fn authorize(&self, token: &str, risk: CapabilityRisk) -> Result<TokenClaims, CapabilityError> {
        if let Some(workspace) = &self.workspace {
            workspace.check().map_err(|_| {
                CapabilityError::new("workspace_denied", "workspace is unavailable")
            })?;
        }
        let claims = self
            .lifecycle
            .authorize(&self.owner, token, risk)
            .map_err(CapabilityError::from)?;
        if let Some(managed) = &self.managed {
            managed
                .upgrade()
                .ok_or_else(|| {
                    CapabilityError::new("managed_call_unavailable", "managed call unavailable")
                })?
                .authorize(&claims, risk)
                .map_err(|e| CapabilityError::new("managed_operation_denied", e))?;
        }
        Ok(claims)
    }

    fn after_publish_forces_indeterminate(&self, path: &str, bytes: &[u8]) -> bool {
        self.after_publish
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|hook| hook(path, bytes))
    }
}

fn publication_indeterminate_error() -> CapabilityError {
    CapabilityError::new(
        "publication_indeterminate",
        "write publication could not be classified",
    )
}

fn publication_restored_error() -> CapabilityError {
    CapabilityError::new(
        "publication_restored",
        "write publication was restored after an exchange",
    )
}

/// Complete typed write identity recorded inside the publication fence.
fn write_outcome(bytes: &[u8], durable: bool, staging_cleaned: bool) -> NativeWriteOutcome {
    NativeWriteOutcome {
        len: bytes.len(),
        hash: content_hash(bytes),
        durable,
        staging_cleaned,
    }
}

fn native_observed_identity(identity: ConfinedObservedIdentity) -> NativeObservedIdentity {
    NativeObservedIdentity {
        file_type: match identity.file_type() {
            ConfinedFileType::File => NativeObservedFileType::File,
            ConfinedFileType::Directory => NativeObservedFileType::Directory,
            ConfinedFileType::Symlink => NativeObservedFileType::Symlink,
            ConfinedFileType::Other => NativeObservedFileType::Other,
        },
        device: identity.device(),
        inode: identity.inode(),
    }
}

/// Sentinel returned by the confined writer when the capability's publication
/// boundary refused the effect. The capability replaces it with the precise
/// typed refusal (`cancelled`, `deadline_elapsed`, ...) it recorded before
/// returning to the caller.
fn publication_refused_error() -> ConfinedFsError {
    ConfinedFsError::publication_refused()
}

fn bounded_identity(offset: u64, window_len: usize, file_len: u64) -> String {
    format!("range:{offset}:{window_len}:{file_len}")
}

fn deny_symlink(meta: ConfinedMetadata) -> Result<ConfinedMetadata, CapabilityError> {
    if meta.file_type() == ConfinedFileType::Symlink {
        return Err(CapabilityError::new(
            "path_denied",
            "symlinks are not followed",
        ));
    }
    Ok(meta)
}

fn file_type_name(file_type: ConfinedFileType) -> &'static str {
    match file_type {
        ConfinedFileType::File => "file",
        ConfinedFileType::Directory => "directory",
        ConfinedFileType::Symlink => "symlink",
        ConfinedFileType::Other => "other",
    }
}

fn map_fs_error(error: ConfinedFsError) -> CapabilityError {
    let code = match error.kind() {
        ConfinedFsErrorKind::ParentTraversal
        | ConfinedFsErrorKind::AbsolutePath
        | ConfinedFsErrorKind::EmptyPath
        | ConfinedFsErrorKind::NulByte
        | ConfinedFsErrorKind::PathTooLong
        | ConfinedFsErrorKind::ComponentTooLong
        | ConfinedFsErrorKind::SymlinkDenied
        | ConfinedFsErrorKind::HardlinkDenied
        | ConfinedFsErrorKind::PathPrefix
        | ConfinedFsErrorKind::InvalidSeparator
        | ConfinedFsErrorKind::InvalidPath
        | ConfinedFsErrorKind::RaceDetected
        | ConfinedFsErrorKind::CapabilityMismatch => "path_denied",
        ConfinedFsErrorKind::BudgetExceeded => "budget_exceeded",
        other => other.as_str(),
    };
    CapabilityError::new(code, error.message())
}

#[cfg(all(test, target_os = "linux"))]
#[path = "filesystem_ledger_tests.rs"]
mod filesystem_ledger_tests;
