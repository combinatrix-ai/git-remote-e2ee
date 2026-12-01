use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Read, Write as _};
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::continuity::{ContinuityFloor, FileLock, FloorGuard, read_json, write_json};
use crate::crypto::{
    KeyFile, PublicDevice, SecretKey, SubkeyKind, derive_subkey, object_id, open_pack_stream,
    pack_stream_ciphertext_size, random_key, seal_pack_stream, snapshot_verified_pack_ciphertext,
};
use crate::error::{
    BudgetExhausted, CheckoutFloorMismatch, ForeignRepository, InvalidState,
    MissingContinuityFloor, MissingStorageHead, NotActiveReader, ObjectUnavailable,
    PublicationUnknown, RevocationRecoveryKind, RevocationRecoveryNeeded, Unsupported,
    publication_failpoint,
};
use crate::git;
use crate::gitcmd::GitRepository;
use crate::manifest::{
    Manifest, ManifestAuthorization, ManifestHeader, OpenedManifest, PackDescriptor, open_manifest,
    pack_aad, peek_manifest_header, seal_manifest, unwrap_generation_key, unwrap_predecessor_key,
    verify_manifest, wrap_predecessor_key,
};
use crate::policy::{DeviceRecord, DeviceRoles, PolicyState};
use crate::storage::{
    AmbiguousPublication, CasConflict, HeadPublication, HeadPublicationFailure, ObjectKind,
    Storage, StoredHead,
};
use crate::trace;
use crate::url::safe_diagnostic;

const MAX_RECOVERY_OUTER_COMMITS: usize = 2048;
const MAX_RECOVERY_CANDIDATES: usize = 256;
const MAX_RECOVERY_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECOVERY_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RECOVERY_CRYPTO_OPERATIONS: u64 = 1_000_000;
const MAX_REJECTED_HEADS: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum PushRejection {
    #[error("non-fast-forward update rejected for {0}")]
    NonFastForward(String),
    #[error("remote tip for {0} is missing locally; fetch first")]
    FetchFirst(String),
    #[error("tag {0} already exists; use --force to move it")]
    AlreadyExists(String),
}

impl PushRejection {
    /// The status text Git's transport layer recognizes in a remote-helper
    /// `error <ref> <status>` line, which turns the result into an ordinary
    /// `[rejected]` entry with Git's own advice.
    pub fn git_status(&self) -> &'static str {
        match self {
            Self::NonFastForward(_) => "non-fast forward",
            Self::FetchFirst(_) => "fetch first",
            Self::AlreadyExists(_) => "already exists",
        }
    }
}

/// Where [`EncryptedRepository::initialize`] stopped.
#[derive(Debug, thiserror::Error)]
pub enum InitializeError {
    /// The genesis compare-and-swap was not attempted, or storage refused it
    /// as [`crate::storage::StorageOccupied`] before writing. Storage has no head from this
    /// call.
    #[error(transparent)]
    BeforePublication(anyhow::Error),
    /// The genesis compare-and-swap returned an error. It may have landed.
    #[error("storage may already be initialized: genesis publication reported an error")]
    PublicationUncertain(#[source] anyhow::Error),
    /// The genesis head is published. Pinning it on this machine failed.
    #[error("storage is initialized with genesis {id}, but pinning it on this machine failed")]
    AfterPublication {
        id: String,
        #[source]
        error: anyhow::Error,
    },
}

/// The device may read but not publish.
#[derive(Debug, thiserror::Error)]
#[error("this device is read-only; ask an administrator for the write role")]
pub struct ReadOnlyDevice;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryClass {
    Valid,
    Invalid,
    Unverifiable,
    Unsupported,
    Unavailable,
    Discontinuous,
}

impl RecoveryClass {
    pub fn name(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::Unverifiable => "unverifiable",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
            Self::Discontinuous => "discontinuous",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecoveryCandidate {
    pub manifest_id: String,
    pub generation: u64,
    pub outer_commit: Option<String>,
    pub verified_signer: String,
}

#[derive(Clone, Debug)]
pub struct RecoveryReport {
    pub classification: RecoveryClass,
    pub reason: String,
    pub head_id: Option<String>,
    pub claimed_signer: Option<String>,
    pub floor_id: Option<String>,
    pub floor_generation: Option<u64>,
    pub candidates: Vec<RecoveryCandidate>,
    pub replays: Vec<String>,
    pub conflict: bool,
    pub freshness_unverified: bool,
    pub blocked_reason: Option<String>,
    pub floor_not_advanced: Option<String>,
}

impl RecoveryReport {
    fn sanitized(mut self) -> Self {
        self.reason = safe_diagnostic(&self.reason);
        self.head_id = self.head_id.map(|text| safe_diagnostic(&text));
        self.claimed_signer = self.claimed_signer.map(|text| safe_diagnostic(&text));
        self.floor_id = self.floor_id.map(|text| safe_diagnostic(&text));
        self.replays = self
            .replays
            .into_iter()
            .map(|text| safe_diagnostic(&text))
            .collect();
        for candidate in &mut self.candidates {
            candidate.manifest_id = safe_diagnostic(&candidate.manifest_id);
            candidate.outer_commit = candidate
                .outer_commit
                .take()
                .map(|text| safe_diagnostic(&text));
            candidate.verified_signer = safe_diagnostic(&candidate.verified_signer);
        }
        self.blocked_reason = self.blocked_reason.map(|text| safe_diagnostic(&text));
        self.floor_not_advanced = self.floor_not_advanced.map(|text| safe_diagnostic(&text));
        self
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckoutProgress {
    format_version: u32,
    // The last generation whose pack deltas and advertised refs we imported and checked.
    imported_generation: Option<u64>,
    verified_refs: BTreeMap<String, String>,
    #[serde(default)]
    binding: Option<CheckoutBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckoutBinding {
    floor_id: String,
    head_id: String,
    generation: u64,
    policy_generation: u64,
}

const CHECKOUT_PROGRESS_FORMAT: u32 = 3;
const CHECKOUT_PROGRESS_WITHOUT_BINDING_FORMAT: u32 = 2;

/// A locked view of `.git/git-remote-e2ee/<root>/` in one checkout. Always
/// acquired after the machine floor.
struct Checkout {
    directory: PathBuf,
    _lock: FileLock,
}

impl Checkout {
    fn progress_path(&self) -> PathBuf {
        self.directory.join("progress.json")
    }

    fn read_with_presence(&self) -> Result<(CheckoutProgress, bool)> {
        let Some(progress) = read_json::<CheckoutProgress>(&self.progress_path())? else {
            return Ok((CheckoutProgress::default(), false));
        };
        if !matches!(
            progress.format_version,
            CHECKOUT_PROGRESS_FORMAT | CHECKOUT_PROGRESS_WITHOUT_BINDING_FORMAT
        ) {
            bail!(
                "unsupported checkout progress format {}",
                progress.format_version
            )
        }
        if progress.format_version == CHECKOUT_PROGRESS_FORMAT && progress.binding.is_none() {
            bail!("checkout progress format 3 has no floor binding")
        }
        if progress.format_version == CHECKOUT_PROGRESS_WITHOUT_BINDING_FORMAT
            && progress.binding.is_some()
        {
            bail!("checkout progress format 2 unexpectedly has a floor binding")
        }
        Ok((progress, true))
    }

    fn write(&self, mut progress: CheckoutProgress) -> Result<()> {
        progress.format_version = CHECKOUT_PROGRESS_FORMAT;
        write_json(&self.progress_path(), &progress)
    }
}

/// One manifest's pack descriptors and the generation key that opens them.
struct PackInventoryEntry {
    id: String,
    manifest: Manifest,
    generation_key: SecretKey,
}

struct PushPublication<'a> {
    checkout: &'a Checkout,
    progress: &'a mut CheckoutProgress,
    current: &'a OpenedState,
    next_refs: BTreeMap<String, String>,
    pack_refs: BTreeMap<String, String>,
}

struct CommittedManifest {
    id: String,
    publication: HeadPublication,
    resolved_head: Option<OpenedState>,
}

struct ManifestPublication<'a> {
    floor: &'a FloorGuard,
    checkout: Option<&'a Checkout>,
    previous: Option<&'a OpenedState>,
    policy: &'a PolicyState,
    parent_policy: Option<&'a PolicyState>,
    generation_key: &'a [u8; 32],
    authorization: ManifestAuthorization,
    manifest: Manifest,
}

fn warn_published_step(manifest_id: &str, failed_step: &str) {
    let _ = writeln!(
        std::io::stderr(),
        "e2ee: warning: published manifest {manifest_id}; {failed_step}"
    );
}

fn warn_publication_bookkeeping(manifest_id: &str, publication: &HeadPublication) {
    if publication.carrier_cache_update_error.is_some() {
        warn_published_step(manifest_id, "carrier cache update failed");
    }
    if publication.directory_lock_release_error.is_some() {
        warn_published_step(manifest_id, "directory storage lock release failed");
    }
}

#[derive(Clone)]
struct OpenedState {
    id: String,
    manifest: Manifest,
    header: ManifestHeader,
    policy: PolicyState,
    generation_key: SecretKey,
    verified_signer: String,
}

/// What a push does to one destination ref.
#[derive(Clone, Copy, Debug)]
pub enum RefChange<'a> {
    Update { source: &'a str, force: bool },
    Delete,
}

/// One `push` line of a remote-helper batch.
#[derive(Clone, Copy, Debug)]
pub struct RefPush<'a> {
    pub destination: &'a str,
    pub change: RefChange<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PushMode {
    Publish,
    /// Runs every check without publishing (`git push --dry-run`).
    DryRun,
}

#[derive(Debug)]
pub enum RefOutcome {
    /// Passed preflight; its result is the batch's publication result.
    Accepted,
    Rejected(anyhow::Error),
}

#[derive(Debug)]
pub struct PushOutcome {
    /// One outcome per requested change, in request order.
    pub refs: Vec<RefOutcome>,
    /// The head manifest ID after the batch: the published successor, or the
    /// current head when nothing needed publishing. Its error fails every
    /// accepted ref.
    pub publication: Result<String>,
}

struct RecoveryBudget {
    crypto_operations: u64,
    bytes_read: u64,
    byte_limit: u64,
    full_check: bool,
}

impl RecoveryBudget {
    fn bounded(byte_limit: u64) -> Self {
        Self {
            crypto_operations: 0,
            bytes_read: 0,
            byte_limit,
            full_check: false,
        }
    }

    fn full_check(byte_limit: u64) -> Self {
        Self {
            full_check: true,
            ..Self::bounded(byte_limit)
        }
    }

    fn charge_bytes(&mut self, byte_count: u64) -> Result<()> {
        self.bytes_read = self
            .bytes_read
            .checked_add(byte_count)
            .context("manifest chain byte budget overflow")?;
        if !self.full_check && self.bytes_read > self.byte_limit {
            bail!(BudgetExhausted::manifest_chain_bytes())
        }
        Ok(())
    }

    fn charge_crypto(&mut self, header: &ManifestHeader) -> Result<()> {
        let operations = (header.generation_key_envelopes.len() as u64)
            .checked_mul(2)
            .and_then(|value| value.checked_add(1))
            .context("manifest chain crypto budget overflow")?;
        self.crypto_operations = self
            .crypto_operations
            .checked_add(operations)
            .context("manifest chain crypto budget overflow")?;
        if !self.full_check && self.crypto_operations > MAX_RECOVERY_CRYPTO_OPERATIONS {
            bail!(BudgetExhausted(
                "manifest chain cryptographic-operation budget exhausted".to_owned()
            ))
        }
        Ok(())
    }
}

pub struct EncryptedRepository<S> {
    storage: S,
    key: KeyFile,
    state_dir: PathBuf,
    recovery_byte_budget: u64,
}

impl<S: Storage> EncryptedRepository<S> {
    /// `state_dir` holds this machine's continuity floors, one per repository
    /// root; binaries pass `continuity::default_state_dir()`.
    pub fn new(storage: S, key: KeyFile, state_dir: impl Into<PathBuf>) -> Self {
        Self::new_with_recovery_byte_budget(storage, key, state_dir, MAX_RECOVERY_BYTES)
    }

    #[doc(hidden)]
    pub fn new_with_recovery_byte_budget(
        storage: S,
        key: KeyFile,
        state_dir: impl Into<PathBuf>,
        recovery_byte_budget: u64,
    ) -> Self {
        Self {
            storage,
            key,
            state_dir: state_dir.into(),
            recovery_byte_budget: recovery_byte_budget.min(MAX_RECOVERY_BYTES),
        }
    }

    fn lock_floor(&self) -> Result<FloorGuard> {
        FloorGuard::acquire(&self.state_dir, &self.key.repository_root)
    }

    /// Continuity progress is keyed by repository root rather than by Git
    /// remote name, so `git remote rename` or a second remote for the same
    /// encrypted repository shares it.
    fn open_checkout(&self, repo: &GitRepository) -> Result<Checkout> {
        git::ensure_sha1_inner_repository(repo)?;
        let directory = repo
            .git_dir()
            .join("git-remote-e2ee")
            .join(&self.key.repository_root);
        crate::persist::create_dir_all_durable(&directory)
            .with_context(|| format!("create {}", directory.display()))?;
        let lock = FileLock::acquire(&directory.join("progress.json"))?;
        Ok(Checkout {
            directory,
            _lock: lock,
        })
    }

    /// Authenticates the storage chain and requires it to pass through the
    /// machine floor. Another process on this machine may have advanced the
    /// floor after this storage view was opened, so a view that fails the
    /// floor is refreshed once before the failure counts as a rollback.
    fn pinned_chain(&self, floor: &FloorGuard) -> Result<Vec<OpenedState>> {
        self.pinned_chain_with_full_check(floor, false)
    }

    fn pinned_chain_with_full_check(
        &self,
        floor: &FloorGuard,
        full_check: bool,
    ) -> Result<Vec<OpenedState>> {
        let pinned = floor.read()?;
        let chain = self.read_current_chain(pinned.as_ref(), full_check)?;
        let chain = self.validate_current_chain(chain, pinned.as_ref(), full_check)?;
        let head = chain.first().context("manifest chain is empty")?;
        floor.upgrade()?;
        floor.advance(ContinuityFloor::at(
            &head.id,
            &head.manifest,
            head.policy.to_bytes()?,
        ))?;
        Ok(chain)
    }

    fn checkout_chain_for(
        &self,
        floor: &FloorGuard,
        repo: &GitRepository,
        full_check: bool,
    ) -> Result<(Checkout, CheckoutProgress, Vec<OpenedState>)> {
        let checkout = self.open_checkout(repo)?;
        let (mut progress, progress_exists) = checkout.read_with_presence()?;
        let chain =
            self.checkout_chain(floor, &checkout, &mut progress, progress_exists, full_check)?;
        Ok((checkout, progress, chain))
    }

    fn checkout_chain(
        &self,
        floor: &FloorGuard,
        checkout: &Checkout,
        progress: &mut CheckoutProgress,
        progress_exists: bool,
        full_check: bool,
    ) -> Result<Vec<OpenedState>> {
        let pinned = floor.read()?;
        if pinned.is_none() && progress_exists {
            return Err(MissingContinuityFloor {
                path: floor.path().to_path_buf(),
            }
            .into());
        }
        validate_checkout_progress_floor(pinned.as_ref(), checkout, progress, progress_exists)?;
        if let (Some(pinned), Some(binding)) = (&pinned, &progress.binding) {
            validate_checkout_floor(pinned, binding)?;
        }

        let chain = self.read_current_chain(pinned.as_ref(), full_check)?;
        let chain = self.validate_current_chain(chain, pinned.as_ref(), full_check)?;
        if let Some(binding) = &progress.binding {
            self.validate_checkout_binding(&chain, binding)?;
        }

        let head = chain.first().context("manifest chain is empty")?;
        floor.upgrade()?;
        floor.advance(ContinuityFloor::at(
            &head.id,
            &head.manifest,
            head.policy.to_bytes()?,
        ))?;
        let accepted_floor = floor
            .read()?
            .context("authenticated checkout did not create its continuity floor")?;
        progress.binding = Some(CheckoutBinding {
            floor_id: accepted_floor.floor_id,
            head_id: head.id.clone(),
            generation: head.manifest.generation,
            policy_generation: head.manifest.policy_generation,
        });
        checkout.write(progress.clone())?;
        Ok(chain)
    }

    fn read_current_chain(
        &self,
        pinned: Option<&ContinuityFloor>,
        full_check: bool,
    ) -> Result<Vec<OpenedState>> {
        let read = || {
            if full_check {
                self.current_chain_full()
            } else if pinned.is_some_and(ContinuityFloor::needs_genesis_revalidation) {
                self.current_chain()
            } else {
                self.current_chain_from_floor(pinned)
            }
        };
        match read() {
            Ok(chain) => Ok(chain),
            Err(error) => {
                if self.storage.refresh()? {
                    read().map_err(|error| {
                        legacy_floor_budget_error(
                            error,
                            pinned.is_some_and(ContinuityFloor::needs_genesis_revalidation),
                        )
                    })
                } else {
                    Err(legacy_floor_budget_error(
                        error,
                        pinned.is_some_and(ContinuityFloor::needs_genesis_revalidation),
                    ))
                }
            }
        }
    }

    fn validate_current_chain(
        &self,
        chain: Vec<OpenedState>,
        pinned: Option<&ContinuityFloor>,
        full_check: bool,
    ) -> Result<Vec<OpenedState>> {
        match validate_pinned_head(&chain, pinned) {
            Ok(()) => Ok(chain),
            Err(_error) if self.storage.refresh()? => {
                let refreshed = if full_check {
                    self.current_chain_full()
                } else if pinned.is_some_and(ContinuityFloor::needs_genesis_revalidation) {
                    self.current_chain()
                } else {
                    self.current_chain_from_floor(pinned)
                }
                .map_err(|error| {
                    legacy_floor_budget_error(
                        error,
                        pinned.is_some_and(ContinuityFloor::needs_genesis_revalidation),
                    )
                })?;
                validate_pinned_head(&refreshed, pinned)?;
                Ok(refreshed)
            }
            Err(error) => Err(error),
        }
    }

    fn resolve_ambiguous_publication(
        &self,
        floor: &FloorGuard,
        checkout: Option<&Checkout>,
        attempt: AmbiguousPublication,
        candidate_id: &str,
        parent_id: Option<&str>,
        candidate_generation: u64,
    ) -> Result<(HeadPublication, OpenedState)> {
        if attempt.candidate_id != candidate_id || attempt.parent_id.as_deref() != parent_id {
            return Err(PublicationUnknown {
                manifest_id: candidate_id.to_owned(),
                source: anyhow::anyhow!(
                    "storage returned an ambiguous result for a different candidate or parent"
                )
                .context(format!("storage reported: {:#}", attempt.source)),
            }
            .into());
        }
        if attempt.resolution_is_blocked() {
            return Err(PublicationUnknown {
                manifest_id: candidate_id.to_owned(),
                source: attempt.source.context(
                    "storage could not restore the carrier checkout after the failed push",
                ),
            }
            .into());
        }

        let ambiguous_context = format!("storage reported: {:#}", attempt.source);
        let resolution = (|| -> Result<(Option<String>, OpenedState)> {
            publication_failpoint("publication-resolution")?;
            self.storage.prepare_publication_resolution(&attempt)?;
            let pinned = floor.read()?;
            let chain = self.read_current_chain(pinned.as_ref(), false)?;
            let chain = self.validate_current_chain(chain, pinned.as_ref(), false)?;
            let latest = chain
                .first()
                .context("authenticated storage chain is empty")?
                .clone();
            let Some(at_generation) = chain
                .iter()
                .find(|state| state.manifest.generation == candidate_generation)
            else {
                bail!(
                    "authenticated storage chain did not reach candidate generation {candidate_generation}"
                )
            };
            Ok((
                (at_generation.id != candidate_id).then(|| at_generation.id.clone()),
                latest,
            ))
        })();

        match resolution {
            Ok((None, latest)) => Ok((HeadPublication::default(), latest)),
            Ok((Some(actual), latest)) => {
                if let Err(error) = self.pin_authenticated_head(floor, checkout, &latest) {
                    let _ = writeln!(
                        std::io::stderr(),
                        "e2ee: warning: authenticated storage head {}; continuity floor or checkout binding update failed: {error:#}",
                        latest.id
                    );
                }
                Err(anyhow::Error::new(CasConflict {
                    expected: parent_id.map(ToOwned::to_owned),
                    actual: Some(actual),
                })
                .context(format!(
                    "authenticated storage chain reached candidate generation {candidate_generation} without candidate manifest {candidate_id}"
                )))
            }
            Err(error) => Err(PublicationUnknown {
                manifest_id: candidate_id.to_owned(),
                source: error.context(ambiguous_context),
            }
            .into()),
        }
    }

    fn pin_authenticated_head(
        &self,
        floor: &FloorGuard,
        checkout: Option<&Checkout>,
        head: &OpenedState,
    ) -> Result<()> {
        floor.upgrade()?;
        publication_failpoint("continuity-floor")?;
        floor.advance(ContinuityFloor::at(
            &head.id,
            &head.manifest,
            head.policy.to_bytes()?,
        ))?;
        if let Some(checkout) = checkout {
            let (mut progress, _) = checkout.read_with_presence()?;
            let accepted_floor = floor
                .read()?
                .context("authenticated checkout did not retain its continuity floor")?;
            progress.binding = Some(CheckoutBinding {
                floor_id: accepted_floor.floor_id,
                head_id: head.id.clone(),
                generation: head.manifest.generation,
                policy_generation: head.manifest.policy_generation,
            });
            publication_failpoint("checkout-progress")?;
            checkout.write(progress)?;
        }
        Ok(())
    }

    fn validate_checkout_binding(
        &self,
        chain: &[OpenedState],
        binding: &CheckoutBinding,
    ) -> Result<()> {
        let after_generation = binding.generation.checked_sub(1);
        let inventory = self
            .pack_inventory(chain, after_generation)
            .map_err(|error| {
                CheckoutFloorMismatch(format!("could not authenticate the bound head: {error:#}"))
            })?;
        if inventory.iter().any(|entry| {
            entry.id == binding.head_id
                && entry.manifest.generation == binding.generation
                && entry.manifest.policy_generation == binding.policy_generation
        }) {
            return Ok(());
        }
        Err(CheckoutFloorMismatch(format!(
            "bound head {} at generation {} is not on the authenticated storage chain",
            binding.head_id, binding.generation
        ))
        .into())
    }

    /// Publishes the genesis head and pins it on this machine. The error says
    /// whether the genesis compare-and-swap was attempted, so a caller knows
    /// whether a key it created for this call may still be discarded.
    pub fn initialize(&self, owner_label: &str) -> Result<String, InitializeError> {
        self.initialize_with_checkout(owner_label, None)
    }

    pub fn initialize_in_checkout(
        &self,
        repo: &GitRepository,
        owner_label: &str,
    ) -> Result<String, InitializeError> {
        self.initialize_with_checkout(owner_label, Some(repo))
    }

    fn initialize_with_checkout(
        &self,
        owner_label: &str,
        repo: Option<&GitRepository>,
    ) -> Result<String, InitializeError> {
        let floor = self
            .lock_floor()
            .map_err(InitializeError::BeforePublication)?;
        let checkout = repo
            .map(|repo| self.open_checkout(repo))
            .transpose()
            .map_err(InitializeError::BeforePublication)?;
        if let Some(checkout) = &checkout {
            let (_, progress_exists) = checkout
                .read_with_presence()
                .map_err(InitializeError::BeforePublication)?;
            if progress_exists {
                return Err(InitializeError::BeforePublication(anyhow::anyhow!(
                    "checkout already has progress for repository root {}; refusing to initialize it",
                    self.key.repository_root
                )));
            }
        }
        let (genesis, id) = self
            .prepare_genesis(&floor, owner_label)
            .map_err(InitializeError::BeforePublication)?;
        let (publication, resolved_head) = match self.storage.publish_head(None, &id) {
            Ok(publication) => (publication, None),
            Err(HeadPublicationFailure::Rejected(error)) => {
                return Err(InitializeError::BeforePublication(error));
            }
            Err(HeadPublicationFailure::Ambiguous(attempt)) => {
                match self.resolve_ambiguous_publication(
                    &floor,
                    checkout.as_ref(),
                    attempt,
                    &id,
                    None,
                    genesis.generation,
                ) {
                    Ok((publication, head)) => (publication, Some(head)),
                    Err(error) if error.downcast_ref::<PublicationUnknown>().is_some() => {
                        return Err(InitializeError::PublicationUncertain(error));
                    }
                    Err(error) => return Err(InitializeError::BeforePublication(error)),
                }
            }
        };
        warn_publication_bookkeeping(&id, &publication);
        let pinned_head_id = resolved_head
            .as_ref()
            .map_or(id.as_str(), |head| head.id.as_str());
        let pinned_manifest = resolved_head
            .as_ref()
            .map_or(&genesis, |head| &head.manifest);
        let pinned_policy = match resolved_head.as_ref() {
            Some(head) => {
                head.policy
                    .to_bytes()
                    .map_err(|error| InitializeError::AfterPublication {
                        id: id.clone(),
                        error,
                    })?
            }
            None => genesis.introduced_policy.clone().expect("genesis policy"),
        };
        floor
            .advance(ContinuityFloor::at(
                pinned_head_id,
                pinned_manifest,
                pinned_policy,
            ))
            .map_err(|error| InitializeError::AfterPublication {
                id: id.clone(),
                error,
            })?;
        if let Some(checkout) = &checkout {
            let accepted_floor = floor
                .read()
                .map_err(|error| InitializeError::AfterPublication {
                    id: id.clone(),
                    error,
                })?
                .context("initialized checkout did not retain its continuity floor")
                .map_err(|error| InitializeError::AfterPublication {
                    id: id.clone(),
                    error,
                })?;
            let (head_id, manifest) = resolved_head
                .as_ref()
                .map_or((&id, &genesis), |head| (&head.id, &head.manifest));
            let progress = CheckoutProgress {
                binding: Some(CheckoutBinding {
                    floor_id: accepted_floor.floor_id,
                    head_id: head_id.clone(),
                    generation: manifest.generation,
                    policy_generation: manifest.policy_generation,
                }),
                ..CheckoutProgress::default()
            };
            checkout
                .write(progress)
                .map_err(|error| InitializeError::AfterPublication {
                    id: id.clone(),
                    error,
                })?;
        }
        Ok(id)
    }

    fn prepare_genesis(&self, floor: &FloorGuard, owner_label: &str) -> Result<(Manifest, String)> {
        if self.storage.read_head()?.is_some() {
            bail!("encrypted repository is already initialized")
        }
        if floor.read()?.is_some() {
            bail!(
                "this machine already pins repository root {}; refusing to initialize other storage for it",
                self.key.repository_root
            )
        }
        let (policy, policy_bytes) = PolicyState::genesis(&self.key, owner_label)?;
        let generation_key = random_key();
        let genesis = Manifest::genesis(self.key.repository_root.clone(), &policy, policy_bytes);
        policy.validate_genesis(&self.key.repository_root)?;
        genesis.validate_genesis(&policy)?;
        let id = self.seal_and_store_manifest(
            None,
            &policy,
            None,
            &generation_key,
            ManifestAuthorization::PolicyTransition,
            genesis.clone(),
        )?;
        Ok((genesis, id))
    }

    /// Adds a device after the caller has authenticated its `device_id` with
    /// the device owner through a channel separate from the public record.
    pub fn add_device(
        &self,
        public: PublicDevice,
        label: &str,
        roles: DeviceRoles,
    ) -> Result<(String, String)> {
        self.add_device_with_checkout(None, public, label, roles)
    }

    pub fn add_device_in_checkout(
        &self,
        repo: &GitRepository,
        public: PublicDevice,
        label: &str,
        roles: DeviceRoles,
    ) -> Result<(String, String)> {
        self.add_device_with_checkout(Some(repo), public, label, roles)
    }

    fn add_device_with_checkout(
        &self,
        checkout: Option<&GitRepository>,
        public: PublicDevice,
        label: &str,
        roles: DeviceRoles,
    ) -> Result<(String, String)> {
        self.change_policy(checkout, false, |current| {
            if current.policy.device(&public.device_id).is_some() {
                bail!("device already exists in policy")
            }
            let mut devices = current.policy.body.devices.clone();
            devices.push(DeviceRecord {
                public,
                label: label.to_owned(),
                roles,
                revoked_at: None,
            });
            Ok(devices)
        })
    }

    pub fn revoke_device(&self, device_id: &str) -> Result<(String, String)> {
        self.revoke_device_with_checkout(None, device_id)
    }

    pub fn revoke_device_in_checkout(
        &self,
        repo: &GitRepository,
        device_id: &str,
    ) -> Result<(String, String)> {
        self.revoke_device_with_checkout(Some(repo), device_id)
    }

    fn revoke_device_with_checkout(
        &self,
        checkout: Option<&GitRepository>,
        device_id: &str,
    ) -> Result<(String, String)> {
        self.change_policy(checkout, true, |current| {
            let mut devices = current.policy.body.devices.clone();
            let target = devices
                .iter_mut()
                .find(|device| device.public.device_id == device_id && device.active())
                .context("device is not active in the current policy")?;
            target.revoked_at = Some(
                current
                    .policy
                    .body
                    .generation
                    .checked_add(1)
                    .context("policy generation overflow")?,
            );
            if !devices
                .iter()
                .any(|device| device.active() && device.roles.reader)
            {
                bail!("cannot revoke the last active reader")
            }
            if !devices
                .iter()
                .any(|device| device.active() && device.roles.administrator)
            {
                bail!("cannot revoke the last active administrator")
            }
            Ok(devices)
        })
    }

    fn change_policy(
        &self,
        checkout_repo: Option<&GitRepository>,
        floor_failure_is_error: bool,
        next_devices: impl FnOnce(&OpenedState) -> Result<Vec<DeviceRecord>>,
    ) -> Result<(String, String)> {
        let floor = self.lock_floor()?;
        let (checkout, mut progress, chain) = match checkout_repo {
            Some(repo) => {
                let (checkout, progress, chain) = self.checkout_chain_for(&floor, repo, false)?;
                (Some(checkout), Some(progress), chain)
            }
            None => (None, None, self.pinned_chain(&floor)?),
        };
        let current = chain.first().context("manifest chain is empty")?;
        self.require_admin(&current.policy)?;
        let devices = next_devices(current)?;
        let (next_policy, policy_bytes) =
            PolicyState::successor(&current.policy, devices, &self.key)?;
        let next_key = random_key();
        let next = transition_manifest(current, &next_policy, policy_bytes, &next_key)?;
        next_policy.validate_successor(&current.policy)?;
        let floor_policy = next_policy.to_bytes()?;
        let committed = match self.commit_manifest(ManifestPublication {
            floor: &floor,
            checkout: checkout.as_ref(),
            previous: Some(current),
            policy: &next_policy,
            parent_policy: Some(&current.policy),
            generation_key: &next_key,
            authorization: ManifestAuthorization::PolicyTransition,
            manifest: next.clone(),
        }) {
            Ok(committed) => committed,
            Err(error) if floor_failure_is_error => {
                let unknown_id = error
                    .downcast_ref::<PublicationUnknown>()
                    .map(|unknown| unknown.manifest_id.clone());
                if let Some(manifest_id) = unknown_id {
                    return Err(RevocationRecoveryNeeded::generic(
                        manifest_id,
                        RevocationRecoveryKind::PublicationUnknown,
                        error,
                    )
                    .into());
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let manifest_id = committed.id;
        warn_publication_bookkeeping(&manifest_id, &committed.publication);
        let floor_update = (|| {
            let (floor_head_id, floor_manifest, floor_policy) =
                match committed.resolved_head.as_ref() {
                    Some(head) => (&head.id, &head.manifest, head.policy.to_bytes()?),
                    None => (&manifest_id, &next, floor_policy),
                };
            publication_failpoint("continuity-floor")?;
            floor.advance(ContinuityFloor::at(
                floor_head_id,
                floor_manifest,
                floor_policy,
            ))
        })();
        if let Err(error) = floor_update {
            if floor_failure_is_error {
                return Err(RevocationRecoveryNeeded::generic(
                    manifest_id,
                    RevocationRecoveryKind::ContinuityFloorNotSaved,
                    error,
                )
                .into());
            }
            warn_published_step(&manifest_id, "continuity floor not saved");
            return Ok((manifest_id, next_policy.id));
        }
        if let (Some(checkout), Some(progress)) = (&checkout, &mut progress) {
            let Some(floor_id) = progress
                .binding
                .as_ref()
                .map(|binding| binding.floor_id.clone())
            else {
                warn_published_step(&manifest_id, "checkout floor identity unavailable");
                return Ok((manifest_id, next_policy.id));
            };
            let (binding_head_id, binding_manifest) = committed
                .resolved_head
                .as_ref()
                .map_or((&manifest_id, &next), |head| (&head.id, &head.manifest));
            progress.binding = Some(CheckoutBinding {
                floor_id,
                head_id: binding_head_id.clone(),
                generation: binding_manifest.generation,
                policy_generation: binding_manifest.policy_generation,
            });
            let progress_write = publication_failpoint("checkout-progress")
                .and_then(|()| checkout.write(progress.clone()));
            if progress_write.is_err() {
                warn_published_step(&manifest_id, "checkout progress write failed");
            }
        }
        Ok((manifest_id, next_policy.id))
    }

    /// Returns the current membership only after the head passes the machine
    /// floor, so storage cannot hide a revocation by serving an older,
    /// validly signed policy.
    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>> {
        Ok(self.pinned_head()?.policy.body.devices)
    }

    pub fn list_devices_in_checkout(&self, repo: &GitRepository) -> Result<Vec<DeviceRecord>> {
        let floor = self.lock_floor()?;
        let (_checkout, _, chain) = self.checkout_chain_for(&floor, repo, false)?;
        Ok(chain
            .first()
            .context("manifest chain is empty")?
            .policy
            .body
            .devices
            .clone())
    }

    /// The authenticated storage head, after it passes the machine floor.
    pub fn current_manifest(&self) -> Result<(String, Manifest)> {
        let head = self.pinned_head()?;
        Ok((head.id, head.manifest))
    }

    fn pinned_head(&self) -> Result<OpenedState> {
        let floor = self.lock_floor()?;
        let current = self
            .pinned_chain(&floor)?
            .into_iter()
            .next()
            .context("manifest chain is empty")?;
        Ok(current)
    }

    fn require_admin(&self, policy: &PolicyState) -> Result<()> {
        if !policy.is_active_admin(&self.key.device_id()?) {
            bail!("device is not an active administrator")
        }
        Ok(())
    }

    /// Preflights every change of one helper push batch against the same
    /// pinned head and publishes the accepted ones as at most one successor
    /// generation with at most one pack. An `Err` means no change was checked
    /// (for example, a read-only device), so it applies to every ref.
    pub fn push(
        &self,
        repo: &GitRepository,
        pushes: &[RefPush<'_>],
        mode: PushMode,
    ) -> Result<PushOutcome> {
        repo.ensure_no_promisor()?;
        let floor = self.lock_floor()?;
        let checkout = self.open_checkout(repo)?;
        let (mut progress, progress_exists) = checkout.read_with_presence()?;
        let current = self
            .checkout_chain(&floor, &checkout, &mut progress, progress_exists, false)?
            .into_iter()
            .next()
            .context("manifest chain is empty")?;
        let device_id = self.key.device_id()?;
        if !current.policy.is_active_writer(&device_id) {
            if current.policy.is_active_reader(&device_id) {
                bail!(ReadOnlyDevice)
            }
            bail!("device is not an active writer")
        }

        let mut objects = git::Objects::new(repo);
        let mut destinations = BTreeSet::new();
        let mut next_refs = current.manifest.refs.clone();
        let mut pack_refs = BTreeMap::new();
        let mut refs = Vec::with_capacity(pushes.len());
        for push in pushes {
            let destination = push.destination;
            let preflight = if destinations.insert(destination) {
                preflight_ref_change(repo, &mut objects, &current.manifest.refs, push)
            } else {
                Err(anyhow::anyhow!(
                    "{destination} appears more than once in one push"
                ))
            };
            refs.push(match preflight {
                Ok(Some(next_object)) => {
                    if current.manifest.refs.get(destination) != Some(&next_object) {
                        pack_refs.insert(destination.to_owned(), next_object.clone());
                    }
                    next_refs.insert(destination.to_owned(), next_object);
                    RefOutcome::Accepted
                }
                Ok(None) => {
                    next_refs.remove(destination);
                    RefOutcome::Accepted
                }
                Err(error) => RefOutcome::Rejected(error),
            });
        }

        let publication = if mode == PushMode::DryRun || next_refs == current.manifest.refs {
            Ok(current.id.clone())
        } else {
            self.publish_refs(
                repo,
                &mut objects,
                &floor,
                PushPublication {
                    checkout: &checkout,
                    progress: &mut progress,
                    current: &current,
                    next_refs,
                    pack_refs,
                },
            )
        };
        Ok(PushOutcome { refs, publication })
    }

    fn publish_refs(
        &self,
        repo: &GitRepository,
        objects: &mut git::Objects<'_>,
        floor: &FloorGuard,
        publication: PushPublication<'_>,
    ) -> Result<String> {
        let PushPublication {
            checkout,
            progress,
            current,
            next_refs,
            pack_refs,
        } = publication;
        git::ensure_publishable_tree_tags(repo, objects, &current.manifest.refs, &next_refs)
            .context(
                "publishing these refs would exceed the tree-tag limits a fresh fetch enforces",
            )?;
        let next_key = random_key();
        let generation = current
            .manifest
            .generation
            .checked_add(1)
            .context("manifest generation overflow")?;
        let mut new_packs = Vec::new();
        let mut total_pack_count = current.manifest.total_pack_count;
        if !pack_refs.is_empty() {
            // Every reader that accepted the parent holds the complete graphs
            // of its refs, so even a forced update need not resend them.
            let mut exclusions = BTreeMap::new();
            for (reference, object) in &current.manifest.refs {
                if objects.exists(object)? {
                    exclusions.insert(reference.clone(), object.clone());
                }
            }
            let ordinal = 0;
            let pack_key = derive_subkey(
                &next_key,
                &current.manifest.repository_root,
                generation,
                SubkeyKind::Pack,
                ordinal,
            )?;
            let pack_timer = trace::Span::new("inner_pack_encrypt_and_store");
            let mut pack_source = git::start_incremental_pack(repo, &pack_refs, &exclusions)?;
            let mut pack_stage = self.storage.begin_object(ObjectKind::Pack)?;
            let sealed = seal_pack_stream(
                &pack_key,
                &mut pack_source,
                &mut pack_stage,
                &pack_aad(&current.manifest.repository_root, generation, ordinal),
            )?;
            pack_source.finish()?;
            let stage_finish_timer = trace::Span::new("inner_pack_stage_finish");
            pack_stage.finish(&sealed.object_id)?;
            drop(stage_finish_timer);
            drop(pack_timer);
            new_packs.push(PackDescriptor {
                id: sealed.object_id,
                plaintext_size: sealed.plaintext_size,
                generation,
                ordinal,
            });
            total_pack_count += 1;
        }
        let predecessor_key_wrap = wrap_predecessor_key(
            &next_key,
            &current.generation_key,
            &current.manifest.repository_root,
            generation,
            &current.id,
        )?;
        let next = Manifest {
            format_version: current.manifest.format_version,
            repository_root: current.manifest.repository_root.clone(),
            generation,
            previous: Some(current.id.clone()),
            policy_id: current.policy.id.clone(),
            policy_generation: current.policy.body.generation,
            authorization: ManifestAuthorization::Writer,
            total_pack_count,
            refs: next_refs,
            new_packs,
            predecessor_key_wrap: Some(predecessor_key_wrap),
            introduced_policy: None,
        };
        let floor_policy = current.policy.to_bytes()?;
        let committed = self.commit_manifest(ManifestPublication {
            floor,
            checkout: Some(checkout),
            previous: Some(current),
            policy: &current.policy,
            parent_policy: None,
            generation_key: &next_key,
            authorization: ManifestAuthorization::Writer,
            manifest: next.clone(),
        })?;
        let next_id = committed.id;
        warn_publication_bookkeeping(&next_id, &committed.publication);
        let floor_update = (|| {
            let (floor_head_id, floor_manifest, floor_policy) =
                match committed.resolved_head.as_ref() {
                    Some(head) => (&head.id, &head.manifest, head.policy.to_bytes()?),
                    None => (&next_id, &next, floor_policy),
                };
            publication_failpoint("continuity-floor")?;
            floor.advance(ContinuityFloor::at(
                floor_head_id,
                floor_manifest,
                floor_policy,
            ))
        })();
        if floor_update.is_err() {
            warn_published_step(&next_id, "continuity floor not saved");
            return Ok(next_id);
        }
        let Some(floor_id) = progress
            .binding
            .as_ref()
            .map(|binding| binding.floor_id.clone())
        else {
            warn_published_step(&next_id, "checkout floor identity unavailable");
            return Ok(next_id);
        };
        let (binding_head_id, binding_manifest) = committed
            .resolved_head
            .as_ref()
            .map_or((&next_id, &next), |head| (&head.id, &head.manifest));
        progress.binding = Some(CheckoutBinding {
            floor_id,
            head_id: binding_head_id.clone(),
            generation: binding_manifest.generation,
            policy_generation: binding_manifest.policy_generation,
        });
        if committed.resolved_head.is_none()
            && progress.verified_refs == current.manifest.refs
            && git::has_complete_object_graph(repo)
        {
            // Shallow repositories can omit history, so they cannot advance
            // the verified frontier after publishing a new ref.
            progress.verified_refs = next.refs;
        }
        let progress_write = publication_failpoint("checkout-progress")
            .and_then(|()| checkout.write(progress.clone()));
        if progress_write.is_err() {
            warn_published_step(&next_id, "checkout progress write failed");
        }
        Ok(next_id)
    }

    /// Imports the current generation and points `refs/remotes/<remote_name>/*`
    /// and tags at its refs, as `git fetch` through the helper would.
    pub fn fetch_into(&self, repo: &GitRepository, remote_name: &str) -> Result<Manifest> {
        let manifest = self.import_packs(repo)?;
        for (reference, object) in &manifest.refs {
            match git::InnerRefKind::of(reference)? {
                git::InnerRefKind::Branch => {
                    let short = reference.strip_prefix("refs/heads/").unwrap();
                    git::update_ref(repo, &format!("refs/remotes/{remote_name}/{short}"), object)?;
                }
                git::InnerRefKind::Tag => {
                    git::create_tag_if_absent_or_matching(repo, reference, object)?;
                }
            }
        }
        Ok(manifest)
    }

    /// Explicit first-use recovery for a legitimate chain beyond the normal
    /// cumulative traversal budget. It still authenticates every manifest,
    /// imports every pack, and checks the complete advertised Git graphs.
    /// The machine floor advances after chain authentication; remote refs move
    /// only after every required pack and Git graph check succeeds.
    pub fn bootstrap_into(&self, repo: &GitRepository, remote_name: &str) -> Result<Manifest> {
        repo.ensure_no_promisor()?;
        let floor = self.lock_floor()?;
        self.storage.refresh()?;
        let checkout = self.open_checkout(repo)?;
        let (mut progress, progress_exists) = checkout.read_with_presence()?;
        let chain = self.checkout_chain(&floor, &checkout, &mut progress, progress_exists, true)?;
        let current = chain.first().context("manifest chain is empty")?;
        self.import_chain_packs(repo, &self.pack_inventory(&chain, None)?)?;
        git::ensure_refs_connected_since(repo, &current.manifest.refs, &BTreeMap::new())?;
        progress.imported_generation = Some(current.manifest.generation);
        progress.verified_refs = current.manifest.refs.clone();
        checkout.write(progress.clone())?;
        for (reference, object) in &current.manifest.refs {
            match git::InnerRefKind::of(reference)? {
                git::InnerRefKind::Branch => {
                    let short = reference.strip_prefix("refs/heads/").unwrap();
                    git::update_ref(repo, &format!("refs/remotes/{remote_name}/{short}"), object)?;
                }
                git::InnerRefKind::Tag => {
                    git::create_tag_if_absent_or_matching(repo, reference, object)?;
                }
            }
        }
        Ok(current.manifest.clone())
    }

    pub fn observe_manifest(&self, repo: &GitRepository) -> Result<Manifest> {
        repo.ensure_no_promisor()?;
        let floor = self.lock_floor()?;
        let checkout = self.open_checkout(repo)?;
        let (mut progress, progress_exists) = checkout.read_with_presence()?;
        let chain =
            self.checkout_chain(&floor, &checkout, &mut progress, progress_exists, false)?;
        let current = chain.first().context("manifest chain is empty")?;
        if git::ensure_refs_connected_since(repo, &current.manifest.refs, &progress.verified_refs)
            .is_ok()
        {
            progress.imported_generation = Some(current.manifest.generation);
            progress.verified_refs = current.manifest.refs.clone();
            checkout.write(progress.clone())?;
        }
        Ok(current.manifest.clone())
    }

    pub fn import_packs(&self, repo: &GitRepository) -> Result<Manifest> {
        repo.ensure_no_promisor()?;
        let floor = self.lock_floor()?;
        let checkout = self.open_checkout(repo)?;
        let (mut progress, progress_exists) = checkout.read_with_presence()?;
        let chain =
            self.checkout_chain(&floor, &checkout, &mut progress, progress_exists, false)?;
        let current = chain.first().context("manifest chain is empty")?;
        // The floor may already stand past this checkout's import progress,
        // for example after the helper's `list` observed newer generations.
        self.import_chain_packs(
            repo,
            &self.pack_inventory(&chain, progress.imported_generation)?,
        )?;
        let connectivity_timer = trace::Span::new("inner_ref_connectivity_check");
        if git::ensure_refs_connected_since(repo, &current.manifest.refs, &progress.verified_refs)
            .is_err()
        {
            // Recorded progress is cache state, not proof that its objects
            // are still local: deleting a remote-tracking ref and pruning
            // removes them. Re-import the whole authenticated chain and check
            // the full graph; recorded progress is unchanged until that passes.
            self.import_chain_packs(repo, &self.pack_inventory(&chain, None)?)?;
            git::ensure_refs_connected_since(repo, &current.manifest.refs, &BTreeMap::new())?;
        }
        drop(connectivity_timer);
        progress.imported_generation = Some(current.manifest.generation);
        progress.verified_refs = current.manifest.refs.clone();
        checkout.write(progress.clone())?;
        Ok(current.manifest.clone())
    }

    /// Returns, newest first, the pack inventory of every generation newer
    /// than `after_generation`. Entries come from the authenticated `chain`
    /// and, where it stops short, from the manifests its oldest entry reaches
    /// through `previous` links. Those links are content IDs inside manifests
    /// this machine already authenticated, and each predecessor key must match
    /// its header's commitment, so storage cannot substitute history. The walk
    /// follows the real chain only, so it needs no cumulative budget.
    fn pack_inventory(
        &self,
        chain: &[OpenedState],
        after_generation: Option<u64>,
    ) -> Result<Vec<PackInventoryEntry>> {
        let needed = |generation: u64| after_generation.is_none_or(|after| generation > after);
        let mut entries: Vec<PackInventoryEntry> = chain
            .iter()
            .filter(|entry| needed(entry.manifest.generation))
            .map(|entry| PackInventoryEntry {
                id: entry.id.clone(),
                manifest: entry.manifest.clone(),
                generation_key: entry.generation_key.clone(),
            })
            .collect();
        let oldest = chain.last().context("manifest chain is empty")?;
        let mut manifest = oldest.manifest.clone();
        let mut generation_key = oldest.generation_key.clone();
        let mut budget = RecoveryBudget::full_check(self.recovery_byte_budget);
        while let Some(previous_id) = manifest.previous.clone() {
            if !needed(manifest.generation - 1) {
                break;
            }
            let (_, encrypted, header) = self.read_manifest_material(&previous_id, &mut budget)?;
            let parent_key = unwrap_predecessor_key(&generation_key, &manifest, &header)?;
            let opened = open_manifest(&encrypted, &parent_key)?;
            if opened.header != header
                || opened.manifest.repository_root != manifest.repository_root
                || opened.manifest.generation + 1 != manifest.generation
            {
                bail!(
                    "historical manifest {previous_id} does not precede its authenticated successor"
                )
            }
            manifest = opened.manifest;
            generation_key = parent_key;
            entries.push(PackInventoryEntry {
                id: previous_id,
                manifest: manifest.clone(),
                generation_key: generation_key.clone(),
            });
        }
        let mut seen = HashSet::new();
        for entry in &entries {
            for pack in &entry.manifest.new_packs {
                if !seen.insert(pack.id.as_str()) {
                    bail!("manifest chain repeats pack {}", pack.id)
                }
            }
        }
        Ok(entries)
    }

    /// Imports the packs of `inventory`, oldest first.
    fn import_chain_packs(
        &self,
        repo: &GitRepository,
        inventory: &[PackInventoryEntry],
    ) -> Result<()> {
        for entry in inventory.iter().rev() {
            for descriptor in &entry.manifest.new_packs {
                let decrypt_timer = trace::Span::new("pack_decrypt_to_index_pack");
                self.import_chain_pack(repo, entry, descriptor)?;
                drop(decrypt_timer);
            }
        }
        Ok(())
    }

    /// Decrypts one pack of an authenticated chain entry into `plaintext`.
    /// Success proves the ciphertext is the one the manifest names; only Git
    /// can say whether the plaintext is a valid pack.
    fn open_chain_pack(
        &self,
        entry: &PackInventoryEntry,
        descriptor: &PackDescriptor,
        plaintext: impl io::Write,
    ) -> Result<()> {
        let encrypted = self.storage.open_object(ObjectKind::Pack, &descriptor.id)?;
        let (pack_key, aad) = Self::chain_pack_material(entry, descriptor)?;
        open_pack_stream(
            &pack_key,
            encrypted,
            plaintext,
            &aad,
            descriptor.plaintext_size,
            &descriptor.id,
        )?;
        Ok(())
    }

    fn import_chain_pack(
        &self,
        repo: &GitRepository,
        entry: &PackInventoryEntry,
        descriptor: &PackDescriptor,
    ) -> Result<()> {
        let expected_size = pack_stream_ciphertext_size(descriptor.plaintext_size)?;
        if expected_size > ObjectKind::Pack.max_bytes() {
            bail!("pack ciphertext exceeds the maximum object size")
        }
        let encrypted = self.storage.open_object(ObjectKind::Pack, &descriptor.id)?;
        let (pack_key, aad) = Self::chain_pack_material(entry, descriptor)?;
        let snapshot = snapshot_verified_pack_ciphertext(
            &pack_key,
            encrypted,
            &aad,
            descriptor.plaintext_size,
            &descriptor.id,
        )?;
        let mut importer = git::start_pack_import(repo)?;
        open_pack_stream(
            &pack_key,
            snapshot,
            &mut importer,
            &aad,
            descriptor.plaintext_size,
            &descriptor.id,
        )?;
        importer.finish()
    }

    fn chain_pack_material(
        entry: &PackInventoryEntry,
        descriptor: &PackDescriptor,
    ) -> Result<(SecretKey, Vec<u8>)> {
        let pack_key = derive_subkey(
            &entry.generation_key,
            &entry.manifest.repository_root,
            descriptor.generation,
            SubkeyKind::Pack,
            descriptor.ordinal,
        )?;
        Ok((
            pack_key,
            pack_aad(
                &entry.manifest.repository_root,
                descriptor.generation,
                descriptor.ordinal,
            ),
        ))
    }

    /// Checks the whole manifest chain against the machine floor and
    /// authenticates every pack's ciphertext. It never hands plaintext to
    /// Git, so it does not prove the packs are valid Git packs.
    pub fn verify_ciphertext(&self) -> Result<Manifest> {
        self.verify_ciphertext_with_full_check(false)
    }

    pub fn verify_ciphertext_with_full_check(&self, full_check: bool) -> Result<Manifest> {
        let floor = self.lock_floor()?;
        let chain = self.pinned_chain_with_full_check(&floor, full_check)?;
        self.verify_authenticated_ciphertext(&chain)
    }

    pub fn verify_ciphertext_in_checkout(&self, repo: &GitRepository) -> Result<Manifest> {
        self.verify_ciphertext_in_checkout_with_full_check(repo, false)
    }

    pub fn verify_ciphertext_in_checkout_with_full_check(
        &self,
        repo: &GitRepository,
        full_check: bool,
    ) -> Result<Manifest> {
        let floor = self.lock_floor()?;
        let (_checkout, _, chain) = self.checkout_chain_for(&floor, repo, full_check)?;
        self.verify_authenticated_ciphertext(&chain)
    }

    pub fn verify_ciphertext_expect(&self, expected_id: &str) -> Result<Manifest> {
        self.verify_ciphertext_expect_with_full_check(expected_id, false)
    }

    pub fn verify_ciphertext_expect_with_full_check(
        &self,
        expected_id: &str,
        full_check: bool,
    ) -> Result<Manifest> {
        self.verify_ciphertext_expect_inner(expected_id, None, full_check)
    }

    pub fn verify_ciphertext_expect_in_checkout(
        &self,
        repo: &GitRepository,
        expected_id: &str,
    ) -> Result<Manifest> {
        self.verify_ciphertext_expect_in_checkout_with_full_check(repo, expected_id, false)
    }

    pub fn verify_ciphertext_expect_in_checkout_with_full_check(
        &self,
        repo: &GitRepository,
        expected_id: &str,
        full_check: bool,
    ) -> Result<Manifest> {
        self.verify_ciphertext_expect_inner(expected_id, Some(repo), full_check)
    }

    fn verify_ciphertext_expect_inner(
        &self,
        expected_id: &str,
        repo: Option<&GitRepository>,
        full_check: bool,
    ) -> Result<Manifest> {
        let floor = self.lock_floor()?;
        let pinned = floor.read()?;
        let checkout_state = if let Some(repo) = repo {
            let checkout = self.open_checkout(repo)?;
            let (progress, progress_exists) = checkout.read_with_presence()?;
            if pinned.is_none() && progress_exists {
                return Err(MissingContinuityFloor {
                    path: floor.path().to_path_buf(),
                }
                .into());
            }
            validate_checkout_progress_floor(
                pinned.as_ref(),
                &checkout,
                &progress,
                progress_exists,
            )?;
            if let (Some(pinned), Some(binding)) = (&pinned, &progress.binding) {
                validate_checkout_floor(pinned, binding)?;
            }
            Some((checkout, progress))
        } else {
            None
        };

        let chain = self
            .read_current_chain(pinned.as_ref(), full_check)
            .map_err(|error| expected_verify_budget_error(error, expected_id))?;
        let chain = self
            .validate_current_chain(chain, pinned.as_ref(), full_check)
            .map_err(|error| expected_verify_budget_error(error, expected_id))?;
        if let Some((_, progress)) = &checkout_state
            && let Some(binding) = &progress.binding
        {
            self.validate_checkout_binding(&chain, binding)?;
        }
        let expected_is_current = chain.iter().any(|state| state.id == expected_id);
        let expected_is_historical = if expected_is_current {
            false
        } else if let Some(pinned) = pinned.as_ref() {
            self.floor_history_contains(&chain, pinned, expected_id, full_check)
                .map_err(|error| expected_verify_budget_error(error, expected_id))?
        } else {
            false
        };
        if !expected_is_current && !expected_is_historical {
            bail!(
                "expected manifest {} is not on the authenticated storage chain",
                safe_diagnostic(expected_id)
            )
        }

        let head = chain.first().context("manifest chain is empty")?;
        let manifest = head.manifest.clone();
        self.storage
            .sync_head_parent_before_floor_advance(expected_id)?;
        floor.upgrade()?;
        floor.advance(ContinuityFloor::at(
            &head.id,
            &head.manifest,
            head.policy.to_bytes()?,
        ))?;
        if let Some((checkout, mut progress)) = checkout_state {
            let accepted_floor = floor
                .read()?
                .context("authenticated checkout did not create its continuity floor")?;
            progress.binding = Some(CheckoutBinding {
                floor_id: accepted_floor.floor_id,
                head_id: head.id.clone(),
                generation: head.manifest.generation,
                policy_generation: head.manifest.policy_generation,
            });
            checkout.write(progress)?;
        }
        self.verify_authenticated_ciphertext(&chain)?;
        Ok(manifest)
    }

    fn floor_history_contains(
        &self,
        chain: &[OpenedState],
        floor: &ContinuityFloor,
        expected_id: &str,
        full_check: bool,
    ) -> Result<bool> {
        let anchor = chain
            .iter()
            .find(|state| state.id == floor.head_id)
            .context("authenticated storage chain does not include its continuity floor")?;
        let mut manifest = anchor.manifest.clone();
        let mut generation_key = anchor.generation_key.clone();
        let mut budget = if full_check {
            RecoveryBudget::full_check(self.recovery_byte_budget)
        } else {
            RecoveryBudget::bounded(self.recovery_byte_budget)
        };
        let mut seen = HashSet::new();
        while let Some(previous_id) = manifest.previous.clone() {
            if !seen.insert(previous_id.clone()) {
                return Err(proven_invalid(anyhow::anyhow!(
                    "manifest chain contains a cycle"
                )));
            }
            let (id, encrypted, header) = self.read_manifest_material(&previous_id, &mut budget)?;
            budget.charge_crypto(&header)?;
            let parent_key = unwrap_predecessor_key(&generation_key, &manifest, &header)
                .map_err(proven_invalid)?;
            let opened = open_manifest(&encrypted, &parent_key).map_err(proven_invalid)?;
            if opened.header != header
                || opened.manifest.repository_root != floor.repository_root
                || opened.manifest.generation.checked_add(1) != Some(manifest.generation)
            {
                return Err(proven_invalid(anyhow::anyhow!(
                    "historical manifest {id} does not precede its authenticated successor"
                )));
            }
            if id == expected_id {
                return Ok(true);
            }
            manifest = opened.manifest;
            generation_key = parent_key;
        }
        Ok(false)
    }

    fn verify_authenticated_ciphertext(&self, chain: &[OpenedState]) -> Result<Manifest> {
        let current = chain.first().context("manifest chain is empty")?;
        let mut count = 0_u64;
        for entry in self.pack_inventory(chain, None)?.iter().rev() {
            for descriptor in &entry.manifest.new_packs {
                self.open_chain_pack(entry, descriptor, io::sink())?;
                count += 1;
            }
        }
        if count != current.manifest.total_pack_count {
            bail!("manifest delta log pack count mismatch")
        }
        Ok(current.manifest.clone())
    }

    /// Diagnoses a storage head that normal operations refuse and reports
    /// the authenticated states reachable from this machine's floor. It never
    /// publishes: restore service by pushing a healthy clone to new storage.
    pub fn recover(&self, repo: &GitRepository) -> Result<RecoveryReport> {
        self.recover_inner(repo).map(RecoveryReport::sanitized)
    }

    fn recover_inner(&self, repo: &GitRepository) -> Result<RecoveryReport> {
        let floor_guard = self.lock_floor()?;
        self.storage.refresh_for_recovery()?;
        let checkout = self.open_checkout(repo)?;
        let (mut checkout_progress, progress_exists) = checkout.read_with_presence()?;
        let local_floor = floor_guard.read()?;
        if local_floor.is_none() && progress_exists {
            return Err(MissingContinuityFloor {
                path: floor_guard.path().to_path_buf(),
            }
            .into());
        }
        validate_checkout_progress_floor(
            local_floor.as_ref(),
            &checkout,
            &checkout_progress,
            progress_exists,
        )?;
        if let (Some(floor), Some(binding)) = (&local_floor, &checkout_progress.binding) {
            validate_checkout_floor(floor, binding)?;
        }
        let mut report = RecoveryReport {
            classification: RecoveryClass::Unavailable,
            reason: "could not read the storage head".to_owned(),
            head_id: None,
            claimed_signer: None,
            floor_id: local_floor.as_ref().map(|floor| floor.head_id.clone()),
            floor_generation: local_floor.as_ref().map(|floor| floor.generation),
            candidates: Vec::new(),
            replays: Vec::new(),
            conflict: false,
            freshness_unverified: local_floor.is_none(),
            blocked_reason: None,
            floor_not_advanced: None,
        };
        let mut authenticated_same_root_discontinuity = false;
        let observation = match self.storage.observe_head() {
            Ok(observation) => observation,
            Err(error) => {
                if error.is::<BudgetExhausted>() {
                    return Err(error).context("bounded recovery discovery failed");
                }
                let (class, reason) = classify_recovery_error(&error);
                report.classification = class;
                report.reason = match class {
                    RecoveryClass::Unsupported => format!("storage head is unsupported: {reason}"),
                    RecoveryClass::Unavailable => format!("storage head is unavailable: {reason}"),
                    _ => reason,
                };
                return Ok(report);
            }
        };
        report.head_id = observation.head_id.clone();
        let mut budget = RecoveryBudget::bounded(self.recovery_byte_budget);
        let current_chain = match observation.head_id.as_deref() {
            Some(head) => self.chain_from(
                head,
                &mut |id, budget| self.read_manifest_material(id, budget),
                &mut budget,
            ),
            None => match &observation.head {
                Some(head) => {
                    Err(proven_invalid(head.parse().err().unwrap_or_else(|| {
                        anyhow::anyhow!("storage HEAD is not a valid head")
                    })))
                }
                None => Err(MissingStorageHead.into()),
            },
        };
        match current_chain {
            Ok(chain) => {
                report.claimed_signer = chain.first().map(|entry| entry.verified_signer.clone());
                if local_floor.is_some() {
                    match validate_pinned_head(&chain, local_floor.as_ref()) {
                        Ok(()) => {
                            if let Some(binding) = &checkout_progress.binding {
                                self.validate_checkout_binding(&chain, binding)?;
                            }
                            let head = chain.first().context("manifest chain is empty")?;
                            // A head the floor already pins needs no new durability
                            // proof, and a read-only share cannot be synced; neither
                            // may stop recover from returning its diagnosis.
                            let already_pinned = local_floor
                                .as_ref()
                                .is_some_and(|floor| floor.head_id == head.id);
                            let durable = if already_pinned {
                                Ok(())
                            } else {
                                self.storage.sync_head_parent_before_floor_advance(&head.id)
                            };
                            let floor_note = match durable {
                                Ok(()) => {
                                    floor_guard.upgrade()?;
                                    floor_guard.advance(ContinuityFloor::at(
                                        &head.id,
                                        &head.manifest,
                                        head.policy.to_bytes()?,
                                    ))?;
                                    let accepted_floor = floor_guard
                                        .read()?
                                        .context("recovery did not retain its continuity floor")?;
                                    checkout_progress.binding = Some(CheckoutBinding {
                                        floor_id: accepted_floor.floor_id,
                                        head_id: head.id.clone(),
                                        generation: head.manifest.generation,
                                        policy_generation: head.manifest.policy_generation,
                                    });
                                    checkout.write(checkout_progress.clone())?;
                                    report.floor_id = Some(head.id.clone());
                                    report.floor_generation = Some(head.manifest.generation);
                                    None
                                }
                                Err(error) => Some(format!(
                                    "the storage directory could not be synced: {error:#}"
                                )),
                            };
                            report.floor_not_advanced = floor_note;
                            match self.check_chain_ciphertext_presence(&chain) {
                                Ok(()) => {
                                    report.classification = RecoveryClass::Valid;
                                    report.reason =
                                        "storage head is authenticated and continuous with the local floor"
                                            .to_owned();
                                }
                                Err(error) => {
                                    report.classification = RecoveryClass::Unavailable;
                                    report.reason = format!(
                                        "authenticated storage head has unavailable ciphertext: {error:#}"
                                    );
                                }
                            }
                        }
                        Err(error) => {
                            report.classification = RecoveryClass::Discontinuous;
                            authenticated_same_root_discontinuity = local_floor
                                .as_ref()
                                .zip(chain.first())
                                .is_some_and(|(floor, head)| {
                                    head.manifest.repository_root == floor.repository_root
                                });
                            report.reason =
                                format!("authenticated storage head is discontinuous: {error:#}");
                        }
                    }
                } else {
                    match self.check_chain_ciphertext_presence(&chain) {
                        Ok(()) => {
                            report.classification = RecoveryClass::Valid;
                            report.reason =
                                "storage head is authenticated, but this client has no continuity floor"
                                    .to_owned();
                        }
                        Err(error) => {
                            report.classification = RecoveryClass::Unavailable;
                            report.reason = format!(
                                "authenticated storage head has unavailable ciphertext: {error:#}"
                            );
                        }
                    }
                    report.freshness_unverified = true;
                }
            }
            Err(error) => {
                if error.is::<BudgetExhausted>() {
                    return Err(legacy_floor_budget_error(
                        error,
                        local_floor
                            .as_ref()
                            .is_some_and(ContinuityFloor::needs_genesis_revalidation),
                    ))
                    .context("bounded recovery discovery failed");
                }
                let (class, reason) = classify_recovery_error(&error);
                report.classification = class;
                report.reason = reason;
                if class == RecoveryClass::Invalid
                    && let Some(head) = observation.head_id.as_deref()
                {
                    report.claimed_signer = match self.claimed_signer_for_head(head, &mut budget) {
                        Ok(signer) => Some(signer),
                        Err(error) if error.is::<BudgetExhausted>() => {
                            return Err(error).context("bounded recovery discovery failed");
                        }
                        Err(_) => None,
                    };
                }
            }
        }

        if report.classification == RecoveryClass::Invalid {
            let evidence_id = observation.head_id.clone().unwrap_or_else(|| {
                hex::encode(Sha256::digest(
                    observation
                        .head
                        .as_ref()
                        .map(StoredHead::evidence)
                        .unwrap_or_default(),
                ))
            });
            record_rejected_head(
                &checkout,
                &evidence_id,
                report.classification,
                &report.reason,
            )?;
        }
        let search_candidates = report.classification == RecoveryClass::Invalid
            || (report.classification == RecoveryClass::Discontinuous
                && authenticated_same_root_discontinuity);
        if !search_candidates {
            report.blocked_reason = Some(match report.classification {
                RecoveryClass::Valid => return Ok(report),
                RecoveryClass::Unverifiable => {
                    "the storage head cannot be opened by this device; candidate discovery is forbidden"
                        .to_owned()
                }
                RecoveryClass::Unsupported => {
                    "the storage head uses an unsupported format".to_owned()
                }
                RecoveryClass::Unavailable => "required storage data is unavailable".to_owned(),
                RecoveryClass::Discontinuous => {
                    "the storage head is discontinuous with the local floor".to_owned()
                }
                RecoveryClass::Invalid => unreachable!(),
            });
            return Ok(report);
        }

        let Some(pinned) = local_floor.as_ref() else {
            report.freshness_unverified = true;
            report.blocked_reason = Some(
                "this repository has no authenticated continuity floor; freshness and fork identity are unverified".to_owned(),
            );
            return Ok(report);
        };

        let floor_id = pinned.head_id.as_str();
        let floor_generation = pinned.generation;
        let history = match self.storage.recovery_history(
            MAX_RECOVERY_OUTER_COMMITS,
            MAX_RECOVERY_MANIFEST_BYTES.min(budget.byte_limit.saturating_sub(budget.bytes_read)),
            MAX_RECOVERY_CANDIDATES,
        ) {
            Ok(history) => history,
            // A long history is normal storage, not a failed diagnosis: the
            // head is already classified, only the candidate list is partial.
            Err(error) if error.is::<BudgetExhausted>() => {
                report.blocked_reason = Some(format!("discovery incomplete: {error}"));
                return Ok(report);
            }
            Err(error) => return Err(error),
        };
        let carrier_history = history
            .as_ref()
            .is_some_and(|history| !history.commits.is_empty());
        let history = history.unwrap_or_default();
        if history.commits.len() > MAX_RECOVERY_OUTER_COMMITS {
            bail!(BudgetExhausted(
                "recovery outer-commit budget exhausted".to_owned()
            ))
        }
        let historical_bytes = history.manifests.values().try_fold(0_u64, |total, bytes| {
            total
                .checked_add(bytes.len() as u64)
                .context("recovery manifest byte budget overflow")
        })?;
        if historical_bytes > MAX_RECOVERY_MANIFEST_BYTES {
            bail!(BudgetExhausted(
                "recovery manifest byte budget exhausted".to_owned()
            ))
        }
        if history.manifest_bytes_read < historical_bytes {
            bail!("recovery history underreported manifest bytes")
        }
        if history.manifest_bytes_read > MAX_RECOVERY_MANIFEST_BYTES {
            bail!(BudgetExhausted(
                "recovery manifest byte budget exhausted".to_owned()
            ))
        }
        budget.charge_bytes(history.manifest_bytes_read)?;
        if carrier_history
            && !history
                .commits
                .iter()
                .any(|commit| commit.head_id.as_deref() == Some(floor_id))
        {
            report.blocked_reason = Some(format!(
                "discovery incomplete: carrier history does not contain the pinned floor manifest {floor_id}"
            ));
            return Ok(report);
        }

        let read_history_material =
            |id: &str, budget: &mut RecoveryBudget| -> Result<(String, Vec<u8>, ManifestHeader)> {
                match self.read_manifest_material(id, budget) {
                    Ok(material) => Ok(material),
                    Err(error) if error.is::<BudgetExhausted>() => Err(error),
                    Err(current_error) => {
                        let Some(bytes) = history.manifests.get(id) else {
                            return Err(current_error.context(format!(
                                "historical manifest {id} is not in carrier history"
                            )));
                        };
                        budget.charge_bytes(bytes.len() as u64)?;
                        if object_id(bytes) != id {
                            return Err(proven_invalid(anyhow::anyhow!(
                                "historical manifest {id} content ID mismatch"
                            )));
                        }
                        let header = peek_manifest_header(bytes).map_err(proven_invalid)?;
                        Ok((id.to_owned(), bytes.clone(), header))
                    }
                }
            };
        let floor_chain = match self.chain_from(
            floor_id,
            &mut |id, budget| read_history_material(id, budget),
            &mut budget,
        ) {
            Ok(chain) => chain,
            Err(error) if error.is::<BudgetExhausted>() => {
                return Err(error).context("bounded recovery discovery failed");
            }
            Err(error) => {
                report.blocked_reason = Some(format!(
                    "pinned floor is unavailable or cannot be authenticated: {error:#}"
                ));
                return Ok(report);
            }
        };
        let floor = match floor_chain
            .iter()
            .find(|entry| entry.id == floor_id && entry.manifest.generation == floor_generation)
        {
            Some(floor) => floor,
            None => {
                report.blocked_reason = Some(
                    "continuity floor does not match its authenticated manifest generation"
                        .to_owned(),
                );
                return Ok(report);
            }
        };
        if pinned.repository_root != floor.manifest.repository_root
            || pinned.policy_generation > floor.manifest.policy_generation
        {
            report.blocked_reason =
                Some("continuity floor metadata does not match the authenticated floor".to_owned());
            return Ok(report);
        }
        if let Some(binding) = &checkout_progress.binding
            && !floor_chain.iter().any(|entry| {
                entry.id == binding.head_id
                    && entry.manifest.generation == binding.generation
                    && entry.manifest.policy_generation == binding.policy_generation
            })
        {
            report.classification = RecoveryClass::Discontinuous;
            report.reason =
                "authenticated floor chain does not contain the checkout's bound head".to_owned();
            report.blocked_reason = Some(
                "the checkout's bound head is discontinuous with the authenticated floor chain; candidate listing is suppressed"
                    .to_owned(),
            );
            return Ok(report);
        }
        let floor_candidate = RecoveryCandidate {
            manifest_id: floor.id.clone(),
            generation: floor.manifest.generation,
            outer_commit: history
                .commits
                .iter()
                .find(|commit| commit.head_id.as_deref() == Some(floor_id))
                .map(|commit| commit.commit_id.clone()),
            verified_signer: floor.verified_signer.clone(),
        };

        let mut replay_ids = BTreeSet::new();
        let mut seen_head_ids = HashSet::new();
        let mut descendants: Vec<(RecoveryCandidate, Vec<OpenedState>)> = Vec::new();
        let mut forks = Vec::new();
        let mut candidate_heads = Vec::new();
        if carrier_history {
            for commit in &history.commits {
                if let Some(head) = &commit.head_id {
                    if seen_head_ids.insert(head.clone()) {
                        candidate_heads.push((head.clone(), Some(commit.commit_id.clone())));
                    } else {
                        replay_ids.insert(head.clone());
                    }
                }
            }
        } else {
            for head in history.manifests.keys() {
                if seen_head_ids.insert(head.clone()) {
                    candidate_heads.push((head.clone(), None));
                }
            }
        }
        if candidate_heads.len() > MAX_RECOVERY_CANDIDATES {
            bail!(BudgetExhausted(
                "recovery candidate budget exhausted".to_owned()
            ))
        }
        for (candidate_id, outer_commit) in candidate_heads {
            if candidate_id == floor_id {
                continue;
            }
            if floor_chain.iter().any(|entry| entry.id == candidate_id) {
                replay_ids.insert(candidate_id);
                continue;
            }
            let candidate_chain = match self.chain_from(
                &candidate_id,
                &mut |id, budget| read_history_material(id, budget),
                &mut budget,
            ) {
                Ok(chain) => chain,
                Err(error) if error.is::<BudgetExhausted>() => {
                    return Err(error).context("bounded recovery discovery failed");
                }
                Err(error) => match classify_recovery_error(&error).0 {
                    RecoveryClass::Invalid => continue,
                    class => {
                        let history_kind = if carrier_history {
                            "historical carrier head"
                        } else {
                            "historical directory head"
                        };
                        report.blocked_reason = Some(format!(
                            "{history_kind} {candidate_id} is {}: {error:#}",
                            class.name()
                        ));
                        return Ok(report);
                    }
                },
            };
            let candidate = candidate_chain
                .first()
                .context("validated candidate chain is empty")?;
            let recovery_candidate = RecoveryCandidate {
                manifest_id: candidate.id.clone(),
                generation: candidate.manifest.generation,
                outer_commit,
                verified_signer: candidate.verified_signer.clone(),
            };
            let floor_position = candidate_chain.iter().position(|entry| {
                entry.id == floor_id && entry.manifest.generation == floor_generation
            });
            if floor_position.is_none() {
                if candidate.manifest.repository_root == pinned.repository_root {
                    report.conflict = true;
                    forks.push(recovery_candidate);
                }
                continue;
            }
            descendants.push((recovery_candidate, candidate_chain));
        }
        if !descendants.is_empty() {
            for (index, (left, left_chain)) in descendants.iter().enumerate() {
                for (right, right_chain) in descendants.iter().skip(index + 1) {
                    let left_is_ancestor =
                        right_chain.iter().any(|entry| entry.id == left.manifest_id);
                    let right_is_ancestor =
                        left_chain.iter().any(|entry| entry.id == right.manifest_id);
                    if !left_is_ancestor && !right_is_ancestor {
                        report.conflict = true;
                    }
                }
            }
        }
        if report.conflict {
            report.blocked_reason = Some(
                "authenticated history conflicts; refusing to choose between forks".to_owned(),
            );
            report.candidates.push(floor_candidate);
            report
                .candidates
                .extend(descendants.into_iter().map(|(candidate, _)| candidate));
            report.candidates.extend(forks);
            report.replays = replay_ids.into_iter().collect();
            return Ok(report);
        }

        let mut offers = vec![(floor_candidate.clone(), floor_chain.clone())];
        offers.extend(descendants);
        offers.sort_by_key(|(candidate, _)| candidate.generation);
        report.candidates = offers
            .iter()
            .map(|(candidate, _)| candidate.clone())
            .collect();
        report.replays = replay_ids.into_iter().collect();
        if report.classification == RecoveryClass::Discontinuous && report.blocked_reason.is_none()
        {
            report.blocked_reason = Some(
                "recover is report-only; selecting a candidate to replace storage is forbidden"
                    .to_owned(),
            );
        }
        Ok(report)
    }

    fn claimed_signer_for_head(&self, head: &str, budget: &mut RecoveryBudget) -> Result<String> {
        let (_, encrypted, header) = self.read_manifest_material(head, budget)?;
        let key = unwrap_generation_key(&header, &self.key)?;
        Ok(open_manifest(&encrypted, &key)?.claimed_signer_id)
    }

    fn check_chain_ciphertext_presence(&self, chain: &[OpenedState]) -> Result<()> {
        for state in chain {
            for descriptor in &state.manifest.new_packs {
                self.storage
                    .open_object(ObjectKind::Pack, &descriptor.id)
                    .with_context(|| format!("required pack {} is unavailable", descriptor.id))?;
            }
        }
        Ok(())
    }

    fn current_chain(&self) -> Result<Vec<OpenedState>> {
        self.current_chain_with_budget(RecoveryBudget::bounded(self.recovery_byte_budget))
    }

    fn current_chain_from_floor(
        &self,
        floor: Option<&ContinuityFloor>,
    ) -> Result<Vec<OpenedState>> {
        let Some(floor) = floor else {
            return self.current_chain();
        };
        let (manifest, policy_bytes) = match (&floor.anchor_manifest, &floor.anchor_policy) {
            (Some(manifest), Some(policy)) => (manifest, policy),
            // An anchorless floor from an earlier release still pins its
            // head; the caller checks that the genesis walk reaches it.
            (None, None) => return self.current_chain(),
            _ => bail!("continuity floor caches only part of its authenticated anchor"),
        };
        let policy = PolicyState::parse(policy_bytes)?;
        if manifest.repository_root != floor.repository_root
            || manifest.generation != floor.generation
            || manifest.policy_generation != floor.policy_generation
            || manifest.policy_id != policy.id
            || policy.body.repository_root != floor.repository_root
            || policy.body.generation != floor.policy_generation
        {
            bail!("cached continuity anchor does not match its floor")
        }
        let head = self
            .storage
            .read_head()?
            .context("encrypted repository is not initialized")?;
        let mut budget = RecoveryBudget::bounded(self.recovery_byte_budget);
        self.chain_from_anchor(
            &head,
            &mut |id, budget| self.read_manifest_material(id, budget),
            &mut budget,
            Some((&floor.head_id, manifest, &policy)),
        )
    }

    fn current_chain_full(&self) -> Result<Vec<OpenedState>> {
        self.current_chain_with_budget(RecoveryBudget::full_check(self.recovery_byte_budget))
    }

    fn current_chain_with_budget(&self, mut budget: RecoveryBudget) -> Result<Vec<OpenedState>> {
        let _timer = trace::Span::new("manifest_chain_authentication");
        let head = self
            .storage
            .read_head()?
            .context("encrypted repository is not initialized")?;
        self.chain_from(
            &head,
            &mut |id, budget| self.read_manifest_material(id, budget),
            &mut budget,
        )
    }

    fn chain_from<F>(
        &self,
        head: &str,
        read_material: &mut F,
        budget: &mut RecoveryBudget,
    ) -> Result<Vec<OpenedState>>
    where
        F: FnMut(&str, &mut RecoveryBudget) -> Result<(String, Vec<u8>, ManifestHeader)>,
    {
        self.chain_from_anchor(head, read_material, budget, None)
    }

    fn chain_from_anchor<F>(
        &self,
        head: &str,
        read_material: &mut F,
        budget: &mut RecoveryBudget,
        anchor: Option<(&str, &Manifest, &PolicyState)>,
    ) -> Result<Vec<OpenedState>>
    where
        F: FnMut(&str, &mut RecoveryBudget) -> Result<(String, Vec<u8>, ManifestHeader)>,
    {
        let (mut id, mut encrypted, mut header) = read_material(head, budget)?;
        budget.charge_crypto(&header)?;
        let mut generation_key = unwrap_generation_key(&header, &self.key)?;
        let mut opened = open_manifest(&encrypted, &generation_key).map_err(proven_invalid)?;
        let mut unverified = Vec::new();
        let mut seen = HashSet::new();

        loop {
            if !seen.insert(id.clone()) {
                return Err(proven_invalid(anyhow::anyhow!(
                    "manifest chain contains a cycle"
                )));
            }
            if let Some((anchor_id, anchor_manifest, anchor_policy)) = anchor
                && id == anchor_id
            {
                if opened.manifest != *anchor_manifest {
                    return Err(proven_invalid(anyhow::anyhow!(
                        "continuity anchor content does not match the pinned manifest"
                    )));
                }
                let seed = OpenedState {
                    id,
                    manifest: opened.manifest,
                    header: opened.header,
                    policy: anchor_policy.clone(),
                    generation_key,
                    verified_signer: opened.claimed_signer_id,
                };
                return self
                    .verify_opened_chain_from(unverified, Some(seed))
                    .map_err(proven_invalid);
            }
            if let Some((_, anchor_manifest, _)) = anchor {
                if opened.manifest.generation < anchor_manifest.generation {
                    bail!(
                        "remote manifest rolled back from generation {} to {}",
                        anchor_manifest.generation,
                        opened.manifest.generation
                    )
                }
                if opened.manifest.generation == anchor_manifest.generation {
                    bail!("remote manifest history forked from the locally pinned head")
                }
            }
            let Some(previous_id) = opened.manifest.previous.clone() else {
                if opened.manifest.generation != 0 {
                    return Err(proven_invalid(anyhow::anyhow!(
                        "manifest chain terminated above generation zero"
                    )));
                }
                unverified.push((id, opened, generation_key));
                break;
            };
            let (parent_id, parent_encrypted, parent_header) = read_material(&previous_id, budget)?;
            budget.charge_crypto(&parent_header)?;
            let parent_key =
                unwrap_predecessor_key(&generation_key, &opened.manifest, &parent_header)
                    .map_err(proven_invalid)?;
            unverified.push((id, opened, generation_key));
            id = parent_id;
            encrypted = parent_encrypted;
            header = parent_header;
            generation_key = parent_key;
            opened = open_manifest(&encrypted, &generation_key).map_err(proven_invalid)?;
            if opened.header != header {
                return Err(proven_invalid(anyhow::anyhow!(
                    "predecessor manifest header changed while opening"
                )));
            }
        }
        self.verify_opened_chain_from(unverified, None)
            .map_err(proven_invalid)
    }

    /// Authenticates opened manifests oldest first against their policies and
    /// checks that their refs are ones Git can take literally.
    /// Every failure here is a property of authenticated bytes.
    fn verify_opened_chain_from(
        &self,
        unverified: Vec<(String, OpenedManifest, SecretKey)>,
        anchor: Option<OpenedState>,
    ) -> Result<Vec<OpenedState>> {
        let mut chain_oldest_first: Vec<OpenedState> =
            Vec::with_capacity(unverified.len() + usize::from(anchor.is_some()));
        let mut seen_pack_ids = HashSet::new();
        if let Some(anchor) = anchor {
            seen_pack_ids.extend(anchor.manifest.new_packs.iter().map(|pack| pack.id.clone()));
            chain_oldest_first.push(anchor);
        }
        for (id, opened, generation_key) in unverified.into_iter().rev() {
            let manifest = &opened.manifest;
            git::validate_inner_refs(&manifest.refs)?;
            for pack in &manifest.new_packs {
                if !seen_pack_ids.insert(pack.id.clone()) {
                    bail!("manifest chain repeats pack {}", pack.id)
                }
            }
            let (policy, parent_policy) = if chain_oldest_first.is_empty() {
                let policy_bytes = manifest
                    .introduced_policy
                    .as_deref()
                    .context("genesis manifest is missing its introduced policy")?;
                let policy = PolicyState::parse(policy_bytes)?;
                policy.validate_genesis(&self.key.repository_root)?;
                manifest.validate_genesis(&policy)?;
                (policy, None)
            } else {
                let parent = chain_oldest_first
                    .last()
                    .context("manifest parent is missing")?;
                let (policy, parent_policy) = match manifest.authorization {
                    ManifestAuthorization::Writer => {
                        if manifest.introduced_policy.is_some() {
                            bail!("ordinary manifest unexpectedly introduces a policy")
                        }
                        (parent.policy.clone(), None)
                    }
                    ManifestAuthorization::PolicyTransition => {
                        let bytes = manifest
                            .introduced_policy
                            .as_deref()
                            .context("policy transition is missing its introduced policy")?;
                        let policy = PolicyState::parse(bytes)?;
                        policy.validate_successor(&parent.policy)?;
                        (policy, Some(parent.policy.clone()))
                    }
                    ManifestAuthorization::Checkpoint => {
                        bail!(Unsupported(
                            "checkpoint transitions are reserved but not implemented".to_owned()
                        ))
                    }
                };
                manifest.validate_successor(&parent.id, &parent.manifest, &policy)?;
                (policy, parent_policy)
            };
            verify_manifest(&opened, &policy, parent_policy.as_ref(), &generation_key)?;
            let verified_signer = opened.claimed_signer_id.clone();
            chain_oldest_first.push(OpenedState {
                id,
                manifest: opened.manifest,
                header: opened.header,
                policy,
                generation_key,
                verified_signer,
            });
        }
        chain_oldest_first.reverse();
        Ok(chain_oldest_first)
    }

    fn read_manifest_material(
        &self,
        id: &str,
        budget: &mut RecoveryBudget,
    ) -> Result<(String, Vec<u8>, ManifestHeader)> {
        let reader = self.storage.open_object(ObjectKind::Manifest, id)?;
        let mut reader = reader.take(crate::storage::MAX_MANIFEST_BYTES + 1);
        let mut bytes = Vec::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let limit = if budget.full_check {
                buffer.len()
            } else {
                let remaining = budget.byte_limit.saturating_sub(budget.bytes_read);
                buffer.len().min(remaining.saturating_add(1) as usize)
            };
            let read = reader.read(&mut buffer[..limit])?;
            if read == 0 {
                break;
            }
            budget.charge_bytes(read as u64)?;
            bytes.extend_from_slice(&buffer[..read]);
        }
        if bytes.len() as u64 > crate::storage::MAX_MANIFEST_BYTES {
            bail!("buffered object exceeds size limit")
        }
        if object_id(&bytes) != id {
            return Err(proven_invalid(anyhow::anyhow!(
                "manifest ciphertext hash mismatch"
            )));
        }
        let header = peek_manifest_header(&bytes).map_err(proven_invalid)?;
        Ok((id.to_owned(), bytes, header))
    }

    fn commit_manifest(&self, publication: ManifestPublication<'_>) -> Result<CommittedManifest> {
        let ManifestPublication {
            floor,
            checkout,
            previous,
            policy,
            parent_policy,
            generation_key,
            authorization,
            manifest,
        } = publication;
        let candidate_generation = manifest.generation;
        let parent_id = previous.map(|state| state.id.as_str());
        let id = self.seal_and_store_manifest(
            previous,
            policy,
            parent_policy,
            generation_key,
            authorization,
            manifest,
        )?;
        let _cas_timer = trace::Span::new("manifest_compare_and_swap_publish");
        match self.storage.publish_head(parent_id, &id) {
            Ok(publication) => Ok(CommittedManifest {
                id,
                publication,
                resolved_head: None,
            }),
            Err(HeadPublicationFailure::Rejected(error)) => Err(error),
            Err(HeadPublicationFailure::Ambiguous(attempt)) => self
                .resolve_ambiguous_publication(
                    floor,
                    checkout,
                    attempt,
                    &id,
                    parent_id,
                    candidate_generation,
                )
                .map(|(publication, resolved_head)| CommittedManifest {
                    id,
                    publication,
                    resolved_head: Some(resolved_head),
                }),
        }
    }

    /// Seals `manifest`, stores it as an object, and checks that it opens.
    /// No head moves.
    fn seal_and_store_manifest(
        &self,
        previous: Option<&OpenedState>,
        policy: &PolicyState,
        parent_policy: Option<&PolicyState>,
        generation_key: &[u8; 32],
        authorization: ManifestAuthorization,
        manifest: Manifest,
    ) -> Result<String> {
        let _manifest_timer = trace::Span::new("manifest_seal_and_self_verify");
        match previous {
            Some(previous) => {
                manifest.validate_successor(&previous.id, &previous.manifest, policy)?
            }
            None => manifest.validate_genesis(policy)?,
        }
        let encrypted = seal_manifest(
            &self.key,
            policy,
            generation_key,
            authorization,
            manifest.clone(),
        )?;
        let id = object_id(&encrypted);
        self.storage
            .put_object_if_absent(ObjectKind::Manifest, &id, &encrypted)?;

        let opened = open_manifest(&encrypted, generation_key)?;
        verify_manifest(&opened, policy, parent_policy, generation_key)?;
        if let Some(previous) = previous {
            let recovered =
                unwrap_predecessor_key(generation_key, &opened.manifest, &previous.header)?;
            if *recovered != *previous.generation_key {
                bail!("new manifest predecessor link did not recover the parent key")
            }
        }
        if opened.header.generation != manifest.generation {
            bail!("new manifest self-check changed generation")
        }
        Ok(id)
    }
}

/// Checks one ref change against the parent's refs and returns the object the
/// destination will point at, or `None` for a deletion.
fn preflight_ref_change(
    repo: &GitRepository,
    objects: &mut git::Objects<'_>,
    parent_refs: &BTreeMap<String, String>,
    push: &RefPush<'_>,
) -> Result<Option<String>> {
    let destination_ref = push.destination;
    let ref_kind = git::validate_inner_ref(destination_ref)?;
    let old_object = parent_refs.get(destination_ref);
    let RefChange::Update { source, force } = push.change else {
        if old_object.is_none() {
            bail!("remote ref {destination_ref} does not exist")
        }
        if destination_ref == "refs/heads/main" {
            bail!(
                "cannot delete refs/heads/main because it is advertised as the remote default branch"
            )
        }
        return Ok(None);
    };

    let next_object = git::resolve_ref(repo, source)?;
    if old_object == Some(&next_object) {
        return Ok(Some(next_object));
    }
    if ref_kind == git::InnerRefKind::Branch {
        git::ensure_branch_target(objects, destination_ref, &next_object)?;
    }
    if ref_kind == git::InnerRefKind::Tag && old_object.is_some() && !force {
        return Err(PushRejection::AlreadyExists(destination_ref.to_owned()).into());
    }
    if ref_kind == git::InnerRefKind::Branch
        && let Some(old_object) = old_object
    {
        if !objects.exists(old_object)? {
            return Err(PushRejection::FetchFirst(destination_ref.to_owned()).into());
        }
        if !force && !git::is_ancestor(repo, old_object, &next_object)? {
            return Err(PushRejection::NonFastForward(destination_ref.to_owned()).into());
        }
    }
    Ok(Some(next_object))
}

fn transition_manifest(
    current: &OpenedState,
    policy: &PolicyState,
    policy_bytes: Vec<u8>,
    generation_key: &[u8; 32],
) -> Result<Manifest> {
    let generation = current
        .manifest
        .generation
        .checked_add(1)
        .context("manifest generation overflow")?;
    Ok(Manifest {
        format_version: current.manifest.format_version,
        repository_root: current.manifest.repository_root.clone(),
        generation,
        previous: Some(current.id.clone()),
        policy_id: policy.id.clone(),
        policy_generation: policy.body.generation,
        authorization: ManifestAuthorization::PolicyTransition,
        total_pack_count: current.manifest.total_pack_count,
        refs: current.manifest.refs.clone(),
        new_packs: Vec::new(),
        predecessor_key_wrap: Some(wrap_predecessor_key(
            generation_key,
            &current.generation_key,
            &current.manifest.repository_root,
            generation,
            &current.id,
        )?),
        introduced_policy: Some(policy_bytes),
    })
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RejectedHeadEvidence {
    head_id: String,
    classification: RecoveryClass,
    reason: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct RejectedHeadLog {
    format_version: u32,
    entries: Vec<RejectedHeadEvidence>,
}

fn classify_recovery_error(error: &anyhow::Error) -> (RecoveryClass, String) {
    let has = |matches: fn(&(dyn std::error::Error + 'static)) -> bool| error.chain().any(matches);
    let class = if has(|cause| cause.is::<Unsupported>()) {
        RecoveryClass::Unsupported
    } else if has(|cause| cause.is::<NotActiveReader>()) {
        RecoveryClass::Unverifiable
    } else if has(|cause| cause.is::<ForeignRepository>()) {
        RecoveryClass::Discontinuous
    } else if has(|cause| {
        cause.is::<ObjectUnavailable>()
            || cause.is::<MissingStorageHead>()
            || cause
                .downcast_ref::<io::Error>()
                .is_some_and(|source| source.kind() != io::ErrorKind::InvalidData)
    }) {
        RecoveryClass::Unavailable
    } else if error.downcast_ref::<InvalidState>().is_some() {
        RecoveryClass::Invalid
    } else {
        RecoveryClass::Unverifiable
    };
    (class, format!("{error:#}"))
}

/// Marks a failure of authenticated content as proven invalid, unless the
/// content is merely in a format this implementation does not support.
fn proven_invalid(error: anyhow::Error) -> anyhow::Error {
    if error.chain().any(|cause| cause.is::<Unsupported>()) {
        error
    } else {
        error.context(InvalidState)
    }
}

fn validate_pinned_head(chain: &[OpenedState], floor: Option<&ContinuityFloor>) -> Result<()> {
    let current = chain.first().context("manifest chain is empty")?;
    let Some(floor) = floor else {
        return Ok(());
    };
    if floor.repository_root != current.manifest.repository_root {
        bail!("remote repository root changed")
    }
    if current.manifest.policy_generation < floor.policy_generation {
        bail!("remote policy rolled back")
    }
    if current.manifest.generation < floor.generation {
        bail!(
            "remote manifest rolled back from generation {} to {}",
            floor.generation,
            current.manifest.generation
        )
    }
    let pinned = chain
        .iter()
        .find(|entry| entry.manifest.generation == floor.generation)
        .context("remote manifest chain ended before pinned generation")?;
    if pinned.id != floor.head_id {
        bail!("remote manifest history forked from the locally pinned head")
    }
    Ok(())
}

fn validate_checkout_floor(floor: &ContinuityFloor, binding: &CheckoutBinding) -> Result<()> {
    if floor.floor_id != binding.floor_id {
        return Err(CheckoutFloorMismatch(
            "the checkout is bound to a different machine floor".to_owned(),
        )
        .into());
    }
    if floor.generation < binding.generation || floor.policy_generation < binding.policy_generation
    {
        return Err(CheckoutFloorMismatch(format!(
            "machine floor generation {} and policy generation {} are older than the bound head at generation {} and policy generation {}",
            floor.generation,
            floor.policy_generation,
            binding.generation,
            binding.policy_generation
        ))
        .into());
    }
    Ok(())
}

fn validate_checkout_progress_floor(
    floor: Option<&ContinuityFloor>,
    checkout: &Checkout,
    progress: &CheckoutProgress,
    progress_exists: bool,
) -> Result<()> {
    if !progress_exists || progress.format_version != CHECKOUT_PROGRESS_WITHOUT_BINDING_FORMAT {
        return Ok(());
    }
    let floor = floor.context("previously used checkout has no continuity floor")?;
    if !floor.needs_genesis_revalidation() && floor.upgraded_from_head_id.is_none() {
        return Err(CheckoutFloorMismatch(format!(
            "format-2 checkout progress has no binding for this format-3 floor; delete this checkout's {} to re-adopt it as a new checkout of this machine",
            checkout.progress_path().display()
        ))
        .into());
    }
    if let Some(imported_generation) = progress.imported_generation
        && floor.generation < imported_generation
    {
        return Err(CheckoutFloorMismatch(format!(
            "legacy checkout progress records imported generation {imported_generation}, but the machine floor is only at generation {}",
            floor.generation
        ))
        .into());
    }
    if !floor.needs_genesis_revalidation()
        && let (Some(imported_generation), Some(upgraded_from_generation)) =
            (progress.imported_generation, floor.upgraded_from_generation)
        && upgraded_from_generation < imported_generation
    {
        return Err(CheckoutFloorMismatch(format!(
            "format-2 checkout progress records imported generation {imported_generation}, but this floor was upgraded from generation {upgraded_from_generation}; delete this checkout's {} only to re-adopt it as a new checkout of this machine",
            checkout.progress_path().display()
        ))
        .into());
    }
    Ok(())
}

fn legacy_floor_budget_error(error: anyhow::Error, legacy_floor: bool) -> anyhow::Error {
    if error.is::<BudgetExhausted>() && legacy_floor {
        error.context(
            "authenticating a legacy continuity floor from genesis exceeded the normal traversal budget; run git-e2ee bootstrap <target> --force-full-check",
        )
    } else {
        error
    }
}

fn expected_verify_budget_error(error: anyhow::Error, expected_id: &str) -> anyhow::Error {
    if error.chain().any(|cause| cause.is::<BudgetExhausted>()) {
        BudgetExhausted::expected_verify(&safe_diagnostic(expected_id)).into()
    } else {
        error
    }
}

fn record_rejected_head(
    checkout: &Checkout,
    head_id: &str,
    classification: RecoveryClass,
    reason: &str,
) -> Result<()> {
    let path = checkout.directory.join("rejected-heads.json");
    let mut log = match fs::read(&path) {
        Ok(bytes) => serde_json::from_slice::<RejectedHeadLog>(&bytes).unwrap_or_default(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => RejectedHeadLog::default(),
        Err(error) => return Err(error.into()),
    };
    log.format_version = 1;
    for entry in &mut log.entries {
        entry.reason = safe_diagnostic(&entry.reason);
    }
    log.entries.retain(|entry| entry.head_id != head_id);
    let reason: String = safe_diagnostic(reason).chars().take(512).collect();
    log.entries.push(RejectedHeadEvidence {
        head_id: head_id.to_owned(),
        classification,
        reason,
    });
    if log.entries.len() > MAX_REJECTED_HEADS {
        let remove = log.entries.len() - MAX_REJECTED_HEADS;
        log.entries.drain(..remove);
    }
    write_json(&path, &log)
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};

    use super::{
        EncryptedRepository, ForeignRepository, InvalidState, MAX_RECOVERY_BYTES,
        MissingStorageHead, NotActiveReader, ObjectUnavailable, RecoveryBudget, RecoveryClass,
        RecoveryReport, Unsupported, classify_recovery_error, legacy_floor_budget_error,
    };
    use crate::crypto::KeyFile;
    use crate::error::BudgetExhausted;
    use crate::storage::{MAX_MANIFEST_BYTES, ObjectKind, ObjectStage, Storage};

    struct ReadOnlyStorage {
        reader: fn() -> Box<dyn Read + Send>,
    }

    impl Storage for ReadOnlyStorage {
        fn begin_object(&self, _kind: ObjectKind) -> anyhow::Result<Box<dyn ObjectStage>> {
            anyhow::bail!("unused in this test")
        }

        fn open_object(
            &self,
            _kind: ObjectKind,
            _id: &str,
        ) -> anyhow::Result<Box<dyn Read + Send>> {
            Ok((self.reader)())
        }

        fn read_head(&self) -> anyhow::Result<Option<String>> {
            Ok(None)
        }

        fn compare_and_swap_head(
            &self,
            _expected: Option<&str>,
            _next: &str,
        ) -> anyhow::Result<()> {
            anyhow::bail!("unused in this test")
        }
    }

    struct PartialThenError(bool);

    impl Read for PartialThenError {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if self.0 {
                return Err(io::Error::other("interrupted storage read"));
            }
            self.0 = true;
            output[..4].copy_from_slice(b"junk");
            Ok(4)
        }
    }

    struct SmallReadOnly;

    impl Read for SmallReadOnly {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            assert!(output.len() <= 4, "read past remaining byte budget");
            output.fill(b'x');
            Ok(output.len())
        }
    }

    #[test]
    fn failed_manifest_reads_charge_bytes_before_parsing_or_retry() {
        let temporary = tempfile::tempdir().unwrap();
        let repository = EncryptedRepository::new(
            ReadOnlyStorage {
                reader: || Box::new(PartialThenError(false)),
            },
            KeyFile::generate(),
            temporary.path(),
        );
        let mut budget = RecoveryBudget {
            crypto_operations: 0,
            bytes_read: 0,
            byte_limit: MAX_RECOVERY_BYTES,
            full_check: false,
        };
        let id = "0".repeat(64);
        let error = repository
            .read_manifest_material(&id, &mut budget)
            .unwrap_err();
        assert!(error.to_string().contains("interrupted storage read"));
        assert_eq!(budget.bytes_read, 4);

        budget.bytes_read = MAX_RECOVERY_BYTES - 3;
        let error = repository
            .read_manifest_material(&id, &mut budget)
            .unwrap_err();
        assert!(error.is::<BudgetExhausted>(), "{error:#}");
    }

    #[test]
    fn explicit_full_check_counts_work_without_enforcing_normal_cumulative_limits() {
        let mut bounded = RecoveryBudget::bounded(MAX_RECOVERY_BYTES);
        bounded.bytes_read = MAX_RECOVERY_BYTES;
        assert!(bounded.charge_bytes(1).unwrap_err().is::<BudgetExhausted>());

        let mut full = RecoveryBudget::full_check(MAX_RECOVERY_BYTES);
        full.bytes_read = MAX_RECOVERY_BYTES;
        full.charge_bytes(1).unwrap();
        assert_eq!(full.bytes_read, MAX_RECOVERY_BYTES + 1);
    }

    #[test]
    fn oversized_manifest_read_charges_the_limit_byte() {
        let temporary = tempfile::tempdir().unwrap();
        let repository = EncryptedRepository::new(
            ReadOnlyStorage {
                reader: || Box::new(io::repeat(b'x')),
            },
            KeyFile::generate(),
            temporary.path(),
        );
        let mut budget = RecoveryBudget {
            crypto_operations: 0,
            bytes_read: 0,
            byte_limit: MAX_RECOVERY_BYTES,
            full_check: false,
        };
        let error = repository
            .read_manifest_material(&"0".repeat(64), &mut budget)
            .unwrap_err();
        assert!(error.to_string().contains("size limit"), "{error:#}");
        assert_eq!(budget.bytes_read, MAX_MANIFEST_BYTES + 1);
    }

    #[test]
    fn manifest_reader_requests_only_remaining_budget_plus_probe() {
        let temporary = tempfile::tempdir().unwrap();
        let repository = EncryptedRepository::new(
            ReadOnlyStorage {
                reader: || Box::new(SmallReadOnly),
            },
            KeyFile::generate(),
            temporary.path(),
        );
        let mut budget = RecoveryBudget {
            crypto_operations: 0,
            bytes_read: MAX_RECOVERY_BYTES - 3,
            byte_limit: MAX_RECOVERY_BYTES,
            full_check: false,
        };
        let error = repository
            .read_manifest_material(&"0".repeat(64), &mut budget)
            .unwrap_err();
        assert!(error.is::<BudgetExhausted>(), "{error:#}");
        assert_eq!(budget.bytes_read, MAX_RECOVERY_BYTES + 1);
    }

    #[test]
    fn recovery_report_escapes_unverified_fields_without_changing_structure() {
        let report = RecoveryReport {
            classification: RecoveryClass::Invalid,
            reason: "bad\n\u{1b}]52;c;payload\u{7}".to_owned(),
            head_id: None,
            claimed_signer: Some("device\r\u{1b}[31m".to_owned()),
            floor_id: None,
            floor_generation: None,
            candidates: Vec::new(),
            replays: Vec::new(),
            conflict: false,
            freshness_unverified: false,
            blocked_reason: None,
            floor_not_advanced: None,
        }
        .sanitized();
        assert_eq!(report.reason, "bad\\n\\u{1b}]52;c;payload\\u{7}");
        assert_eq!(
            report.claimed_signer.as_deref(),
            Some("device\\r\\u{1b}[31m")
        );
    }

    #[test]
    fn recovery_classification_ignores_storage_controlled_message_text() {
        for text in [
            "parse manifest header: unknown field `unsupported`",
            "checkpoint transitions are reserved but not implemented",
            "device is not an active reader of the current generation",
            "key file belongs to a different repository",
            "carrier object 00 is unavailable",
            "encrypted repository has no storage HEAD",
            "recovery manifest byte budget exhausted",
            "authenticated repository state is invalid",
        ] {
            let (class, _) = classify_recovery_error(&anyhow::anyhow!(text.to_owned()));
            assert_eq!(class, RecoveryClass::Unverifiable, "{text}");
        }
    }

    #[test]
    fn recovery_classification_follows_error_types_through_context() {
        let cases: [(anyhow::Error, RecoveryClass); 9] = [
            (
                Unsupported("manifest format 99".to_owned()).into(),
                RecoveryClass::Unsupported,
            ),
            (NotActiveReader.into(), RecoveryClass::Unverifiable),
            (ForeignRepository.into(), RecoveryClass::Discontinuous),
            (
                ObjectUnavailable {
                    storage: "carrier",
                    id: "00".to_owned(),
                    source: None,
                }
                .into(),
                RecoveryClass::Unavailable,
            ),
            (MissingStorageHead.into(), RecoveryClass::Unavailable),
            (
                io::Error::from(io::ErrorKind::InvalidData).into(),
                RecoveryClass::Unverifiable,
            ),
            (InvalidState.into(), RecoveryClass::Invalid),
            (
                anyhow::anyhow!("manifest body digest mismatch").context(InvalidState),
                RecoveryClass::Invalid,
            ),
            (
                anyhow::Error::from(NotActiveReader).context(InvalidState),
                RecoveryClass::Unverifiable,
            ),
        ];
        for (error, expected) in cases {
            let error = error.context("read manifest");
            assert_eq!(classify_recovery_error(&error).0, expected, "{error:#}");
        }
    }

    #[test]
    fn legacy_upgrade_budget_message_names_targeted_bootstrap() {
        let error = legacy_floor_budget_error(
            BudgetExhausted("manifest chain budget exhausted".to_owned()).into(),
            true,
        );
        assert!(format!("{error:#}").contains("git-e2ee bootstrap <target> --force-full-check"));
    }
}
