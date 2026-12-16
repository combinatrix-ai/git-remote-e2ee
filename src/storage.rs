use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use fs2::FileExt;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::bounded::{self, Bounded, Opened};
use crate::catfile::{BatchHeader, CatFile, GitObjectType};
use crate::error::{
    BudgetExhausted, ObjectUnavailable, PublicationUnknown, Unsupported, publication_failpoint,
};
use crate::gitcmd::{self, GitRepository};
use crate::refname;
use crate::trace;
use crate::url::{redact_carrier_address, safe_diagnostic, safe_diagnostic_with_args};

#[derive(Debug, Error)]
#[error("head changed concurrently (expected {expected:?}, actual {actual:?})")]
pub struct CasConflict {
    pub expected: Option<String>,
    pub actual: Option<String>,
}

#[derive(Debug, Default)]
pub struct HeadPublication {
    pub carrier_cache_update_error: Option<anyhow::Error>,
    pub directory_lock_release_error: Option<anyhow::Error>,
}

fn warn_direct_publication_warnings(manifest_id: &str, publication: &HeadPublication) {
    if publication.carrier_cache_update_error.is_some() {
        let _ = writeln!(
            std::io::stderr(),
            "e2ee: warning: published manifest {manifest_id}; carrier cache update failed"
        );
    }
    if publication.directory_lock_release_error.is_some() {
        let _ = writeln!(
            std::io::stderr(),
            "e2ee: warning: published manifest {manifest_id}; directory storage lock release failed"
        );
    }
}

#[derive(Debug)]
pub struct AmbiguousPublication {
    pub candidate_id: String,
    pub parent_id: Option<String>,
    pub source: anyhow::Error,
    resolution_blocked: bool,
    parent_directory_sync_required: bool,
}

impl AmbiguousPublication {
    pub fn new(candidate_id: &str, parent_id: Option<&str>, source: anyhow::Error) -> Self {
        Self {
            candidate_id: candidate_id.to_owned(),
            parent_id: parent_id.map(ToOwned::to_owned),
            source,
            resolution_blocked: false,
            parent_directory_sync_required: false,
        }
    }

    fn block_resolution(mut self) -> Self {
        self.resolution_blocked = true;
        self
    }

    fn require_parent_directory_sync(mut self) -> Self {
        self.parent_directory_sync_required = true;
        self
    }

    pub(crate) fn resolution_is_blocked(&self) -> bool {
        self.resolution_blocked
    }
}

#[derive(Debug)]
pub enum HeadPublicationFailure {
    Rejected(anyhow::Error),
    Ambiguous(AmbiguousPublication),
}

impl HeadPublicationFailure {
    pub fn into_error(self) -> anyhow::Error {
        match self {
            Self::Rejected(error) => error,
            Self::Ambiguous(attempt) => PublicationUnknown {
                manifest_id: attempt.candidate_id,
                source: attempt.source,
            }
            .into(),
        }
    }

    fn add_restore_failure(self, restore: anyhow::Error) -> Self {
        match self {
            Self::Rejected(error) => Self::Rejected(error.context(format!(
                "restoring the carrier checkout after a failed publication also failed: {restore:#}"
            ))),
            Self::Ambiguous(mut attempt) => {
                attempt = attempt.block_resolution();
                attempt.source = attempt.source.context(format!(
                    "restoring the carrier checkout after an unconfirmed publication also failed: {restore:#}"
                ));
                Self::Ambiguous(attempt)
            }
        }
    }
}

impl std::fmt::Display for HeadPublicationFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(error) => write!(formatter, "publication rejected: {error:#}"),
            Self::Ambiguous(attempt) => write!(
                formatter,
                "publication outcome ambiguous for candidate manifest {}: {:#}",
                attempt.candidate_id, attempt.source
            ),
        }
    }
}

impl std::error::Error for HeadPublicationFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rejected(error) => Some(error.as_ref()),
            Self::Ambiguous(attempt) => Some(attempt.source.as_ref()),
        }
    }
}

impl From<anyhow::Error> for HeadPublicationFailure {
    fn from(error: anyhow::Error) -> Self {
        Self::Rejected(error)
    }
}

impl From<CasConflict> for HeadPublicationFailure {
    fn from(error: CasConflict) -> Self {
        Self::Rejected(anyhow::Error::new(error))
    }
}

impl From<std::io::Error> for HeadPublicationFailure {
    fn from(error: std::io::Error) -> Self {
        Self::Rejected(error.into())
    }
}

pub type HeadPublicationResult = std::result::Result<HeadPublication, HeadPublicationFailure>;

/// Storage holds content this tool did not write where a genesis head would
/// go. Returned before anything is written.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct StorageOccupied(pub String);

// The size contract every writer enforces before publication and every
// reader enforces before allocating, so nothing published is unreadable.
pub const MAX_HEAD_BYTES: u64 = 4096;
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;
pub const CARRIER_CHUNK_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_CHUNKS_PER_OBJECT: u64 = 4096;
pub const MAX_OBJECT_BYTES: u64 = CARRIER_CHUNK_BYTES * MAX_CHUNKS_PER_OBJECT;

pub trait ObjectStage: Write + Send {
    fn finish(self: Box<Self>, id: &str) -> Result<()>;
}

trait ObjectStageSink: Write + Send + Sized {
    fn publish(self, id: &str) -> Result<()>;
}

struct ValidatingObjectStage<S> {
    sink: S,
    hasher: Sha256,
    kind: ObjectKind,
    written: u64,
}

impl<S: ObjectStageSink + 'static> ValidatingObjectStage<S> {
    fn wrap(sink: S, kind: ObjectKind) -> Box<dyn ObjectStage> {
        Box::new(Self {
            sink,
            hasher: Sha256::new(),
            kind,
            written: 0,
        })
    }
}

impl<S: ObjectStageSink> Write for ValidatingObjectStage<S> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let limit = self.kind.max_bytes();
        if self.written.saturating_add(data.len() as u64) > limit {
            return Err(std::io::Error::other(format!(
                "{} object exceeds the {limit}-byte maximum that readers accept; splitting larger objects is not supported",
                self.kind.name()
            )));
        }
        let written = self.sink.write(data)?;
        self.hasher.update(&data[..written]);
        self.written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.sink.flush()
    }
}

impl<S: ObjectStageSink> ObjectStage for ValidatingObjectStage<S> {
    fn finish(self: Box<Self>, id: &str) -> Result<()> {
        validate_id(id)?;
        let Self { sink, hasher, .. } = *self;
        if hex::encode(hasher.finalize()) != id {
            bail!("staged object hash does not match id")
        }
        sink.publish(id)
    }
}

pub trait Storage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>>;
    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>>;

    fn put_object_if_absent(&self, kind: ObjectKind, id: &str, data: &[u8]) -> Result<()> {
        let mut stage = self.begin_object(kind)?;
        stage.write_all(data)?;
        stage.finish(id)
    }

    /// Buffers a whole object; the bound is the manifest limit, since
    /// manifests are the objects read this way.
    fn get_object(&self, kind: ObjectKind, id: &str) -> Result<Vec<u8>> {
        let mut reader = self.open_object(kind, id)?.take(MAX_MANIFEST_BYTES + 1);
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            bail!("buffered object exceeds size limit")
        }
        Ok(bytes)
    }

    fn read_head(&self) -> Result<Option<String>>;

    /// Replaces a cached view of storage with the current one and reports
    /// whether the head may have changed. Backends that read live need not.
    fn refresh(&self) -> Result<bool> {
        Ok(false)
    }

    fn refresh_for_recovery(&self) -> Result<bool> {
        self.refresh()
    }

    fn sync_head_parent_before_floor_advance(&self, _retry_manifest_id: &str) -> Result<()> {
        Ok(())
    }

    fn prepare_publication_resolution(&self, _attempt: &AmbiguousPublication) -> Result<()> {
        self.refresh().map(|_| ())
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()>;

    fn publish_head(&self, expected: Option<&str>, next: &str) -> HeadPublicationResult {
        self.compare_and_swap_head(expected, next)
            .map(|()| HeadPublication::default())
            .map_err(|error| {
                if error.downcast_ref::<CasConflict>().is_some() {
                    HeadPublicationFailure::Rejected(error)
                } else {
                    HeadPublicationFailure::Ambiguous(AmbiguousPublication::new(
                        next, expected, error,
                    ))
                }
            })
    }

    /// Publishes a device revocation, which may use capacity the backend
    /// withholds from every other publication.
    fn publish_revocation_head(&self, expected: Option<&str>, next: &str) -> HeadPublicationResult {
        self.publish_head(expected, next)
    }

    fn observe_head(&self) -> Result<HeadObservation> {
        let head_id = self.read_head()?;
        let bytes = head_id.as_deref().unwrap_or_default().as_bytes().to_vec();
        Ok(HeadObservation {
            head_id,
            head: Some(StoredHead::Bytes(bytes)),
        })
    }

    fn recovery_history(
        &self,
        _max_commits: usize,
        _max_manifest_bytes: u64,
        _max_candidates: usize,
    ) -> Result<Option<RecoveryHistory>> {
        Ok(None)
    }
}

#[derive(Clone, Debug)]
pub struct HeadObservation {
    pub head_id: Option<String>,
    /// What storage holds where HEAD belongs; `None` when nothing is there.
    pub head: Option<StoredHead>,
}

/// The contents of storage HEAD. Only `Bytes` can name a manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredHead {
    Bytes(Vec<u8>),
    /// A symbolic link, FIFO, directory, or other non-regular entry.
    NotRegular,
    /// Longer than `MAX_HEAD_BYTES`; never read.
    Oversized,
}

impl StoredHead {
    fn from_bounded(bounded: Bounded) -> Option<Self> {
        match bounded {
            Bounded::Absent => None,
            Bounded::Within(bytes) => Some(Self::Bytes(bytes)),
            Bounded::Oversized => Some(Self::Oversized),
            Bounded::NotRegular => Some(Self::NotRegular),
        }
    }

    pub fn head_id(&self) -> Option<String> {
        let Self::Bytes(bytes) = self else {
            return None;
        };
        let value = std::str::from_utf8(bytes).ok()?.trim();
        validate_id(value).ok()?;
        Some(value.to_owned())
    }

    /// The manifest ID, or why this HEAD names none.
    pub fn parse(&self) -> Result<String> {
        match self {
            Self::Bytes(_) => self
                .head_id()
                .context("storage HEAD is not a valid head: it does not name a manifest object ID"),
            Self::NotRegular => bail!("storage HEAD is not a valid head: it is not a regular file"),
            Self::Oversized => {
                bail!("storage HEAD is not a valid head: it exceeds {MAX_HEAD_BYTES} bytes")
            }
        }
    }

    /// Bytes that identify this observation in rejected-head evidence.
    pub fn evidence(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::NotRegular => b"storage HEAD is not a regular file",
            Self::Oversized => b"storage HEAD is oversized",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecoveryCommit {
    pub commit_id: String,
    pub head_id: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct RecoveryHistory {
    pub commits: Vec<RecoveryCommit>,
    pub manifests: std::collections::BTreeMap<String, Vec<u8>>,
    pub manifest_bytes_read: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum ObjectKind {
    Pack,
    Manifest,
}

/// The storage layout version this build reads and writes.
const STORAGE_FORMAT: &[u8] =
    concat!("git-remote-e2ee storage ", format_version!(), "\n").as_bytes();
const STORAGE_FORMAT_PREFIX: &str = "git-remote-e2ee storage ";
const MAX_STORAGE_FORMAT_BYTES: u64 = 256;

/// Plaintext notice at the storage root. It discloses nothing beyond the
/// fact that the storage holds a git-remote-e2ee repository.
fn storage_readme(subject: &str) -> String {
    format!(
        "# Encrypted Git repository

{subject} holds an end-to-end encrypted Git repository managed by
git-remote-e2ee (https://github.com/combinatrix-ai/git-remote-e2ee).
Its contents are ciphertext. Do not edit, rename, or delete files here.

To clone it, install git-remote-e2ee and run:

    git -c e2ee.key=<your device key> clone e2ee::<this repository's URL>
"
    )
}

/// `FORMAT` is unauthenticated: storage can rewrite it freely. It only
/// turns a layout mismatch into a readable message before any parsing.
/// Authenticity still comes from signed manifests, which carry their own
/// version tags.
fn check_storage_format(location: &str, format: Option<&[u8]>, head_present: bool) -> Result<()> {
    let found = match format {
        Some(STORAGE_FORMAT) => return Ok(()),
        None if !head_present => return Ok(()),
        None => "5 or earlier".to_owned(),
        Some(bytes) => {
            let text = String::from_utf8_lossy(bytes);
            let text = text.trim();
            match text.strip_prefix(STORAGE_FORMAT_PREFIX) {
                Some(version) => version.to_owned(),
                None => format!("{text:?}"),
            }
        }
    };
    bail!(Unsupported(format!(
        "storage at {} uses format {}; this git-remote-e2ee reads format {}",
        redact_carrier_address(location),
        safe_diagnostic(&found),
        crate::FORMAT_VERSION
    )))
}

/// Reads a small root file through the bounded opener.
fn read_root_file(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    match bounded::read_regular_bounded(path, max_bytes)
        .with_context(|| format!("read {}", path.display()))?
    {
        Bounded::Absent => Ok(None),
        Bounded::Within(bytes) => Ok(Some(bytes)),
        Bounded::Oversized => bail!("{} exceeds {max_bytes} bytes", path.display()),
        Bounded::NotRegular => bail!("{} is not a regular file", path.display()),
    }
}

impl ObjectKind {
    fn directory(self) -> &'static str {
        match self {
            Self::Pack => "packs",
            Self::Manifest => "manifests",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Pack => "pack",
            Self::Manifest => "manifest",
        }
    }

    pub fn max_bytes(self) -> u64 {
        match self {
            Self::Pack => MAX_OBJECT_BYTES,
            Self::Manifest => MAX_MANIFEST_BYTES,
        }
    }
}

#[derive(Clone)]
pub struct FilesystemStorage {
    root: PathBuf,
}

impl FilesystemStorage {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn initialize(&self) -> Result<()> {
        for name in [
            ObjectKind::Pack.directory(),
            ObjectKind::Manifest.directory(),
        ] {
            let directory = self.root.join(name);
            crate::persist::create_dir_all_durable(&directory)
                .with_context(|| format!("create {}", directory.display()))?;
        }
        Ok(())
    }

    fn object_path(&self, kind: ObjectKind, id: &str) -> Result<PathBuf> {
        validate_id(id)?;
        Ok(self.root.join(kind.directory()).join(&id[..2]).join(id))
    }

    fn check_format(&self) -> Result<()> {
        let format = read_root_file(&self.root.join("FORMAT"), MAX_STORAGE_FORMAT_BYTES)?;
        let head_present = fs::symlink_metadata(self.root.join("HEAD")).is_ok();
        check_storage_format(
            &self.root.display().to_string(),
            format.as_deref(),
            head_present,
        )
    }

    /// Writes the root notice and `FORMAT` before the genesis HEAD, so a
    /// published HEAD always has a `FORMAT` beside it.
    fn write_genesis_files(&self) -> Result<()> {
        let readme = self.root.join("README.md");
        if !readme.exists() {
            crate::persist::replace_file_durably(
                &self.root,
                "README.md",
                storage_readme("This directory").as_bytes(),
            )?;
        }
        crate::persist::replace_file_durably(&self.root, "FORMAT", STORAGE_FORMAT)?;
        Ok(())
    }

    fn lock_file(&self) -> Result<File> {
        self.initialize()?;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.root.join("HEAD.lock"))
            .context("open HEAD lock")
    }
}

struct FilesystemObjectStage {
    file: File,
    temporary: PathBuf,
    root: PathBuf,
    kind: ObjectKind,
}

impl Write for FilesystemObjectStage {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.file.write(data)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl ObjectStageSink for FilesystemObjectStage {
    fn publish(mut self, id: &str) -> Result<()> {
        self.file.flush()?;
        self.file.sync_all()?;
        crate::persist::durability_checkpoint(crate::persist::STAGE_AFTER_FILE_FLUSH);
        let target = self
            .root
            .join(self.kind.directory())
            .join(&id[..2])
            .join(id);
        let parent = target.parent().expect("object path has parent");
        crate::persist::create_dir_all_durable(parent)
            .with_context(|| format!("create {}", parent.display()))?;
        if target.exists() {
            verify_file_id(&target, id)?;
            fs::remove_file(&self.temporary)?;
            crate::persist::sync_directory(parent)
                .with_context(|| format!("sync directory {}", parent.display()))?;
            return Ok(());
        }
        match fs::hard_link(&self.temporary, &target) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                verify_file_id(&target, id)?;
                fs::remove_file(&self.temporary)?;
                crate::persist::sync_directory(parent)
                    .with_context(|| format!("sync directory {}", parent.display()))?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
        crate::persist::durability_checkpoint(crate::persist::STAGE_AFTER_NAME_PUBLISH);
        fs::remove_file(&self.temporary)?;
        crate::persist::sync_directory(parent)
            .with_context(|| format!("sync directory {}", parent.display()))?;
        Ok(())
    }
}

impl Drop for FilesystemObjectStage {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.temporary);
    }
}

impl Storage for FilesystemStorage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>> {
        self.initialize()?;
        let mut random = [0_u8; 8];
        OsRng.fill_bytes(&mut random);
        let staging = self.root.join(".staging");
        fs::create_dir_all(&staging)?;
        let temporary = staging.join(format!(".stage-{}", hex::encode(random)));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        Ok(ValidatingObjectStage::wrap(
            FilesystemObjectStage {
                file,
                temporary,
                root: self.root.clone(),
                kind,
            },
            kind,
        ))
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>> {
        let path = self.object_path(kind, id)?;
        let refused = |kind, reason: &str| Some(std::io::Error::new(kind, reason.to_owned()));
        let source = match bounded::open_regular(&path) {
            Ok(Opened::Regular(file, length)) if length <= kind.max_bytes() => {
                return Ok(Box::new(file.take(kind.max_bytes())));
            }
            Ok(Opened::Regular(..)) => refused(
                std::io::ErrorKind::InvalidData,
                "object exceeds the maximum object size",
            ),
            Ok(Opened::NotRegular) => refused(
                std::io::ErrorKind::InvalidData,
                "object is not a regular file",
            ),
            Ok(Opened::Absent) => Some(std::io::ErrorKind::NotFound.into()),
            Err(error) => Some(error),
        };
        Err(ObjectUnavailable {
            storage: "directory",
            id: id.to_owned(),
            source,
        })
        .with_context(|| format!("read {}", path.display()))
    }

    fn read_head(&self) -> Result<Option<String>> {
        self.check_format()?;
        read_stored_head(&self.root.join("HEAD"))?
            .map(|head| head.parse())
            .transpose()
    }

    fn prepare_publication_resolution(&self, attempt: &AmbiguousPublication) -> Result<()> {
        if attempt.resolution_is_blocked() {
            bail!("publication resolution was blocked by a failed carrier checkout restore")
        }
        if attempt.parent_directory_sync_required {
            publication_failpoint("directory-parent-fsync-retry")?;
            crate::persist::sync_directory(&self.root)
                .context("retrying the storage HEAD parent-directory flush")?;
        }
        Ok(())
    }

    fn sync_head_parent_before_floor_advance(&self, retry_manifest_id: &str) -> Result<()> {
        (|| {
            publication_failpoint("directory-floor-sync").map_err(std::io::Error::other)?;
            crate::persist::sync_directory(&self.root)
        })()
        .with_context(|| {
            format!(
                "flushing the storage HEAD directory before pinning manifest {retry_manifest_id}; retry with git-e2ee verify <target> --expect {retry_manifest_id}"
            )
        })
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()> {
        self.publish_head(expected, next)
            .map(|publication| warn_direct_publication_warnings(next, &publication))
            .map_err(HeadPublicationFailure::into_error)
    }

    fn publish_head(&self, expected: Option<&str>, next: &str) -> HeadPublicationResult {
        validate_id(next).map_err(HeadPublicationFailure::Rejected)?;
        let lock = self.lock_file().map_err(HeadPublicationFailure::Rejected)?;
        lock.lock_exclusive()
            .map_err(|error| HeadPublicationFailure::Rejected(error.into()))?;
        let actual = self.read_head().map_err(HeadPublicationFailure::Rejected)?;
        if actual.as_deref() != expected {
            let _ = fs2::FileExt::unlock(&lock);
            return Err(HeadPublicationFailure::Rejected(
                CasConflict {
                    expected: expected.map(ToOwned::to_owned),
                    actual,
                }
                .into(),
            ));
        }
        if actual.is_none()
            && let Err(error) = self.write_genesis_files()
        {
            let _ = fs2::FileExt::unlock(&lock);
            return Err(HeadPublicationFailure::Rejected(error));
        }

        crate::persist::replace_head_durably(&self.root, format!("{next}\n").as_bytes()).map_err(
            |error| match error {
                crate::persist::ReplaceError::Unacknowledged { .. } => {
                    HeadPublicationFailure::Ambiguous(
                        AmbiguousPublication::new(next, expected, error.into())
                            .require_parent_directory_sync(),
                    )
                }
                error => HeadPublicationFailure::Rejected(error.into()),
            },
        )?;
        let unlock_error = fs2::FileExt::unlock(&lock).err().map(anyhow::Error::from);
        let injected_unlock_error = publication_failpoint("directory-lock-release").err();
        Ok(HeadPublication {
            directory_lock_release_error: unlock_error.or(injected_unlock_error),
            ..HeadPublication::default()
        })
    }

    fn observe_head(&self) -> Result<HeadObservation> {
        self.check_format()?;
        let head = read_stored_head(&self.root.join("HEAD"))?;
        Ok(HeadObservation {
            head_id: head.as_ref().and_then(StoredHead::head_id),
            head,
        })
    }

    fn recovery_history(
        &self,
        _max_commits: usize,
        max_manifest_bytes: u64,
        max_candidates: usize,
    ) -> Result<Option<RecoveryHistory>> {
        let directory = self.root.join(ObjectKind::Manifest.directory());
        let mut prefixes = Vec::new();
        for entry in fs::read_dir(&directory)
            .with_context(|| format!("list manifests in {}", directory.display()))?
        {
            prefixes.push(entry?);
            if prefixes.len() > max_candidates {
                bail!(BudgetExhausted(
                    "directory recovery candidate budget exhausted".to_owned()
                ))
            }
        }
        prefixes.sort_by_key(|entry| entry.file_name());

        let mut ids = Vec::new();
        let mut scanned_objects = 0;
        for prefix in prefixes {
            if !prefix.file_type()?.is_dir() {
                continue;
            }
            let prefix_name = prefix.file_name();
            let Some(prefix_name) = prefix_name.to_str() else {
                continue;
            };
            if prefix_name.len() != 2
                || !prefix_name
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                continue;
            }
            let mut objects = Vec::new();
            for entry in fs::read_dir(prefix.path())
                .with_context(|| format!("list manifests in {}", prefix.path().display()))?
            {
                scanned_objects += 1;
                if scanned_objects > max_candidates {
                    bail!(BudgetExhausted(
                        "directory recovery candidate budget exhausted".to_owned()
                    ))
                }
                objects.push(entry?);
            }
            objects.sort_by_key(|entry| entry.file_name());
            for object in objects {
                if !object.file_type()?.is_file() {
                    continue;
                }
                let name = object.file_name();
                let Some(id) = name.to_str() else {
                    continue;
                };
                if id.len() == 64 && id.starts_with(prefix_name) && validate_id(id).is_ok() {
                    ids.push(id.to_owned());
                }
            }
        }

        let mut history = RecoveryHistory::default();
        for id in ids {
            let bytes = self.get_object(ObjectKind::Manifest, &id)?;
            history.manifest_bytes_read = history
                .manifest_bytes_read
                .checked_add(bytes.len() as u64)
                .context("directory recovery manifest byte count overflow")?;
            if history.manifest_bytes_read > max_manifest_bytes {
                bail!(BudgetExhausted(
                    "directory recovery manifest byte budget exhausted".to_owned()
                ))
            }
            history.manifests.insert(id, bytes);
        }
        Ok(Some(history))
    }
}

fn read_stored_head(path: &Path) -> Result<Option<StoredHead>> {
    let bounded =
        bounded::read_regular_bounded(path, MAX_HEAD_BYTES).context("read storage HEAD")?;
    Ok(StoredHead::from_bounded(bounded))
}

fn validate_id(id: &str) -> Result<()> {
    if id.len() != 64
        || !id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("invalid opaque object id")
    }
    Ok(())
}

fn reader_id(mut reader: impl Read) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn verify_file_id(path: &Path, id: &str) -> Result<()> {
    let Opened::Regular(file, _) = bounded::open_regular(path)? else {
        bail!("stored object {id} is not a regular file")
    };
    if reader_id(file)? != id {
        bail!("object id collision for {id}")
    }
    Ok(())
}

const CARRIER_DEFAULT_BRANCH: &str = "main";
const CARRIER_CHUNK_SIZE: usize = CARRIER_CHUNK_BYTES as usize;
/// Bounds one object's `ls-tree` listing: a few hundred bytes per chunk entry.
const MAX_CARRIER_LISTING_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CARRIER_INDEX_ENTRIES: u64 = 100_000;
/// A revocation stores one single-chunk manifest: at most a fan-out directory,
/// an object directory, and the chunk.
const CARRIER_ENTRIES_PER_REVOCATION: u64 = 3;
const _: () = assert!(MAX_MANIFEST_BYTES <= CARRIER_CHUNK_BYTES);
/// Ordinary publications stop here, leaving room to revoke every device a
/// policy can ever record.
const MAX_ORDINARY_CARRIER_INDEX_ENTRIES: u64 = MAX_CARRIER_INDEX_ENTRIES
    - CARRIER_ENTRIES_PER_REVOCATION * crate::policy::MAX_DEVICE_RECORDS as u64;
const CARRIER_INDEX_WARNING_ENTRIES: u64 = 90_000;
const MAX_CARRIER_INDEX_PATH_BYTES: u64 = 16 * 1024 * 1024;
const CARRIER_ATTRIBUTES: &[u8] = b"* -delta\n";
const CARRIER_STAGING_ATTRIBUTES: &[u8] = b"* -filter -text -ident -working-tree-encoding -eol\n";
const CARRIER_CACHE_ENV: &str = "GIT_REMOTE_E2EE_CACHE_DIR";
/// Each cache serves one (remote, branch) pair, so one fixed ref suffices.
const CARRIER_CACHE_FETCH_REF: &str = "refs/heads/carrier";
/// Every path a carrier publication may contain, relative to the branch root.
const CARRIER_ROOT_ENTRIES: [&str; 6] = [
    ".gitattributes",
    "README.md",
    "FORMAT",
    "HEAD",
    "manifests",
    "packs",
];
const CARRIER_COMMIT_MESSAGE: &str = "git-remote-e2ee storage update";
const CARRIER_IDENTITY: (&str, &str) = ("git-remote-e2ee", "git-remote-e2ee@invalid");
/// Format 4 kept its storage under `e2ee/` on this fixed branch.
const FORMAT_4_BRANCH: &str = "git-remote-e2ee";

pub struct GitStorage {
    checkout: tempfile::TempDir,
    location: String,
    remote: String,
    branch: String,
    trusted_local: bool,
    /// Set when the selected branch is absent but the remote still has a
    /// format 4 branch, so reads and initialization stop instead of
    /// starting a second storage beside it.
    format_4_branch: bool,
    state: Mutex<GitStorageState>,
    poisoned: AtomicBool,
    manifest_listings: Mutex<Option<CarrierListingCache>>,
    pack_listings: Mutex<Option<CarrierListingCache>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PublicationPurpose {
    Ordinary,
    Revocation,
}

struct CarrierListingCache {
    commit: String,
    directories: Option<HashMap<String, Vec<u8>>>,
}

struct GitStorageState {
    base_commit: Option<String>,
}

struct ChunkReader {
    paths: Vec<PathBuf>,
    next: usize,
    current: Option<File>,
    trace: trace::Io,
}

impl Read for ChunkReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        let started = self.trace.is_active().then(std::time::Instant::now);
        loop {
            if let Some(file) = &mut self.current {
                let read = file.read(output)?;
                if read != 0 {
                    self.trace.record(
                        read,
                        started.map_or(0, |started| started.elapsed().as_nanos()),
                    );
                    return Ok(read);
                }
                self.current = None;
            }
            if self.next == self.paths.len() {
                self.trace
                    .record(0, started.map_or(0, |started| started.elapsed().as_nanos()));
                return Ok(0);
            }
            let Opened::Regular(file, _) = bounded::open_regular(&self.paths[self.next])? else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "carrier object chunk is not a regular file",
                ));
            };
            self.current = Some(file);
            self.next += 1;
        }
    }
}

/// Reads one blob of at most `max_bytes` from a carrier commit.
fn carrier_blob(repo: &Path, object: &str, max_bytes: u64) -> Result<Bounded> {
    let mut cat = CatFile::batch(&GitRepository::owned_work_tree(repo))?;
    let size = match cat.request(object)? {
        BatchHeader::Missing => return Ok(Bounded::Absent),
        BatchHeader::Object { kind, .. } if kind != GitObjectType::Blob => {
            return Ok(Bounded::NotRegular);
        }
        BatchHeader::Object { size, .. } if size > max_bytes => return Ok(Bounded::Oversized),
        BatchHeader::Object { size, .. } => size,
    };
    let mut bytes = vec![0_u8; size as usize];
    cat.body().read_exact(&mut bytes)?;
    cat.end_body()?;
    cat.finish()?;
    Ok(Bounded::Within(bytes))
}

/// Streams a carrier object's chunk blobs. A chunk whose header shows the
/// wrong type or size fails with `InvalidData` before its body is read.
struct GitChunkReader {
    cat: CatFile,
    chunks: Vec<(String, String)>,
    next: usize,
    remaining: u64,
    trace: trace::Io,
}

impl GitChunkReader {
    fn new(repo: &Path, chunks: Vec<(String, String)>) -> Result<Self> {
        let _timer = trace::Span::new("carrier_cat_file_start");
        Ok(Self {
            cat: CatFile::batch(&GitRepository::owned_work_tree(repo))?,
            chunks,
            next: 0,
            remaining: 0,
            trace: trace::Io::new("carrier_object_read"),
        })
    }

    /// The index of the chunk the last read came from.
    fn chunk_index(&self) -> usize {
        self.next.saturating_sub(1)
    }

    fn start_next_chunk(&mut self) -> std::io::Result<()> {
        let expected = &self.chunks[self.next].1;
        let invalid = |message| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
        let size = match self.cat.request(expected)? {
            BatchHeader::Object { id, kind, size }
                if id == *expected && kind == GitObjectType::Blob =>
            {
                size
            }
            _ => {
                return Err(invalid(
                    "git cat-file returned an invalid carrier chunk header",
                ));
            }
        };
        let last = self.next + 1 == self.chunks.len();
        if (!last && size != CARRIER_CHUNK_BYTES)
            || (last && (size == 0 || size > CARRIER_CHUNK_BYTES))
        {
            return Err(invalid("carrier object chunk has invalid size"));
        }
        self.next += 1;
        self.remaining = size;
        Ok(())
    }
}

impl Read for GitChunkReader {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let started = self.trace.is_active().then(std::time::Instant::now);
        if self.remaining == 0 {
            if self.next == self.chunks.len() {
                self.cat.finish()?;
                self.trace
                    .record(0, started.map_or(0, |started| started.elapsed().as_nanos()));
                return Ok(0);
            }
            self.start_next_chunk()?;
        }
        let amount = output.len().min(self.remaining as usize);
        let read = self.cat.body().read(&mut output[..amount])?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "git cat-file truncated a carrier chunk",
            ));
        }
        self.remaining -= read as u64;
        if self.remaining == 0 {
            self.cat.end_body()?;
        }
        self.trace.record(
            read,
            started.map_or(0, |started| started.elapsed().as_nanos()),
        );
        Ok(read)
    }
}

struct CarrierObjectStage {
    staging: PathBuf,
    root: PathBuf,
    kind: ObjectKind,
    current: Option<File>,
    chunk_index: usize,
    chunk_len: usize,
    trace: trace::Io,
}

impl CarrierObjectStage {
    fn open_chunk(&mut self) -> std::io::Result<()> {
        if self.current.is_none() {
            self.current = Some(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(self.staging.join(format!("{:08}", self.chunk_index)))?,
            );
            self.chunk_len = 0;
        }
        Ok(())
    }

    fn finish_chunk(&mut self) -> std::io::Result<()> {
        if let Some(mut file) = self.current.take() {
            file.flush()?;
            file.sync_all()?;
            self.chunk_index += 1;
            self.chunk_len = 0;
        }
        Ok(())
    }
}

impl Write for CarrierObjectStage {
    fn write(&mut self, mut data: &[u8]) -> std::io::Result<usize> {
        let original = data.len();
        let started = self.trace.is_active().then(std::time::Instant::now);
        while !data.is_empty() {
            self.open_chunk()?;
            let available = CARRIER_CHUNK_SIZE - self.chunk_len;
            let take = available.min(data.len());
            self.current
                .as_mut()
                .expect("carrier chunk opened")
                .write_all(&data[..take])?;
            self.chunk_len += take;
            data = &data[take..];
            if self.chunk_len == CARRIER_CHUNK_SIZE {
                self.finish_chunk()?;
            }
        }
        self.trace.record(
            original,
            started.map_or(0, |started| started.elapsed().as_nanos()),
        );
        Ok(original)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(file) = &mut self.current {
            file.flush()?;
        }
        Ok(())
    }
}

impl ObjectStageSink for CarrierObjectStage {
    fn publish(mut self, id: &str) -> Result<()> {
        self.finish_chunk()?;
        if self.chunk_index == 0 {
            bail!("cannot store an empty carrier object")
        }
        let target = self
            .root
            .join(self.kind.directory())
            .join(&id[..2])
            .join(id);
        if target.exists() {
            let paths = validated_chunk_paths(&target)?;
            if reader_id(ChunkReader {
                paths,
                next: 0,
                current: None,
                trace: trace::Io::new("carrier_object_read"),
            })? != id
            {
                bail!("object id collision for {id}")
            }
            fs::remove_dir_all(&self.staging)?;
            return Ok(());
        }
        fs::create_dir_all(target.parent().expect("carrier object path has parent"))?;
        // The fast-forward push is the compare-and-swap. This rename only
        // updates a temporary checkout and is not a filesystem durability boundary.
        fs::rename(&self.staging, target)?;
        Ok(())
    }
}

impl Drop for CarrierObjectStage {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.staging);
    }
}

fn validated_chunk_paths(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(directory)
        .with_context(|| format!("read carrier object {}", directory.display()))?
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    if entries.is_empty() {
        bail!("carrier object has no chunks")
    }
    let total = entries.len();
    let mut paths = Vec::with_capacity(total);
    for (index, entry) in entries.into_iter().enumerate() {
        if !entry.file_type()?.is_file()
            || entry.file_name().to_str() != Some(&format!("{index:08}"))
        {
            bail!("carrier object chunks are not a dense canonical sequence")
        }
        let length = entry.metadata()?.len();
        if (index + 1 < total && length != CARRIER_CHUNK_SIZE as u64)
            || (index + 1 == total && (length == 0 || length > CARRIER_CHUNK_SIZE as u64))
        {
            bail!("carrier object chunk has invalid size")
        }
        paths.push(entry.path());
    }
    Ok(paths)
}

impl GitStorage {
    /// Opens `remote`, optionally suffixed with `#<branch>` to select the
    /// carrier branch (default `main`).
    pub fn open(location: &str) -> Result<Self> {
        Self::open_with_trust(location, false)
    }

    /// Opens a local Git carrier whose receive hooks the caller trusts to
    /// execute with this process's privileges.
    pub fn open_trusted_local(location: &str) -> Result<Self> {
        Self::open_with_trust(location, true)
    }

    fn open_with_trust(location: &str, trusted_local: bool) -> Result<Self> {
        let (remote, branch) = parse_carrier_location(location)?;
        let remote = remote.as_str();
        let branch = branch.as_str();
        if trusted_local {
            if !Path::new(remote).is_absolute() {
                bail!("trusted local Git carrier requires an absolute path")
            }
        } else if crate::url::is_git_helper_address(remote) {
            bail!("Git remote-helper syntax is not allowed for a carrier")
        } else if crate::url::is_local_git_carrier(remote) {
            bail!(
                "local Git carrier requires e2ee::trusted-local:/absolute/path; use e2ee::dir:/path for untrusted local storage"
            )
        } else if !crate::url::has_supported_git_scheme(remote) {
            bail!("unsupported Git carrier URL scheme")
        }

        let lock_timer = trace::Span::new("carrier_cache_lock");
        let mut cache = CarrierCache::lock(remote, branch)?;
        drop(lock_timer);
        let fetch_timer = trace::Span::new("carrier_cache_fetch");
        let mut base_commit = cache.refresh(remote, branch, trusted_local)?;
        drop(fetch_timer);
        let mut checkout = tempfile::Builder::new()
            .prefix("git-remote-e2ee-carrier-")
            .tempdir()?;
        let checkout_timer = trace::Span::new("carrier_checkout_create");
        if let Err(error) =
            create_carrier_checkout(checkout.path(), &cache.path, remote, branch, &base_commit)
        {
            if !cache.is_corrupt()? {
                return Err(error).context("create carrier checkout");
            }
            drop(checkout);
            cache.rebuild()?;
            base_commit = cache.refresh(remote, branch, trusted_local)?;
            checkout = tempfile::Builder::new()
                .prefix("git-remote-e2ee-carrier-")
                .tempdir()?;
            create_carrier_checkout(checkout.path(), &cache.path, remote, branch, &base_commit)
                .context("create carrier checkout after rebuilding corrupt cache")?;
        }
        drop(checkout_timer);
        let format_4_branch = base_commit.is_none()
            && branch != FORMAT_4_BRANCH
            && remote_has_branch(&cache.path, remote, FORMAT_4_BRANCH, trusted_local)?;
        if let Some(commit) = &base_commit {
            read_carrier_format_at(&cache.path, commit)?;
        }
        drop(cache);

        Ok(Self {
            checkout,
            location: location.to_owned(),
            remote: remote.to_owned(),
            branch: branch.to_owned(),
            trusted_local,
            format_4_branch,
            state: Mutex::new(GitStorageState { base_commit }),
            poisoned: AtomicBool::new(false),
            manifest_listings: Mutex::new(None),
            pack_listings: Mutex::new(None),
        })
    }

    fn root(&self) -> &Path {
        self.checkout.path()
    }

    fn ensure_checkout_healthy(&self) -> Result<()> {
        if self.poisoned.load(Ordering::Acquire) {
            bail!("carrier checkout is untrusted after a failed restore; refresh it before reading")
        }
        Ok(())
    }

    fn object_directory(&self, kind: ObjectKind, id: &str) -> Result<PathBuf> {
        validate_id(id)?;
        Ok(self.root().join(kind.directory()).join(&id[..2]).join(id))
    }

    /// Reads a root file from the checkout, falling back to the opened
    /// commit because the checkout only populates the index.
    fn local_root_file(&self, name: &str, max_bytes: u64) -> Result<Bounded> {
        let path = self.root().join(name);
        match bounded::read_regular_bounded(&path, max_bytes)
            .with_context(|| format!("read carrier {name}"))?
        {
            Bounded::Absent => {
                let Some(commit) = git_rev_parse(self.root(), "HEAD")? else {
                    return Ok(Bounded::Absent);
                };
                carrier_blob(self.root(), &format!("{commit}:{name}"), max_bytes)
            }
            found => Ok(found),
        }
    }

    fn check_format(&self) -> Result<()> {
        let format = match self.local_root_file("FORMAT", MAX_STORAGE_FORMAT_BYTES)? {
            Bounded::Absent => None,
            Bounded::Within(bytes) => Some(bytes),
            Bounded::Oversized | Bounded::NotRegular => {
                bail!("carrier FORMAT is not a small regular file")
            }
        };
        let head_present = !matches!(
            self.local_root_file("HEAD", MAX_HEAD_BYTES)?,
            Bounded::Absent
        );
        if format.is_none() && !head_present {
            if !matches!(
                self.local_root_file("e2ee/HEAD", MAX_HEAD_BYTES)?,
                Bounded::Absent
            ) {
                bail!(Unsupported(format!(
                    "branch {} of {} holds format 4 storage; this git-remote-e2ee reads format {}",
                    self.branch,
                    redact_carrier_address(&self.remote),
                    crate::FORMAT_VERSION
                )))
            }
            if self.format_4_branch {
                bail!(Unsupported(format!(
                    "{remote} has no storage on branch {branch}, but its branch {FORMAT_4_BRANCH} holds format 4 storage; this git-remote-e2ee reads format {}. Migrate that storage to format {0} and delete the branch before using this remote",
                    crate::FORMAT_VERSION,
                    remote = redact_carrier_address(&self.remote),
                    branch = self.branch,
                )))
            }
        }
        check_storage_format(&self.location, format.as_deref(), head_present)
    }

    /// Writes HEAD into the checkout, plus the root notice and `FORMAT`
    /// when this publication creates the branch.
    fn write_checkout_head(&self, next: &str, genesis: bool) -> Result<()> {
        if genesis {
            fs::write(self.root().join("README.md"), storage_readme("This branch"))?;
            fs::write(self.root().join("FORMAT"), STORAGE_FORMAT)?;
        }
        fs::write(self.root().join("HEAD"), format!("{next}\n"))?;
        Ok(())
    }

    /// A carrier branch that exists without a HEAD holds someone else's
    /// content (for example a hosting provider's initial README).
    fn refuse_foreign_branch(&self, base_commit: &Option<String>) -> Result<()> {
        if base_commit.is_some() {
            return Err(StorageOccupied(format!(
                "branch {branch} of {remote} already exists; use an empty repository or append #<branch> to the configured carrier URL to choose another branch",
                branch = self.branch,
                remote = redact_carrier_address(&self.remote),
            ))
            .into());
        }
        Ok(())
    }

    fn local_head(&self) -> Result<Option<String>> {
        self.local_stored_head()?
            .map(|head| head.parse())
            .transpose()
    }

    fn local_stored_head(&self) -> Result<Option<StoredHead>> {
        self.check_format()?;
        Ok(StoredHead::from_bounded(
            self.local_root_file("HEAD", MAX_HEAD_BYTES)?,
        ))
    }

    fn refresh_from_remote(&self) -> Result<bool> {
        self.refresh_from_remote_with_invalid_head(false)
    }

    fn refresh_from_remote_for_recovery(&self) -> Result<bool> {
        self.refresh_from_remote_with_invalid_head(true)
    }

    fn refresh_from_remote_with_invalid_head(&self, allow_invalid_head: bool) -> Result<bool> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("carrier state lock poisoned"))?;
        let previous_tip = state.base_commit.clone();
        let mut cache = CarrierCache::lock(&self.remote, &self.branch)?;
        let remote_tip = cache.refresh(&self.remote, &self.branch, self.trusted_local)?;
        if let Some(commit) = &remote_tip {
            if allow_invalid_head {
                read_carrier_format_at(&cache.path, commit)?;
            } else {
                read_carrier_root_files_at(&cache.path, commit)?;
            }
        }
        if let Err(error) = self.restore_checkout(&remote_tip) {
            self.poisoned.store(true, Ordering::Release);
            return Err(error).context("restore carrier checkout to the fetched remote state");
        }
        state.base_commit = remote_tip.clone();
        self.poisoned.store(false, Ordering::Release);
        Ok(remote_tip != previous_tip)
    }

    fn stored_head_at_commit(&self, commit: &str) -> Result<Option<StoredHead>> {
        let git_dir = GitRepository::owned_work_tree(self.root()).git_dir();
        Ok(StoredHead::from_bounded(read_carrier_file_at(
            &git_dir,
            commit,
            "HEAD",
            MAX_HEAD_BYTES,
        )?))
    }

    fn commit_history(&self, limit: usize) -> Result<Vec<String>> {
        let maximum = limit.saturating_add(1).to_string();
        let output = GitRepository::owned_work_tree(self.root())
            .git()
            .args([
                "rev-list",
                "--parents",
                &format!("--max-count={maximum}"),
                "HEAD",
            ])
            .output()?;
        ensure_git_success(&output, "git rev-list carrier history")?;
        // Every publication is a single-parent fast-forward commit, so
        // legitimate carrier history is linear. A merge can only come from a
        // storage-level writer and can hide a legitimate state behind a
        // non-first parent, so recovery refuses to interpret such history.
        let mut commits = Vec::new();
        for line in String::from_utf8(output.stdout)?.lines() {
            let mut fields = line.split_ascii_whitespace();
            let commit = fields.next().context("parse carrier history entry")?;
            if fields.count() > 1 {
                bail!(
                    "carrier history contains merge commit {commit}; recovery requires linear carrier history and cannot rule out a hidden legitimate state"
                )
            }
            commits.push(commit.to_owned());
        }
        Ok(commits)
    }

    fn chunk_entries_at(&self, commit: &str, kind: ObjectKind, id: &str) -> Result<CarrierListing> {
        if self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("carrier state lock poisoned"))?
            .base_commit
            .as_deref()
            == Some(commit)
            && let Some(listing) = self.cached_chunk_entries(commit, kind, id)?
        {
            return Ok(listing);
        }
        carrier_chunk_entries(self.root(), commit, kind, id)
    }

    /// Read a bounded object subtree once for this immutable carrier
    /// commit. Large trees keep the per-object path and its existing bounds.
    fn cached_chunk_entries(
        &self,
        commit: &str,
        kind: ObjectKind,
        id: &str,
    ) -> Result<Option<CarrierListing>> {
        validate_id(id)?;
        let kind_directory = kind.directory();
        let listings = match kind {
            ObjectKind::Manifest => &self.manifest_listings,
            ObjectKind::Pack => &self.pack_listings,
        };
        let mut cache = listings
            .lock()
            .map_err(|_| anyhow::anyhow!("carrier object listing cache lock poisoned"))?;
        if cache.as_ref().is_none_or(|cached| cached.commit != commit) {
            let disabled = || CarrierListingCache {
                commit: commit.to_owned(),
                directories: None,
            };
            let mut child = GitRepository::owned_work_tree(self.root())
                .git()
                .args(["ls-tree", "-r", "-z", commit, "--", kind_directory])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let mut listing = Vec::new();
            child
                .stdout
                .take()
                .context("open carrier object tree listing")?
                .take(MAX_CARRIER_LISTING_BYTES + 1)
                .read_to_end(&mut listing)?;
            if listing.len() as u64 > MAX_CARRIER_LISTING_BYTES {
                let _ = child.kill();
                let _ = child.wait();
                *cache = Some(disabled());
                return Ok(None);
            }
            let output = child.wait_with_output()?;
            if !output.status.success() {
                *cache = Some(disabled());
                return Ok(None);
            }
            let mut by_directory: HashMap<String, Vec<u8>> = HashMap::new();
            for entry in listing
                .split(|byte| *byte == 0)
                .filter(|entry| !entry.is_empty())
            {
                let Some(tab) = entry.iter().position(|byte| *byte == b'\t') else {
                    *cache = Some(disabled());
                    return Ok(None);
                };
                let path = &entry[tab + 1..];
                let mut parts = path.splitn(4, |byte| *byte == b'/');
                let (Some(listed_kind), Some(prefix), Some(object)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                if listed_kind != kind_directory.as_bytes() {
                    continue;
                }
                let mut directory =
                    Vec::with_capacity(kind_directory.len() + 2 + prefix.len() + object.len());
                directory.extend_from_slice(kind_directory.as_bytes());
                directory.push(b'/');
                directory.extend_from_slice(prefix);
                directory.push(b'/');
                directory.extend_from_slice(object);
                let Ok(directory) = String::from_utf8(directory) else {
                    *cache = Some(disabled());
                    return Ok(None);
                };
                let grouped = by_directory.entry(directory).or_default();
                grouped.extend_from_slice(entry);
                grouped.push(0);
            }
            *cache = Some(CarrierListingCache {
                commit: commit.to_owned(),
                directories: Some(by_directory),
            });
        }
        let Some(directories) = cache
            .as_ref()
            .and_then(|cached| cached.directories.as_ref())
        else {
            return Ok(None);
        };
        let directory = format!("{kind_directory}/{}/{id}", &id[..2]);
        let Some(raw) = directories.get(&directory) else {
            return Ok(Some(CarrierListing::Absent));
        };
        if raw.len() as u64 > MAX_CARRIER_LISTING_BYTES {
            return Ok(Some(CarrierListing::Malformed(
                "carrier object listing exceeds its size budget",
            )));
        }
        Ok(Some(match parse_chunk_listing(raw, &directory) {
            Ok(chunks) => CarrierListing::Chunks(chunks),
            Err(reason) => CarrierListing::Malformed(reason),
        }))
    }

    /// Commits in `window` whose tree changed the stored copy of `id`, newest
    /// first. Carrier history is linear, so each one starts a distinct copy.
    fn copy_commits(&self, window: &[String], kind: ObjectKind, id: &str) -> Result<Vec<String>> {
        validate_id(id)?;
        let Some(newest) = window.first() else {
            return Ok(Vec::new());
        };
        let directory = format!("{}/{}/{id}", kind.directory(), &id[..2]);
        let output = GitRepository::owned_work_tree(self.root())
            .git()
            .args([
                "rev-list",
                &format!("--max-count={}", window.len()),
                newest,
                "--",
                &directory,
            ])
            .output()?;
        ensure_git_success(&output, "git rev-list carrier object copies")?;
        let window: HashSet<&str> = window.iter().map(String::as_str).collect();
        Ok(String::from_utf8(output.stdout)?
            .lines()
            .filter(|commit| window.contains(commit))
            .map(ToOwned::to_owned)
            .collect())
    }

    /// Streams the copy of `id` stored at `commit` into `sink` as
    /// `(chunk index, bytes)` pieces. Returns false when the commit holds no
    /// copy or the copy is malformed or does not hash to `id`; `sink` sees
    /// every byte read, including those of a copy later rejected. `sink`
    /// errors and process failures propagate.
    fn read_copy_at(
        &self,
        commit: &str,
        kind: ObjectKind,
        id: &str,
        max_bytes: u64,
        mut sink: impl FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<bool> {
        let CarrierListing::Chunks(chunks) = self.chunk_entries_at(commit, kind, id)? else {
            return Ok(false);
        };
        let mut reader = GitChunkReader::new(self.root(), chunks)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; 64 * 1024];
        let mut bytes_read = 0_u64;
        loop {
            let limit = buffer
                .len()
                .min(max_bytes.saturating_sub(bytes_read).saturating_add(1) as usize);
            let read = match reader.read(&mut buffer[..limit]) {
                Ok(0) => break,
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::InvalidData => return Ok(false),
                Err(error) => return Err(error.into()),
            };
            sink(reader.chunk_index(), &buffer[..read])?;
            bytes_read += read as u64;
            if bytes_read > max_bytes {
                bail!(BudgetExhausted(
                    "carrier copy byte budget exhausted".to_owned()
                ))
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hex::encode(hasher.finalize()) == id)
    }

    /// Publishes `next` on top of `base_commit`. On failure the checkout is
    /// restored to `base_commit`, so later reads through this storage never
    /// see an unpublished HEAD and later publications never carry it.
    fn publish_checkout_head(
        &self,
        next: &str,
        expected: Option<String>,
        base_commit: &Option<String>,
        cache: &mut CarrierCache,
        purpose: PublicationPurpose,
    ) -> std::result::Result<(String, HeadPublication), HeadPublicationFailure> {
        let result = self.commit_and_push_head(next, expected, base_commit, cache, purpose);
        if let Err(error) = result {
            let restore = publication_failpoint("carrier-checkout-restore")
                .and_then(|()| self.restore_checkout(base_commit));
            return Err(match restore {
                Ok(()) => error,
                Err(restore) => {
                    self.poisoned.store(true, Ordering::Release);
                    error.add_restore_failure(restore)
                }
            });
        }
        result
    }

    fn commit_and_push_head(
        &self,
        next: &str,
        expected: Option<String>,
        base_commit: &Option<String>,
        cache: &mut CarrierCache,
        purpose: PublicationPurpose,
    ) -> std::result::Result<(String, HeadPublication), HeadPublicationFailure> {
        self.write_checkout_head(next, base_commit.is_none())?;
        let add_timer = trace::Span::new("carrier_git_add");
        stage_carrier_checkout(self.root(), &cache.path.join("objects"))?;
        drop(add_timer);
        ensure_carrier_index_budget(self.root(), &["ls-files", "-z"])?;
        let commit_timer = trace::Span::new("carrier_git_commit");
        let objects = cache.path.join("objects");
        let tree = git_text_with_object_directory(self.root(), &objects, &["write-tree"])?;
        let entries = ensure_carrier_index_budget(
            self.root(),
            &["ls-tree", "-r", "-t", "-z", "--name-only", &tree],
        )?;
        if purpose == PublicationPurpose::Ordinary && entries > MAX_ORDINARY_CARRIER_INDEX_ENTRIES {
            return Err(anyhow::Error::new(BudgetExhausted(format!(
                "carrier tree would hold {entries} entries; everything past \
                 {MAX_ORDINARY_CARRIER_INDEX_ENTRIES} is reserved for device revocation, so move \
                 to a new repository root to keep publishing"
            )))
            .into());
        }
        let mut commit_tree = vec!["commit-tree", "--no-gpg-sign", "-m", CARRIER_COMMIT_MESSAGE];
        if let Some(parent) = base_commit {
            commit_tree.extend(["-p", parent]);
        }
        commit_tree.push(&tree);
        let new_commit = git_text_with_object_directory(self.root(), &objects, &commit_tree)?;
        git_command(
            self.root(),
            &[
                "update-ref",
                &format!("refs/heads/{}", self.branch),
                &new_commit,
            ],
        )?;
        drop(commit_timer);
        let push_timer = trace::Span::new("carrier_git_push");
        let target_ref = format!("refs/heads/{}", self.branch);
        let mut child = GitRepository::owned_work_tree(self.root())
            .transport(self.trusted_local)
            .args(["push", "--quiet", "--no-verify", self.remote.as_str()])
            .arg(format!("{target_ref}:{target_ref}"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if expected.is_some()
            && let Err(error) = publication_failpoint("carrier-push-wait")
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(HeadPublicationFailure::Ambiguous(
                AmbiguousPublication::new(
                    next,
                    expected.as_deref(),
                    error.context(format!(
                        "waiting for carrier push of candidate manifest {next}"
                    )),
                ),
            ));
        }
        let push = child.wait_with_output().map_err(|error| {
            HeadPublicationFailure::Ambiguous(AmbiguousPublication::new(
                next,
                expected.as_deref(),
                anyhow::Error::new(error).context(format!(
                    "collecting carrier push result for candidate manifest {next}"
                )),
            ))
        })?;
        drop(push_timer);
        if push.status.success()
            && expected.is_some()
            && let Err(error) = publication_failpoint("carrier-confirmation")
        {
            return Err(HeadPublicationFailure::Ambiguous(
                AmbiguousPublication::new(next, expected.as_deref(), error),
            ));
        }
        if !push.status.success() {
            return Err(HeadPublicationFailure::Ambiguous(
                AmbiguousPublication::new(
                    next,
                    expected.as_deref(),
                    anyhow::anyhow!(
                        "git push carrier branch failed ({}): {}",
                        push.status,
                        carrier_push_stderr_tail(&push.stderr, &self.remote)
                    ),
                ),
            ));
        }
        if entries >= CARRIER_INDEX_WARNING_ENTRIES {
            let _ = writeln!(
                std::io::stderr(),
                "e2ee: warning: carrier tree holds {entries} entries and pushes stop at \
                 {MAX_ORDINARY_CARRIER_INDEX_ENTRIES}; plan a move to a new repository root"
            );
        }
        let cache_update_error = if expected.is_some() {
            publication_failpoint("carrier-cache-update").err()
        } else {
            None
        }
        .or_else(|| cache.update_published_tip(&new_commit).err());
        Ok((
            new_commit,
            HeadPublication {
                carrier_cache_update_error: cache_update_error,
                ..HeadPublication::default()
            },
        ))
    }

    /// Points the local branch and index back at `base_commit` and removes
    /// every working-tree file the failed publication added or changed.
    fn restore_checkout(&self, base_commit: &Option<String>) -> Result<()> {
        let root = self.root();
        let local_ref = format!("refs/heads/{}", self.branch);
        match base_commit {
            Some(commit) => {
                ensure_carrier_index_budget(
                    root,
                    &["ls-tree", "-r", "-t", "-z", "--name-only", commit],
                )?;
                git_command(root, &["update-ref", &local_ref, commit])?;
                git_command(root, &["read-tree", commit])?;
            }
            None => {
                if git_rev_parse(root, &local_ref)?.is_some() {
                    git_command(root, &["update-ref", "-d", &local_ref])?;
                }
                git_command(root, &["read-tree", "--empty"])?;
            }
        }
        // The checkout is sparse: a missing HEAD file falls back to the
        // committed one.
        match fs::remove_file(root.join("HEAD")) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => {}
        }
        let untracked = GitRepository::owned_work_tree(root)
            .git()
            .args([
                "ls-files",
                "--others",
                "-z",
                "--",
                "README.md",
                "FORMAT",
                "manifests",
                "packs",
            ])
            .output()?;
        ensure_git_success(&untracked, "git ls-files carrier checkout")?;
        for path in untracked.stdout.split(|byte| *byte == 0) {
            if path.is_empty() {
                continue;
            }
            let path = std::str::from_utf8(path).context("carrier checkout path is not UTF-8")?;
            fs::remove_file(root.join(path))?;
        }
        Ok(())
    }

    fn publish_head_for(
        &self,
        expected: Option<&str>,
        next: &str,
        purpose: PublicationPurpose,
    ) -> HeadPublicationResult {
        if let Err(error) = self.ensure_checkout_healthy() {
            return Err(HeadPublicationFailure::Rejected(error));
        }
        validate_id(next)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("carrier state lock poisoned"))?;
        let mut cache = CarrierCache::lock(&self.remote, &self.branch)?;
        let refresh_timer = trace::Span::new("carrier_cas_refresh");
        let remote_tip = cache.refresh(&self.remote, &self.branch, self.trusted_local)?;
        drop(refresh_timer);
        let remote_head = remote_tip
            .as_deref()
            .map(|commit| {
                let (_, head) = read_carrier_root_files_at(&cache.path, commit)?;
                Ok::<_, anyhow::Error>(
                    StoredHead::from_bounded(head).and_then(|stored| stored.head_id()),
                )
            })
            .transpose()?
            .flatten();
        if remote_tip != state.base_commit {
            return Err(CasConflict {
                expected: expected.map(ToOwned::to_owned),
                actual: remote_head,
            }
            .into());
        }
        let actual = self.local_head()?;
        if actual.as_deref() != expected {
            return Err(CasConflict {
                expected: expected.map(ToOwned::to_owned),
                actual,
            }
            .into());
        }
        if actual.is_none() {
            self.refuse_foreign_branch(&state.base_commit)?;
        }
        let (new_commit, publication) = self.publish_checkout_head(
            next,
            expected.map(ToOwned::to_owned),
            &state.base_commit,
            &mut cache,
            purpose,
        )?;
        state.base_commit = Some(new_commit);
        Ok(publication)
    }
}

impl Storage for GitStorage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>> {
        self.ensure_checkout_healthy()?;
        let mut random = [0_u8; 8];
        OsRng.fill_bytes(&mut random);
        let staging = self.root().join(format!(".stage-{}", hex::encode(random)));
        fs::create_dir(&staging)?;
        Ok(ValidatingObjectStage::wrap(
            CarrierObjectStage {
                staging,
                root: self.root().to_path_buf(),
                kind,
                current: None,
                chunk_index: 0,
                chunk_len: 0,
                trace: trace::Io::new("carrier_stage_write"),
            },
            kind,
        ))
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>> {
        self.ensure_checkout_healthy()?;
        let directory = self.object_directory(kind, id)?;
        // Restoring a failed publication can leave empty directories while the committed tree still has the object.
        let has_local_chunks = if directory.exists() {
            fs::read_dir(&directory)?.next().transpose()?.is_some()
        } else {
            false
        };
        if has_local_chunks {
            let paths = validated_chunk_paths(&directory)?;
            return Ok(Box::new(ChunkReader {
                paths,
                next: 0,
                current: None,
                trace: trace::Io::new("carrier_object_read"),
            }));
        }
        let unavailable = || ObjectUnavailable {
            storage: "carrier",
            id: id.to_owned(),
            source: None,
        };
        let Some(commit) = git_rev_parse(self.root(), "HEAD")? else {
            bail!(unavailable())
        };
        let chunks = match self.chunk_entries_at(&commit, kind, id)? {
            CarrierListing::Chunks(chunks) => chunks,
            CarrierListing::Absent => bail!(unavailable()),
            CarrierListing::Malformed(reason) => bail!("carrier object {id}: {reason}"),
        };
        Ok(Box::new(GitChunkReader::new(self.root(), chunks)?))
    }

    fn read_head(&self) -> Result<Option<String>> {
        self.ensure_checkout_healthy()?;
        let base_commit = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("carrier state lock poisoned"))?
            .base_commit
            .clone();
        if let Some(commit) = base_commit {
            let git_dir = GitRepository::owned_work_tree(self.root()).git_dir();
            read_carrier_root_files_at(&git_dir, &commit)?;
        }
        // `open` refreshed the remote before constructing this checkout; CAS
        // refreshes again before trusting this snapshot for a write.
        self.local_head()
    }

    fn refresh(&self) -> Result<bool> {
        self.refresh_from_remote()
    }

    fn refresh_for_recovery(&self) -> Result<bool> {
        self.refresh_from_remote_for_recovery()
    }

    fn prepare_publication_resolution(&self, attempt: &AmbiguousPublication) -> Result<()> {
        if attempt.resolution_is_blocked() {
            bail!("carrier checkout restoration failed after an ambiguous publication")
        }
        publication_failpoint("carrier-resolution-refresh")?;
        self.refresh_from_remote()?;
        Ok(())
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()> {
        self.publish_head(expected, next)
            .map(|publication| warn_direct_publication_warnings(next, &publication))
            .map_err(HeadPublicationFailure::into_error)
    }

    fn publish_head(&self, expected: Option<&str>, next: &str) -> HeadPublicationResult {
        self.publish_head_for(expected, next, PublicationPurpose::Ordinary)
    }

    fn publish_revocation_head(&self, expected: Option<&str>, next: &str) -> HeadPublicationResult {
        self.publish_head_for(expected, next, PublicationPurpose::Revocation)
    }

    fn observe_head(&self) -> Result<HeadObservation> {
        self.ensure_checkout_healthy()?;
        self.check_format()?;
        let state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("carrier state lock poisoned"))?;
        let (format, head) = match state.base_commit.as_deref() {
            Some(commit) => {
                let git_dir = GitRepository::owned_work_tree(self.root()).git_dir();
                (
                    read_carrier_format_at(&git_dir, commit)?,
                    read_carrier_file_at(&git_dir, commit, "HEAD", MAX_HEAD_BYTES)?,
                )
            }
            None => (Bounded::Absent, Bounded::Absent),
        };
        check_storage_format(
            &self.location,
            match &format {
                Bounded::Within(bytes) => Some(bytes.as_slice()),
                _ => None,
            },
            !matches!(&head, Bounded::Absent),
        )?;
        let head = StoredHead::from_bounded(head);
        Ok(HeadObservation {
            head_id: head.as_ref().and_then(StoredHead::head_id),
            head,
        })
    }

    fn recovery_history(
        &self,
        max_commits: usize,
        max_manifest_bytes: u64,
        max_candidates: usize,
    ) -> Result<Option<RecoveryHistory>> {
        self.ensure_checkout_healthy()?;
        let commits = self.commit_history(max_commits)?;
        if commits.len() > max_commits {
            bail!(BudgetExhausted(
                "carrier recovery outer-commit budget exhausted".to_owned()
            ))
        }
        let mut history = RecoveryHistory::default();
        let mut attempted = HashSet::new();
        // Every byte read counts, including corrupt copies that are skipped.
        let mut total_bytes = 0_u64;
        for commit_id in &commits {
            let head_id = self
                .stored_head_at_commit(commit_id)?
                .and_then(|head| head.head_id());
            if let Some(id) = &head_id
                && attempted.insert(id.clone())
            {
                if attempted.len() > max_candidates {
                    bail!(BudgetExhausted(
                        "recovery candidate budget exhausted".to_owned()
                    ))
                }
                for copy in self.copy_commits(&commits, ObjectKind::Manifest, id)? {
                    let mut bytes = Vec::new();
                    let valid = self.read_copy_at(
                        &copy,
                        ObjectKind::Manifest,
                        id,
                        max_manifest_bytes.saturating_sub(total_bytes),
                        |_, chunk| {
                            total_bytes = total_bytes
                                .checked_add(chunk.len() as u64)
                                .context("carrier recovery manifest byte count overflow")?;
                            if total_bytes > max_manifest_bytes {
                                bail!(BudgetExhausted(
                                    "carrier recovery manifest byte budget exhausted".to_owned()
                                ))
                            }
                            bytes.extend_from_slice(chunk);
                            Ok(())
                        },
                    )?;
                    if valid {
                        history.manifests.insert(id.clone(), bytes);
                        break;
                    }
                }
            }
            history.commits.push(RecoveryCommit {
                commit_id: commit_id.clone(),
                head_id,
            });
        }
        history.manifest_bytes_read = total_bytes;
        Ok(Some(history))
    }
}

/// What one carrier commit holds for an object.
enum CarrierListing {
    Absent,
    /// Storage-controlled entries that do not form a valid chunk sequence.
    Malformed(&'static str),
    Chunks(Vec<(String, String)>),
}

/// Lists the chunks of `id` at `commit`. Malformed storage content is a
/// `CarrierListing`; only Git or I/O failure is an error.
fn carrier_chunk_entries(
    repo: &Path,
    commit: &str,
    kind: ObjectKind,
    id: &str,
) -> Result<CarrierListing> {
    let _timer = trace::Span::new("carrier_chunk_listing");
    validate_id(id)?;
    let directory = format!("{}/{}/{id}", kind.directory(), &id[..2]);
    let mut child = GitRepository::owned_work_tree(repo)
        .git()
        .args(["ls-tree", "-r", "-z", commit, "--", &directory])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut listing = Vec::new();
    child
        .stdout
        .take()
        .context("open git ls-tree stdout")?
        .take(MAX_CARRIER_LISTING_BYTES + 1)
        .read_to_end(&mut listing)?;
    if listing.len() as u64 > MAX_CARRIER_LISTING_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Ok(CarrierListing::Malformed(
            "carrier object listing exceeds its size budget",
        ));
    }
    let output = child.wait_with_output()?;
    ensure_git_success(&output, "git ls-tree carrier object")?;
    if listing.is_empty() {
        return Ok(CarrierListing::Absent);
    }
    Ok(match parse_chunk_listing(&listing, &directory) {
        Ok(chunks) => CarrierListing::Chunks(chunks),
        Err(reason) => CarrierListing::Malformed(reason),
    })
}

fn parse_chunk_listing(
    listing: &[u8],
    directory: &str,
) -> std::result::Result<Vec<(String, String)>, &'static str> {
    let mut chunks = Vec::new();
    for entry in listing
        .split(|byte| *byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let tab = entry
            .iter()
            .position(|byte| *byte == b'\t')
            .ok_or("carrier tree entry has no path")?;
        let (metadata, path) = (&entry[..tab], &entry[tab + 1..]);
        let metadata =
            std::str::from_utf8(metadata).map_err(|_| "carrier tree entry is not UTF-8")?;
        let path = std::str::from_utf8(path)
            .map_err(|_| "carrier object path is not UTF-8")?
            .to_owned();
        let mut fields = metadata.split_ascii_whitespace();
        if fields.next() != Some("100644") || fields.next() != Some("blob") {
            return Err("carrier object contains a non-regular blob");
        }
        let blob_id = fields.next().ok_or("carrier blob has no id")?;
        if fields.next().is_some() || !path.starts_with(&format!("{directory}/")) {
            return Err("unexpected carrier object path");
        }
        chunks.push((path, blob_id.to_owned()));
    }
    chunks.sort_by(|left, right| left.0.cmp(&right.0));
    if chunks.is_empty() || chunks.len() as u64 > MAX_CHUNKS_PER_OBJECT {
        return Err("carrier object has an invalid chunk count");
    }
    for (index, (path, _)) in chunks.iter().enumerate() {
        if *path != format!("{directory}/{index:08}") {
            return Err("carrier object chunks are not a dense canonical sequence");
        }
    }
    Ok(chunks)
}

struct CarrierCache {
    remote_dir: PathBuf,
    path: PathBuf,
    _lock: File,
}

impl CarrierCache {
    fn lock(remote: &str, branch: &str) -> Result<Self> {
        let normalized = normalize_carrier_remote(remote)?;
        let key = format!("{normalized}#{branch}");
        let hash = hex::encode(Sha256::digest(key.as_bytes()));
        let root = carrier_cache_root()?;
        fs::create_dir_all(&root)
            .with_context(|| format!("create carrier cache directory {}", root.display()))?;
        let root = fs::canonicalize(&root)?;
        let lock_path = root.join(format!(".{hash}.lock"));
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("open carrier cache lock {}", lock_path.display()))?;
        let wait_timer = trace::Span::new("carrier_cache_lock_wait");
        lock.lock_exclusive()
            .with_context(|| format!("lock carrier cache {}", lock_path.display()))?;
        drop(wait_timer);
        let remote_dir = root.join(&hash);
        Ok(Self {
            remote_dir,
            path: PathBuf::new(),
            _lock: lock,
        })
    }

    fn refresh(
        &mut self,
        remote: &str,
        branch: &str,
        trusted_local: bool,
    ) -> Result<Option<String>> {
        let initialize_timer = trace::Span::new("carrier_cache_initialize");
        self.ensure_initialized()?;
        drop(initialize_timer);
        let fetch_timer = trace::Span::new("carrier_cache_fetch_remote");
        match fetch_carrier_branch(&self.path, remote, branch, trusted_local) {
            Ok(tip) => {
                drop(fetch_timer);
                Ok(tip)
            }
            Err(FetchError::Local(fetch_error)) if self.is_corrupt()? => {
                self.rebuild()?;
                let result = fetch_carrier_branch(&self.path, remote, branch, trusted_local)
                    .map_err(FetchError::into_inner)
                    .with_context(|| {
                    format!(
                        "fetch carrier branch after rebuilding corrupt cache (initial fetch failed: {fetch_error:#})"
                    )
                });
                drop(fetch_timer);
                result
            }
            Err(FetchError::Local(error) | FetchError::Remote(error)) => {
                drop(fetch_timer);
                Err(error)
            }
        }
    }

    fn ensure_initialized(&mut self) -> Result<()> {
        fs::create_dir_all(&self.remote_dir).with_context(|| {
            format!(
                "create per-remote carrier cache {}",
                self.remote_dir.display()
            )
        })?;
        let current = self.remote_dir.join("current");
        let generation = fs::read_to_string(&current)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| valid_cache_generation(value));
        if let Some(generation) = generation {
            self.path = self.remote_dir.join(generation);
        }
        let usable = !self.path.as_os_str().is_empty()
            && self.path.exists()
            && cache_git_output(&self.path, &["rev-parse", "--is-bare-repository"]).is_ok_and(
                |output| {
                    output.status.success()
                        && String::from_utf8_lossy(&output.stdout).trim() == "true"
                },
            );
        if !usable {
            self.initialize_generation()?;
        }
        if configure_cache(&self.path).is_err() {
            self.rebuild()?;
        }
        Ok(())
    }

    fn initialize_generation(&mut self) -> Result<()> {
        fs::create_dir_all(&self.remote_dir)?;
        let mut random = [0_u8; 8];
        OsRng.fill_bytes(&mut random);
        let generation = format!("objects-{}-{}", std::process::id(), hex::encode(random));
        self.path = self.remote_dir.join(generation);
        let output = gitcmd::without_repository()
            .args(["init", "--bare", "--quiet"])
            .arg(&self.path)
            .output()?;
        ensure_git_success(&output, "git init --bare carrier cache")?;
        configure_cache(&self.path)?;
        cache_git_command(
            &self.path,
            &["symbolic-ref", "HEAD", CARRIER_CACHE_FETCH_REF],
        )?;
        self.publish_current()
    }

    fn is_corrupt(&self) -> Result<bool> {
        let output = cache_git_output(&self.path, &["fsck", "--full"])?;
        Ok(!output.status.success())
    }

    /// Publishes a fresh generation and removes the ones it replaces. A
    /// process that opened its checkout before the rebuild and still borrows
    /// a removed generation fails its later object reads instead of reading
    /// from a corrupt store.
    fn rebuild(&mut self) -> Result<()> {
        self.initialize_generation()?;
        let current = self.path.file_name().map(ToOwned::to_owned);
        for entry in fs::read_dir(&self.remote_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let replaced = name.to_str().is_some_and(valid_cache_generation)
                && Some(&name) != current.as_ref();
            if replaced {
                fs::remove_dir_all(entry.path()).with_context(|| {
                    format!("remove replaced carrier cache {}", entry.path().display())
                })?;
            }
        }
        Ok(())
    }

    fn publish_current(&self) -> Result<()> {
        let generation = self
            .path
            .file_name()
            .context("carrier cache generation has no name")?;
        let generation = generation
            .to_str()
            .context("carrier cache generation name is not UTF-8")?;
        crate::persist::replace_file_durably(
            &self.remote_dir,
            "current",
            format!("{generation}\n").as_bytes(),
        )?;
        Ok(())
    }

    fn update_published_tip(&self, commit: &str) -> Result<()> {
        cache_git_command(&self.path, &["update-ref", CARRIER_CACHE_FETCH_REF, commit])
    }
}

fn valid_cache_generation(value: &str) -> bool {
    value.starts_with("objects-")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn carrier_cache_root() -> Result<PathBuf> {
    if let Some(override_dir) = std::env::var_os(CARRIER_CACHE_ENV) {
        if override_dir.is_empty() {
            bail!("{CARRIER_CACHE_ENV} must not be empty")
        }
        return Ok(PathBuf::from(override_dir));
    }
    let cache_home = match std::env::var_os("XDG_CACHE_HOME") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(
            std::env::var_os("HOME").context("HOME is unset and XDG_CACHE_HOME is unset")?,
        )
        .join(".cache"),
    };
    Ok(cache_home.join("git-remote-e2ee").join("carrier"))
}

/// Splits `remote#branch` on the last `#`; without a `#` the branch is
/// `main`.
fn parse_carrier_location(location: &str) -> Result<(String, String)> {
    let (remote, branch) = match location.rsplit_once('#') {
        Some((remote, branch)) => (remote, branch),
        None => (location, CARRIER_DEFAULT_BRANCH),
    };
    if remote.is_empty() {
        bail!("empty carrier Git remote")
    }
    // Git would read such a remote as an option: `--upload-pack=<command>`
    // runs the command.
    if remote.starts_with('-') {
        bail!(
            "carrier Git remote {:?} must not start with '-'",
            redact_carrier_address(remote)
        )
    }
    if branch.is_empty() {
        bail!(
            "empty carrier branch in {:?}",
            redact_carrier_address(location)
        )
    }
    if !refname::is_valid(&format!("refs/heads/{branch}")) || branch.starts_with('-') {
        bail!(
            "invalid carrier branch name {branch:?} in {:?}",
            redact_carrier_address(location)
        )
    }
    Ok((remote.to_owned(), branch.to_owned()))
}

fn normalize_carrier_remote(remote: &str) -> Result<String> {
    if remote.trim().is_empty() {
        bail!("empty carrier Git remote")
    }
    if remote.contains("://") {
        return Ok(remote.trim().trim_end_matches('/').to_owned());
    }
    if remote == remote.trim()
        && let Some((host, path)) = remote.split_once(':')
        && !host.is_empty()
        && !host.contains('/')
        && !host.contains('\\')
        && !(host.len() == 1 && host.as_bytes()[0].is_ascii_alphabetic())
        && !remote.starts_with("./")
        && !remote.starts_with("../")
        && !remote.starts_with('/')
    {
        return Ok(format!("{host}:{}", path.trim_end_matches('/')));
    }

    let path = Path::new(remote);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    match fs::canonicalize(&absolute) {
        Ok(path) => Ok(path.to_string_lossy().into_owned()),
        Err(_) => Ok(lexically_normalize(&absolute)
            .to_string_lossy()
            .into_owned()),
    }
}

fn lexically_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            component => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn configure_cache(cache: &Path) -> Result<()> {
    cache_git_command(cache, &["config", "gc.auto", "0"])?;
    cache_git_command(cache, &["config", "maintenance.auto", "false"])?;
    configure_git_pack_settings(|key, value| cache_git_command(cache, &["config", key, value]))?;
    Ok(())
}

fn configure_git_pack_settings(mut configure: impl FnMut(&str, &str) -> Result<()>) -> Result<()> {
    for (key, value) in [
        ("core.compression", "0"),
        ("core.looseCompression", "0"),
        ("pack.compression", "0"),
        ("pack.window", "0"),
        ("pack.depth", "0"),
        ("core.bigFileThreshold", "1m"),
    ] {
        configure(key, value)?;
    }
    Ok(())
}

/// Why a carrier fetch failed. Only a failure while the remote is reachable
/// can come from the local cache, so only that one justifies a corruption
/// check.
enum FetchError {
    Remote(anyhow::Error),
    Local(anyhow::Error),
}

impl FetchError {
    fn into_inner(self) -> anyhow::Error {
        match self {
            Self::Remote(error) | Self::Local(error) => error,
        }
    }
}

fn fetch_carrier_branch(
    cache: &Path,
    remote: &str,
    branch: &str,
    trusted_local: bool,
) -> std::result::Result<Option<String>, FetchError> {
    let remote_ref = format!("refs/heads/{branch}");
    let refspec = format!("+{remote_ref}:{CARRIER_CACHE_FETCH_REF}");
    let fetch = cache_transport_output(
        cache,
        &["fetch", "--quiet", "--no-tags", remote, &refspec],
        trusted_local,
    )
    .map_err(FetchError::Local)?;
    if fetch.status.success() {
        return git_rev_parse(cache, CARRIER_CACHE_FETCH_REF).map_err(FetchError::Local);
    }

    let ls_remote = cache_transport_output(
        cache,
        &["ls-remote", "--heads", remote, &remote_ref],
        trusted_local,
    )
    .and_then(|output| {
        if !output.status.success() {
            bail!("git ls-remote carrier branch failed ({})", output.status)
        }
        Ok(output)
    })
    .map_err(|error| {
        FetchError::Remote(error.context(format!(
            "git fetch carrier branch failed ({})",
            fetch.status
        )))
    })?;
    if String::from_utf8_lossy(&ls_remote.stdout).trim().is_empty() {
        cache_git_output(cache, &["update-ref", "-d", CARRIER_CACHE_FETCH_REF])
            .and_then(|output| {
                ensure_git_success(&output, "git update-ref delete missing carrier branch")
            })
            .map_err(FetchError::Local)?;
        return Ok(None);
    }
    Err(FetchError::Local(anyhow::anyhow!(
        "git fetch carrier branch failed ({})",
        fetch.status
    )))
}

fn remote_has_branch(
    cache: &Path,
    remote: &str,
    branch: &str,
    trusted_local: bool,
) -> Result<bool> {
    let output = cache_transport_output(
        cache,
        &[
            "ls-remote",
            "--heads",
            remote,
            &format!("refs/heads/{branch}"),
        ],
        trusted_local,
    )?;
    if !output.status.success() {
        bail!("git ls-remote carrier branches failed ({})", output.status)
    }
    Ok(!output.stdout.is_empty())
}

fn create_carrier_checkout(
    checkout: &Path,
    cache: &Path,
    remote: &str,
    branch: &str,
    base_commit: &Option<String>,
) -> Result<()> {
    let _timer = trace::Span::new("carrier_checkout_git_setup");
    let output = GitRepository::owned_work_tree(checkout)
        .git()
        .args(["init", "--quiet"])
        .output()?;
    ensure_git_success(&output, "git init carrier checkout")?;
    fs::create_dir_all(checkout.join(".git/info"))?;
    fs::write(
        checkout.join(".git/info/attributes"),
        CARRIER_STAGING_ATTRIBUTES,
    )?;
    let cache_objects = cache.join("objects");
    let cache_objects = cache_objects
        .to_str()
        .context("carrier cache object path is not UTF-8")?;
    if cache_objects.contains('\n') {
        bail!("carrier cache object path contains a newline")
    }
    fs::write(
        checkout.join(".git/objects/info/alternates"),
        format!("{cache_objects}\n"),
    )?;
    git_command(checkout, &["config", "gc.auto", "0"])?;
    git_command(checkout, &["config", "maintenance.auto", "false"])?;
    configure_git_pack_settings(|key, value| git_command(checkout, &["config", key, value]))?;
    git_command(checkout, &["remote", "add", "origin", remote])?;

    let remote_ref = format!("refs/remotes/origin/{branch}");
    match base_commit {
        Some(commit) => {
            ensure_carrier_index_budget(
                checkout,
                &["ls-tree", "-r", "-t", "-z", "--name-only", commit],
            )?;
            git_command(checkout, &["update-ref", &remote_ref, commit])?;
            let local_ref = format!("refs/heads/{branch}");
            git_command(checkout, &["update-ref", &local_ref, commit])?;
            git_command(checkout, &["symbolic-ref", "HEAD", &local_ref])?;
            git_command(checkout, &["read-tree", commit])?;
        }
        None => {
            git_command(checkout, &["checkout", "--quiet", "--orphan", branch])?;
        }
    }
    fs::write(checkout.join(".gitattributes"), CARRIER_ATTRIBUTES)?;
    Ok(())
}

/// Returns how many entries the listing holds.
fn ensure_carrier_index_budget(repo: &Path, args: &[&str]) -> Result<u64> {
    let mut child = GitRepository::owned_work_tree(repo)
        .git()
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdout = child.stdout.take().context("open carrier index listing")?;
    let mut buffer = [0_u8; 8192];
    let mut bytes = 0_u64;
    let mut entries = 0_u64;
    let result = (|| -> Result<()> {
        loop {
            let read = stdout.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            bytes += read as u64;
            entries += buffer[..read].iter().filter(|byte| **byte == 0).count() as u64;
            if bytes > MAX_CARRIER_INDEX_PATH_BYTES || entries > MAX_CARRIER_INDEX_ENTRIES {
                bail!(BudgetExhausted(
                    "carrier tree index budget exhausted".to_owned()
                ))
            }
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    drop(stdout);
    let status = child.wait();
    result?;
    if !status?.success() {
        bail!("git carrier index listing failed")
    }
    Ok(entries)
}

/// `None` when `reference` names nothing; any other Git failure is an error.
fn git_rev_parse(repo: &Path, reference: &str) -> Result<Option<String>> {
    let output = GitRepository::owned_work_tree(repo)
        .git()
        .args(["rev-parse", "--verify", "--quiet", reference])
        .output()?;
    match output.status.code() {
        Some(0) => Ok(Some(String::from_utf8(output.stdout)?.trim().to_owned())),
        Some(1) => Ok(None),
        _ => {
            ensure_git_success(&output, &format!("git rev-parse {reference}"))?;
            unreachable!("a failed rev-parse is an error")
        }
    }
}

fn cache_git_command(cache: &Path, args: &[&str]) -> Result<()> {
    let output = cache_git_output(cache, args)?;
    ensure_git_success(&output, &format!("git {}", args.join(" ")))
}

fn cache_git_output(cache: &Path, args: &[&str]) -> Result<std::process::Output> {
    Ok(GitRepository::owned_git_dir(cache)
        .git()
        .args(args)
        .output()?)
}

fn read_carrier_file_at(cache: &Path, commit: &str, name: &str, max_bytes: u64) -> Result<Bounded> {
    let listing = cache_git_output(cache, &["ls-tree", "-z", commit, "--", name])?;
    ensure_git_success(&listing, "list fetched carrier root files")?;
    if listing.stdout.is_empty() {
        return Ok(Bounded::Absent);
    }
    let entry = listing
        .stdout
        .strip_suffix(&[0])
        .context("fetched carrier root file entry is not terminated")?;
    let separator = entry
        .iter()
        .position(|byte| *byte == b'\t')
        .context("fetched carrier root file entry is malformed")?;
    let (metadata, listed_name) = (&entry[..separator], &entry[separator + 1..]);
    if listed_name != name.as_bytes() {
        return Ok(Bounded::Absent);
    }
    let mut fields = metadata.split(|byte| byte.is_ascii_whitespace());
    let mode = fields.next().context("carrier file mode is missing")?;
    let kind = fields.next().context("carrier file type is missing")?;
    let object_id = fields.next().context("carrier file object ID is missing")?;
    if fields.next().is_some() {
        bail!("fetched carrier root file entry has extra fields")
    }
    if kind != b"blob" || mode != b"100644" {
        return Ok(Bounded::NotRegular);
    }
    let object_id =
        std::str::from_utf8(object_id).context("carrier file object ID is not UTF-8")?;
    let repo = GitRepository::owned_git_dir(cache);
    let mut check = CatFile::batch_check(&repo)?;
    let checked = check.request(object_id)?;
    check.finish()?;
    let (checked_id, size) = match checked {
        BatchHeader::Missing => bail!("fetched carrier root file object is missing"),
        BatchHeader::Object { kind, .. } if kind != GitObjectType::Blob => {
            return Ok(Bounded::NotRegular);
        }
        BatchHeader::Object { id, size, .. } => (id, size),
    };
    if checked_id != object_id {
        bail!("fetched carrier root file object ID changed while checking")
    }
    if size > max_bytes {
        return Ok(Bounded::Oversized);
    }

    let mut cat = CatFile::batch(&repo)?;
    let (id, kind, body_size) = match cat.request(object_id)? {
        BatchHeader::Missing => bail!("fetched carrier root file object is missing"),
        BatchHeader::Object { id, kind, size } => (id, kind, size),
    };
    if kind != GitObjectType::Blob {
        return Ok(Bounded::NotRegular);
    }
    if id != checked_id || body_size != size {
        bail!("fetched carrier root file object changed while reading")
    }
    let mut content = Vec::with_capacity(size as usize);
    cat.body().take(size).read_to_end(&mut content)?;
    cat.end_body()?;
    cat.finish()?;
    if content.len() as u64 != size {
        bail!("fetched carrier root file size changed while reading")
    }
    Ok(Bounded::Within(content))
}

fn read_carrier_format_at(cache: &Path, commit: &str) -> Result<Bounded> {
    let format = read_carrier_file_at(cache, commit, "FORMAT", MAX_STORAGE_FORMAT_BYTES)?;
    if matches!(&format, Bounded::Oversized | Bounded::NotRegular) {
        bail!("carrier FORMAT is not a small regular file")
    }
    Ok(format)
}

fn read_carrier_root_files_at(cache: &Path, commit: &str) -> Result<(Bounded, Bounded)> {
    let format = read_carrier_format_at(cache, commit)?;
    let head = read_carrier_file_at(cache, commit, "HEAD", MAX_HEAD_BYTES)?;
    if matches!(&head, Bounded::Oversized | Bounded::NotRegular) {
        bail!("carrier HEAD is not a small regular file")
    }
    Ok((format, head))
}

#[cfg(test)]
fn check_carrier_format_at(cache: &Path, commit: &str, location: &str) -> Result<()> {
    let (format, head) = read_carrier_root_files_at(cache, commit)?;
    let format = match format {
        Bounded::Absent => None,
        Bounded::Within(bytes) => Some(bytes),
        Bounded::Oversized => bail!("carrier FORMAT is not a small regular file"),
        Bounded::NotRegular => bail!("carrier FORMAT is not a small regular file"),
    };
    if format.is_none()
        && matches!(&head, Bounded::Absent)
        && !matches!(
            read_carrier_file_at(cache, commit, "e2ee/HEAD", MAX_HEAD_BYTES)?,
            Bounded::Absent
        )
    {
        bail!(Unsupported(format!(
            "branch of {} holds format 4 storage; this git-remote-e2ee reads format {}",
            redact_carrier_address(location),
            crate::FORMAT_VERSION
        )))
    }
    check_storage_format(
        location,
        format.as_deref(),
        !matches!(head, Bounded::Absent),
    )
}

#[cfg(test)]
fn read_carrier_head_at(cache: &Path, commit: &str, location: &str) -> Result<Option<String>> {
    check_carrier_format_at(cache, commit, location)?;
    StoredHead::from_bounded(read_carrier_file_at(cache, commit, "HEAD", MAX_HEAD_BYTES)?)
        .map(|head| head.parse())
        .transpose()
}

#[cfg(test)]
fn carrier_head_confirms_publication(
    cache: &Path,
    carrier_commit: &str,
    candidate_manifest: &str,
) -> Result<bool> {
    Ok(
        read_carrier_head_at(cache, carrier_commit, "carrier")?.as_deref()
            == Some(candidate_manifest),
    )
}

fn cache_transport_output(
    cache: &Path,
    args: &[&str],
    trusted_local: bool,
) -> Result<std::process::Output> {
    Ok(GitRepository::owned_git_dir(cache)
        .transport(trusted_local)
        .args(args)
        .output()?)
}

fn ensure_git_success(output: &std::process::Output, action: &str) -> Result<()> {
    if !output.status.success() {
        bail!(
            "{} failed: {}",
            safe_diagnostic(action),
            safe_diagnostic(String::from_utf8_lossy(&output.stderr).trim())
        )
    }
    Ok(())
}

fn git_command(repo: &Path, args: &[&str]) -> Result<()> {
    let output = GitRepository::owned_work_tree(repo)
        .git()
        .args(args)
        .output()?;
    if !output.status.success() {
        if args.starts_with(&["remote", "add"]) {
            bail!("git remote add carrier failed ({})", output.status)
        }
        bail!(
            "git {} failed: {}",
            args.iter()
                .map(|arg| redact_carrier_address(arg))
                .collect::<Vec<_>>()
                .join(" "),
            safe_diagnostic_with_args(String::from_utf8_lossy(&output.stderr).trim(), args)
        )
    }
    Ok(())
}

fn stage_carrier_checkout(repo: &Path, object_directory: &Path) -> Result<()> {
    fn collect(root: &Path, path: &Path, output: &mut Vec<u8>) -> Result<()> {
        let entry = fs::symlink_metadata(path)?;
        if entry.file_type().is_dir() {
            for child in fs::read_dir(path)? {
                collect(root, &child?.path(), output)?;
            }
        } else if entry.file_type().is_file() {
            let relative = path
                .strip_prefix(root)?
                .to_str()
                .context("carrier checkout path is not UTF-8")?;
            if relative.contains('\n') || relative.contains('\0') {
                bail!("carrier checkout path contains a forbidden character")
            }
            output.extend_from_slice(relative.as_bytes());
            output.push(0);
        } else {
            bail!("carrier checkout contains a non-regular staged path")
        }
        Ok(())
    }

    let mut paths = Vec::new();
    for name in CARRIER_ROOT_ENTRIES {
        let path = repo.join(name);
        if path.exists() {
            collect(repo, &path, &mut paths)?;
        }
    }
    if paths.is_empty() {
        bail!("carrier publication has no staged files")
    }
    git_command_with_object_directory_input(
        repo,
        object_directory,
        &["add", "-A", "--pathspec-from-file=-", "--pathspec-file-nul"],
        &paths,
    )
}

/// Runs a plumbing command that writes objects into the carrier cache and
/// returns its trimmed output. Carrier commits are written this way, with a
/// fixed identity, so user hooks, signing, and identity never apply.
fn git_text_with_object_directory(
    repo: &Path,
    object_directory: &Path,
    args: &[&str],
) -> Result<String> {
    let (name, email) = CARRIER_IDENTITY;
    let mut command = GitRepository::owned_work_tree(repo).git();
    command
        .env("GIT_OBJECT_DIRECTORY", object_directory)
        .env("GIT_AUTHOR_NAME", name)
        .env("GIT_AUTHOR_EMAIL", email)
        .env("GIT_COMMITTER_NAME", name)
        .env("GIT_COMMITTER_EMAIL", email);
    if args.first() == Some(&"commit-tree") {
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let date = format!("{timestamp} +0000");
        command
            .env("GIT_AUTHOR_DATE", &date)
            .env("GIT_COMMITTER_DATE", &date);
    }
    let output = command.args(args).output()?;
    ensure_git_success(&output, &format!("git {}", args.join(" ")))?;
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn git_command_with_object_directory_input(
    repo: &Path,
    object_directory: &Path,
    args: &[&str],
    input: &[u8],
) -> Result<()> {
    let mut child = GitRepository::owned_work_tree(repo)
        .git()
        .env("GIT_OBJECT_DIRECTORY", object_directory)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .take()
        .context("open git pathspec stdin")?
        .write_all(input)?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.iter()
                .map(|arg| redact_carrier_address(arg))
                .collect::<Vec<_>>()
                .join(" "),
            safe_diagnostic_with_args(String::from_utf8_lossy(&output.stderr).trim(), args)
        )
    }
    Ok(())
}

/// The last lines of the outer push's stderr, which name the host's reason
/// (size limits, authentication, HTTP errors) a user needs to act on.
fn carrier_push_stderr_tail(stderr: &[u8], remote: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let tail = lines[lines.len().saturating_sub(4)..].join(" | ");
    if tail.is_empty() {
        return "no error output".to_owned();
    }
    safe_diagnostic_with_args(&tail, &[remote])
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    use super::*;

    #[test]
    fn carrier_push_failure_names_the_hosts_reason_without_credentials() {
        let remote = "https://user:secret-token@github.example/owner/repo.git";
        let stderr = format!(
            "Enumerating objects: 3\nerror: RPC failed; HTTP 400 curl 22\nfatal: unable to access '{remote}'\n\u{1b}[31mremote: size limit\n"
        );
        let tail = carrier_push_stderr_tail(stderr.as_bytes(), remote);
        assert!(tail.contains("RPC failed; HTTP 400"), "{tail}");
        assert!(tail.contains("size limit"), "{tail}");
        assert!(!tail.contains("secret-token"), "{tail}");
        assert!(!tail.contains('\u{1b}'), "{tail}");
        assert_eq!(carrier_push_stderr_tail(b"", remote), "no error output");
    }
    use crate::crypto::object_id;

    #[test]
    fn invalid_scp_carrier_branch_does_not_echo_private_path() {
        let error = GitStorage::open("alice@host:private-token/repo.git#bad branch")
            .err()
            .unwrap();
        let diagnostic = format!("{error:#}");
        assert!(diagnostic.contains("host:[redacted]"), "{diagnostic}");
        assert!(!diagnostic.contains("private-token"));
    }

    #[test]
    fn descendant_carrier_commit_with_old_head_does_not_confirm_publication() {
        let directory = tempfile::tempdir().unwrap();
        let worktree = directory.path().join("worktree");
        let carrier = directory.path().join("carrier.git");
        fs::create_dir(&worktree).unwrap();
        run_test_git(&worktree, &["init", "-q", "-b", "main"]);
        run_test_git(&worktree, &["config", "user.name", "Publication Test"]);
        run_test_git(
            &worktree,
            &["config", "user.email", "publication@example.invalid"],
        );

        let old_manifest = object_id(b"old authenticated manifest");
        let candidate_manifest = object_id(b"candidate authenticated manifest");
        fs::write(worktree.join("HEAD"), format!("{old_manifest}\n")).unwrap();
        fs::write(worktree.join("FORMAT"), STORAGE_FORMAT).unwrap();
        run_test_git(&worktree, &["add", "HEAD", "FORMAT"]);
        run_test_git(&worktree, &["commit", "-q", "-m", "base"]);
        fs::write(worktree.join("HEAD"), format!("{candidate_manifest}\n")).unwrap();
        run_test_git(&worktree, &["commit", "-qam", "candidate publication"]);
        let candidate_commit = run_test_git(&worktree, &["rev-parse", "HEAD"]);
        fs::write(worktree.join("HEAD"), format!("{old_manifest}\n")).unwrap();
        run_test_git(&worktree, &["commit", "-qam", "descendant with old head"]);
        let latest_commit = run_test_git(&worktree, &["rev-parse", "HEAD"]);

        let clone = std::process::Command::new("git")
            .args(["clone", "--bare"])
            .arg(&worktree)
            .arg(&carrier)
            .output()
            .unwrap();
        assert!(
            clone.status.success(),
            "git clone --bare: {}",
            String::from_utf8_lossy(&clone.stderr)
        );

        assert!(
            run_test_git(
                &worktree,
                &[
                    "merge-base",
                    "--is-ancestor",
                    &candidate_commit,
                    &latest_commit,
                ],
            )
            .is_empty()
        );
        assert!(
            carrier_head_confirms_publication(&carrier, &candidate_commit, &candidate_manifest)
                .unwrap()
        );
        assert!(
            !carrier_head_confirms_publication(&carrier, &latest_commit, &candidate_manifest)
                .unwrap()
        );
    }

    #[test]
    fn carrier_confirmation_requires_a_supported_format_in_fetched_state() {
        for format in [None, Some(b"git-remote-e2ee storage 99\n".as_slice())] {
            let directory = tempfile::tempdir().unwrap();
            let worktree = directory.path().join("worktree");
            let carrier = directory.path().join("carrier.git");
            fs::create_dir(&worktree).unwrap();
            run_test_git(&worktree, &["init", "-q", "-b", "main"]);
            run_test_git(&worktree, &["config", "user.name", "Publication Test"]);
            run_test_git(
                &worktree,
                &["config", "user.email", "publication@example.invalid"],
            );
            let candidate_manifest = object_id(b"candidate manifest");
            fs::write(worktree.join("HEAD"), format!("{candidate_manifest}\n")).unwrap();
            if let Some(format) = format {
                fs::write(worktree.join("FORMAT"), format).unwrap();
                run_test_git(&worktree, &["add", "HEAD", "FORMAT"]);
            } else {
                run_test_git(&worktree, &["add", "HEAD"]);
            }
            run_test_git(&worktree, &["commit", "-q", "-m", "carrier"]);
            let commit = run_test_git(&worktree, &["rev-parse", "HEAD"]);
            let clone = std::process::Command::new("git")
                .args(["clone", "--bare"])
                .arg(&worktree)
                .arg(&carrier)
                .output()
                .unwrap();
            assert!(
                clone.status.success(),
                "git clone --bare: {}",
                String::from_utf8_lossy(&clone.stderr)
            );

            let result = carrier_head_confirms_publication(&carrier, &commit, &candidate_manifest);
            assert!(result.is_err(), "unsupported carrier FORMAT confirmed HEAD");
        }
    }

    #[test]
    fn carrier_head_rejects_a_tag_object_in_the_tree() {
        let directory = tempfile::tempdir().unwrap();
        let worktree = directory.path().join("worktree");
        let carrier = directory.path().join("carrier.git");
        fs::create_dir(&worktree).unwrap();
        run_test_git(&worktree, &["init", "-q", "-b", "main"]);
        run_test_git(&worktree, &["config", "user.name", "Publication Test"]);
        run_test_git(
            &worktree,
            &["config", "user.email", "publication@example.invalid"],
        );

        fs::write(worktree.join("FORMAT"), STORAGE_FORMAT).unwrap();
        let format_blob = run_test_git(&worktree, &["hash-object", "-w", "FORMAT"]);
        run_test_git(
            &worktree,
            &["tag", "-a", "format-tag", "-m", "tagged blob", &format_blob],
        );
        let tag_object = run_test_git(&worktree, &["rev-parse", "refs/tags/format-tag"]);
        run_test_git(
            &worktree,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100644",
                &format_blob,
                "FORMAT",
            ],
        );
        run_test_git(
            &worktree,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100644",
                &tag_object,
                "HEAD",
            ],
        );
        let tree = run_test_git(&worktree, &["write-tree"]);
        let commit = run_test_git(&worktree, &["commit-tree", &tree, "-m", "carrier"]);
        run_test_git(&worktree, &["update-ref", "refs/heads/head-tag", &commit]);
        let head_entry = run_test_git(&worktree, &["ls-tree", &commit, "--", "HEAD"]);
        assert!(
            head_entry.contains(" blob "),
            "unexpected HEAD tree entry: {head_entry}"
        );
        let candidate_manifest = "a".repeat(64);
        fs::write(worktree.join("HEAD"), format!("{candidate_manifest}\n")).unwrap();
        let head_blob = run_test_git(&worktree, &["hash-object", "-w", "HEAD"]);
        run_test_git(
            &worktree,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100644",
                &head_blob,
                "HEAD",
            ],
        );
        run_test_git(
            &worktree,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "100755",
                &format_blob,
                "FORMAT",
            ],
        );
        let format_tree = run_test_git(&worktree, &["write-tree"]);
        let format_commit = run_test_git(
            &worktree,
            &["commit-tree", &format_tree, "-m", "executable format"],
        );
        run_test_git(
            &worktree,
            &["update-ref", "refs/heads/main", &format_commit],
        );
        run_test_git(
            directory.path(),
            &[
                "clone",
                "--bare",
                worktree.to_str().unwrap(),
                carrier.to_str().unwrap(),
            ],
        );

        assert!(matches!(
            read_carrier_file_at(&carrier, &commit, "HEAD", MAX_HEAD_BYTES).unwrap(),
            Bounded::NotRegular
        ));
        assert!(
            carrier_head_confirms_publication(&carrier, &commit, &candidate_manifest).is_err(),
            "tree entry pointing at an annotated tag confirmed a carrier HEAD"
        );
        assert!(matches!(
            read_carrier_file_at(&carrier, &format_commit, "FORMAT", MAX_STORAGE_FORMAT_BYTES)
                .unwrap(),
            Bounded::NotRegular
        ));
        assert!(
            check_carrier_format_at(&carrier, &format_commit, "carrier").is_err(),
            "executable FORMAT confirmed the fetched carrier commit"
        );
    }

    fn run_test_git(repository: &Path, args: &[&str]) -> String {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(repository)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    struct PartialWriteSink {
        published: Arc<AtomicBool>,
    }

    impl Write for PartialWriteSink {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            Ok(data.len().min(3))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl ObjectStageSink for PartialWriteSink {
        fn publish(self, _id: &str) -> Result<()> {
            self.published.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn object_stage_validates_all_written_bytes_before_publishing() {
        let data = b"partial writes must all contribute to the staged object hash";
        let published = Arc::new(AtomicBool::new(false));
        let mut stage = ValidatingObjectStage::wrap(
            PartialWriteSink {
                published: Arc::clone(&published),
            },
            ObjectKind::Pack,
        );
        stage.write_all(data).unwrap();
        stage.finish(&object_id(data)).unwrap();
        assert!(published.load(Ordering::Relaxed));

        let published = Arc::new(AtomicBool::new(false));
        let mut stage = ValidatingObjectStage::wrap(
            PartialWriteSink {
                published: Arc::clone(&published),
            },
            ObjectKind::Pack,
        );
        stage.write_all(data).unwrap();
        assert!(stage.finish(&object_id(b"different bytes")).is_err());
        assert!(!published.load(Ordering::Relaxed));
    }

    #[test]
    fn head_compare_and_swap_rejects_stale_writer() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FilesystemStorage::new(directory.path());
        let first = object_id(b"first");
        let second = object_id(b"second");
        storage.compare_and_swap_head(None, &first).unwrap();
        let error = storage.compare_and_swap_head(None, &second).unwrap_err();
        assert!(error.downcast_ref::<CasConflict>().is_some());
        assert_eq!(
            storage.read_head().unwrap().as_deref(),
            Some(first.as_str())
        );
    }

    #[test]
    fn concurrent_creators_have_exactly_one_winner() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Arc::new(FilesystemStorage::new(directory.path()));
        let writers = 16;
        let barrier = Arc::new(Barrier::new(writers));
        let handles: Vec<_> = (0..writers)
            .map(|writer| {
                let storage = Arc::clone(&storage);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    let candidate = object_id(format!("writer-{writer}").as_bytes());
                    barrier.wait();
                    storage
                        .compare_and_swap_head(None, &candidate)
                        .map(|_| candidate)
                })
            })
            .collect();

        let winners: Vec<_> = handles
            .into_iter()
            .filter_map(|handle| handle.join().unwrap().ok())
            .collect();
        assert_eq!(winners.len(), 1);
        assert_eq!(storage.read_head().unwrap(), Some(winners[0].clone()));
    }

    #[test]
    fn filesystem_object_stage_streams_and_validates_the_id() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FilesystemStorage::new(directory.path());
        let data = vec![0x5a; 2 * 1024 * 1024 + 3];
        let id = object_id(&data);
        let mut stage = storage.begin_object(ObjectKind::Pack).unwrap();
        for chunk in data.chunks(7777) {
            stage.write_all(chunk).unwrap();
        }
        stage.finish(&id).unwrap();
        let mut opened = storage.open_object(ObjectKind::Pack, &id).unwrap();
        let mut actual = Vec::new();
        opened.read_to_end(&mut actual).unwrap();
        assert_eq!(actual, data);

        let mut rejected = storage.begin_object(ObjectKind::Pack).unwrap();
        rejected.write_all(b"wrong id").unwrap();
        assert!(rejected.finish(&object_id(b"something else")).is_err());
    }

    #[test]
    fn buffered_object_reads_have_a_hard_limit() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FilesystemStorage::new(directory.path());
        let data = vec![1_u8; MAX_MANIFEST_BYTES as usize + 1];
        let id = object_id(&data);
        storage
            .put_object_if_absent(ObjectKind::Pack, &id, &data)
            .unwrap();
        assert!(storage.get_object(ObjectKind::Pack, &id).is_err());
    }

    #[test]
    fn carrier_chunk_sequence_is_canonical() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("00000000"), b"first").unwrap();
        fs::write(directory.path().join("00000002"), b"gap").unwrap();
        assert!(validated_chunk_paths(directory.path()).is_err());

        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("00000000"), b"only").unwrap();
        let paths = validated_chunk_paths(directory.path()).unwrap();
        assert_eq!(
            reader_id(ChunkReader {
                paths,
                next: 0,
                current: None,
                trace: trace::Io::new("carrier_object_read"),
            })
            .unwrap(),
            object_id(b"only")
        );

        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("00000000")).unwrap();
        assert!(validated_chunk_paths(directory.path()).is_err());
    }

    fn initialized_storage() -> (tempfile::TempDir, FilesystemStorage) {
        let directory = tempfile::tempdir().unwrap();
        let storage = FilesystemStorage::new(directory.path());
        storage
            .compare_and_swap_head(None, &object_id(b"first"))
            .unwrap();
        (directory, storage)
    }

    fn finishes_within<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let (sender, receiver) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let _ = sender.send(work());
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .ok()
    }

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        let _ = fs::remove_file(path);
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn assert_invalid_head(storage: &FilesystemStorage, expected: StoredHead) {
        let error = storage.read_head().unwrap_err();
        assert!(
            format!("{error:#}").contains("storage HEAD is not a valid head"),
            "{error:#}"
        );
        let observed = storage.observe_head().unwrap();
        assert_eq!(observed.head_id, None);
        assert_eq!(observed.head, Some(expected));
    }

    /// Replaces HEAD with an entry no reader may accept, then checks that
    /// reads report an invalid head without blocking.
    fn assert_head_entry_is_an_invalid_observation(
        replace: impl FnOnce(&Path),
        expected: StoredHead,
    ) {
        let (directory, storage) = initialized_storage();
        replace(&directory.path().join("HEAD"));
        let storage = Arc::new(storage);

        let reader = Arc::clone(&storage);
        finishes_within(move || {
            assert_invalid_head(&reader, expected);
            reader.observe_head().unwrap();
        })
        .expect("reading an invalid HEAD must not block");
        drop(directory);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_head_is_an_invalid_observation_not_a_hang() {
        assert_head_entry_is_an_invalid_observation(make_fifo, StoredHead::NotRegular);
    }

    #[cfg(unix)]
    #[test]
    fn a_head_symlink_to_a_fifo_is_an_invalid_observation_not_a_hang() {
        assert_head_entry_is_an_invalid_observation(
            |head| {
                let fifo = head.with_file_name("elsewhere");
                make_fifo(&fifo);
                fs::remove_file(head).unwrap();
                std::os::unix::fs::symlink(&fifo, head).unwrap();
            },
            StoredHead::NotRegular,
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_head_symlink_to_a_regular_file_is_not_followed() {
        assert_head_entry_is_an_invalid_observation(
            |head| {
                let target = head.with_file_name("elsewhere");
                fs::write(&target, format!("{}\n", object_id(b"first"))).unwrap();
                fs::remove_file(head).unwrap();
                std::os::unix::fs::symlink(&target, head).unwrap();
            },
            StoredHead::NotRegular,
        );
    }

    #[test]
    fn an_oversized_head_is_an_invalid_observation() {
        assert_head_entry_is_an_invalid_observation(
            |head| fs::write(head, vec![b'a'; MAX_HEAD_BYTES as usize + 1]).unwrap(),
            StoredHead::Oversized,
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_format_fails_instead_of_hanging() {
        let (directory, storage) = initialized_storage();
        make_fifo(&directory.path().join("FORMAT"));
        let result = finishes_within(move || format!("{:#}", storage.read_head().unwrap_err()));
        assert!(
            result
                .expect("reading a FIFO FORMAT must not block")
                .contains("not a regular file")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_pack_fails_instead_of_hanging() {
        let (directory, storage) = initialized_storage();
        let data = b"pack bytes";
        let id = object_id(data);
        let path = storage.object_path(ObjectKind::Pack, &id).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        make_fifo(&path);
        let storage = Arc::new(storage);

        let reader = Arc::clone(&storage);
        let opened = finishes_within(move || {
            reader
                .open_object(ObjectKind::Pack, &id)
                .err()
                .map(|error| error.downcast_ref::<ObjectUnavailable>().is_some())
        });
        assert_eq!(opened, Some(Some(true)), "opening a FIFO pack must fail");

        let writer = Arc::clone(&storage);
        let written = finishes_within(move || {
            writer
                .put_object_if_absent(ObjectKind::Pack, &object_id(data), data)
                .is_err()
        });
        assert_eq!(written, Some(true), "verifying a FIFO pack must fail");
        drop(directory);
    }

    #[test]
    fn writers_refuse_a_manifest_readers_would_reject_before_publication() {
        let (directory, storage) = initialized_storage();
        let head = storage.read_head().unwrap();
        let data = vec![7_u8; MAX_MANIFEST_BYTES as usize + 1];
        let id = object_id(&data);
        let error = storage
            .put_object_if_absent(ObjectKind::Manifest, &id, &data)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("manifest object exceeds"),
            "{error:#}"
        );
        assert!(
            !storage
                .object_path(ObjectKind::Manifest, &id)
                .unwrap()
                .exists()
        );
        assert_eq!(storage.read_head().unwrap(), head);
        let manifests = directory.path().join("manifests");
        assert_eq!(fs::read_dir(manifests).unwrap().count(), 0);
        drop(directory);
    }

    #[test]
    fn object_ids_must_be_lowercase_hex() {
        validate_id(&"ab".repeat(32)).unwrap();
        assert!(validate_id(&"AB".repeat(32)).is_err());
    }

    fn checkout_git(root: &Path, args: &[&str]) -> String {
        let output = GitRepository::owned_work_tree(root)
            .git()
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn a_failed_carrier_listing_is_an_error_not_a_missing_copy() {
        let checkout = tempfile::tempdir().unwrap();
        checkout_git(checkout.path(), &["init", "--quiet"]);
        fs::write(checkout.path().join("FORMAT"), STORAGE_FORMAT).unwrap();
        checkout_git(checkout.path(), &["add", "FORMAT"]);
        let tree = checkout_git(checkout.path(), &["write-tree"]);
        let commit = checkout_git(
            checkout.path(),
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@invalid",
                "commit-tree",
                "-m",
                "carrier",
                &tree,
            ],
        );
        let storage = GitStorage {
            checkout,
            location: "unused".to_owned(),
            remote: "unused".to_owned(),
            branch: "main".to_owned(),
            trusted_local: false,
            format_4_branch: false,
            state: Mutex::new(GitStorageState { base_commit: None }),
            poisoned: AtomicBool::new(false),
            manifest_listings: Mutex::new(None),
            pack_listings: Mutex::new(None),
        };
        let id = "ab".repeat(32);
        let read = |commit: &str| {
            storage.read_copy_at(commit, ObjectKind::Manifest, &id, u64::MAX, |_, _| Ok(()))
        };

        assert!(!read(&commit).unwrap(), "an absent copy is not an error");
        let unknown_commit = "1".repeat(40);
        assert!(
            read(&unknown_commit).is_err(),
            "git ls-tree failing on an unreadable commit must not read as an absent copy"
        );
    }

    #[test]
    fn cached_carrier_listings_preserve_valid_malformed_and_absent_results() {
        let checkout = tempfile::tempdir().unwrap();
        checkout_git(checkout.path(), &["init", "--quiet"]);
        let id = "ab".repeat(32);
        let manifest = checkout.path().join(format!("manifests/ab/{id}/00000000"));
        let pack = checkout.path().join(format!("packs/ab/{id}/00000001"));
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::create_dir_all(pack.parent().unwrap()).unwrap();
        fs::write(manifest, b"manifest").unwrap();
        fs::write(pack, b"pack").unwrap();
        checkout_git(checkout.path(), &["add", "manifests", "packs"]);
        let tree = checkout_git(checkout.path(), &["write-tree"]);
        let commit = checkout_git(
            checkout.path(),
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@invalid",
                "commit-tree",
                "-m",
                "carrier",
                &tree,
            ],
        );
        let storage = GitStorage {
            checkout,
            location: "unused".to_owned(),
            remote: "unused".to_owned(),
            branch: "main".to_owned(),
            trusted_local: false,
            format_4_branch: false,
            state: Mutex::new(GitStorageState {
                base_commit: Some(commit.clone()),
            }),
            poisoned: AtomicBool::new(false),
            manifest_listings: Mutex::new(None),
            pack_listings: Mutex::new(None),
        };
        assert!(matches!(
            storage.chunk_entries_at(&commit, ObjectKind::Manifest, &id).unwrap(),
            CarrierListing::Chunks(chunks) if chunks.len() == 1
        ));
        assert!(matches!(
            storage
                .chunk_entries_at(&commit, ObjectKind::Pack, &id)
                .unwrap(),
            CarrierListing::Malformed(_)
        ));
        assert!(matches!(
            storage
                .chunk_entries_at(&commit, ObjectKind::Pack, &"cd".repeat(32))
                .unwrap(),
            CarrierListing::Absent
        ));
    }
}
