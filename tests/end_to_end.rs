use git_remote_e2ee::gitcmd::GitRepository;
mod support;
use support::PushRef;

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use anyhow::Result;
use base64::Engine;
use git_remote_e2ee::crypto::{KeyFile, object_id, random_key};
use git_remote_e2ee::error::PublicationUnknown;
use git_remote_e2ee::manifest::{
    Manifest, ManifestAuthorization, PackDescriptor, open_manifest, peek_manifest_header,
    seal_manifest, unwrap_generation_key, verify_manifest, wrap_predecessor_key,
};
use git_remote_e2ee::policy::{DeviceRoles, PolicyState};
use git_remote_e2ee::repository::{
    EncryptedRepository, PushMode, PushRejection, RecoveryClass, RefChange, RefOutcome, RefPush,
};
use git_remote_e2ee::storage::{
    AmbiguousPublication, CasConflict, FilesystemStorage, HeadPublicationFailure,
    HeadPublicationResult, ObjectKind, ObjectStage, RecoveryCommit, RecoveryHistory, Storage,
};
use std::sync::Mutex;

#[derive(Clone)]
struct BarrierStorage {
    inner: FilesystemStorage,
    armed: Arc<AtomicBool>,
    reads: Arc<AtomicUsize>,
    barrier: Arc<Barrier>,
}

type AmbiguousAction = Box<dyn FnOnce(&FilesystemStorage, Option<&str>, &str) + Send>;
type PublicationAttempts = Arc<Mutex<Vec<(String, Option<String>)>>>;

struct AmbiguousStorage {
    inner: FilesystemStorage,
    before_result: Mutex<Option<AmbiguousAction>>,
    attempts: PublicationAttempts,
}

impl Storage for AmbiguousStorage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> Result<Option<String>> {
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()> {
        self.inner.compare_and_swap_head(expected, next)
    }

    fn publish_head(&self, expected: Option<&str>, next: &str) -> HeadPublicationResult {
        let Some(action) = self.before_result.lock().unwrap().take() else {
            return self.inner.publish_head(expected, next);
        };
        self.attempts
            .lock()
            .unwrap()
            .push((next.to_owned(), expected.map(ToOwned::to_owned)));
        action(&self.inner, expected, next);
        Err(HeadPublicationFailure::Ambiguous(
            AmbiguousPublication::new(
                next,
                expected,
                anyhow::anyhow!(
                    "simulated git push --porcelain response: !\trefs/heads/main:refs/heads/main\t[rejected] (fetch first)"
                ),
            ),
        ))
    }
}

#[derive(Clone)]
struct OverBudgetHistoryStorage {
    inner: FilesystemStorage,
}

impl Storage for OverBudgetHistoryStorage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> Result<Option<String>> {
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()> {
        self.inner.compare_and_swap_head(expected, next)
    }

    fn recovery_history(
        &self,
        max_commits: usize,
        _max_manifest_bytes: u64,
        _max_candidates: usize,
    ) -> Result<Option<RecoveryHistory>> {
        Ok(Some(RecoveryHistory {
            commits: (0..=max_commits)
                .map(|index| RecoveryCommit {
                    commit_id: format!("commit-{index}"),
                    head_id: self.inner.read_head().unwrap(),
                })
                .collect(),
            manifests: Default::default(),
            manifest_bytes_read: 0,
        }))
    }
}

/// Serves a fixed carrier-like outer history over directory storage.
#[derive(Clone)]
struct FixedHistoryStorage {
    inner: FilesystemStorage,
    heads: Vec<String>,
    manifests: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone)]
struct CountingManifestStorage {
    inner: FilesystemStorage,
    reads: Arc<AtomicUsize>,
}

impl Storage for CountingManifestStorage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>> {
        if matches!(kind, ObjectKind::Manifest) {
            self.reads.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> Result<Option<String>> {
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()> {
        self.inner.compare_and_swap_head(expected, next)
    }
}

#[test]
fn returning_client_authenticates_only_the_new_manifest_segment() {
    let temporary = tempfile::tempdir().unwrap();
    let reads = Arc::new(AtomicUsize::new(0));
    let owner = KeyFile::generate();
    let repository = EncryptedRepository::new(
        CountingManifestStorage {
            inner: FilesystemStorage::new(temporary.path().join("storage")),
            reads: reads.clone(),
        },
        owner.clone(),
        temporary.path().join("state"),
    );
    repository.initialize("owner").unwrap();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    repository
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    reads.store(0, Ordering::SeqCst);
    repository.list_devices().unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[test]
fn import_after_list_reads_only_the_unimported_generations() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    initialize_git(&source);
    let owner = KeyFile::generate();
    let storage = temporary.path().join("storage");
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        owner.clone(),
        support::state_dir(),
    );
    writer.initialize("owner").unwrap();
    let push = |value: &str| {
        commit(&source, value, value.trim());
        writer
            .push_ref(
                &GitRepository::open(&source).unwrap(),
                "refs/heads/main",
                RefChange::Update {
                    source: "refs/heads/main",
                    force: false,
                },
            )
            .unwrap()
    };
    push("one\n");
    let packs_before_second = pack_object_paths(&storage);
    push("two\n");
    let packs_after_second = pack_object_paths(&storage);
    let second_generation_pack = packs_after_second
        .into_iter()
        .find(|path| !packs_before_second.contains(path))
        .expect("generation two should publish a new pack");
    push("three\n");

    let checkout = GitRepository::open(&source).unwrap();
    let observed = writer.observe_manifest(&checkout).unwrap();
    assert_eq!(observed.generation, 3);
    assert_eq!(progress(&source)["imported_generation"], 3);
    assert_eq!(
        progress(&source)["verified_refs"]["refs/heads/main"],
        observed.refs["refs/heads/main"]
    );

    fs::remove_file(second_generation_pack).unwrap();
    let external = temporary.path().join("external");
    git(&source, &["clone", "-q", ".", external.to_str().unwrap()]);
    git(&external, &["config", "user.name", "E2EE Git Test"]);
    git(
        &external,
        &["config", "user.email", "git-remote-e2ee@example.invalid"],
    );
    commit(&external, "four\n", "four");
    let external_writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        owner,
        temporary.path().join("external-state"),
    );
    external_writer
        .push_ref(
            &GitRepository::open(&external).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();

    let latest = writer.fetch_into(&checkout, "e2ee").unwrap();
    assert_eq!(latest.generation, 4);
    assert_eq!(
        git(&source, &["show", "refs/remotes/e2ee/main:note.md"]),
        "four"
    );
}

fn pack_object_paths(root: &Path) -> Vec<std::path::PathBuf> {
    fs::read_dir(root.join("packs"))
        .unwrap()
        .flat_map(|prefix| fs::read_dir(prefix.unwrap().path()).unwrap())
        .map(|entry| entry.unwrap().path())
        .collect()
}

#[test]
fn anchorless_floor_from_an_earlier_release_is_checked_and_upgraded() {
    let temporary = tempfile::tempdir().unwrap();
    let state = temporary.path().join("state");
    let owner = KeyFile::generate();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(temporary.path().join("storage")),
        owner.clone(),
        &state,
    );
    let genesis = repository.initialize("owner").unwrap();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    repository
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    let floor_path = state.join(&owner.repository_root).join("continuity.json");
    let current: serde_json::Value =
        serde_json::from_slice(&fs::read(&floor_path).unwrap()).unwrap();
    let write_v1 = |head_id: &serde_json::Value, generation: &serde_json::Value| {
        let v1 = serde_json::json!({
            "format_version": 1,
            "repository_root": current["repository_root"],
            "head_id": head_id,
            "generation": generation,
            "policy_generation": current["policy_generation"],
        });
        fs::write(&floor_path, serde_json::to_vec(&v1).unwrap()).unwrap();
    };

    write_v1(&current["head_id"], &current["generation"]);
    repository.list_devices().unwrap();
    let upgraded: serde_json::Value =
        serde_json::from_slice(&fs::read(&floor_path).unwrap()).unwrap();
    assert_eq!(upgraded["format_version"], 3);
    assert_eq!(upgraded["floor_id"].as_str().unwrap().len(), 32);
    assert_eq!(upgraded["head_id"], current["head_id"]);
    assert!(upgraded["anchor_manifest"].is_object());
    assert!(upgraded["anchor_policy"].is_array());

    // A v1 floor that pins a head storage no longer reaches is still a fork.
    write_v1(&serde_json::json!("f".repeat(64)), &current["generation"]);
    assert!(repository.list_devices().is_err());
    write_v1(&serde_json::json!(genesis), &serde_json::json!(0));
    repository.list_devices().unwrap();
}

impl Storage for FixedHistoryStorage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> Result<Option<String>> {
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()> {
        self.inner.compare_and_swap_head(expected, next)
    }

    fn recovery_history(
        &self,
        _max_commits: usize,
        _max_manifest_bytes: u64,
        _max_candidates: usize,
    ) -> Result<Option<RecoveryHistory>> {
        Ok(Some(RecoveryHistory {
            commits: self
                .heads
                .iter()
                .enumerate()
                .map(|(index, head)| RecoveryCommit {
                    commit_id: format!("commit-{index}"),
                    head_id: Some(head.clone()),
                })
                .collect(),
            manifests: self.manifests.clone(),
            manifest_bytes_read: self.manifests.values().map(Vec::len).sum::<usize>() as u64,
        }))
    }
}

/// A repository whose floor is genesis and whose storage head is malformed.
fn floor_with_malformed_head(
    temporary: &Path,
) -> (
    KeyFile,
    FilesystemStorage,
    std::path::PathBuf,
    String,
    String,
) {
    let repo = temporary.join("repo");
    initialize_git(&repo);
    let key = KeyFile::generate();
    let storage = FilesystemStorage::new(temporary.join("storage"));
    let repository = EncryptedRepository::new(storage.clone(), key.clone(), support::state_dir());
    repository.initialize("owner").unwrap();
    repository
        .fetch_into(&GitRepository::open(&repo).unwrap(), "encrypted")
        .unwrap();
    let floor = storage.read_head().unwrap().unwrap();
    let junk = b"malformed successor";
    let junk_id = object_id(junk);
    storage
        .put_object_if_absent(ObjectKind::Manifest, &junk_id, junk)
        .unwrap();
    storage
        .compare_and_swap_head(Some(&floor), &junk_id)
        .unwrap();
    (key, storage, repo, floor, junk_id)
}

/// An envelope in the field order `seal_manifest` writes, around `header`.
fn manifest_with_header(header: serde_json::Value) -> Vec<u8> {
    #[derive(serde::Serialize)]
    struct Envelope {
        header: String,
        sealed_header_ciphertext: String,
        body_ciphertext: String,
    }
    serde_json::to_vec(&Envelope {
        header: base64::engine::general_purpose::STANDARD
            .encode(serde_json::to_vec(&header).unwrap()),
        sealed_header_ciphertext: String::new(),
        body_ciphertext: String::new(),
    })
    .unwrap()
}

fn recover_report<S: Storage>(
    repository: &EncryptedRepository<S>,
    repo: &Path,
) -> Result<git_remote_e2ee::repository::RecoveryReport> {
    repository.recover(&GitRepository::open(repo).unwrap())
}

#[test]
fn recovery_budget_exhaustion_inside_candidate_discovery_is_fatal() {
    let temporary = tempfile::tempdir().unwrap();
    let (key, storage, repo, floor, junk_id) = floor_with_malformed_head(temporary.path());
    let oversized = manifest_with_header(serde_json::json!({
        "format_version": git_remote_e2ee::FORMAT_VERSION,
        "repository_root": key.repository_root,
        "generation": 1,
        "previous": floor,
        "key_commitment": "0".repeat(64),
        "generation_key_envelopes": [
            {"encapsulated_key": "", "ciphertext": "A".repeat(36 * 1024 * 1024)},
            {"encapsulated_key": "", "ciphertext": ""},
            {"encapsulated_key": "", "ciphertext": ""},
            {"encapsulated_key": "", "ciphertext": ""}
        ],
        "body_digest": "0".repeat(64),
        "sealed_header_digest": "0".repeat(64)
    }));
    let oversized_id = object_id(&oversized);
    let recovery = EncryptedRepository::new(
        FixedHistoryStorage {
            inner: storage.clone(),
            heads: vec![junk_id.clone(), oversized_id.clone(), floor.clone()],
            manifests: BTreeMap::from([(oversized_id, oversized)]),
        },
        key,
        support::state_dir(),
    );

    let error = recover_report(&recovery, &repo).unwrap_err();
    assert!(
        format!("{error:#}").contains("byte budget exhausted"),
        "{error:#}"
    );
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(junk_id.as_str())
    );
    assert_eq!(machine_floor(&repo)["head_id"], floor);
}

#[test]
fn recovery_refuses_to_skip_a_discontinuous_historical_head() {
    let temporary = tempfile::tempdir().unwrap();
    let (key, storage, repo, floor, junk_id) = floor_with_malformed_head(temporary.path());
    let foreign_storage = FilesystemStorage::new(temporary.path().join("foreign"));
    EncryptedRepository::new(
        foreign_storage.clone(),
        KeyFile::generate(),
        support::state_dir(),
    )
    .initialize("foreign")
    .unwrap();
    let foreign_id = foreign_storage.read_head().unwrap().unwrap();
    let foreign = foreign_storage
        .get_object(ObjectKind::Manifest, &foreign_id)
        .unwrap();
    let recovery = EncryptedRepository::new(
        FixedHistoryStorage {
            inner: storage.clone(),
            heads: vec![junk_id.clone(), foreign_id.clone(), floor.clone()],
            manifests: BTreeMap::from([(foreign_id.clone(), foreign)]),
        },
        key,
        support::state_dir(),
    );

    let report = recover_report(&recovery, &repo).unwrap();
    assert_eq!(report.classification, RecoveryClass::Invalid);
    let blocked = report.blocked_reason.unwrap();
    assert!(
        blocked.contains(&format!(
            "historical carrier head {foreign_id} is discontinuous"
        )),
        "{blocked}"
    );
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(junk_id.as_str())
    );
    assert_eq!(machine_floor(&repo)["head_id"], floor);
}

#[test]
fn recover_refuses_a_head_with_a_future_manifest_schema() {
    let temporary = tempfile::tempdir().unwrap();
    let (key, storage, repo, floor, junk_id) = floor_with_malformed_head(temporary.path());
    let future = manifest_with_header(serde_json::json!({
        "format_version": git_remote_e2ee::FORMAT_VERSION + 1,
        "repository_root": key.repository_root,
        "generation": 1,
        "previous": floor,
        "key_commitments": ["0".repeat(64)],
        "admin_quorum": 2,
        "generation_key_envelopes": [],
        "body_digest": "0".repeat(64)
    }));
    let future_id = object_id(&future);
    storage
        .put_object_if_absent(ObjectKind::Manifest, &future_id, &future)
        .unwrap();
    storage
        .compare_and_swap_head(Some(&junk_id), &future_id)
        .unwrap();

    let report = recover_report(
        &EncryptedRepository::new(storage.clone(), key, support::state_dir()),
        &repo,
    )
    .unwrap();
    assert_eq!(
        report.classification,
        RecoveryClass::Unsupported,
        "{}",
        report.reason
    );
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(future_id.as_str())
    );
    assert_eq!(machine_floor(&repo)["head_id"], floor);
}

impl Storage for BarrierStorage {
    fn begin_object(&self, kind: ObjectKind) -> Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> Result<Box<dyn Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> Result<Option<String>> {
        let head = self.inner.read_head()?;
        if self.armed.load(Ordering::SeqCst) && self.reads.fetch_add(1, Ordering::SeqCst) < 2 {
            self.barrier.wait();
        }
        Ok(head)
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> Result<()> {
        self.inner.compare_and_swap_head(expected, next)
    }
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn initialize_git(repo: &Path) {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    git(repo, &["config", "user.name", "E2EE Git Test"]);
    git(
        repo,
        &["config", "user.email", "git-remote-e2ee@example.invalid"],
    );
}

fn commit(repo: &Path, contents: &str, message: &str) -> String {
    fs::write(repo.join("note.md"), contents).unwrap();
    git(repo, &["add", "note.md"]);
    git(repo, &["commit", "-q", "-m", message]);
    git(repo, &["rev-parse", "HEAD"])
}

/// This machine's continuity floor for the repository `repo` is a checkout of.
fn machine_floor(repo: &Path) -> serde_json::Value {
    let directory = state_dir(repo);
    support::read_floor(directory.file_name().unwrap().to_str().unwrap())
}

fn progress(repo: &Path) -> serde_json::Value {
    let path = state_dir(repo).join("progress.json");
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn state_dir(repo: &Path) -> std::path::PathBuf {
    let entries: Vec<_> = fs::read_dir(repo.join(".git/git-remote-e2ee"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    entries.into_iter().next().unwrap()
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn shallow_push_is_rejected_before_publication_and_unshallow_recovers() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let shallow = temporary.path().join("shallow");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("encrypted");
    initialize_git(&source);
    let first = commit(&source, "first\n", "first");
    let second = commit(&source, "second\n", "second");
    git(
        temporary.path(),
        &[
            "clone",
            "--quiet",
            "--depth=1",
            &format!("file://{}", source.display()),
            shallow.to_str().unwrap(),
        ],
    );
    assert_eq!(
        git(&shallow, &["rev-parse", "--is-shallow-repository"]),
        "true"
    );
    let key = KeyFile::generate();
    let encrypted =
        EncryptedRepository::new(FilesystemStorage::new(&storage), key, support::state_dir());
    encrypted.initialize("owner").unwrap();
    let head_before = fs::read(storage.join("HEAD")).unwrap();
    let error = encrypted
        .push_ref(
            &GitRepository::open(&shallow).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap_err();
    assert!(error.to_string().contains("shallow"), "{error:#}");
    assert_eq!(fs::read(storage.join("HEAD")).unwrap(), head_before);
    assert!(encrypted.verify_ciphertext().unwrap().refs.is_empty());
    git(&shallow, &["fetch", "--unshallow"]);
    encrypted
        .push_ref(
            &GitRepository::open(&shallow).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    initialize_git(&destination);
    encrypted
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap();
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/encrypted/main"]),
        second
    );
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/encrypted/main^"]),
        first
    );
}

#[test]
fn pushes_incrementally_and_fetches_into_another_repository() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key.clone(),
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();

    let first = commit(&source, "first\n", "first");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let first_state = encrypted.verify_ciphertext().unwrap();
    assert_eq!(first_state.generation, 1);
    assert_eq!(first_state.total_pack_count, 1);

    let second = commit(&source, "second\n", "second");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let second_state = encrypted.verify_ciphertext().unwrap();
    assert_eq!(second_state.generation, 2);
    assert_eq!(second_state.total_pack_count, 2);
    assert_eq!(second_state.refs["refs/heads/main"], second);

    encrypted
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap();
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/encrypted/main"]),
        second
    );
    assert_eq!(
        git(&destination, &["show", &format!("{first}:note.md")]),
        "first"
    );
    assert_eq!(
        git(&destination, &["show", &format!("{second}:note.md")]),
        "second"
    );
}

#[test]
fn library_fetch_preserves_existing_local_tags_and_symbolic_targets() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    initialize_git(&source);
    initialize_git(&destination);
    let remote_commit = commit(&source, "remote\n", "remote");
    git(&source, &["tag", "v1"]);
    let local_commit = commit(&destination, "local\n", "local");
    git(&destination, &["tag", "v1"]);

    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(temporary.path().join("remote")),
        KeyFile::generate(),
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/tags/v1",
            RefChange::Update {
                source: "refs/tags/v1",
                force: false,
            },
        )
        .unwrap();
    let destination_repo = GitRepository::open(&destination).unwrap();
    let error = encrypted
        .fetch_into(&destination_repo, "encrypted")
        .unwrap_err();
    assert!(
        error.to_string().contains("local tag refs/tags/v1"),
        "{error:#}"
    );
    assert_eq!(
        git(&destination, &["rev-parse", "refs/tags/v1"]),
        local_commit
    );

    git(&destination, &["tag", "-d", "v1"]);
    encrypted
        .fetch_into(&destination_repo, "encrypted")
        .unwrap();
    assert_eq!(
        git(&destination, &["rev-parse", "refs/tags/v1"]),
        remote_commit
    );
    encrypted
        .fetch_into(&destination_repo, "encrypted")
        .unwrap();

    git(&destination, &["tag", "-d", "v1"]);
    git(
        &destination,
        &["symbolic-ref", "refs/tags/v1", "refs/heads/main"],
    );
    git(
        &destination,
        &["update-ref", "refs/heads/main", &remote_commit],
    );
    let error = encrypted
        .fetch_into(&destination_repo, "encrypted")
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("local tag refs/tags/v1 is symbolic"),
        "{error:#}"
    );
    assert_eq!(
        git(&destination, &["symbolic-ref", "refs/tags/v1"]),
        "refs/heads/main"
    );

    git(
        &destination,
        &["update-ref", "refs/heads/main", &local_commit],
    );
    let error = encrypted
        .fetch_into(&destination_repo, "encrypted")
        .unwrap_err();
    assert!(
        error.to_string().contains("local tag refs/tags/v1"),
        "{error:#}"
    );
    assert_eq!(git(&destination, &["rev-parse", "main"]), local_commit);
    assert_eq!(
        git(&destination, &["symbolic-ref", "refs/tags/v1"]),
        "refs/heads/main"
    );
}

#[test]
fn missing_pack_observation_does_not_advance_import_progress() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    repository.initialize("owner").unwrap();
    commit(&source, "first\n", "first");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap();
    assert_eq!(machine_floor(&destination)["generation"], 1);
    assert_eq!(progress(&destination)["imported_generation"], 1);

    commit(&source, "second\n", "second");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let (_, manifest) = repository.current_manifest().unwrap();
    let pack_id = manifest.new_packs[0].id.clone();
    let pack_path = remote_path.join("packs").join(&pack_id[..2]).join(&pack_id);
    let saved_pack = fs::read(&pack_path).unwrap();
    fs::remove_file(&pack_path).unwrap();

    let listed = repository
        .observe_manifest(&GitRepository::open(&destination).unwrap())
        .unwrap();
    assert_eq!(listed.generation, 2);
    assert_eq!(progress(&destination)["imported_generation"], 1);
    let error = repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap_err()
        .to_string();
    assert!(error.contains(&pack_id), "unexpected error: {error}");
    assert_eq!(progress(&destination)["imported_generation"], 1);

    write_stored_object(&remote_path, "packs", &pack_id, &saved_pack);
    let fetched = repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap();
    assert_eq!(fetched.generation, 2);
    assert_eq!(machine_floor(&destination)["generation"], 2);
    assert_eq!(progress(&destination)["imported_generation"], 2);
}

#[test]
fn authenticated_revocation_is_pinned_even_when_an_earlier_pack_is_missing() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);

    let owner = KeyFile::generate();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let storage = FilesystemStorage::new(&remote);
    let writer = EncryptedRepository::new(
        storage.clone(),
        owner.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    writer
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    commit(&source, "content before revocation\n", "content");
    writer
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let (pre_revocation, manifest) = writer.current_manifest().unwrap();
    let pack_id = &manifest.new_packs[0].id;

    let verify_state = temporary.path().join("verify-state");
    let import_state = temporary.path().join("import-state");
    let verifier = EncryptedRepository::new(storage.clone(), owner.clone(), verify_state.clone());
    let importer = EncryptedRepository::new(storage, owner, import_state.clone());
    assert_eq!(verifier.current_manifest().unwrap().0, pre_revocation);
    assert_eq!(importer.current_manifest().unwrap().0, pre_revocation);

    writer.revoke_device(&reader.device_id().unwrap()).unwrap();
    let (revocation, _) = writer.current_manifest().unwrap();
    fs::remove_file(remote.join("packs").join(&pack_id[..2]).join(pack_id)).unwrap();

    assert!(verifier.verify_ciphertext().is_err());
    assert!(
        importer
            .import_packs(&GitRepository::open(&destination).unwrap())
            .is_err()
    );
    for state in [&verify_state, &import_state] {
        let floor: serde_json::Value = serde_json::from_slice(
            &fs::read(state.join(&reader.repository_root).join("continuity.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(floor["head_id"], revocation);
    }
    let progress = progress(&destination);
    assert_eq!(progress["binding"]["head_id"], revocation);
    assert!(progress["imported_generation"].is_null());

    fs::write(remote.join("HEAD"), format!("{pre_revocation}\n")).unwrap();
    assert!(verifier.current_manifest().is_err());
    assert!(importer.current_manifest().is_err());
}

#[test]
fn successful_own_publication_advances_the_client_floor() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);

    let key = KeyFile::generate();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    repository.initialize("owner").unwrap();
    commit(&source, "published\n", "published");
    let head = repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();

    assert_eq!(machine_floor(&source)["head_id"], head);
    assert_eq!(machine_floor(&source)["generation"], 1);
    assert_eq!(
        progress(&source)["imported_generation"],
        serde_json::Value::Null
    );
}

#[test]
fn returning_client_fetches_multiple_offline_generations_from_deltas() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let repository =
        EncryptedRepository::new(FilesystemStorage::new(&remote), key, support::state_dir());
    repository.initialize("owner").unwrap();

    commit(&source, "one\n", "one");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap();

    for value in ["two\n", "three\n", "four\n"] {
        commit(&source, value, value.trim());
        repository
            .push_ref(
                &GitRepository::open(&source).unwrap(),
                "refs/heads/main",
                RefChange::Update {
                    source: "refs/heads/main",
                    force: false,
                },
            )
            .unwrap();
    }
    let latest = repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap();
    assert_eq!(latest.total_pack_count, 4);
    assert_eq!(
        git(&destination, &["show", "refs/remotes/e2ee/main:note.md"]),
        "four"
    );
}

/// Publishes, as the owner, a validly signed successor whose only change is
/// the text `refs/heads/main` points at. No pack accompanies it.
fn publish_signed_main_target(remote: &Path, key: &KeyFile, main_target: &str) {
    let head = fs::read_to_string(remote.join("HEAD"))
        .unwrap()
        .trim()
        .to_owned();
    let manifest_bytes = read_stored_object(remote, "manifests", &head);
    let header = peek_manifest_header(&manifest_bytes).unwrap();
    // The hedged policy signature makes a second signing of genesis a different object.
    let mut at = head.clone();
    let policy = loop {
        let bytes = read_stored_object(remote, "manifests", &at);
        let key = unwrap_generation_key(&peek_manifest_header(&bytes).unwrap(), key).unwrap();
        let opened = open_manifest(&bytes, &key).unwrap();
        if let Some(policy) = &opened.manifest().introduced_policy {
            break PolicyState::parse(policy).unwrap();
        }
        at = opened.manifest().previous.clone().unwrap();
    };
    policy.validate_genesis(&key.repository_root).unwrap();
    let current_key = unwrap_generation_key(&header, key).unwrap();
    let current = open_manifest(&manifest_bytes, &current_key).unwrap();
    verify_manifest(&current, &policy, None, &current_key).unwrap();
    let current = current.manifest().clone();

    let next_key = random_key();
    let generation = current.generation + 1;
    let mut refs = current.refs.clone();
    refs.insert("refs/heads/main".to_owned(), main_target.to_owned());
    let malicious = Manifest {
        format_version: current.format_version,
        repository_root: current.repository_root.clone(),
        generation,
        previous: Some(head.clone()),
        policy_id: policy.id.clone(),
        policy_generation: policy.body.generation,
        authorization: ManifestAuthorization::Writer,
        total_pack_count: current.total_pack_count,
        refs,
        new_packs: Vec::new(),
        predecessor_key_wrap: Some(
            wrap_predecessor_key(
                &next_key,
                &current_key,
                &current.repository_root,
                generation,
                &head,
            )
            .unwrap(),
        ),
        introduced_policy: None,
    };
    let malicious_bytes = seal_manifest(
        key,
        &policy,
        &next_key,
        ManifestAuthorization::Writer,
        malicious,
    )
    .unwrap();
    let malicious_id = object_id(&malicious_bytes);
    write_stored_object(remote, "manifests", &malicious_id, &malicious_bytes);
    fs::write(remote.join("HEAD"), format!("{malicious_id}\n")).unwrap();
}

#[test]
fn a_signed_ref_that_is_not_an_object_id_is_rejected_before_git_resolves_it() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(&remote),
        key.clone(),
        support::state_dir(),
    );
    repository.initialize("owner").unwrap();
    let published = commit(&source, "valid\n", "valid");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let destination_repo = GitRepository::open(&destination).unwrap();
    repository.fetch_into(&destination_repo, "e2ee").unwrap();
    commit(&destination, "never pushed\n", "private");
    git(&destination, &["branch", "private"]);

    // A revision expression names whatever it resolves to in each reader's
    // own repository, here a commit the reader never published.
    publish_signed_main_target(&remote, &key, "refs/heads/private");

    let error = format!(
        "{:#}",
        repository
            .fetch_into(&destination_repo, "e2ee")
            .unwrap_err()
    );
    assert!(error.contains("not a Git object ID"), "{error}");
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/e2ee/main"]),
        published
    );
    assert_eq!(machine_floor(&destination)["generation"], 1);

    let report = recover_report(&repository, &destination).unwrap();
    assert_eq!(report.classification, RecoveryClass::Invalid);
}

#[test]
fn rejected_head_evidence_escapes_controls_from_an_invalid_signed_ref() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    let key = KeyFile::generate();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(&remote),
        key.clone(),
        support::state_dir(),
    );
    repository.initialize("owner").unwrap();
    repository
        .fetch_into(&GitRepository::open(&source).unwrap(), "e2ee")
        .unwrap();
    publish_signed_main_target(&remote, &key, "refs/heads/bad\u{1b}]52;c;payload\u{7}");
    let old = serde_json::json!({
        "format_version": 1,
        "entries": [{
            "head_id": "a".repeat(64),
            "classification": "invalid",
            "reason": "old\u{1b}]52;c;payload\u{7}"
        }]
    });
    fs::write(
        state_dir(&source).join("rejected-heads.json"),
        serde_json::to_vec(&old).unwrap(),
    )
    .unwrap();

    let report = repository
        .recover(&GitRepository::open(&source).unwrap())
        .unwrap();
    assert_eq!(report.classification, RecoveryClass::Invalid);
    assert!(report.reason.contains("\\u{1b}"), "{}", report.reason);
    assert!(!report.reason.contains(['\u{1b}', '\u{7}']));
    let evidence: serde_json::Value =
        serde_json::from_slice(&fs::read(state_dir(&source).join("rejected-heads.json")).unwrap())
            .unwrap();
    let reason = evidence["entries"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("\\u{1b}"), "{reason}");
    assert!(!reason.contains(['\u{1b}', '\u{7}']));
    assert_eq!(evidence["entries"].as_array().unwrap().len(), 2);
    for entry in evidence["entries"].as_array().unwrap() {
        let reason = entry["reason"].as_str().unwrap();
        assert!(reason.contains("\\u{1b}"), "{reason}");
        assert!(!reason.contains(['\u{1b}', '\u{7}']));
    }
}

#[test]
fn storage_cannot_rename_a_signed_head_by_re_encoding_it() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&remote),
        key.clone(),
        support::state_dir(),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "one\n", "one");
    let source_repo = GitRepository::open(&source).unwrap();
    let update = RefChange::Update {
        source: "refs/heads/main",
        force: false,
    };
    let signed_head = writer
        .push_ref(&source_repo, "refs/heads/main", update)
        .unwrap();

    // Storage needs no key to re-encode the envelope around the signed parts.
    let signed = read_stored_object(&remote, "manifests", &signed_head);
    let envelope: serde_json::Value = serde_json::from_slice(&signed).unwrap();
    let re_encoded = serde_json::to_vec_pretty(&envelope).unwrap();
    let renamed_head = object_id(&re_encoded);
    assert_ne!(renamed_head, signed_head);
    write_stored_object(&remote, "manifests", &renamed_head, &re_encoded);
    fs::write(remote.join("HEAD"), format!("{renamed_head}\n")).unwrap();

    let other_machine = temporary.path().join("other-machine-state");
    let reader = EncryptedRepository::new(FilesystemStorage::new(&remote), key, &other_machine);
    let destination_repo = GitRepository::open(&destination).unwrap();
    let error = format!(
        "{:#}",
        reader.fetch_into(&destination_repo, "e2ee").unwrap_err()
    );
    assert!(error.contains("not canonically encoded"), "{error}");

    // The reader pinned nothing, so it still follows the head the writer signed.
    fs::write(remote.join("HEAD"), format!("{signed_head}\n")).unwrap();
    commit(&source, "two\n", "two");
    writer
        .push_ref(&source_repo, "refs/heads/main", update)
        .unwrap();
    let fetched = reader.fetch_into(&destination_repo, "e2ee").unwrap();
    assert_eq!(fetched.generation, 2);
}

#[test]
fn signed_unreachable_ref_is_rejected_after_pinning_its_manifest() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(&remote),
        key.clone(),
        support::state_dir(),
    );
    repository.initialize("owner").unwrap();
    commit(&source, "valid\n", "valid");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap();

    publish_signed_main_target(&remote, &key, &"1".repeat(40));

    let error = repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("does not resolve") || error.contains("missing Git objects"),
        "unexpected connectivity error: {error}"
    );
    assert_eq!(machine_floor(&destination)["generation"], 2);
    assert_eq!(progress(&destination)["imported_generation"], 1);
}

#[test]
fn ordinary_manifest_reads_bound_unauthorized_chain_work() {
    let temporary = tempfile::tempdir().unwrap();
    let owner = KeyFile::generate();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let storage = FilesystemStorage::new(temporary.path().join("remote"));
    let writer = EncryptedRepository::new(
        storage.clone(),
        owner.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    writer
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    let (mut previous, base) = writer.current_manifest().unwrap();
    let sealed_base = storage.get_object(ObjectKind::Manifest, &previous).unwrap();
    let mut previous_key =
        unwrap_generation_key(&peek_manifest_header(&sealed_base).unwrap(), &reader).unwrap();
    let opened_base = open_manifest(&sealed_base, &previous_key).unwrap();
    let policy =
        PolicyState::parse(opened_base.manifest().introduced_policy.as_deref().unwrap()).unwrap();

    let observer_state = temporary.path().join("observer-state");
    let observer = EncryptedRepository::new(storage.clone(), owner.clone(), &observer_state);
    assert_eq!(observer.current_manifest().unwrap().0, previous);
    let floor_path = observer_state
        .join(&owner.repository_root)
        .join("continuity.json");
    let original_floor = fs::read(&floor_path).unwrap();

    for generation in (base.generation + 1)..=(base.generation + 5) {
        let key = random_key();
        let manifest = Manifest {
            format_version: base.format_version,
            repository_root: base.repository_root.clone(),
            generation,
            previous: Some(previous.clone()),
            policy_id: base.policy_id.clone(),
            policy_generation: base.policy_generation,
            authorization: ManifestAuthorization::Writer,
            total_pack_count: base.total_pack_count,
            refs: BTreeMap::from([("refs/heads/main".to_owned(), "x".repeat(11 * 1024 * 1024))]),
            new_packs: Vec::new(),
            predecessor_key_wrap: Some(
                wrap_predecessor_key(
                    &key,
                    &previous_key,
                    &owner.repository_root,
                    generation,
                    &previous,
                )
                .unwrap(),
            ),
            introduced_policy: None,
        };
        let sealed = seal_manifest(
            &reader,
            &policy,
            &key,
            ManifestAuthorization::Writer,
            manifest,
        )
        .unwrap();
        assert!(sealed.len() < 16 * 1024 * 1024);
        let next = object_id(&sealed);
        storage
            .put_object_if_absent(ObjectKind::Manifest, &next, &sealed)
            .unwrap();
        storage
            .compare_and_swap_head(Some(&previous), &next)
            .unwrap();
        previous = next;
        previous_key = key;
    }

    let error = observer.current_manifest().unwrap_err();
    assert!(
        format!("{error:#}").contains("manifest chain byte budget exhausted"),
        "ordinary manifest read did not stop at the chain budget"
    );
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(previous.as_str())
    );
    assert_eq!(fs::read(floor_path).unwrap(), original_floor);
}

#[test]
fn returning_client_rejects_a_signed_chain_that_repeats_a_pack() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(&remote),
        key.clone(),
        support::state_dir(),
    );
    repository.initialize("owner").unwrap();
    commit(&source, "valid\n", "valid");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap();

    let head = fs::read_to_string(remote.join("HEAD"))
        .unwrap()
        .trim()
        .to_owned();
    let manifest_bytes = read_stored_object(&remote, "manifests", &head);
    let header = peek_manifest_header(&manifest_bytes).unwrap();
    let (policy, _) = PolicyState::genesis(&key, "owner").unwrap();
    let current_key = unwrap_generation_key(&header, &key).unwrap();
    let current = open_manifest(&manifest_bytes, &current_key)
        .unwrap()
        .manifest()
        .clone();
    let reused = current.new_packs.first().unwrap().clone();

    let next_key = random_key();
    let generation = current.generation + 1;
    let malicious = Manifest {
        format_version: current.format_version,
        repository_root: current.repository_root.clone(),
        generation,
        previous: Some(head.clone()),
        policy_id: policy.id.clone(),
        policy_generation: policy.body.generation,
        authorization: ManifestAuthorization::Writer,
        total_pack_count: current.total_pack_count + 1,
        refs: current.refs.clone(),
        new_packs: vec![PackDescriptor {
            generation,
            ordinal: 0,
            ..reused.clone()
        }],
        predecessor_key_wrap: Some(
            wrap_predecessor_key(
                &next_key,
                &current_key,
                &current.repository_root,
                generation,
                &head,
            )
            .unwrap(),
        ),
        introduced_policy: None,
    };
    let malicious_bytes = seal_manifest(
        &key,
        &policy,
        &next_key,
        ManifestAuthorization::Writer,
        malicious,
    )
    .unwrap();
    let malicious_id = object_id(&malicious_bytes);
    write_stored_object(&remote, "manifests", &malicious_id, &malicious_bytes);
    fs::write(remote.join("HEAD"), format!("{malicious_id}\n")).unwrap();

    let error = repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains(&format!("manifest chain repeats pack {}", reused.id)),
        "unexpected error: {error:#}"
    );
    assert_eq!(machine_floor(&destination)["generation"], 1);
}

#[test]
fn missing_verified_frontier_tip_forces_full_reverification() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let repository =
        EncryptedRepository::new(FilesystemStorage::new(&remote), key, support::state_dir());
    repository.initialize("owner").unwrap();
    commit(&source, "valid\n", "valid");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap();

    let state_path = state_dir(&destination).join("progress.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    state["verified_refs"]["refs/heads/main"] = serde_json::Value::String("1".repeat(40));
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();

    let manifest = repository
        .fetch_into(&GitRepository::open(&destination).unwrap(), "e2ee")
        .unwrap();
    let state: serde_json::Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(
        state["verified_refs"]["refs/heads/main"],
        manifest.refs["refs/heads/main"].as_str()
    );
}

#[test]
fn local_publication_advances_verified_frontier_before_observation() {
    const CHILD_ENV: &str = "E2EE_TEST_FRONTIER_TRACE_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "local_publication_advances_verified_frontier_before_observation",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env("GIT_REMOTE_E2EE_TRACE", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "frontier trace child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let trace = String::from_utf8_lossy(&output.stderr);
        let counters: Vec<_> = trace
            .lines()
            .filter(|line| line.contains("count=git_ref_connectivity_walk_objects"))
            .collect();
        assert_eq!(counters.len(), 1, "expected one connectivity walk: {trace}");
        assert!(
            counters[0].ends_with("value=0"),
            "the observation re-walked published history: {}",
            counters[0]
        );
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote = temporary.path().join("remote");
    initialize_git(&source);

    let key = KeyFile::generate();
    let repository =
        EncryptedRepository::new(FilesystemStorage::new(&remote), key, support::state_dir());
    repository.initialize("owner").unwrap();

    let first = commit(&source, "first\n", "first");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    assert_eq!(progress(&source)["verified_refs"]["refs/heads/main"], first);

    let observed = repository
        .observe_manifest(&GitRepository::open(&source).unwrap())
        .unwrap();
    assert_eq!(observed.refs.get("refs/heads/main"), Some(&first));

    let second = commit(&source, "second\n", "second");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    assert_eq!(
        progress(&source)["verified_refs"]["refs/heads/main"],
        second
    );
}

fn read_stored_object(root: &Path, kind: &str, id: &str) -> Vec<u8> {
    fs::read(root.join(kind).join(&id[..2]).join(id)).unwrap()
}

fn write_stored_object(root: &Path, kind: &str, id: &str, bytes: &[u8]) {
    let directory = root.join(kind).join(&id[..2]);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(id), bytes).unwrap();
}

#[test]
fn rejects_non_fast_forward_update() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    let first = commit(&source, "first\n", "first");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    commit(&source, "second\n", "second");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    git(&source, &["reset", "--hard", &first]);
    commit(&source, "diverged\n", "diverged");

    let error = encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap_err();
    assert!(error.to_string().contains("non-fast-forward"));
    assert_eq!(encrypted.verify_ciphertext().unwrap().generation, 2);
}

#[test]
fn explicit_force_can_publish_a_rollback() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    let first = commit(&source, "first\n", "first");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    commit(&source, "second\n", "second");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();

    git(&source, &["reset", "--hard", &first]);
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: true,
            },
        )
        .unwrap();
    assert_eq!(
        encrypted.verify_ciphertext().unwrap().refs["refs/heads/main"],
        first
    );

    encrypted
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap();
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/encrypted/main"]),
        first
    );
}

#[test]
fn detects_tampered_pack_ciphertext() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    commit(&source, "secret\n", "secret");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let manifest = encrypted.verify_ciphertext().unwrap();
    let id = &manifest.new_packs[0].id;
    let path = remote_path.join("packs").join(&id[..2]).join(id);
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(path, bytes).unwrap();

    assert!(encrypted.verify_ciphertext().is_err());
}

#[test]
fn late_stream_authentication_failure_pins_the_head_but_not_refs_or_progress() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);

    let mut state = 0x9e37_79b9_u32;
    let contents: Vec<u8> = (0..(2 * 1024 * 1024 + 123))
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    fs::write(source.join("large.bin"), contents).unwrap();
    git(&source, &["add", "large.bin"]);
    git(&source, &["commit", "-q", "-m", "large"]);

    let key = KeyFile::generate();
    let root = key.repository_root.clone();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key.clone(),
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    let genesis = encrypted.current_manifest().unwrap().0;
    let observer_state = temporary.path().join("observer-state");
    let observer = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        observer_state.clone(),
    );
    assert_eq!(observer.current_manifest().unwrap().0, genesis);
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let (head, manifest) = encrypted.current_manifest().unwrap();
    let id = &manifest.new_packs[0].id;
    let path = remote_path.join("packs").join(&id[..2]).join(id);
    let mut bytes = fs::read(&path).unwrap();
    assert!(bytes.len() > 1024 * 1024 * 2);
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(path, bytes).unwrap();

    assert!(
        observer
            .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
            .is_err()
    );
    let floor: serde_json::Value = serde_json::from_slice(
        &fs::read(observer_state.join(root).join("continuity.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(floor["head_id"], head);
    let progress = progress(&destination);
    assert_eq!(progress["binding"]["head_id"], head);
    assert!(progress["imported_generation"].is_null());
    let output = Command::new("git")
        .arg("-C")
        .arg(&destination)
        .args(["rev-parse", "--verify", "refs/remotes/encrypted/main"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    fs::write(remote_path.join("HEAD"), format!("{genesis}\n")).unwrap();
    assert!(observer.current_manifest().is_err());
}

#[test]
fn rejects_storage_head_rollback_after_fetch_pins_history() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    commit(&source, "first\n", "first");
    let first_head = encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    commit(&source, "second\n", "second");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    encrypted
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap();

    fs::write(remote_path.join("HEAD"), format!("{first_head}\n")).unwrap();
    let error = encrypted
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap_err();
    assert!(error.to_string().contains("rolled back"));
}

#[test]
fn rejects_same_generation_manifest_fork_after_fetch_pins_history() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let remote_path = temporary.path().join("remote");
    let fork_path = temporary.path().join("fork");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key.clone(),
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    commit(&source, "first\n", "first");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    encrypted
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap();

    let fork_source = temporary.path().join("fork-source");
    git(
        temporary.path(),
        &[
            "clone",
            "--quiet",
            source.to_str().unwrap(),
            fork_source.to_str().unwrap(),
        ],
    );
    let fork = EncryptedRepository::new(
        FilesystemStorage::new(&fork_path),
        key,
        temporary.path().join("forker-machine"),
    );
    fork.initialize("owner").unwrap();
    let fork_head = fork
        .push_ref(
            &GitRepository::open(&fork_source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    copy_tree(&fork_path.join("manifests"), &remote_path.join("manifests"));
    fs::write(remote_path.join("HEAD"), format!("{fork_head}\n")).unwrap();

    let error = encrypted
        .fetch_into(&GitRepository::open(&destination).unwrap(), "encrypted")
        .unwrap_err();
    assert!(error.to_string().contains("history forked"));
}

#[test]
fn recovery_pins_an_authenticated_revocation_even_when_a_pack_is_missing() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let valid_destination = temporary.path().join("valid-destination");
    let missing_destination = temporary.path().join("missing-destination");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    initialize_git(&valid_destination);
    initialize_git(&missing_destination);

    let owner = KeyFile::generate();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let storage = FilesystemStorage::new(&remote);
    let writer = EncryptedRepository::new(
        storage.clone(),
        owner.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    writer
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    commit(&source, "before revocation\n", "content");
    writer
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let (old_head, old_manifest) = writer.current_manifest().unwrap();
    let pack_id = &old_manifest.new_packs[0].id;

    let valid_state = temporary.path().join("valid-state");
    let missing_state = temporary.path().join("missing-state");
    let valid_observer =
        EncryptedRepository::new(storage.clone(), owner.clone(), valid_state.clone());
    let missing_observer = EncryptedRepository::new(storage.clone(), owner, missing_state.clone());
    assert_eq!(valid_observer.current_manifest().unwrap().0, old_head);
    assert_eq!(missing_observer.current_manifest().unwrap().0, old_head);

    writer.revoke_device(&reader.device_id().unwrap()).unwrap();
    let (revocation, manifest) = writer.current_manifest().unwrap();
    let report = valid_observer
        .recover(&GitRepository::open(&valid_destination).unwrap())
        .unwrap();
    assert_eq!(report.classification, RecoveryClass::Valid);
    assert_eq!(report.floor_id.as_deref(), Some(revocation.as_str()));
    assert_eq!(report.floor_generation, Some(manifest.generation));

    fs::remove_file(remote.join("packs").join(&pack_id[..2]).join(pack_id)).unwrap();
    let report = missing_observer
        .recover(&GitRepository::open(&missing_destination).unwrap())
        .unwrap();
    assert_eq!(report.classification, RecoveryClass::Unavailable);
    assert_eq!(report.floor_id.as_deref(), Some(revocation.as_str()));
    assert_eq!(report.floor_generation, Some(manifest.generation));
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(revocation.as_str())
    );

    fs::write(remote.join("HEAD"), format!("{old_head}\n")).unwrap();
    assert!(valid_observer.current_manifest().is_err());
    assert!(missing_observer.current_manifest().is_err());
}

#[test]
fn recover_reports_reader_signed_junk_above_the_directory_floor() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let returning = temporary.path().join("returning");
    let fresh = temporary.path().join("fresh");
    let storage_path = temporary.path().join("storage");
    initialize_git(&source);
    initialize_git(&returning);
    initialize_git(&fresh);

    let owner = KeyFile::generate();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let storage = FilesystemStorage::new(&storage_path);
    let repository = EncryptedRepository::new(storage.clone(), owner.clone(), support::state_dir());
    repository.initialize("owner").unwrap();
    commit(&source, "recovery keeps this content\n", "base");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository
        .add_device(
            reader.public_device().unwrap(),
            "device-1",
            DeviceRoles::reader(),
        )
        .unwrap();
    repository
        .fetch_into(&GitRepository::open(&returning).unwrap(), "encrypted")
        .unwrap();
    let (floor_id, floor_manifest) = repository.current_manifest().unwrap();
    let floor_generation = floor_manifest.generation;
    assert_eq!(machine_floor(&returning)["head_id"], floor_id);

    let encrypted = storage.get_object(ObjectKind::Manifest, &floor_id).unwrap();
    let header = peek_manifest_header(&encrypted).unwrap();
    let floor_key = unwrap_generation_key(&header, &reader).unwrap();
    let opened = open_manifest(&encrypted, &floor_key).unwrap();
    let policy =
        PolicyState::parse(opened.manifest().introduced_policy.as_deref().unwrap()).unwrap();
    let recovery_key = random_key();
    let junk = Manifest {
        format_version: floor_manifest.format_version,
        repository_root: floor_manifest.repository_root.clone(),
        generation: floor_generation + 1,
        previous: Some(floor_id.clone()),
        policy_id: floor_manifest.policy_id.clone(),
        policy_generation: floor_manifest.policy_generation,
        authorization: ManifestAuthorization::Writer,
        total_pack_count: floor_manifest.total_pack_count,
        refs: floor_manifest.refs.clone(),
        new_packs: Vec::new(),
        predecessor_key_wrap: Some(
            wrap_predecessor_key(
                &recovery_key,
                &floor_key,
                &floor_manifest.repository_root,
                floor_generation + 1,
                &floor_id,
            )
            .unwrap(),
        ),
        introduced_policy: None,
    };
    let junk_bytes = seal_manifest(
        &reader,
        &policy,
        &recovery_key,
        ManifestAuthorization::Writer,
        junk,
    )
    .unwrap();
    let junk_id = object_id(&junk_bytes);
    storage
        .put_object_if_absent(ObjectKind::Manifest, &junk_id, &junk_bytes)
        .unwrap();
    storage
        .compare_and_swap_head(Some(&floor_id), &junk_id)
        .unwrap();

    let recoverer = EncryptedRepository::new(storage.clone(), owner.clone(), support::state_dir());
    let report = recoverer
        .recover(&GitRepository::open(&returning).unwrap())
        .unwrap();
    assert_eq!(report.classification, RecoveryClass::Invalid);
    assert!(
        report
            .candidates
            .iter()
            .any(|candidate| candidate.manifest_id == floor_id),
        "{report:?}"
    );
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(junk_id.as_str())
    );
    assert_eq!(machine_floor(&returning)["head_id"], floor_id);
    let rejected = fs::read(state_dir(&returning).join("rejected-heads.json")).unwrap();
    assert!(String::from_utf8_lossy(&rejected).contains(&junk_id));
}

#[test]
fn recover_refuses_a_revoked_devices_unverifiable_head() {
    let temporary = tempfile::tempdir().unwrap();
    let reader_repo = temporary.path().join("reader");
    let storage_path = temporary.path().join("storage");
    initialize_git(&reader_repo);
    let owner = KeyFile::generate();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let storage = FilesystemStorage::new(&storage_path);
    let owner_repository = EncryptedRepository::new(storage.clone(), owner, support::state_dir());
    owner_repository.initialize("owner").unwrap();
    owner_repository
        .add_device(
            reader.public_device().unwrap(),
            "device-2",
            DeviceRoles::reader(),
        )
        .unwrap();
    let reader_machine = temporary.path().join("reader-machine");
    let reader_floor = reader_machine
        .join(&reader.repository_root)
        .join("continuity.json");
    let reader_repository =
        EncryptedRepository::new(storage.clone(), reader.clone(), &reader_machine);
    reader_repository
        .fetch_into(&GitRepository::open(&reader_repo).unwrap(), "encrypted")
        .unwrap();
    let old_floor = fs::read(&reader_floor).unwrap();
    owner_repository
        .revoke_device(&reader.device_id().unwrap())
        .unwrap();
    let revoked_head = storage.read_head().unwrap().unwrap();

    let report = reader_repository
        .recover(&GitRepository::open(&reader_repo).unwrap())
        .unwrap();
    assert_eq!(report.classification, RecoveryClass::Unverifiable);
    assert!(report.blocked_reason.unwrap().contains("forbidden"));
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(revoked_head.as_str())
    );
    assert_eq!(fs::read(&reader_floor).unwrap(), old_floor);
    assert!(!state_dir(&reader_repo).join("rejected-heads.json").exists());
}

#[test]
fn recover_refuses_unknown_formats_and_missing_floor_objects() {
    let temporary = tempfile::tempdir().unwrap();

    let unknown_repo = temporary.path().join("unknown-repo");
    let unknown_storage_path = temporary.path().join("unknown-storage");
    initialize_git(&unknown_repo);
    let key = KeyFile::generate();
    let unknown_storage = FilesystemStorage::new(&unknown_storage_path);
    let unknown_repository =
        EncryptedRepository::new(unknown_storage.clone(), key.clone(), support::state_dir());
    unknown_repository.initialize("owner").unwrap();
    unknown_repository
        .fetch_into(&GitRepository::open(&unknown_repo).unwrap(), "encrypted")
        .unwrap();
    let floor_id = unknown_storage.read_head().unwrap().unwrap();
    let header = serde_json::json!({
        "format_version": 99,
        "repository_root": key.repository_root,
        "generation": 1,
        "previous": floor_id,
        "key_commitment": "0".repeat(64),
        "generation_key_envelopes": [],
        "body_digest": "0".repeat(64),
        "sealed_header_digest": "0".repeat(64)
    });
    let header_bytes = serde_json::to_vec(&header).unwrap();
    let unsupported_bytes = serde_json::to_vec(&serde_json::json!({
        "header": base64::engine::general_purpose::STANDARD.encode(header_bytes),
        "sealed_header_ciphertext": "",
        "body_ciphertext": ""
    }))
    .unwrap();
    let unsupported_id = object_id(&unsupported_bytes);
    unknown_storage
        .put_object_if_absent(ObjectKind::Manifest, &unsupported_id, &unsupported_bytes)
        .unwrap();
    unknown_storage
        .compare_and_swap_head(Some(&floor_id), &unsupported_id)
        .unwrap();
    let unsupported = EncryptedRepository::new(unknown_storage.clone(), key, support::state_dir())
        .recover(&GitRepository::open(&unknown_repo).unwrap())
        .unwrap();
    assert_eq!(unsupported.classification, RecoveryClass::Unsupported);
    assert_eq!(
        unknown_storage.read_head().unwrap().as_deref(),
        Some(unsupported_id.as_str())
    );

    let missing_repo = temporary.path().join("missing-repo");
    let missing_storage_path = temporary.path().join("missing-storage");
    initialize_git(&missing_repo);
    let missing_key = KeyFile::generate();
    let missing_storage = FilesystemStorage::new(&missing_storage_path);
    let missing_repository = EncryptedRepository::new(
        missing_storage.clone(),
        missing_key.clone(),
        support::state_dir(),
    );
    missing_repository.initialize("owner").unwrap();
    let source = temporary.path().join("missing-source");
    initialize_git(&source);
    commit(&source, "required floor object\n", "required");
    missing_repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    missing_repository
        .fetch_into(&GitRepository::open(&missing_repo).unwrap(), "encrypted")
        .unwrap();
    let floor_id = missing_storage.read_head().unwrap().unwrap();
    let floor_manifest = missing_repository.current_manifest().unwrap().1;
    let missing_pack = &floor_manifest.new_packs[0].id;
    fs::remove_file(
        missing_storage_path
            .join("packs")
            .join(&missing_pack[..2])
            .join(missing_pack),
    )
    .unwrap();
    let unavailable = missing_repository
        .recover(&GitRepository::open(&missing_repo).unwrap())
        .unwrap();
    assert_eq!(unavailable.classification, RecoveryClass::Unavailable);
    let invalid_bytes = b"invalid successor";
    let invalid_id = object_id(invalid_bytes);
    missing_storage
        .put_object_if_absent(ObjectKind::Manifest, &invalid_id, invalid_bytes)
        .unwrap();
    missing_storage
        .compare_and_swap_head(Some(&floor_id), &invalid_id)
        .unwrap();
    let refused =
        EncryptedRepository::new(missing_storage.clone(), missing_key, support::state_dir())
            .recover(&GitRepository::open(&missing_repo).unwrap())
            .unwrap();
    assert_eq!(refused.classification, RecoveryClass::Invalid);
    assert_eq!(
        missing_storage.read_head().unwrap().as_deref(),
        Some(invalid_id.as_str())
    );
    assert_eq!(machine_floor(&missing_repo)["head_id"], floor_id);
}

#[test]
fn recover_never_overrides_authenticated_rollback() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let returning = temporary.path().join("returning");
    let storage_path = temporary.path().join("storage");
    initialize_git(&source);
    initialize_git(&returning);
    let key = KeyFile::generate();
    let storage = FilesystemStorage::new(&storage_path);
    let repository = EncryptedRepository::new(storage.clone(), key, support::state_dir());
    repository.initialize("owner").unwrap();
    commit(&source, "one\n", "one");
    let first = repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    commit(&source, "two\n", "two");
    repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository
        .fetch_into(&GitRepository::open(&returning).unwrap(), "encrypted")
        .unwrap();
    storage
        .compare_and_swap_head(Some(&repository.current_manifest().unwrap().0), &first)
        .unwrap();

    let report = repository
        .recover(&GitRepository::open(&returning).unwrap())
        .unwrap();
    assert_eq!(report.classification, RecoveryClass::Discontinuous);
    assert!(report.blocked_reason.unwrap().contains("forbidden"));
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(first.as_str())
    );
}

#[test]
fn recovery_discovery_budget_exhaustion_fails_closed() {
    let temporary = tempfile::tempdir().unwrap();
    let repo = temporary.path().join("repo");
    let storage_path = temporary.path().join("storage");
    initialize_git(&repo);
    let key = KeyFile::generate();
    let inner = FilesystemStorage::new(&storage_path);
    let repository = EncryptedRepository::new(inner.clone(), key.clone(), support::state_dir());
    repository.initialize("owner").unwrap();
    repository
        .fetch_into(&GitRepository::open(&repo).unwrap(), "encrypted")
        .unwrap();
    let floor = inner.read_head().unwrap().unwrap();
    let invalid_bytes = b"malformed successor";
    let invalid_id = object_id(invalid_bytes);
    inner
        .put_object_if_absent(ObjectKind::Manifest, &invalid_id, invalid_bytes)
        .unwrap();
    inner
        .compare_and_swap_head(Some(&floor), &invalid_id)
        .unwrap();

    let recovery = EncryptedRepository::new(
        OverBudgetHistoryStorage {
            inner: inner.clone(),
        },
        key,
        support::state_dir(),
    );
    let error = recovery
        .recover(&GitRepository::open(&repo).unwrap())
        .unwrap_err();
    assert!(format!("{error:#}").contains("outer-commit budget exhausted"));
    assert_eq!(
        inner.read_head().unwrap().as_deref(),
        Some(invalid_id.as_str())
    );
    assert_eq!(machine_floor(&repo)["head_id"], floor);
}

#[test]
fn an_oversized_storage_head_is_reported_invalid() {
    let temporary = tempfile::tempdir().unwrap();
    let repo = temporary.path().join("repo");
    let storage_path = temporary.path().join("storage");
    initialize_git(&repo);
    let key = KeyFile::generate();
    let storage = FilesystemStorage::new(&storage_path);
    let repository = EncryptedRepository::new(storage.clone(), key, support::state_dir());
    repository.initialize("owner").unwrap();
    repository
        .fetch_into(&GitRepository::open(&repo).unwrap(), "encrypted")
        .unwrap();
    let floor = storage.read_head().unwrap().unwrap();
    fs::write(
        storage_path.join("HEAD"),
        vec![b'a'; git_remote_e2ee::storage::MAX_HEAD_BYTES as usize + 1],
    )
    .unwrap();

    let error = repository
        .fetch_into(&GitRepository::open(&repo).unwrap(), "encrypted")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("storage HEAD is not a valid head"),
        "{error:#}"
    );

    let report = recover_report(&repository, &repo).unwrap();
    assert_eq!(report.classification, RecoveryClass::Invalid);
    assert_eq!(machine_floor(&repo)["head_id"], floor);
}

#[test]
fn writer_must_fetch_retained_tags_before_changing_tags() {
    let temporary = tempfile::tempdir().unwrap();
    let first_writer = temporary.path().join("first-writer");
    let second_writer = temporary.path().join("second-writer");
    initialize_git(&first_writer);
    initialize_git(&second_writer);
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(temporary.path().join("remote")),
        KeyFile::generate(),
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    let push = |repo: &Path, reference: &'static str| {
        encrypted.push_ref(
            &GitRepository::open(repo).unwrap(),
            reference,
            RefChange::Update {
                source: reference,
                force: false,
            },
        )
    };
    commit(&first_writer, "main\n", "main");
    push(&first_writer, "refs/heads/main").unwrap();
    encrypted
        .fetch_into(&GitRepository::open(&second_writer).unwrap(), "encrypted")
        .unwrap();

    // Tag a tree the second writer never fetched.
    commit(&first_writer, "tagged only\n", "tagged only");
    git(&first_writer, &["tag", "first-tree", "HEAD^{tree}"]);
    push(&first_writer, "refs/tags/first-tree").unwrap();

    git(
        &second_writer,
        &["switch", "-q", "-c", "other", "refs/remotes/encrypted/main"],
    );
    commit(&second_writer, "other\n", "other");
    git(&second_writer, &["tag", "second-tree", "HEAD^{tree}"]);
    let (before, _) = encrypted.current_manifest().unwrap();
    let error = format!(
        "{:#}",
        push(&second_writer, "refs/tags/second-tree").unwrap_err()
    );
    assert!(error.contains("fetch first"), "{error}");
    assert_eq!(encrypted.current_manifest().unwrap().0, before);

    encrypted
        .fetch_into(&GitRepository::open(&second_writer).unwrap(), "encrypted")
        .unwrap();
    push(&second_writer, "refs/tags/second-tree").unwrap();
}

#[test]
fn writer_can_add_branch_without_having_other_remote_branch_objects() {
    let temporary = tempfile::tempdir().unwrap();
    let first_writer = temporary.path().join("first-writer");
    let second_writer = temporary.path().join("second-writer");
    let remote_path = temporary.path().join("remote");
    initialize_git(&first_writer);
    initialize_git(&second_writer);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    let main = commit(&first_writer, "main\n", "main");
    encrypted
        .push_ref(
            &GitRepository::open(&first_writer).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    encrypted
        .fetch_into(&GitRepository::open(&second_writer).unwrap(), "encrypted")
        .unwrap();
    git(
        &second_writer,
        &["switch", "-q", "-c", "other", "refs/remotes/encrypted/main"],
    );

    git(&first_writer, &["switch", "-q", "-c", "feature"]);
    let feature = commit(&first_writer, "feature\n", "feature");
    encrypted
        .push_ref(
            &GitRepository::open(&first_writer).unwrap(),
            "refs/heads/feature",
            RefChange::Update {
                source: "refs/heads/feature",
                force: false,
            },
        )
        .unwrap();

    let other = commit(&second_writer, "other\n", "other");
    encrypted
        .push_ref(
            &GitRepository::open(&second_writer).unwrap(),
            "refs/heads/other",
            RefChange::Update {
                source: "refs/heads/other",
                force: false,
            },
        )
        .unwrap();

    encrypted
        .fetch_into(&GitRepository::open(&second_writer).unwrap(), "encrypted")
        .unwrap();
    assert_eq!(
        git(
            &second_writer,
            &["rev-parse", "refs/remotes/encrypted/main"]
        ),
        main
    );
    assert_eq!(
        git(
            &second_writer,
            &["rev-parse", "refs/remotes/encrypted/feature"]
        ),
        feature
    );
    assert_eq!(
        git(
            &second_writer,
            &["rev-parse", "refs/remotes/encrypted/other"]
        ),
        other
    );
}

#[test]
fn deletion_and_tag_publication_race_with_exactly_one_cas_winner() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote = temporary.path().join("remote");
    initialize_git(&source);
    let key = KeyFile::generate();
    let seed_repository = EncryptedRepository::new(
        FilesystemStorage::new(&remote),
        key.clone(),
        support::state_dir(),
    );
    seed_repository.initialize("owner").unwrap();
    let main = commit(&source, "main\n", "main");
    seed_repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    git(&source, &["branch", "doomed", &main]);
    seed_repository
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/doomed",
            RefChange::Update {
                source: "refs/heads/doomed",
                force: false,
            },
        )
        .unwrap();
    git(&source, &["tag", "race-tag", &main]);
    let before = seed_repository.verify_ciphertext().unwrap();

    let storage = BarrierStorage {
        inner: FilesystemStorage::new(&remote),
        armed: Arc::new(AtomicBool::new(true)),
        reads: Arc::new(AtomicUsize::new(0)),
        barrier: Arc::new(Barrier::new(2)),
    };
    // Two machines: one machine's floor lock would serialize the racers.
    let deleter = EncryptedRepository::new(
        storage.clone(),
        key.clone(),
        temporary.path().join("deleter-machine"),
    );
    let tagger = EncryptedRepository::new(storage, key, temporary.path().join("tagger-machine"));
    let deletion_repo = temporary.path().join("deletion-checkout");
    let tag_repo = temporary.path().join("tag-checkout");
    git(
        temporary.path(),
        &[
            "clone",
            "--quiet",
            source.to_str().unwrap(),
            deletion_repo.to_str().unwrap(),
        ],
    );
    git(
        temporary.path(),
        &[
            "clone",
            "--quiet",
            source.to_str().unwrap(),
            tag_repo.to_str().unwrap(),
        ],
    );
    let deletion = thread::spawn(move || {
        deleter.push_ref(
            &GitRepository::open(&deletion_repo).unwrap(),
            "refs/heads/doomed",
            RefChange::Delete,
        )
    });
    let tag_push = thread::spawn(move || {
        tagger.push_ref(
            &GitRepository::open(&tag_repo).unwrap(),
            "refs/tags/race-tag",
            RefChange::Update {
                source: "refs/tags/race-tag",
                force: false,
            },
        )
    });
    let deletion = deletion.join().unwrap();
    let tag_push = tag_push.join().unwrap();
    assert_ne!(deletion.is_ok(), tag_push.is_ok());
    let loser = if deletion.is_err() {
        deletion
    } else {
        tag_push
    };
    assert!(
        loser
            .unwrap_err()
            .to_string()
            .contains("head changed concurrently")
    );

    let after = seed_repository.verify_ciphertext().unwrap();
    assert_eq!(after.generation, before.generation + 1);
    let deletion_won = !after.refs.contains_key("refs/heads/doomed");
    let tag_push_won = after.refs.contains_key("refs/tags/race-tag");
    assert_ne!(deletion_won, tag_push_won);
    assert_eq!(
        after.total_pack_count,
        before.total_pack_count + u64::from(tag_push_won)
    );
}

#[test]
fn rejects_unsupported_ref_namespaces_consistently() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);

    let key = KeyFile::generate();
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key,
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    commit(&source, "tagged\n", "tagged");
    let error = encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/notes/review",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap_err();
    assert!(error.to_string().contains("unsupported ref namespace"));
    assert_eq!(encrypted.verify_ciphertext().unwrap().generation, 0);
}

fn git_e2ee(workdir: &Path, args: &[impl AsRef<std::ffi::OsStr>]) -> std::process::Output {
    let output = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(workdir)
        .env("XDG_STATE_HOME", workdir.join("state"))
        .env("XDG_CONFIG_HOME", workdir.join("config"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git-e2ee {:?} status {:?}\nstdout {}\nstderr {}",
        args.iter().map(|arg| arg.as_ref()).collect::<Vec<_>>(),
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[test]
fn init_with_relative_storage_creates_the_store_in_the_child_cwd() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    fs::create_dir(&work).unwrap();
    let key_path = root.path().join("fixture.key.json");
    KeyFile::generate().write_new(&key_path).unwrap();
    git_e2ee(
        &work,
        &[
            "init",
            "e2ee::dir:relative-store",
            "--key",
            key_path.to_str().unwrap(),
        ],
    );
    assert!(work.join("relative-store/packs").is_dir());
    assert!(work.join("relative-store/manifests").is_dir());
    assert!(!work.join("relative-store/policies").exists());
    assert!(!root.path().join("relative-store").exists());
}

#[test]
fn relative_dotdot_storage_follows_the_filesystem() {
    let root = tempfile::tempdir().unwrap();
    let work = root.path().join("work");
    let nested = work.join("nested");
    fs::create_dir_all(&nested).unwrap();
    let key_path = root.path().join("fixture.key.json");
    KeyFile::generate().write_new(&key_path).unwrap();
    git_e2ee(
        &nested,
        &[
            "init",
            "e2ee::dir:../sibling-store",
            "--key",
            key_path.to_str().unwrap(),
        ],
    );
    assert!(work.join("sibling-store/packs").is_dir());
    assert!(!nested.join("sibling-store").exists());

    #[cfg(unix)]
    {
        let holder = tempfile::tempdir().unwrap();
        let outside_parent = holder.path().join("outside-parent");
        let outside = outside_parent.join("target");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, work.join("link")).unwrap();
        let key_path = root.path().join("fixture-dotdot.key.json");
        KeyFile::generate().write_new(&key_path).unwrap();
        git_e2ee(
            &work,
            &[
                "init",
                "e2ee::dir:link/../dotdot-store",
                "--key",
                key_path.to_str().unwrap(),
            ],
        );
        assert!(outside_parent.join("dotdot-store/packs").is_dir());
        assert!(!work.join("dotdot-store").exists());
    }
}

#[test]
fn directory_root_holds_exactly_the_v9_layout() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        KeyFile::generate(),
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    commit(&source, "layout\n", "layout");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();

    // HEAD.lock and .staging are local coordination files of this backend.
    let mut names: Vec<_> = fs::read_dir(&remote_path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name != "HEAD.lock" && name != ".staging")
        .collect();
    names.sort();
    assert_eq!(names, ["FORMAT", "HEAD", "README.md", "manifests", "packs"]);
    assert_eq!(
        fs::read(remote_path.join("FORMAT")).unwrap(),
        b"git-remote-e2ee storage 9\n"
    );
    let readme = fs::read_to_string(remote_path.join("README.md")).unwrap();
    assert!(readme.starts_with("# Encrypted Git repository\n\nThis directory holds"));
    assert!(
        remote_path
            .join("packs")
            .read_dir()
            .unwrap()
            .next()
            .is_some()
    );
}

#[test]
fn directory_format_mismatch_names_the_found_format() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    let encrypted = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        KeyFile::generate(),
        support::state_dir(),
    );
    encrypted.initialize("owner").unwrap();
    commit(&source, "format\n", "format");
    encrypted
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();

    fs::write(remote_path.join("FORMAT"), "git-remote-e2ee storage 10\n").unwrap();
    let error = format!("{:#}", encrypted.verify_ciphertext().unwrap_err());
    assert!(
        error.contains(&format!(
            "storage at {} uses format 10; this git-remote-e2ee reads format 9",
            remote_path.display()
        )),
        "{error}"
    );
    assert!(encrypted.initialize("owner").is_err());

    fs::remove_file(remote_path.join("FORMAT")).unwrap();
    let error = format!("{:#}", encrypted.verify_ciphertext().unwrap_err());
    assert!(
        error.contains("uses format 5 or earlier; this git-remote-e2ee reads format 9"),
        "{error}"
    );
}

#[test]
fn push_race_lost_to_another_device_is_a_conflict() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let remote_path = temporary.path().join("remote");
    initialize_git(&source);
    let key = KeyFile::generate();
    let setup = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key.clone(),
        support::state_dir(),
    );
    setup.initialize("owner").unwrap();
    commit(&source, "first\n", "first");
    git(&source, &["tag", "v1"]);
    let update = |source| RefChange::Update {
        source,
        force: false,
    };
    let source_repo = GitRepository::open(&source).unwrap();
    setup
        .push_ref(&source_repo, "refs/heads/main", update("refs/heads/main"))
        .unwrap();
    setup
        .push_ref(&source_repo, "refs/tags/v1", update("refs/tags/v1"))
        .unwrap();
    commit(&source, "second\n", "second");
    git(&source, &["branch", "feature"]);
    git(&source, &["tag", "-f", "v1"]);
    let reader_key = KeyFile::generate_for_repository(key.repository_root.clone()).unwrap();
    let reader_id = reader_key.device_id().unwrap();
    let repository_root = key.repository_root.clone();
    setup
        .add_device(
            reader_key.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    let parent = setup.current_manifest().unwrap().0;

    let competitor = EncryptedRepository::new(
        FilesystemStorage::new(&remote_path),
        key.clone(),
        temporary.path().join("competing-machine"),
    );
    let reader_id_for_race = reader_id.clone();
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let raced = EncryptedRepository::new(
        AmbiguousStorage {
            inner: FilesystemStorage::new(&remote_path),
            before_result: Mutex::new(Some(Box::new(move |_, _, _| {
                competitor.revoke_device(&reader_id_for_race).unwrap();
            }))),
            attempts: attempts.clone(),
        },
        key,
        support::state_dir(),
    );
    let outcome = raced
        .push(
            &source_repo,
            &[
                RefPush {
                    destination: "refs/heads/main",
                    change: update("refs/heads/main"),
                },
                RefPush {
                    destination: "refs/heads/feature",
                    change: update("refs/heads/feature"),
                },
                RefPush {
                    destination: "refs/tags/v1",
                    change: update("refs/tags/v1"),
                },
            ],
            PushMode::Publish,
        )
        .unwrap();

    assert!(matches!(outcome.refs[0], RefOutcome::Accepted));
    assert!(matches!(outcome.refs[1], RefOutcome::Accepted));
    let RefOutcome::Rejected(tag_error) = &outcome.refs[2] else {
        panic!("an existing tag moved without force")
    };
    assert!(
        matches!(
            tag_error.downcast_ref::<PushRejection>(),
            Some(PushRejection::AlreadyExists(_))
        ),
        "{tag_error:#}"
    );
    let publication_error = outcome.publication.unwrap_err();
    let (candidate, ambiguous_parent) = attempts.lock().unwrap().last().unwrap().clone();
    assert_eq!(ambiguous_parent.as_deref(), Some(parent.as_str()));
    let current = setup.current_manifest().unwrap().0;
    assert_ne!(candidate, current);
    let conflict = publication_error.downcast_ref::<CasConflict>().unwrap();
    assert_eq!(conflict.expected.as_deref(), Some(parent.as_str()));
    assert_eq!(conflict.actual.as_deref(), Some(current.as_str()));

    let manifest = setup.verify_ciphertext().unwrap();
    assert_eq!(manifest.generation, 4, "only the revocation published");
    assert_eq!(
        manifest.refs.keys().collect::<Vec<_>>(),
        ["refs/heads/main", "refs/tags/v1"]
    );
    assert_eq!(
        manifest.refs["refs/heads/main"], manifest.refs["refs/tags/v1"],
        "main kept its pre-batch tip"
    );
    assert_eq!(
        support::read_floor(&repository_root)["head_id"],
        current,
        "conflict resolution did not pin the authenticated revocation"
    );
    assert_eq!(
        progress(&source)["binding"]["head_id"],
        current,
        "conflict resolution did not update the checkout binding"
    );
    assert!(
        setup
            .list_devices()
            .unwrap()
            .iter()
            .find(|device| device.public.device_id == reader_id)
            .is_some_and(|device| device.revoked_at.is_some())
    );
}

#[test]
fn server_rejected_after_receive_text_is_not_trusted() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    initialize_git(&source);
    let storage = FilesystemStorage::new(temporary.path().join("storage"));
    let key = KeyFile::generate();
    let repository_root = key.repository_root.clone();
    let state_dir = temporary.path().join("state");
    let setup = EncryptedRepository::new(storage.clone(), key.clone(), state_dir.clone());
    let parent = setup.initialize("owner").unwrap();
    commit(&source, "published\n", "published");
    let competitor_source = temporary.path().join("competitor-source");
    initialize_git(&competitor_source);
    commit(&competitor_source, "descendant\n", "descendant");
    let competitor = EncryptedRepository::new(
        storage.clone(),
        key.clone(),
        temporary.path().join("competitor-state"),
    );

    let attempts = Arc::new(Mutex::new(Vec::new()));
    let repository = EncryptedRepository::new(
        AmbiguousStorage {
            inner: storage.clone(),
            before_result: Mutex::new(Some(Box::new(move |inner, expected, candidate| {
                inner.publish_head(expected, candidate).unwrap();
                competitor
                    .push_ref(
                        &GitRepository::open(&competitor_source).unwrap(),
                        "refs/heads/descendant",
                        RefChange::Update {
                            source: "refs/heads/main",
                            force: false,
                        },
                    )
                    .unwrap();
            }))),
            attempts: attempts.clone(),
        },
        key,
        state_dir.clone(),
    );
    let source_repo = GitRepository::open(&source).unwrap();
    let outcome = repository
        .push(
            &source_repo,
            &[RefPush {
                destination: "refs/heads/main",
                change: RefChange::Update {
                    source: "refs/heads/main",
                    force: false,
                },
            }],
            PushMode::Publish,
        )
        .unwrap();

    let (candidate, ambiguous_parent) = attempts.lock().unwrap().last().unwrap().clone();
    assert!(matches!(outcome.refs.first(), Some(RefOutcome::Accepted)));
    assert_eq!(outcome.publication.unwrap(), candidate);
    assert_eq!(ambiguous_parent.as_deref(), Some(parent.as_str()));
    let latest = storage.read_head().unwrap().unwrap();
    assert_ne!(latest, candidate);
    let floor: serde_json::Value = serde_json::from_slice(
        &fs::read(state_dir.join(&repository_root).join("continuity.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(floor["head_id"], latest);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(
            &fs::read(
                source
                    .join(".git/git-remote-e2ee")
                    .join(&repository_root)
                    .join("progress.json")
            )
            .unwrap()
        )
        .unwrap()["binding"]["head_id"],
        latest
    );
}

#[test]
fn unresolvable_outcome_is_unknown() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    initialize_git(&source);
    let storage = FilesystemStorage::new(temporary.path().join("storage"));
    let key = KeyFile::generate();
    let state_dir = temporary.path().join("state");
    let setup = EncryptedRepository::new(storage.clone(), key.clone(), state_dir.clone());
    let parent = setup.initialize("owner").unwrap();

    commit(&source, "candidate\n", "candidate");
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let repository = EncryptedRepository::new(
        AmbiguousStorage {
            inner: storage.clone(),
            before_result: Mutex::new(Some(Box::new(|_, _, _| {}))),
            attempts: attempts.clone(),
        },
        key,
        state_dir,
    );
    let source_repo = GitRepository::open(&source).unwrap();
    let error = repository
        .push_ref(
            &source_repo,
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap_err();

    let (candidate, ambiguous_parent) = attempts.lock().unwrap().last().unwrap().clone();
    let unknown = error.downcast_ref::<PublicationUnknown>().unwrap();
    assert_eq!(unknown.manifest_id, candidate);
    assert_eq!(ambiguous_parent.as_deref(), Some(parent.as_str()));
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(parent.as_str())
    );
}
