mod support;

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::policy::DeviceRoles;
use git_remote_e2ee::repository::EncryptedRepository;
use git_remote_e2ee::storage::{FilesystemStorage, ObjectKind, ObjectStage, Storage};

/// Directory storage that records, at each HEAD sync, which head is about to
/// be pinned and which generation the machine floor still holds.
struct ObservedSync {
    inner: FilesystemStorage,
    repository_root: String,
    syncs: Arc<Mutex<Vec<(String, u64)>>>,
    fails: bool,
}

impl Storage for ObservedSync {
    fn begin_object(&self, kind: ObjectKind) -> anyhow::Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(&self, kind: ObjectKind, id: &str) -> anyhow::Result<Box<dyn Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> anyhow::Result<Option<String>> {
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> anyhow::Result<()> {
        self.inner.compare_and_swap_head(expected, next)
    }

    fn sync_head_parent_before_floor_advance(&self, manifest_id: &str) -> anyhow::Result<()> {
        self.syncs.lock().unwrap().push((
            manifest_id.to_owned(),
            floor_generation(&self.repository_root),
        ));
        if self.fails {
            anyhow::bail!("storage directory cannot be synced")
        }
        self.inner
            .sync_head_parent_before_floor_advance(manifest_id)
    }
}

fn floor_generation(repository_root: &str) -> u64 {
    support::read_floor(repository_root)["generation"]
        .as_u64()
        .unwrap()
}

/// A reader pinned at generation 1 of directory storage.
struct Fixture {
    _temporary: tempfile::TempDir,
    storage: FilesystemStorage,
    head_path: std::path::PathBuf,
    writer: EncryptedRepository<FilesystemStorage>,
    reader: EncryptedRepository<ObservedSync>,
    checkout: GitRepository,
    repository_root: String,
    syncs: Arc<Mutex<Vec<(String, u64)>>>,
}

fn fixture(fails: bool) -> Fixture {
    let temporary = tempfile::tempdir().unwrap();
    let storage_path = temporary.path().join("storage");
    let storage = FilesystemStorage::new(&storage_path);
    let owner = KeyFile::generate();
    let repository_root = owner.repository_root.clone();
    let reader_key = KeyFile::generate_for_repository(repository_root.clone()).unwrap();
    let writer = EncryptedRepository::new(
        storage.clone(),
        owner,
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    writer
        .add_device(
            reader_key.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    EncryptedRepository::new(storage.clone(), reader_key.clone(), support::state_dir())
        .current_manifest()
        .unwrap();
    let syncs = Arc::new(Mutex::new(Vec::new()));
    let reader = EncryptedRepository::new(
        ObservedSync {
            inner: storage.clone(),
            repository_root: repository_root.clone(),
            syncs: Arc::clone(&syncs),
            fails,
        },
        reader_key,
        support::state_dir(),
    );
    Fixture {
        checkout: empty_checkout(&temporary.path().join("checkout")),
        head_path: storage_path.join("HEAD"),
        _temporary: temporary,
        storage,
        writer,
        reader,
        repository_root,
        syncs,
    }
}

impl Fixture {
    fn publish(&self) -> String {
        let device = KeyFile::generate_for_repository(self.repository_root.clone()).unwrap();
        let label = device.device_id().unwrap()[..16].to_owned();
        self.writer
            .add_device(
                device.public_device().unwrap(),
                &label,
                DeviceRoles::reader(),
            )
            .unwrap();
        self.storage.read_head().unwrap().unwrap()
    }

    fn syncs(&self) -> Vec<(String, u64)> {
        self.syncs.lock().unwrap().clone()
    }
}

fn empty_checkout(path: &Path) -> GitRepository {
    fs::create_dir_all(path).unwrap();
    assert!(
        Command::new("git")
            .current_dir(path)
            .args(["init", "-q", "-b", "main"])
            .status()
            .unwrap()
            .success()
    );
    GitRepository::open(path).unwrap()
}

#[test]
fn a_new_head_is_synced_before_the_floor_pins_it() {
    let fixture = fixture(false);

    let second = fixture.publish();
    fixture.reader.current_manifest().unwrap();
    assert_eq!(fixture.syncs(), [(second.clone(), 1)]);
    assert_eq!(floor_generation(&fixture.repository_root), 2);

    let third = fixture.publish();
    fixture.reader.import_packs(&fixture.checkout).unwrap();
    assert_eq!(fixture.syncs(), [(second, 1), (third, 2)]);
    assert_eq!(floor_generation(&fixture.repository_root), 3);
}

#[test]
fn an_already_pinned_head_is_not_synced_again() {
    let fixture = fixture(false);

    fixture.reader.current_manifest().unwrap();
    fixture.reader.import_packs(&fixture.checkout).unwrap();

    assert_eq!(fixture.syncs(), []);
}

#[test]
fn an_unsyncable_head_is_still_pinned_so_a_rollback_is_rejected() {
    let fixture = fixture(true);
    let first = fs::read(&fixture.head_path).unwrap();

    let second = fixture.publish();
    fixture.reader.import_packs(&fixture.checkout).unwrap();
    assert_eq!(fixture.syncs(), [(second, 1)]);
    assert_eq!(floor_generation(&fixture.repository_root), 2);

    fs::write(&fixture.head_path, first).unwrap();
    let error = fixture.reader.import_packs(&fixture.checkout).unwrap_err();
    assert!(
        format!("{error:#}").contains("rolled back from generation 2 to 1"),
        "{error:#}"
    );
}
