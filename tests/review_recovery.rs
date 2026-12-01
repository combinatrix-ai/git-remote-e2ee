mod support;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::repository::{EncryptedRepository, RecoveryClass, RefChange};
use git_remote_e2ee::storage::{FilesystemStorage, GitStorage, Storage};
use support::PushRef;

static CACHE_LOCK: Mutex<()> = Mutex::new(());
const CARRIER_RECOVERY_WORKER_ENV: &str = "REVIEW_CARRIER_INVALID_HEAD_WORKER";
const CARRIER_RECOVERY_ROOT_ENV: &str = "REVIEW_CARRIER_INVALID_HEAD_ROOT";

fn git_output(repository: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("-C")
        .arg(repository)
        .args(args)
        .output()
        .unwrap()
}

fn git(repository: &Path, args: &[&str]) -> String {
    let output = git_output(repository, args);
    assert!(
        output.status.success(),
        "git {args:?}: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn initialize_git(repository: &Path) {
    fs::create_dir_all(repository).unwrap();
    git(repository, &["init", "-q", "-b", "main"]);
    git(repository, &["config", "user.name", "Recovery Test"]);
    git(
        repository,
        &["config", "user.email", "recovery@example.invalid"],
    );
}

fn commit(repository: &Path, contents: &str, message: &str) {
    fs::write(repository.join("note.md"), contents).unwrap();
    git(repository, &["add", "note.md"]);
    git(repository, &["commit", "-q", "-m", message]);
}

fn publish<S: Storage>(repository: &EncryptedRepository<S>, source: &Path) -> String {
    repository
        .push_ref(
            &GitRepository::open(source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    repository.current_manifest().unwrap().0
}

fn recover_directory(
    storage: &Path,
    key: KeyFile,
    state_dir: &Path,
    checkout: &Path,
) -> git_remote_e2ee::repository::RecoveryReport {
    EncryptedRepository::new(FilesystemStorage::new(storage), key, state_dir)
        .recover(&GitRepository::open(checkout).unwrap())
        .unwrap()
}

fn recover_carrier(
    carrier: &Path,
    key: KeyFile,
    state_dir: &Path,
    checkout: &Path,
) -> git_remote_e2ee::repository::RecoveryReport {
    EncryptedRepository::new(
        GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
        key,
        state_dir,
    )
    .recover(&GitRepository::open(checkout).unwrap())
    .unwrap()
}

fn clone_carrier(root: &Path, carrier: &Path, name: &str) -> PathBuf {
    let editor = root.join(name);
    git(
        root,
        &[
            "clone",
            "-q",
            "--branch",
            "main",
            carrier.to_str().unwrap(),
            editor.to_str().unwrap(),
        ],
    );
    git(&editor, &["config", "user.name", "Carrier Editor"]);
    git(
        &editor,
        &["config", "user.email", "carrier@example.invalid"],
    );
    editor
}

fn commit_carrier_edit(editor: &Path, message: &str) {
    git(editor, &["add", "-A"]);
    git(editor, &["commit", "-q", "-m", message]);
    git(editor, &["push", "-q", "origin", "main"]);
}

#[test]
fn recover_distinguishes_unsupported_storage_from_unavailable() {
    let temporary = tempfile::tempdir().unwrap();
    let checkout = temporary.path().join("directory-checkout");
    initialize_git(&checkout);
    let storage = temporary.path().join("directory-storage");
    let state_dir = temporary.path().join("directory-state");
    let key = KeyFile::generate();
    let directory_repository =
        EncryptedRepository::new(FilesystemStorage::new(&storage), key.clone(), &state_dir);
    let directory_head = directory_repository.initialize("owner").unwrap();

    fs::write(storage.join("FORMAT"), b"git-remote-e2ee storage 999\n").unwrap();
    let unsupported_directory = recover_directory(&storage, key.clone(), &state_dir, &checkout);
    assert_eq!(
        unsupported_directory.classification,
        RecoveryClass::Unsupported,
        "{unsupported_directory:?}"
    );
    let before_init = fs::read(storage.join("HEAD")).unwrap();
    let init_error = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        KeyFile::generate(),
        temporary.path().join("refused-init-state"),
    )
    .initialize("owner")
    .unwrap_err();
    assert!(format!("{init_error:#}").contains("format 999"));
    assert_eq!(fs::read(storage.join("HEAD")).unwrap(), before_init);

    fs::remove_file(storage.join("FORMAT")).unwrap();
    let legacy_directory = recover_directory(&storage, key.clone(), &state_dir, &checkout);
    assert_eq!(
        legacy_directory.classification,
        RecoveryClass::Unsupported,
        "{legacy_directory:?}"
    );

    fs::write(
        storage.join("FORMAT"),
        format!(
            "git-remote-e2ee storage {}\n",
            git_remote_e2ee::FORMAT_VERSION
        ),
    )
    .unwrap();
    fs::remove_file(
        storage
            .join("manifests")
            .join(&directory_head[..2])
            .join(&directory_head),
    )
    .unwrap();
    let missing_directory_object = recover_directory(&storage, key, &state_dir, &checkout);
    assert_eq!(
        missing_directory_object.classification,
        RecoveryClass::Unavailable,
        "{missing_directory_object:?}"
    );

    let _cache = CACHE_LOCK.lock().unwrap();
    let cache_dir = temporary.path().join("carrier-cache");
    unsafe { env::set_var("GIT_REMOTE_E2EE_CACHE_DIR", &cache_dir) };
    let carrier_root = temporary.path().join("carrier-case");
    fs::create_dir_all(&carrier_root).unwrap();
    let carrier = carrier_root.join("carrier.git");
    git(
        &carrier_root,
        &["init", "--bare", "-q", carrier.to_str().unwrap()],
    );
    let carrier_checkout = carrier_root.join("checkout");
    initialize_git(&carrier_checkout);
    let carrier_key = KeyFile::generate();
    let carrier_state = carrier_root.join("machine-state");
    let carrier_head = EncryptedRepository::new(
        GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
        carrier_key.clone(),
        &carrier_state,
    )
    .initialize("owner")
    .unwrap();
    let editor = clone_carrier(&carrier_root, &carrier, "editor");

    fs::write(editor.join("FORMAT"), b"git-remote-e2ee storage 999\n").unwrap();
    commit_carrier_edit(&editor, "set unknown storage format");
    let unsupported_carrier = recover_carrier(
        &carrier,
        carrier_key.clone(),
        &carrier_state,
        &carrier_checkout,
    );
    assert_eq!(
        unsupported_carrier.classification,
        RecoveryClass::Unsupported,
        "{unsupported_carrier:?}"
    );
    let before_carrier_init = git(&carrier, &["rev-parse", "refs/heads/main"]);
    let carrier_init_error = EncryptedRepository::new(
        GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
        KeyFile::generate(),
        carrier_root.join("refused-init-state"),
    )
    .initialize("owner")
    .unwrap_err();
    assert!(format!("{carrier_init_error:#}").contains("format 999"));
    assert_eq!(
        git(&carrier, &["rev-parse", "refs/heads/main"]),
        before_carrier_init
    );

    fs::remove_file(editor.join("FORMAT")).unwrap();
    commit_carrier_edit(&editor, "remove storage format marker");
    let legacy_carrier = recover_carrier(
        &carrier,
        carrier_key.clone(),
        &carrier_state,
        &carrier_checkout,
    );
    assert_eq!(
        legacy_carrier.classification,
        RecoveryClass::Unsupported,
        "{legacy_carrier:?}"
    );

    fs::write(
        editor.join("FORMAT"),
        format!(
            "git-remote-e2ee storage {}\n",
            git_remote_e2ee::FORMAT_VERSION
        ),
    )
    .unwrap();
    fs::remove_dir_all(
        editor
            .join("manifests")
            .join(&carrier_head[..2])
            .join(&carrier_head),
    )
    .unwrap();
    commit_carrier_edit(&editor, "remove the head manifest");
    let missing_carrier_object =
        recover_carrier(&carrier, carrier_key, &carrier_state, &carrier_checkout);
    assert_eq!(
        missing_carrier_object.classification,
        RecoveryClass::Unavailable,
        "{missing_carrier_object:?}"
    );
}

#[test]
fn recover_reports_visible_descendants_of_replayed_head() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let checkout = temporary.path().join("returning-checkout");
    initialize_git(&source);
    initialize_git(&checkout);

    let storage_path = temporary.path().join("storage");
    let key = KeyFile::generate();
    let writer_state = temporary.path().join("writer-state");
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        key.clone(),
        &writer_state,
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
    publish(&writer, &source);
    commit(&source, "generation two\n", "second");
    let replayed_head = publish(&writer, &source);
    commit(&source, "generation three\n", "third");
    let floor_head = publish(&writer, &source);

    let reader_state = temporary.path().join("reader-state");
    let reader =
        EncryptedRepository::new(FilesystemStorage::new(&storage_path), key, &reader_state);
    let checkout_repo = GitRepository::open(&checkout).unwrap();
    reader.fetch_into(&checkout_repo, "origin").unwrap();
    fs::write(storage_path.join("HEAD"), format!("{replayed_head}\n")).unwrap();

    let report = reader.recover(&checkout_repo).unwrap();
    assert_eq!(
        report.classification,
        RecoveryClass::Discontinuous,
        "{report:?}"
    );
    assert!(
        report
            .candidates
            .iter()
            .any(|candidate| { candidate.manifest_id == floor_head && candidate.generation == 3 }),
        "{report:?}"
    );
    assert!(report.replays.contains(&replayed_head), "{report:?}");
    assert_eq!(
        fs::read_to_string(storage_path.join("HEAD")).unwrap(),
        format!("{replayed_head}\n")
    );
}

#[test]
fn recover_on_a_long_directory_history_still_reports_the_rollback() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let checkout = temporary.path().join("returning-checkout");
    initialize_git(&source);
    initialize_git(&checkout);
    let storage_path = temporary.path().join("storage");
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
    let replayed_head = publish(&writer, &source);
    for generation in 2..=300 {
        git(
            &source,
            &[
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                &generation.to_string(),
            ],
        );
        publish(&writer, &source);
    }
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        key,
        temporary.path().join("reader-state"),
    );
    let checkout_repo = GitRepository::open(&checkout).unwrap();
    reader.fetch_into(&checkout_repo, "origin").unwrap();
    fs::write(storage_path.join("HEAD"), format!("{replayed_head}\n")).unwrap();

    let report = reader.recover(&checkout_repo).unwrap();
    assert_eq!(
        report.classification,
        RecoveryClass::Discontinuous,
        "{report:?}"
    );
    assert!(
        report
            .blocked_reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("discovery incomplete")),
        "{report:?}"
    );
}

#[test]
fn recover_marks_hidden_history_incomplete() {
    let temporary = tempfile::tempdir().unwrap();
    let _cache = CACHE_LOCK.lock().unwrap();
    let cache_dir = temporary.path().join("carrier-cache");
    unsafe { env::set_var("GIT_REMOTE_E2EE_CACHE_DIR", &cache_dir) };

    let root = temporary.path().join("carrier-case");
    fs::create_dir_all(&root).unwrap();
    let carrier = root.join("carrier.git");
    git(&root, &["init", "--bare", "-q", carrier.to_str().unwrap()]);
    let source = root.join("source");
    let checkout = root.join("checkout");
    initialize_git(&source);
    initialize_git(&checkout);

    let key = KeyFile::generate();
    let writer_state = root.join("writer-state");
    let writer = EncryptedRepository::new(
        GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
        key.clone(),
        &writer_state,
    );
    writer.initialize("owner").unwrap();
    commit(&source, "published content\n", "publish");
    publish(&writer, &source);

    let reader_state = root.join("reader-state");
    let checkout_repo = GitRepository::open(&checkout).unwrap();
    EncryptedRepository::new(
        GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
        key.clone(),
        &reader_state,
    )
    .fetch_into(&checkout_repo, "origin")
    .unwrap();

    let editor = clone_carrier(&root, &carrier, "rewriter");
    git(&editor, &["checkout", "--orphan", "replacement"]);
    fs::write(editor.join("HEAD"), b"not-a-manifest\n").unwrap();
    git(&editor, &["add", "-A"]);
    git(
        &editor,
        &["commit", "-q", "-m", "hide the earlier carrier history"],
    );
    git(
        &editor,
        &["push", "-q", "--force", "origin", "replacement:main"],
    );
    let visible_tip = git(&carrier, &["rev-parse", "refs/heads/main"]);

    let report = recover_carrier(&carrier, key, &reader_state, &checkout);
    assert_eq!(report.classification, RecoveryClass::Invalid, "{report:?}");
    assert!(
        report
            .blocked_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("discovery incomplete")),
        "{report:?}"
    );
    assert!(report.candidates.is_empty(), "{report:?}");
    assert_eq!(
        git(&carrier, &["rev-parse", "refs/heads/main"]),
        visible_tip
    );
    assert_eq!(git(&carrier, &["show", "main:HEAD"]), "not-a-manifest");
}

#[test]
fn carrier_recovery_searches_past_an_oversized_or_nonregular_head() {
    if env::var_os(CARRIER_RECOVERY_WORKER_ENV).is_some() {
        run_carrier_invalid_head_recovery(&PathBuf::from(
            env::var_os(CARRIER_RECOVERY_ROOT_ENV).unwrap(),
        ));
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "carrier_recovery_searches_past_an_oversized_or_nonregular_head",
            "--nocapture",
        ])
        .env(CARRIER_RECOVERY_WORKER_ENV, "1")
        .env(CARRIER_RECOVERY_ROOT_ENV, temporary.path())
        .env("GIT_REMOTE_E2EE_CACHE_DIR", temporary.path().join("cache"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_carrier_invalid_head_recovery(root: &Path) {
    for corruption in ["oversized", "nonregular"] {
        let case_root = root.join(corruption);
        fs::create_dir_all(&case_root).unwrap();
        let carrier = case_root.join("carrier.git");
        git(
            &case_root,
            &["init", "--bare", "-q", carrier.to_str().unwrap()],
        );
        let source = case_root.join("source");
        let checkout = case_root.join("checkout");
        initialize_git(&source);
        initialize_git(&checkout);

        let key = KeyFile::generate();
        let state_dir = case_root.join("machine-state");
        let repository = EncryptedRepository::new(
            GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
            key.clone(),
            &state_dir,
        );
        repository.initialize("owner").unwrap();
        commit(&source, "recoverable content\n", "publish recoverable head");
        let recoverable_head = publish(&repository, &source);

        let editor = clone_carrier(&case_root, &carrier, "editor");
        if corruption == "oversized" {
            fs::write(editor.join("HEAD"), vec![b'x'; 4097]).unwrap();
            git(&editor, &["add", "HEAD"]);
        } else {
            let bytes = editor.join("replacement-head");
            fs::write(&bytes, b"not-a-manifest\n").unwrap();
            let object_id = git(&editor, &["hash-object", "-w", "replacement-head"]);
            git(
                &editor,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    "120000",
                    &object_id,
                    "HEAD",
                ],
            );
        }
        git(&editor, &["commit", "-q", "-m", "corrupt carrier HEAD"]);
        git(&editor, &["push", "-q", "origin", "main"]);

        let report = recover_carrier(&carrier, key.clone(), &state_dir, &checkout);
        assert_eq!(report.classification, RecoveryClass::Invalid, "{report:?}");
        assert!(
            report
                .candidates
                .iter()
                .any(|candidate| candidate.manifest_id == recoverable_head),
            "recovery did not search earlier carrier commits: {report:?}"
        );

        let ordinary = EncryptedRepository::new(
            GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
            key,
            &state_dir,
        );
        assert!(
            ordinary.verify_ciphertext().is_err(),
            "ordinary verification accepted a {corruption} carrier HEAD"
        );
        assert!(
            ordinary
                .push_ref(
                    &GitRepository::open(&source).unwrap(),
                    "refs/heads/main",
                    RefChange::Update {
                        source: "refs/heads/main",
                        force: false,
                    },
                )
                .is_err(),
            "ordinary push accepted a {corruption} carrier HEAD"
        );
    }
}

#[test]
fn valid_recover_reports_health_without_refusal() {
    let temporary = tempfile::tempdir().unwrap();
    let checkout = temporary.path().join("checkout");
    initialize_git(&checkout);
    let storage = temporary.path().join("storage");
    let key_path = temporary.path().join("repository-key.json");
    let key = KeyFile::generate();
    key.write_new(&key_path).unwrap();
    let state_home = temporary.path().join("state-home");
    EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key,
        state_home.join("git-e2ee"),
    )
    .initialize("owner")
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&checkout)
        .env("HOME", temporary.path().join("home"))
        .env("XDG_STATE_HOME", &state_home)
        .env("XDG_CONFIG_HOME", temporary.path().join("config-home"))
        .env(
            "GIT_REMOTE_E2EE_CACHE_DIR",
            temporary.path().join("carrier-cache"),
        )
        .args([
            "recover",
            &format!("e2ee::dir:{}", storage.display()),
            "--key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(
        report.lines().any(|line| line == "storage head: valid"),
        "{report}"
    );
    assert!(!report.contains("recovery refused"), "{report}");
    assert!(!report.contains("recovery is not needed"), "{report}");
}
