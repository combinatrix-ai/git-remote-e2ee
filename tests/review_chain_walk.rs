mod support;

use std::fs;
use std::path::Path;
use std::process::Command;

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::repository::{EncryptedRepository, RecoveryClass, RefChange};
use git_remote_e2ee::storage::{FilesystemStorage, GitStorage, Storage};
use support::PushRef;

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?}: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn initialize_git(repo: &Path) {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    git(repo, &["config", "user.name", "E2EE Test"]);
    git(repo, &["config", "user.email", "e2ee-test@example.invalid"]);
}

fn commit(repo: &Path, contents: &str, message: &str) -> String {
    fs::write(repo.join("note.md"), contents).unwrap();
    git(repo, &["add", "note.md"]);
    git(repo, &["commit", "-q", "-m", message]);
    git(repo, &["rev-parse", "HEAD"])
}

fn publish<S: Storage>(writer: &EncryptedRepository<S>, source: &Path) {
    writer
        .push_ref(
            &GitRepository::open(source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
}

fn git_bare(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg(format!("--git-dir={}", repo.display()))
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?}: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn initialize_bare_git(repo: &Path) {
    let output = Command::new("git")
        .args(["init", "--bare", "-q"])
        .arg(repo)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git init --bare: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn anchored_budget_exhaustion_preserves_pin_and_names_bootstrap() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage_path = temporary.path().join("storage");
    let writer_state = temporary.path().join("writer-state");
    let client_state = temporary.path().join("client-state");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        key.clone(),
        &writer_state,
    );
    writer.initialize("owner").unwrap();
    let first_commit = commit(&source, "generation one\n", "first");
    publish(&writer, &source);

    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        key.clone(),
        &client_state,
    );
    reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap();
    let floor_path = client_state
        .join(&key.repository_root)
        .join("continuity.json");
    let pinned_floor = fs::read(&floor_path).unwrap();
    let destination_repo = GitRepository::open(&destination).unwrap();
    let destination_head = git(&destination, &["rev-parse", "refs/remotes/origin/main"]);
    assert_eq!(destination_head, first_commit);

    commit(&source, "generation two\n", "second");
    publish(&writer, &source);
    let last_commit = commit(&source, "generation three\n", "third");
    publish(&writer, &source);

    let limited = EncryptedRepository::new_with_recovery_byte_budget(
        FilesystemStorage::new(&storage_path),
        key,
        &client_state,
        1,
    );
    let error = limited.fetch_into(&destination_repo, "origin").unwrap_err();
    let diagnostic = format!("{error:#}");
    assert!(
        diagnostic.contains("manifest chain byte budget exhausted; run git-e2ee bootstrap <target> --force-full-check to verify the full chain explicitly"),
        "unexpected fetch error: {diagnostic}"
    );
    assert_eq!(fs::read(&floor_path).unwrap(), pinned_floor);
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/origin/main"]),
        destination_head
    );

    let manifest = limited.bootstrap_into(&destination_repo, "origin").unwrap();
    assert_eq!(manifest.generation, 3);
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/origin/main"]),
        last_commit
    );
}

#[test]
fn recover_and_bootstrap_refresh_after_floor_lock() {
    let temporary = tempfile::tempdir().unwrap();
    let carrier = temporary.path().join("carrier.git");
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let state_dir = temporary.path().join("machine-state");
    let cache_dir = temporary.path().join("carrier-cache");
    unsafe { std::env::set_var("GIT_REMOTE_E2EE_CACHE_DIR", &cache_dir) };
    initialize_bare_git(&carrier);
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let location = carrier.to_str().unwrap();
    let writer = EncryptedRepository::new(
        GitStorage::open_trusted_local(location).unwrap(),
        key.clone(),
        &state_dir,
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
    publish(&writer, &source);

    let stale = EncryptedRepository::new(
        GitStorage::open_trusted_local(location).unwrap(),
        key,
        &state_dir,
    );
    let destination_repo = GitRepository::open(&destination).unwrap();

    commit(&source, "generation two\n", "second");
    publish(&writer, &source);
    let report = stale.recover(&destination_repo).unwrap();
    assert_eq!(report.classification, RecoveryClass::Valid);
    assert_eq!(report.floor_generation, Some(2));

    let generation_two_carrier_head = git_bare(&carrier, &["rev-parse", "refs/heads/main"]);
    let third_commit = commit(&source, "generation three\n", "third");
    publish(&writer, &source);
    let manifest = stale.bootstrap_into(&destination_repo, "origin").unwrap();
    assert_eq!(manifest.generation, 3);
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/origin/main"]),
        third_commit
    );

    git_bare(
        &carrier,
        &[
            "update-ref",
            "refs/heads/main",
            &generation_two_carrier_head,
        ],
    );
    let rolled_back = stale.recover(&destination_repo).unwrap();
    assert_eq!(rolled_back.classification, RecoveryClass::Discontinuous);
    let error = stale
        .bootstrap_into(&destination_repo, "origin")
        .unwrap_err();
    assert!(format!("{error:#}").contains("rolled back"));
}
