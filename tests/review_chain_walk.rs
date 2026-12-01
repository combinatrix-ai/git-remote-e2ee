mod support;

use std::fs;
use std::path::Path;
use std::process::Command;

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::repository::{EncryptedRepository, RefChange};
use git_remote_e2ee::storage::FilesystemStorage;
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

fn publish(writer: &EncryptedRepository<FilesystemStorage>, source: &Path) {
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
