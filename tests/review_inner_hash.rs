mod support;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::git::validate_inner_refs;
use git_remote_e2ee::repository::EncryptedRepository;
use git_remote_e2ee::storage::{FilesystemStorage, Storage};

fn git(repo: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output, operation: &str) -> String {
    assert!(
        output.status.success(),
        "{operation}: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn init_sha256_repo(path: &Path) {
    fs::create_dir_all(path).unwrap();
    success(
        git(
            path,
            &["init", "-q", "--object-format=sha256", "-b", "main"],
        ),
        "git init with SHA-256 objects",
    );
    assert_eq!(
        success(
            git(path, &["rev-parse", "--show-object-format"]),
            "object format"
        ),
        "sha256"
    );
    success(
        git(path, &["config", "user.name", "E2EE Git Test"]),
        "set user name",
    );
    success(
        git(
            path,
            &["config", "user.email", "git-remote-e2ee@example.invalid"],
        ),
        "set user email",
    );
}

fn git_with_helper(repo: &Path, args: &[&str], state_home: &Path) -> Output {
    let helper = Path::new(env!("CARGO_BIN_EXE_git-remote-e2ee"));
    let mut paths = vec![helper.parent().unwrap().to_path_buf()];
    paths.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
    Command::new("git")
        .current_dir(repo)
        .args(args)
        .env("PATH", env::join_paths(paths).unwrap())
        .env("XDG_STATE_HOME", state_home)
        .output()
        .unwrap()
}

#[test]
fn sha256_inner_repo_is_refused_before_publication() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let storage_path = temporary.path().join("storage");
    let state_home = temporary.path().join("state");
    let config_home = temporary.path().join("config");
    init_sha256_repo(&source);

    let storage_url = format!("e2ee::dir:{}", storage_path.display());
    let initialized = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&source)
        .env("HOME", temporary.path().join("home"))
        .env("XDG_CONFIG_HOME", &config_home)
        .env("XDG_STATE_HOME", &state_home)
        .args(["init", &storage_url])
        .output()
        .unwrap();
    assert!(!initialized.status.success());
    assert!(
        String::from_utf8_lossy(&initialized.stderr)
            .contains("unsupported inner Git object format: sha256"),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    assert_eq!(
        FilesystemStorage::new(&storage_path).read_head().unwrap(),
        None
    );
    assert!(!config_home.join("git-e2ee/keys").exists());

    let key_path = temporary.path().join("push.key.json");
    let key = KeyFile::generate();
    key.write_new(&key_path).unwrap();
    let state_dir = state_home.join("git-e2ee");
    let storage = FilesystemStorage::new(&storage_path);
    EncryptedRepository::new(storage.clone(), key, &state_dir)
        .initialize("owner")
        .unwrap();
    let before = storage.read_head().unwrap().unwrap();

    success(
        git(&source, &["commit", "-q", "--allow-empty", "-m", "initial"]),
        "create SHA-256 commit",
    );
    assert_eq!(
        success(
            git(&source, &["rev-parse", "HEAD"]),
            "resolve SHA-256 commit"
        )
        .len(),
        64
    );
    success(
        git(&source, &["remote", "add", "private", &storage_url]),
        "configure remote",
    );
    success(
        git(
            &source,
            &[
                "config",
                "remote.private.e2ee-key",
                key_path.to_str().unwrap(),
            ],
        ),
        "configure repository key",
    );

    let pushed = git_with_helper(
        &source,
        &["push", "private", "refs/heads/main:refs/heads/main"],
        &state_home,
    );
    assert!(!pushed.status.success());
    assert!(
        String::from_utf8_lossy(&pushed.stderr)
            .contains("unsupported inner Git object format: sha256"),
        "{}",
        String::from_utf8_lossy(&pushed.stderr)
    );
    assert_eq!(
        storage.read_head().unwrap().as_deref(),
        Some(before.as_str())
    );
}

#[test]
fn sha256_refs_are_never_truncated_or_advertised() {
    let sha1 = "a".repeat(40);
    let sha256 = "b".repeat(64);

    let mut sha1_refs = BTreeMap::new();
    sha1_refs.insert("refs/heads/main".to_owned(), sha1.clone());
    assert!(validate_inner_refs(&sha1_refs).is_ok());

    let mut sha256_refs = BTreeMap::new();
    sha256_refs.insert("refs/heads/main".to_owned(), sha256.clone());
    assert!(validate_inner_refs(&sha256_refs).is_err());

    let mut mixed_refs = BTreeMap::new();
    mixed_refs.insert("refs/heads/main".to_owned(), sha1);
    mixed_refs.insert("refs/tags/v1".to_owned(), sha256);
    assert!(validate_inner_refs(&mixed_refs).is_err());
}
