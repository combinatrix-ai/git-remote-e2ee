mod support;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use git_e2ee::crypto::KeyFile;
use git_e2ee::repository::EncryptedRepository;
use git_e2ee::storage::FilesystemStorage;

fn add_helper_to_path(command: &mut Command) {
    let helper = Path::new(env!("CARGO_BIN_EXE_git-remote-git-e2ee"));
    let mut paths = vec![helper.parent().unwrap().to_path_buf()];
    paths.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
    command
        .env("PATH", env::join_paths(paths).unwrap())
        .env("XDG_STATE_HOME", support::state_home());
}

fn git_output(repo: &Path, args: &[&str], with_helper: bool) -> Output {
    let mut command = Command::new("git");
    command.arg("-C").arg(repo).args(args);
    if with_helper {
        add_helper_to_path(&mut command);
    }
    command.output().unwrap()
}

fn git(repo: &Path, args: &[&str], with_helper: bool) -> String {
    let output = git_output(repo, args, with_helper);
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
    git(repo, &["init", "-q", "-b", "main"], false);
    git(repo, &["config", "user.name", "E2EE Review Test"], false);
    git(
        repo,
        &["config", "user.email", "git-remote-e2ee@example.invalid"],
        false,
    );
}

fn commit_file(repo: &Path, contents: &str, message: &str) -> String {
    fs::write(repo.join("note.md"), format!("{contents}\n")).unwrap();
    git(repo, &["add", "note.md"], false);
    git(repo, &["commit", "-q", "-m", message], false);
    git(repo, &["rev-parse", "HEAD"], false)
}

fn setup_remote(root: &Path) -> (PathBuf, PathBuf, KeyFile) {
    let storage = root.join("storage");
    let key_path = root.join("repository.key.json");
    let key = KeyFile::generate();
    key.write_new(&key_path).unwrap();
    EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        support::state_dir(),
    )
    .initialize("owner")
    .unwrap();
    (storage, key_path, key)
}

fn configure_remote(repo: &Path, name: &str, storage: &Path, key_path: &Path) {
    let url = format!("git-e2ee::dir:{}", storage.display());
    git(repo, &["remote", "add", name, &url], false);
    git(
        repo,
        &[
            "config",
            &format!("remote.{name}.e2ee-key"),
            key_path.to_str().unwrap(),
        ],
        false,
    );
}

#[test]
fn git_push_matches_rejected_ref_byte_for_byte() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    initialize_git(&source);
    let (storage, key_path, key) = setup_remote(temporary.path());
    configure_remote(&source, "private", &storage, &key_path);
    commit_file(&source, "one commit", "initial");

    let rejected_branch = "hidden\u{200b}";
    git(&source, &["branch", "allowed"], false);
    git(&source, &["branch", rejected_branch], false);
    let allowed_refspec = "refs/heads/allowed:refs/heads/allowed";
    let rejected_refspec = format!("refs/heads/{rejected_branch}:refs/heads/{rejected_branch}");
    let output = git_output(
        &source,
        &[
            "push",
            "--porcelain",
            "private",
            allowed_refspec,
            &rejected_refspec,
        ],
        true,
    );
    assert!(
        !output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = String::from_utf8_lossy(&output.stdout);
    assert!(
        report.lines().any(|line| {
            line.starts_with('!')
                && line.contains(&format!("refs/heads/{rejected_branch}"))
                && line.contains("[remote rejected]")
        }),
        "{report}"
    );

    let manifest =
        EncryptedRepository::new(FilesystemStorage::new(&storage), key, support::state_dir())
            .verify_ciphertext()
            .unwrap();
    assert!(manifest.refs.contains_key("refs/heads/allowed"));
    assert!(
        !manifest
            .refs
            .contains_key(&format!("refs/heads/{rejected_branch}"))
    );
}

fn run_lease_push(root: &Path, explicit: bool) {
    let source = root.join("source");
    initialize_git(&source);
    let (storage, key_path, key) = setup_remote(root);
    configure_remote(&source, "private", &storage, &key_path);
    let initial = commit_file(&source, "one", "initial");
    git(&source, &["branch", "delete-me", &initial], false);
    git(
        &source,
        &[
            "push",
            "private",
            "refs/heads/main:refs/heads/main",
            "refs/heads/delete-me:refs/heads/delete-me",
        ],
        true,
    );
    git(&source, &["fetch", "private"], true);
    let expected = git(&source, &["rev-parse", "refs/remotes/private/main"], false);
    commit_file(&source, "two", "fast-forward");

    let before_head = fs::read(storage.join("HEAD")).unwrap();
    let repository =
        EncryptedRepository::new(FilesystemStorage::new(&storage), key, support::state_dir());
    let before = repository.verify_ciphertext().unwrap();
    let lease = if explicit {
        format!("--force-with-lease=refs/heads/main:{expected}")
    } else {
        "--force-with-lease".to_owned()
    };
    let output = git_output(
        &source,
        &[
            "push",
            "--porcelain",
            &lease,
            "private",
            "refs/heads/main:refs/heads/main",
            ":refs/heads/delete-me",
        ],
        true,
    );
    let report = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "{report}");
    assert!(
        report.contains("force-with-lease is unsupported"),
        "{report}"
    );
    assert_eq!(fs::read(storage.join("HEAD")).unwrap(), before_head);

    let after = repository.verify_ciphertext().unwrap();
    assert_eq!(after.generation, before.generation);
    assert_eq!(after.refs, before.refs);
}

#[test]
fn lease_request_rejects_the_entire_push_batch() {
    let temporary = tempfile::tempdir().unwrap();
    run_lease_push(&temporary.path().join("explicit"), true);
    run_lease_push(&temporary.path().join("implicit"), false);
}

#[test]
fn direct_url_fetch_leaves_git_config_unchanged() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    initialize_git(&source);
    let (storage, key_path, _) = setup_remote(temporary.path());
    configure_remote(&source, "private", &storage, &key_path);
    commit_file(&source, "fetched data", "initial");
    git(&source, &["push", "private", "main"], true);

    let destination = temporary.path().join("destination");
    initialize_git(&destination);
    let config_path = destination.join(".git/config");
    let before = fs::read(&config_path).unwrap();
    let key_setting = format!("e2ee.key={}", key_path.display());
    let url = format!("git-e2ee::dir:{}", storage.display());
    let fetched = git_output(&destination, &["-c", &key_setting, "fetch", &url], true);
    assert!(
        fetched.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&fetched.stdout),
        String::from_utf8_lossy(&fetched.stderr)
    );
    let after = fs::read(&config_path).unwrap();
    assert_eq!(
        after,
        before,
        "config changed:\n{}",
        String::from_utf8_lossy(&after)
    );
    assert!(git(&destination, &["remote"], false).is_empty());

    let secret = "dummy-e2ee-credential-7f1c";
    let credential_url = format!("git-e2ee::https://user:{secret}@127.0.0.1:1/private/repo");
    let failed_fetch = git_output(
        &destination,
        &["-c", &key_setting, "fetch", &credential_url],
        true,
    );
    let stderr = String::from_utf8_lossy(&failed_fetch.stderr);
    assert!(
        !failed_fetch.status.success(),
        "fetch unexpectedly succeeded"
    );
    assert!(!stderr.contains(secret), "{stderr}");
    let after = fs::read(&config_path).unwrap();
    assert_eq!(
        after,
        before,
        "config changed:\n{}",
        String::from_utf8_lossy(&after)
    );
    assert!(git(&destination, &["remote"], false).is_empty());
}

#[test]
fn named_clone_persists_only_its_own_key_path() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    initialize_git(&source);
    let (storage, key_path, _) = setup_remote(temporary.path());
    configure_remote(&source, "private", &storage, &key_path);
    commit_file(&source, "clone data", "initial");
    git(&source, &["push", "private", "main"], true);

    let destination = temporary.path().join("clone");
    let key_setting = format!("e2ee.key={}", key_path.display());
    let relative_url = "git-e2ee::dir:storage";
    let mut command = Command::new("git");
    command
        .current_dir(temporary.path())
        .args([
            "-c",
            &key_setting,
            "clone",
            "-q",
            "-o",
            "named",
            relative_url,
        ])
        .arg(&destination);
    add_helper_to_path(&mut command);
    let cloned = command.output().unwrap();
    assert!(
        cloned.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&cloned.stdout),
        String::from_utf8_lossy(&cloned.stderr)
    );

    let config = fs::read_to_string(destination.join(".git/config")).unwrap();
    let absolute_storage = fs::canonicalize(temporary.path()).unwrap().join("storage");
    let absolute_url = format!("git-e2ee::dir:{}", absolute_storage.display());
    assert!(config.contains("[remote \"named\"]"), "{config}");
    assert!(
        config.contains(&format!("url = {absolute_url}")),
        "{config}"
    );
    assert!(
        config.contains(&format!("e2ee-key = {}", key_path.display())),
        "{config}"
    );
    assert!(!config.contains("[remote \"origin\"]"), "{config}");
    assert_eq!(git(&destination, &["remote"], false), "named");
    git(&destination, &["fetch"], true);
}
