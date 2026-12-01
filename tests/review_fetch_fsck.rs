mod support;

use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::repository::EncryptedRepository;
use git_remote_e2ee::storage::FilesystemStorage;

fn git_output(repo: &Path, args: &[&str], global_config: &Path, with_helper: bool) -> Output {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_CONFIG_GLOBAL", global_config)
        .env("GIT_CONFIG_NOSYSTEM", "1");
    if with_helper {
        let helper = Path::new(env!("CARGO_BIN_EXE_git-remote-e2ee"));
        let mut paths = vec![helper.parent().unwrap().to_path_buf()];
        paths.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
        command
            .env("PATH", env::join_paths(paths).unwrap())
            .env("XDG_STATE_HOME", support::state_home());
    }
    command.output().unwrap()
}

fn git(repo: &Path, args: &[&str], global_config: &Path, with_helper: bool) -> String {
    let output = git_output(repo, args, global_config, with_helper);
    assert!(
        output.status.success(),
        "git {:?}: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn initialize_git(repo: &Path, global_config: &Path) {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"], global_config, false);
    git(
        repo,
        &["config", "user.name", "E2EE Git Test"],
        global_config,
        false,
    );
    git(
        repo,
        &["config", "user.email", "git-remote-e2ee@example.invalid"],
        global_config,
        false,
    );
}

fn configure_remote(repo: &Path, name: &str, url: &str, global_config: &Path) {
    git(repo, &["remote", "add", name, url], global_config, false);
}

fn configure_e2ee_remote(repo: &Path, storage: &Path, key_path: &Path, global_config: &Path) {
    let url = format!("e2ee::dir:{}", storage.display());
    configure_remote(repo, "private", &url, global_config);
    git(
        repo,
        &[
            "config",
            "remote.private.e2ee-key",
            key_path.to_str().unwrap(),
        ],
        global_config,
        false,
    );
}

fn configure_fetch(repo: &Path, key: &str, value: &str, global_config: &Path) {
    git(
        repo,
        &["config", "--local", key, value],
        global_config,
        false,
    );
}

fn bootstrap_output(repo: &Path, global_config: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .args([
            "bootstrap",
            "private",
            "--force-full-check",
            "--repo",
            repo.to_str().unwrap(),
        ])
        .env("GIT_CONFIG_GLOBAL", global_config)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("XDG_STATE_HOME", support::state_home())
        .output()
        .unwrap()
}

fn assert_import_rejected_without_advancing_checkout(repo: &Path, global_config: &Path) {
    let ref_state = git_output(
        repo,
        &[
            "show-ref",
            "--verify",
            "--quiet",
            "refs/remotes/private/main",
        ],
        global_config,
        false,
    );
    assert!(!ref_state.status.success());

    let e2ee_dir = repo.join(".git/git-remote-e2ee");
    let checkout_dirs: Vec<_> = fs::read_dir(e2ee_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(checkout_dirs.len(), 1);
    let progress_path = checkout_dirs[0].join("progress.json");
    if progress_path.exists() {
        let progress: serde_json::Value =
            serde_json::from_slice(&fs::read(progress_path).unwrap()).unwrap();
        assert!(progress["imported_generation"].is_null(), "{progress}");
    }
}

#[test]
fn fetch_fsck_matches_native_git() {
    let temporary = tempfile::tempdir().unwrap();
    let global_config = temporary.path().join("empty.gitconfig");
    fs::write(&global_config, "").unwrap();

    let source = temporary.path().join("source");
    initialize_git(&source, &global_config);
    fs::write(
        source.join(".gitmodules"),
        "[submodule \"payload\"]\n\tpath = payload\n\turl = -u./payload\n",
    )
    .unwrap();
    git(&source, &["add", ".gitmodules"], &global_config, false);
    git(
        &source,
        &["commit", "-q", "-m", "malformed gitmodules URL"],
        &global_config,
        false,
    );
    let malformed_blob = git(
        &source,
        &["rev-parse", "HEAD:.gitmodules"],
        &global_config,
        false,
    );

    let plain_remote = temporary.path().join("plain.git");
    fs::create_dir_all(&plain_remote).unwrap();
    git(
        &plain_remote,
        &["init", "--bare", "-q", "-b", "main"],
        &global_config,
        false,
    );
    configure_remote(
        &source,
        "plain",
        plain_remote.to_str().unwrap(),
        &global_config,
    );
    git(
        &source,
        &["push", "-q", "plain", "main"],
        &global_config,
        false,
    );

    let storage = temporary.path().join("encrypted");
    let key_path = temporary.path().join("repository.key.json");
    let key = KeyFile::generate();
    key.write_new(&key_path).unwrap();
    EncryptedRepository::new(FilesystemStorage::new(&storage), key, support::state_dir())
        .initialize("owner")
        .unwrap();
    configure_e2ee_remote(&source, &storage, &key_path, &global_config);
    git(
        &source,
        &["push", "-q", "private", "main"],
        &global_config,
        true,
    );

    let native = temporary.path().join("native-fetch");
    initialize_git(&native, &global_config);
    configure_remote(
        &native,
        "plain",
        plain_remote.to_str().unwrap(),
        &global_config,
    );
    configure_fetch(&native, "fetch.fsckObjects", "true", &global_config);
    let native_fetch = git_output(&native, &["fetch", "plain"], &global_config, false);
    assert!(!native_fetch.status.success());
    assert!(
        String::from_utf8_lossy(&native_fetch.stderr).contains("gitmodulesUrl"),
        "{}",
        String::from_utf8_lossy(&native_fetch.stderr)
    );

    let strict = temporary.path().join("strict-fetch");
    initialize_git(&strict, &global_config);
    configure_e2ee_remote(&strict, &storage, &key_path, &global_config);
    configure_fetch(&strict, "fetch.fsckObjects", "true", &global_config);
    let strict_fetch = git_output(&strict, &["fetch", "private"], &global_config, true);
    assert!(
        !strict_fetch.status.success(),
        "E2EE fetch accepted an object rejected by native fetch: stdout={} stderr={}",
        String::from_utf8_lossy(&strict_fetch.stdout),
        String::from_utf8_lossy(&strict_fetch.stderr)
    );
    assert!(
        String::from_utf8_lossy(&strict_fetch.stderr).contains("gitmodulesUrl"),
        "{}",
        String::from_utf8_lossy(&strict_fetch.stderr)
    );
    assert_import_rejected_without_advancing_checkout(&strict, &global_config);

    let transfer = temporary.path().join("transfer-fetch");
    initialize_git(&transfer, &global_config);
    configure_e2ee_remote(&transfer, &storage, &key_path, &global_config);
    configure_fetch(&transfer, "transfer.fsckObjects", "true", &global_config);
    let transfer_fetch = git_output(&transfer, &["fetch", "private"], &global_config, true);
    assert!(!transfer_fetch.status.success());
    assert!(
        String::from_utf8_lossy(&transfer_fetch.stderr).contains("gitmodulesUrl"),
        "{}",
        String::from_utf8_lossy(&transfer_fetch.stderr)
    );
    assert_import_rejected_without_advancing_checkout(&transfer, &global_config);

    let disabled = temporary.path().join("disabled-fetch");
    initialize_git(&disabled, &global_config);
    configure_e2ee_remote(&disabled, &storage, &key_path, &global_config);
    configure_fetch(&disabled, "transfer.fsckObjects", "true", &global_config);
    configure_fetch(&disabled, "fetch.fsckObjects", "false", &global_config);
    let disabled_fetch = git_output(&disabled, &["fetch", "private"], &global_config, true);
    assert!(
        disabled_fetch.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&disabled_fetch.stdout),
        String::from_utf8_lossy(&disabled_fetch.stderr)
    );

    let severity = temporary.path().join("severity-fetch");
    initialize_git(&severity, &global_config);
    configure_e2ee_remote(&severity, &storage, &key_path, &global_config);
    configure_fetch(&severity, "fetch.fsckObjects", "true", &global_config);
    configure_fetch(
        &severity,
        "fetch.fsck.gitmodulesUrl",
        "ignore",
        &global_config,
    );
    let severity_fetch = git_output(&severity, &["fetch", "private"], &global_config, true);
    assert!(
        severity_fetch.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&severity_fetch.stdout),
        String::from_utf8_lossy(&severity_fetch.stderr)
    );

    let skip_list = temporary.path().join("fsck.skip");
    fs::write(&skip_list, format!("{malformed_blob}\n")).unwrap();
    let skipped = temporary.path().join("skiplist-fetch");
    initialize_git(&skipped, &global_config);
    configure_e2ee_remote(&skipped, &storage, &key_path, &global_config);
    configure_fetch(&skipped, "fetch.fsckObjects", "true", &global_config);
    configure_fetch(
        &skipped,
        "fetch.fsck.skipList",
        skip_list.to_str().unwrap(),
        &global_config,
    );
    let skip_list_fetch = git_output(&skipped, &["fetch", "private"], &global_config, true);
    assert!(
        skip_list_fetch.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&skip_list_fetch.stdout),
        String::from_utf8_lossy(&skip_list_fetch.stderr)
    );

    let bootstrap = temporary.path().join("bootstrap-fetch");
    initialize_git(&bootstrap, &global_config);
    configure_e2ee_remote(&bootstrap, &storage, &key_path, &global_config);
    configure_fetch(&bootstrap, "fetch.fsckObjects", "true", &global_config);
    let bootstrap_result = bootstrap_output(&bootstrap, &global_config);
    assert!(
        !bootstrap_result.status.success(),
        "bootstrap accepted an object rejected by native fetch: stdout={} stderr={}",
        String::from_utf8_lossy(&bootstrap_result.stdout),
        String::from_utf8_lossy(&bootstrap_result.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bootstrap_result.stderr).contains("gitmodulesUrl"),
        "{}",
        String::from_utf8_lossy(&bootstrap_result.stderr)
    );
    assert_import_rejected_without_advancing_checkout(&bootstrap, &global_config);

    let invalid_config = temporary.path().join("invalid-config-fetch");
    initialize_git(&invalid_config, &global_config);
    configure_e2ee_remote(&invalid_config, &storage, &key_path, &global_config);
    configure_fetch(
        &invalid_config,
        "fetch.fsckObjects",
        "not-a-boolean",
        &global_config,
    );
    let invalid_fetch = git_output(&invalid_config, &["fetch", "private"], &global_config, true);
    assert!(!invalid_fetch.status.success());
}
