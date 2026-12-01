#![cfg(debug_assertions)]

mod support;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::error::PublicationUnknown;
use git_remote_e2ee::policy::DeviceRoles;
use git_remote_e2ee::repository::{EncryptedRepository, InitializeError};
use git_remote_e2ee::storage::{FilesystemStorage, GitStorage, Storage};
use support::PushRef;

const WORKER_ENV: &str = "REVIEW_PUBLICATION_WORKER";
const ROOT_ENV: &str = "REVIEW_PUBLICATION_ROOT";
const FAILPOINT_ENV: &str = "GIT_REMOTE_E2EE_TEST_FAIL_PUBLICATION";

#[derive(serde::Serialize, serde::Deserialize)]
struct PushResult {
    before: String,
    after: String,
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    retry_exit_code: Option<i32>,
    retry_stdout: String,
    retry_stderr: String,
    after_retry: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RevokeResult {
    exit_code: Option<i32>,
    stderr: String,
    before: String,
    after: String,
    stale_verify_exit_code: Option<i32>,
    stale_verify_stderr: String,
    floor_after_stale_verify: String,
    packless_verify_exit_code: Option<i32>,
    packless_verify_stderr: String,
    floor_after_packless_verify: String,
    binding_after_packless_verify: String,
    current_verify_exit_code: Option<i32>,
    current_verify_stdout: String,
    floor_head: String,
    checkout_binding_head: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RevokeUnknownResult {
    exit_code: Option<i32>,
    stderr: String,
    before: String,
    after: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ApiRevokeUnknownResult {
    error: String,
    before: String,
    after: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CliBookkeepingResult {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    after: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DirectoryPublicationResult {
    manifest_id: String,
    storage_head: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DirectoryFsyncResult {
    outcome: String,
    storage_head: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct DirectoryFloorSyncResult {
    expected_id: String,
    floor_before: String,
    floor_after: String,
    outcome: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarrierPoisonResult {
    before: String,
    candidate: String,
    poisoned_verify: String,
    refreshed_verify: String,
    stale_expected_verify: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ExpectedVerifyResult {
    expected_id: String,
    outcome: String,
    full_check_outcome: String,
}

struct PushSetup {
    root: PathBuf,
    source: PathBuf,
    carrier: PathBuf,
    key_path: PathBuf,
    state_home: PathBuf,
    cache: PathBuf,
    genesis: String,
}

fn child_test(test_name: &str, root: &Path, failpoint: Option<&str>) -> Output {
    child_test_mode(test_name, root, failpoint, "worker")
}

fn child_test_mode(
    test_name: &str,
    root: &Path,
    failpoint: Option<&str>,
    worker_mode: &str,
) -> Output {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test_name, "--nocapture"])
        .env(WORKER_ENV, worker_mode)
        .env(ROOT_ENV, root)
        .env("XDG_STATE_HOME", root.join("state"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", root.join("carrier-cache"))
        .env_remove(FAILPOINT_ENV);
    if let Some(failpoint) = failpoint {
        command.env(FAILPOINT_ENV, failpoint);
    }
    command.output().unwrap()
}

fn result_path(root: &Path) -> PathBuf {
    root.join("result.json")
}

fn load_result<T: serde::de::DeserializeOwned>(root: &Path) -> T {
    serde_json::from_slice(&fs::read(result_path(root)).unwrap()).unwrap()
}

fn setup_push(root: &Path) -> PushSetup {
    fs::create_dir_all(root).unwrap();
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    git(&source, &["init", "-q", "-b", "main"]);
    git(&source, &["config", "user.name", "Publication Test"]);
    git(
        &source,
        &["config", "user.email", "publication@example.invalid"],
    );
    fs::write(source.join("note.md"), "publication result\n").unwrap();
    git(&source, &["add", "note.md"]);
    git(&source, &["commit", "-q", "-m", "first publication"]);

    let carrier = root.join("carrier.git");
    git(root, &["init", "--bare", "-q", carrier.to_str().unwrap()]);
    let key_path = root.join("repository.key.json");
    let key = KeyFile::generate();
    key.write_new(&key_path).unwrap();
    let state_home = root.join("state");
    let cache = root.join("carrier-cache");
    let repository = EncryptedRepository::new(
        GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
        key,
        state_home.join("git-e2ee"),
    );
    let genesis = repository.initialize("owner").unwrap();

    let remote_url = format!("e2ee::trusted-local:{}", carrier.display());
    git(&source, &["remote", "add", "private", &remote_url]);
    git(
        &source,
        &[
            "config",
            "remote.private.e2ee-key",
            key_path.to_str().unwrap(),
        ],
    );

    PushSetup {
        root: root.to_path_buf(),
        source,
        carrier,
        key_path,
        state_home,
        cache,
        genesis,
    }
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn push(setup: &PushSetup, disable_failpoint: bool) -> Output {
    let helper = Path::new(env!("CARGO_BIN_EXE_git-remote-e2ee"));
    let mut paths = vec![helper.parent().unwrap().to_path_buf()];
    paths.extend(env::split_paths(&env::var_os("PATH").unwrap_or_default()));
    let mut command = Command::new("git");
    command
        .current_dir(&setup.source)
        .args(["push", "--porcelain", "private", "main"])
        .env("PATH", env::join_paths(paths).unwrap())
        .env("XDG_STATE_HOME", &setup.state_home)
        .env("XDG_CONFIG_HOME", setup.root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", &setup.cache);
    if disable_failpoint {
        command.env_remove(FAILPOINT_ENV);
    }
    command.output().unwrap()
}

fn current_storage_head(setup: &PushSetup) -> String {
    GitStorage::open_trusted_local(setup.carrier.to_str().unwrap())
        .unwrap()
        .read_head()
        .unwrap()
        .unwrap()
}

fn run_push_worker(retry: bool) {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = setup_push(&root);
    let first = push(&setup, false);
    let after = current_storage_head(&setup);
    let retry_output = if retry {
        Some(push(&setup, true))
    } else {
        None
    };
    let after_retry = current_storage_head(&setup);
    let result = PushResult {
        before: setup.genesis,
        after,
        exit_code: first.status.code(),
        stdout: String::from_utf8_lossy(&first.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&first.stderr).into_owned(),
        retry_exit_code: retry_output
            .as_ref()
            .and_then(|output| output.status.code()),
        retry_stdout: retry_output
            .as_ref()
            .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
            .unwrap_or_default(),
        retry_stderr: retry_output
            .as_ref()
            .map(|output| String::from_utf8_lossy(&output.stderr).into_owned())
            .unwrap_or_default(),
        after_retry,
    };
    fs::write(result_path(&root), serde_json::to_vec(&result).unwrap()).unwrap();
}

fn run_revoke_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    fs::create_dir_all(&root).unwrap();
    let setup = setup_push(&root);
    let first_push = push(&setup, true);
    assert_eq!(first_push.status.code(), Some(0));
    let owner = KeyFile::read(&setup.key_path).unwrap();
    let repository = EncryptedRepository::new(
        GitStorage::open_trusted_local(setup.carrier.to_str().unwrap()).unwrap(),
        owner.clone(),
        setup.state_home.join("git-e2ee"),
    );
    let first_published_manifest = repository.verify_ciphertext().unwrap();
    let old_pack_id = first_published_manifest.new_packs[0].id.clone();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let reader_id = reader.device_id().unwrap();
    repository
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();

    let before = current_storage_head(&setup);
    let old_carrier_tip = git(
        &root,
        &[
            "--git-dir",
            setup.carrier.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ],
    );
    let output = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&setup.source)
        .args(["device-revoke", "private", &reader_id, "--key"])
        .arg(&setup.key_path)
        .env("XDG_STATE_HOME", &setup.state_home)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", &setup.cache)
        .env(FAILPOINT_ENV, "continuity-floor")
        .output()
        .unwrap();
    let after = current_storage_head(&setup);
    let published_carrier_tip = git(
        &root,
        &[
            "--git-dir",
            setup.carrier.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ],
    );
    git(
        &root,
        &[
            "--git-dir",
            setup.carrier.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &old_carrier_tip,
        ],
    );
    let stale_verify = verify_expected(&setup, &after);
    let repository_root = owner.repository_root.clone();
    let floor_path = setup
        .state_home
        .join("git-e2ee")
        .join(&repository_root)
        .join("continuity.json");
    let floor_after_stale_verify = serde_json::from_slice::<serde_json::Value>(
        &fs::read(&floor_path).unwrap(),
    )
    .unwrap()["head_id"]
        .as_str()
        .unwrap()
        .to_owned();
    git(
        &root,
        &[
            "--git-dir",
            setup.carrier.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &published_carrier_tip,
            &old_carrier_tip,
        ],
    );
    let packless_carrier_tip = remove_carrier_pack(&setup, &old_pack_id);
    let packless_verify = verify_expected(&setup, &after);
    let floor_after_packless_verify = serde_json::from_slice::<serde_json::Value>(
        &fs::read(&floor_path).unwrap(),
    )
    .unwrap()["head_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let progress_path = setup
        .source
        .join(".git/git-remote-e2ee")
        .join(&repository_root)
        .join("progress.json");
    let binding_after_packless_verify = fs::read(&progress_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|progress| progress["binding"]["head_id"].as_str().map(str::to_owned))
        .unwrap_or_default();
    git(
        &root,
        &[
            "--git-dir",
            setup.carrier.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &published_carrier_tip,
            &packless_carrier_tip,
        ],
    );
    let current_verify = verify_expected(&setup, &after);
    let floor =
        serde_json::from_slice::<serde_json::Value>(&fs::read(&floor_path).unwrap()).unwrap();
    let progress: serde_json::Value = serde_json::from_slice(
        &fs::read(
            setup
                .source
                .join(".git/git-remote-e2ee")
                .join(&repository_root)
                .join("progress.json"),
        )
        .unwrap(),
    )
    .unwrap();
    fs::write(
        result_path(&root),
        serde_json::to_vec(&RevokeResult {
            exit_code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            before,
            after,
            stale_verify_exit_code: stale_verify.status.code(),
            stale_verify_stderr: String::from_utf8_lossy(&stale_verify.stderr).into_owned(),
            floor_after_stale_verify,
            packless_verify_exit_code: packless_verify.status.code(),
            packless_verify_stderr: String::from_utf8_lossy(&packless_verify.stderr).into_owned(),
            floor_after_packless_verify,
            binding_after_packless_verify,
            current_verify_exit_code: current_verify.status.code(),
            current_verify_stdout: String::from_utf8_lossy(&current_verify.stdout).into_owned(),
            floor_head: floor["head_id"].as_str().unwrap().to_owned(),
            checkout_binding_head: progress["binding"]["head_id"].as_str().unwrap().to_owned(),
        })
        .unwrap(),
    )
    .unwrap();
}

fn remove_carrier_pack(setup: &PushSetup, pack_id: &str) -> String {
    let worktree = setup.root.join("carrier-packless-worktree");
    git(
        &setup.root,
        &[
            "clone",
            "--quiet",
            "--branch",
            "main",
            setup.carrier.to_str().unwrap(),
            worktree.to_str().unwrap(),
        ],
    );
    git(&worktree, &["config", "user.name", "Publication Test"]);
    git(
        &worktree,
        &["config", "user.email", "publication@example.invalid"],
    );
    let object_path = format!("packs/{}/{pack_id}", &pack_id[..2]);
    git(&worktree, &["rm", "--quiet", "-r", "--", &object_path]);
    git(&worktree, &["commit", "--quiet", "-m", "remove older pack"]);
    git(&worktree, &["push", "--quiet", "origin", "main"]);
    git(&worktree, &["rev-parse", "HEAD"])
}

fn prepare_revoke_fixture(root: &Path) -> (PushSetup, String) {
    let setup = setup_push(root);
    let owner = KeyFile::read(&setup.key_path).unwrap();
    let repository = EncryptedRepository::new(
        GitStorage::open_trusted_local(setup.carrier.to_str().unwrap()).unwrap(),
        owner.clone(),
        setup.state_home.join("git-e2ee"),
    );
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let reader_id = reader.device_id().unwrap();
    repository
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    fs::write(root.join("reader-id"), &reader_id).unwrap();
    (setup, reader_id)
}

fn read_revoke_fixture(root: &Path) -> PushSetup {
    PushSetup {
        root: root.to_path_buf(),
        source: root.join("source"),
        carrier: root.join("carrier.git"),
        key_path: root.join("repository.key.json"),
        state_home: root.join("state"),
        cache: root.join("carrier-cache"),
        genesis: String::new(),
    }
}

fn run_revoke_unknown_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = read_revoke_fixture(&root);
    let before = current_storage_head(&setup);
    let reader_id = fs::read_to_string(root.join("reader-id")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&setup.source)
        .args(["device-revoke", "private", reader_id.trim(), "--key"])
        .arg(&setup.key_path)
        .env("XDG_STATE_HOME", &setup.state_home)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", &setup.cache)
        .output()
        .unwrap();
    let after = current_storage_head(&setup);
    fs::write(
        result_path(&root),
        serde_json::to_vec(&RevokeUnknownResult {
            exit_code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            before,
            after,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_api_revoke_unknown_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = read_revoke_fixture(&root);
    let before = current_storage_head(&setup);
    let reader_id = fs::read_to_string(root.join("reader-id")).unwrap();
    let owner = KeyFile::read(&setup.key_path).unwrap();
    let repository = EncryptedRepository::new(
        GitStorage::open_trusted_local(setup.carrier.to_str().unwrap()).unwrap(),
        owner,
        setup.state_home.join("git-e2ee"),
    );
    let error = repository.revoke_device(reader_id.trim()).unwrap_err();
    let after = current_storage_head(&setup);
    fs::write(
        result_path(&root),
        serde_json::to_vec(&ApiRevokeUnknownResult {
            error: error.to_string(),
            before,
            after,
        })
        .unwrap(),
    )
    .unwrap();
}

fn verify_expected(setup: &PushSetup, expected_id: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&setup.source)
        .args(["verify", "private", "--expect", expected_id, "--key"])
        .arg(&setup.key_path)
        .env("XDG_STATE_HOME", &setup.state_home)
        .env("XDG_CONFIG_HOME", setup.root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", &setup.cache)
        .output()
        .unwrap()
}

fn run_cli_bookkeeping_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = setup_push(&root);
    let first_push = push(&setup, true);
    assert!(
        first_push.status.success(),
        "initial push failed: {}",
        String::from_utf8_lossy(&first_push.stderr)
    );

    let owner = KeyFile::read(&setup.key_path).unwrap();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let reader_id = reader.device_id().unwrap();
    EncryptedRepository::new(
        GitStorage::open_trusted_local(setup.carrier.to_str().unwrap()).unwrap(),
        owner,
        setup.state_home.join("git-e2ee"),
    )
    .add_device(
        reader.public_device().unwrap(),
        "reader",
        DeviceRoles::reader(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&setup.source)
        .args(["device-revoke", "private", &reader_id, "--key"])
        .arg(&setup.key_path)
        .env("XDG_STATE_HOME", &setup.state_home)
        .env("XDG_CONFIG_HOME", setup.root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", &setup.cache)
        .env(FAILPOINT_ENV, "checkout-progress")
        .output()
        .unwrap();
    let after = current_storage_head(&setup);
    fs::write(
        result_path(&root),
        serde_json::to_vec(&CliBookkeepingResult {
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            after,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_add_floor_failure_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = setup_push(&root);
    let owner = KeyFile::read(&setup.key_path).unwrap();
    let reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let reader_id = reader.device_id().unwrap();
    let public_path = root.join("reader.public.json");
    reader
        .public_device()
        .unwrap()
        .write_new(&public_path)
        .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&setup.source)
        .args([
            "device-add",
            "private",
            public_path.to_str().unwrap(),
            "--label",
            "reader",
            "--expected-device-id",
            &reader_id,
            "--role",
            "read",
            "--key",
        ])
        .arg(&setup.key_path)
        .env("XDG_STATE_HOME", &setup.state_home)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", &setup.cache)
        .env(FAILPOINT_ENV, "continuity-floor")
        .output()
        .unwrap();
    let after = current_storage_head(&setup);
    fs::write(
        result_path(&root),
        serde_json::to_vec(&CliBookkeepingResult {
            exit_code: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            after,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_directory_lock_release_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let storage_path = root.join("directory-storage");
    let key = KeyFile::generate();
    let manifest_id = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        key,
        root.join("state/git-e2ee"),
    )
    .initialize("owner")
    .unwrap();
    let storage_head = FilesystemStorage::new(storage_path)
        .read_head()
        .unwrap()
        .unwrap();
    fs::write(
        result_path(&root),
        serde_json::to_vec(&DirectoryPublicationResult {
            manifest_id,
            storage_head,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_directory_parent_fsync_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let storage_path = root.join("directory-storage");
    let storage = FilesystemStorage::new(&storage_path);
    let repository = EncryptedRepository::new(
        storage.clone(),
        KeyFile::generate(),
        root.join("state/git-e2ee"),
    );
    let outcome = match repository.initialize("owner") {
        Ok(id) => format!("published {id}"),
        Err(InitializeError::PublicationUncertain(error)) => format!("{error:#}"),
        Err(error) => format!("{error}"),
    };
    let storage_head = storage.read_head().unwrap().unwrap();
    fs::write(
        result_path(&root),
        serde_json::to_vec(&DirectoryFsyncResult {
            outcome,
            storage_head,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_directory_floor_sync_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let storage_path = root.join("directory-storage");
    let state_home = root.join("state");
    let owner = KeyFile::generate();
    let repository_root = owner.repository_root.clone();
    let owner_state = state_home.join("owner");
    let storage = FilesystemStorage::new(&storage_path);
    let repository = EncryptedRepository::new(storage.clone(), owner.clone(), &owner_state);
    let expected_id = repository.initialize("owner").unwrap();
    let owner_floor_path = owner_state.join(&repository_root).join("continuity.json");
    let initial_floor = fs::read(&owner_floor_path).unwrap();
    let reader = KeyFile::generate_for_repository(repository_root.clone()).unwrap();
    repository
        .add_device(
            reader.public_device().unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();

    let verify_state = state_home.join("verify");
    let verify_floor_path = verify_state.join(&repository_root).join("continuity.json");
    fs::create_dir_all(verify_floor_path.parent().unwrap()).unwrap();
    fs::write(&verify_floor_path, initial_floor).unwrap();
    let before: serde_json::Value =
        serde_json::from_slice(&fs::read(&verify_floor_path).unwrap()).unwrap();
    let verifier = EncryptedRepository::new(storage, owner, &verify_state);
    let outcome = match verifier.verify_ciphertext_expect(&expected_id) {
        Ok(_) => "success".to_owned(),
        Err(error) => format!("{error:#}"),
    };
    let after: serde_json::Value =
        serde_json::from_slice(&fs::read(&verify_floor_path).unwrap()).unwrap();
    fs::write(
        result_path(&root),
        serde_json::to_vec(&DirectoryFloorSyncResult {
            expected_id,
            floor_before: before["head_id"].as_str().unwrap().to_owned(),
            floor_after: after["head_id"].as_str().unwrap().to_owned(),
            outcome,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_carrier_poison_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = setup_push(&root);
    let owner = KeyFile::read(&setup.key_path).unwrap();
    let storage = GitStorage::open_trusted_local(setup.carrier.to_str().unwrap()).unwrap();
    let repository = EncryptedRepository::new(storage, owner, setup.state_home.join("git-e2ee"));
    let before = git(
        &root,
        &[
            "--git-dir",
            setup.carrier.to_str().unwrap(),
            "rev-parse",
            "refs/heads/main",
        ],
    );
    let error = repository
        .push_ref(
            &git_remote_e2ee::gitcmd::GitRepository::open(&setup.source).unwrap(),
            "refs/heads/main",
            git_remote_e2ee::repository::RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap_err();
    let candidate = error
        .downcast_ref::<PublicationUnknown>()
        .expect("failed restore did not leave publication uncertain")
        .manifest_id
        .clone();
    git(
        &root,
        &[
            "--git-dir",
            setup.carrier.to_str().unwrap(),
            "update-ref",
            "refs/heads/main",
            &before,
        ],
    );
    let poisoned_verify = repository
        .verify_ciphertext_expect(&candidate)
        .unwrap_err()
        .to_string();
    let refreshed_verify = if repository.verify_ciphertext_expect(&setup.genesis).is_ok() {
        "success".to_owned()
    } else {
        "failed".to_owned()
    };
    let stale_expected_verify = repository
        .verify_ciphertext_expect(&candidate)
        .unwrap_err()
        .to_string();
    fs::write(
        result_path(&root),
        serde_json::to_vec(&CarrierPoisonResult {
            before: setup.genesis,
            candidate,
            poisoned_verify,
            refreshed_verify,
            stale_expected_verify,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_expected_verify_budget_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = setup_push(&root);
    let push = push(&setup, true);
    assert_eq!(push.status.code(), Some(0));
    let owner = KeyFile::read(&setup.key_path).unwrap();
    let repository = EncryptedRepository::new_with_recovery_byte_budget(
        GitStorage::open_trusted_local(setup.carrier.to_str().unwrap()).unwrap(),
        owner,
        setup.state_home.join("git-e2ee"),
        1,
    );
    let outcome = match repository.verify_ciphertext_expect(&setup.genesis) {
        Ok(_) => "success".to_owned(),
        Err(error) => format!("{error:#}"),
    };
    let full_check_outcome =
        match repository.verify_ciphertext_expect_with_full_check(&setup.genesis, true) {
            Ok(_) => "success".to_owned(),
            Err(error) => format!("{error:#}"),
        };
    fs::write(
        result_path(&root),
        serde_json::to_vec(&ExpectedVerifyResult {
            expected_id: setup.genesis,
            outcome,
            full_check_outcome,
        })
        .unwrap(),
    )
    .unwrap();
}

fn run_expected_verify_ancestor_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let setup = setup_push(&root);
    let push = push(&setup, true);
    assert_eq!(push.status.code(), Some(0));
    let owner = KeyFile::read(&setup.key_path).unwrap();
    let repository = EncryptedRepository::new(
        GitStorage::open_trusted_local(setup.carrier.to_str().unwrap()).unwrap(),
        owner,
        setup.state_home.join("git-e2ee"),
    );
    let outcome = match repository.verify_ciphertext_expect(&setup.genesis) {
        Ok(_) => "success".to_owned(),
        Err(error) => format!("{error:#}"),
    };
    fs::write(
        result_path(&root),
        serde_json::to_vec(&ExpectedVerifyResult {
            expected_id: setup.genesis,
            outcome,
            full_check_outcome: String::new(),
        })
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn confirmed_publish_survives_local_bookkeeping_failure() {
    if env::var_os(WORKER_ENV).is_some() {
        run_push_worker(false);
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    for failpoint in [
        "carrier-cache-update",
        "continuity-floor",
        "checkout-progress",
    ] {
        let root = temporary.path().join(failpoint);
        let output = child_test(
            "confirmed_publish_survives_local_bookkeeping_failure",
            &root,
            Some(failpoint),
        );
        assert!(
            output.status.success(),
            "worker failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let result: PushResult = load_result(&root);
        assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
        assert_ne!(result.before, result.after, "storage HEAD did not move");
        assert!(
            result.stdout.contains("refs/heads/main"),
            "Git did not report the ref: {}",
            result.stdout
        );
        assert!(
            result
                .stderr
                .contains(&format!("published manifest {}", result.after)),
            "{}",
            result.stderr
        );
        let failed_step = match failpoint {
            "carrier-cache-update" => "carrier cache update failed",
            "continuity-floor" => "continuity floor not saved",
            "checkout-progress" => "checkout progress write failed",
            _ => unreachable!(),
        };
        assert!(
            result.stderr.contains(failed_step),
            "expected warning for {failed_step}: {}",
            result.stderr
        );
    }
}

#[test]
fn interrupted_push_whose_candidate_was_published_is_confirmed() {
    if env::var_os(WORKER_ENV).is_some() {
        run_push_worker(false);
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "interrupted_push_whose_candidate_was_published_is_confirmed",
        temporary.path(),
        Some("carrier-confirmation"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: PushResult = load_result(temporary.path());
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert_ne!(result.before, result.after, "storage HEAD did not move");
    assert!(
        result
            .stdout
            .lines()
            .any(|line| line.contains("refs/heads/main") && !line.starts_with('!')),
        "{}",
        result.stdout
    );
    assert!(
        !result.stderr.contains("publication outcome unknown"),
        "{}",
        result.stderr
    );
}

#[test]
fn carrier_resolution_stays_unknown_without_a_fresh_authoritative_view() {
    if env::var_os(WORKER_ENV).is_some() {
        run_push_worker(false);
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    for (directory, failpoint) in [
        (
            "restore-failed",
            "carrier-confirmation,carrier-checkout-restore",
        ),
        (
            "refresh-failed",
            "carrier-confirmation,carrier-resolution-refresh",
        ),
    ] {
        let root = temporary.path().join(directory);
        let output = child_test(
            "carrier_resolution_stays_unknown_without_a_fresh_authoritative_view",
            &root,
            Some(failpoint),
        );
        assert!(
            output.status.success(),
            "worker failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let result: PushResult = load_result(&root);
        assert_ne!(result.exit_code, Some(0), "{}", result.stdout);
        assert_ne!(result.after, result.before, "candidate was not published");
        assert!(
            result.stderr.contains("publication outcome unknown")
                && result.stderr.contains(&format!(
                    "fetch to see whether {} was published",
                    result.after
                )),
            "{}",
            result.stderr
        );
    }
}

#[test]
fn spawned_carrier_push_wait_error_is_resolved_from_storage() {
    if env::var_os(WORKER_ENV).is_some() {
        run_push_worker(false);
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "spawned_carrier_push_wait_error_is_resolved_from_storage",
        temporary.path(),
        Some("carrier-push-wait"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: PushResult = load_result(temporary.path());
    if result.after != result.before {
        assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
        assert!(
            result.stdout.contains("refs/heads/main"),
            "{}",
            result.stdout
        );
        assert!(
            !result.stderr.contains("publication outcome unknown"),
            "{}",
            result.stderr
        );
        return;
    }
    assert_ne!(result.exit_code, Some(0), "{}", result.stdout);
    let candidate_id = result
        .stderr
        .split("fetch to see whether ")
        .nth(1)
        .and_then(|suffix| suffix.split_once(" was published"))
        .map(|(id, _)| id)
        .expect(&result.stderr);
    assert_eq!(candidate_id.len(), 64, "{}", result.stderr);
    assert!(
        candidate_id.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{}",
        result.stderr
    );
    assert_ne!(candidate_id, result.before);
    assert!(result.stderr.contains("publication outcome unknown"));
}

#[test]
fn revoke_with_unsaved_floor_exits_nonzero_with_manifest_id() {
    if env::var_os(WORKER_ENV).is_some() {
        run_revoke_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "revoke_with_unsaved_floor_exits_nonzero_with_manifest_id",
        temporary.path(),
        None,
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: RevokeResult = load_result(temporary.path());
    assert_ne!(result.exit_code, Some(0));
    assert!(
        result.stderr.contains("continuity floor not saved"),
        "{}",
        result.stderr
    );
    assert!(
        result.stderr.contains("before any further pushes"),
        "{}",
        result.stderr
    );
    assert!(
        !result.stderr.contains("run git fetch"),
        "{}",
        result.stderr
    );
    assert_ne!(result.before, result.after);
    assert_ne!(result.stale_verify_exit_code, Some(0));
    assert!(
        result.stale_verify_stderr.contains(&format!(
            "expected manifest {} is not on the authenticated storage chain",
            result.after
        )),
        "{}",
        result.stale_verify_stderr
    );
    assert_eq!(result.floor_after_stale_verify, result.before);
    assert_ne!(result.packless_verify_exit_code, Some(0));
    assert!(
        result.packless_verify_stderr.contains("unavailable"),
        "{}",
        result.packless_verify_stderr
    );
    assert_eq!(result.floor_after_packless_verify, result.after);
    assert_eq!(result.binding_after_packless_verify, result.after);
    assert_eq!(result.current_verify_exit_code, Some(0));
    assert!(
        result.current_verify_stdout.contains("verified generation"),
        "{}",
        result.current_verify_stdout
    );
    assert_eq!(result.floor_head, result.after);
    assert_eq!(result.checkout_binding_head, result.after);
}

#[test]
fn revoke_with_unknown_publication_prints_placeholder_recovery() {
    if let Some(mode) = env::var_os(WORKER_ENV) {
        if mode == "prepare" {
            prepare_revoke_fixture(Path::new(&env::var_os(ROOT_ENV).unwrap()));
            return;
        }
        run_revoke_unknown_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let prepare = child_test_mode(
        "revoke_with_unknown_publication_prints_placeholder_recovery",
        temporary.path(),
        None,
        "prepare",
    );
    assert!(
        prepare.status.success(),
        "fixture setup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&prepare.stdout),
        String::from_utf8_lossy(&prepare.stderr)
    );
    let output = child_test(
        "revoke_with_unknown_publication_prints_placeholder_recovery",
        temporary.path(),
        Some("carrier-confirmation,publication-resolution"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: RevokeUnknownResult = load_result(temporary.path());
    assert_ne!(result.exit_code, Some(0));
    assert_ne!(result.before, result.after);
    assert!(
        result.stderr.contains("publication outcome unknown")
            && result.stderr.contains("stop automatic sync")
            && result.stderr.contains("before any further pushes")
            && result.stderr.contains(&format!(
                "run: git-e2ee verify <target> --expect {}\nuse the same target you used for this command and the key of a device that is still an active reader",
                result.after
            )),
        "{}",
        result.stderr
    );
    assert!(
        !result.stderr.contains("run git fetch"),
        "{}",
        result.stderr
    );
}

#[test]
fn public_revoke_api_unknown_error_gives_safe_recovery_guidance() {
    if let Some(mode) = env::var_os(WORKER_ENV) {
        if mode == "prepare" {
            prepare_revoke_fixture(Path::new(&env::var_os(ROOT_ENV).unwrap()));
            return;
        }
        run_api_revoke_unknown_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let prepare = child_test_mode(
        "public_revoke_api_unknown_error_gives_safe_recovery_guidance",
        temporary.path(),
        None,
        "prepare",
    );
    assert!(
        prepare.status.success(),
        "fixture setup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&prepare.stdout),
        String::from_utf8_lossy(&prepare.stderr)
    );
    let output = child_test(
        "public_revoke_api_unknown_error_gives_safe_recovery_guidance",
        temporary.path(),
        Some("carrier-confirmation,publication-resolution"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: ApiRevokeUnknownResult = load_result(temporary.path());
    assert_ne!(result.before, result.after);
    assert!(
        result.error.contains("publication outcome unknown")
            && result.error.contains(&result.after),
        "{}",
        result.error
    );
    assert!(!result.error.contains("run git fetch"), "{}", result.error);
}

#[test]
fn admin_bookkeeping_failure_reports_success_with_warning() {
    if env::var_os(WORKER_ENV).is_some() {
        run_cli_bookkeeping_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "admin_bookkeeping_failure_reports_success_with_warning",
        temporary.path(),
        None,
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: CliBookkeepingResult = load_result(temporary.path());
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert!(result.stdout.contains(&result.after), "{}", result.stdout);
    assert!(
        result.stderr.contains(&format!(
            "published manifest {}; checkout progress write failed",
            result.after
        )),
        "{}",
        result.stderr
    );
}

#[test]
fn device_add_floor_failure_succeeds_with_warning() {
    if env::var_os(WORKER_ENV).is_some() {
        run_add_floor_failure_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "device_add_floor_failure_succeeds_with_warning",
        temporary.path(),
        None,
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: CliBookkeepingResult = load_result(temporary.path());
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert!(
        result
            .stdout
            .contains(&format!("manifest {}", result.after))
    );
    assert!(
        result.stderr.contains(&format!(
            "published manifest {}; continuity floor not saved",
            result.after
        )),
        "{}",
        result.stderr
    );
}

#[test]
fn directory_lock_release_failure_warns_after_confirmed_publication() {
    if env::var_os(WORKER_ENV).is_some() {
        run_directory_lock_release_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "directory_lock_release_failure_warns_after_confirmed_publication",
        temporary.path(),
        Some("directory-lock-release"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: DirectoryPublicationResult = load_result(temporary.path());
    assert_eq!(result.manifest_id, result.storage_head);
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(&format!(
            "published manifest {}; directory storage lock release failed",
            result.manifest_id
        )),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn directory_head_is_unknown_when_parent_fsync_retry_fails() {
    if env::var_os(WORKER_ENV).is_some() {
        run_directory_parent_fsync_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "directory_head_is_unknown_when_parent_fsync_retry_fails",
        temporary.path(),
        Some("directory-parent-fsync,directory-parent-fsync-retry"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: DirectoryFsyncResult = load_result(temporary.path());
    assert!(
        result.outcome.contains(&format!(
            "publication outcome unknown; fetch to see whether {} was published",
            result.storage_head
        )),
        "{}",
        result.outcome
    );
}

#[test]
fn directory_rename_error_requires_a_successful_parent_fsync() {
    if env::var_os(WORKER_ENV).is_some() {
        run_directory_parent_fsync_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "directory_rename_error_requires_a_successful_parent_fsync",
        temporary.path(),
        Some("directory-head-rename-uncertain,directory-parent-fsync-retry"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: DirectoryFsyncResult = load_result(temporary.path());
    assert!(
        result.outcome.contains(&format!(
            "publication outcome unknown; fetch to see whether {} was published",
            result.storage_head
        )),
        "{}",
        result.outcome
    );
}

#[test]
fn directory_verify_expect_does_not_pin_when_head_directory_sync_fails() {
    if env::var_os(WORKER_ENV).is_some() {
        run_directory_floor_sync_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "directory_verify_expect_does_not_pin_when_head_directory_sync_fails",
        temporary.path(),
        Some("directory-floor-sync"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: DirectoryFloorSyncResult = load_result(temporary.path());
    assert_eq!(result.floor_before, result.expected_id);
    assert_eq!(result.floor_after, result.floor_before);
    assert!(
        result
            .outcome
            .contains("retry with git-e2ee verify <target> --expect")
            && result.outcome.contains(&result.expected_id),
        "{}",
        result.outcome
    );
}

#[test]
fn failed_carrier_restore_poison_blocks_stale_candidate_reads() {
    if env::var_os(WORKER_ENV).is_some() {
        run_carrier_poison_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "failed_carrier_restore_poison_blocks_stale_candidate_reads",
        temporary.path(),
        Some("carrier-confirmation,carrier-checkout-restore"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: CarrierPoisonResult = load_result(temporary.path());
    assert_ne!(result.candidate, result.before);
    assert!(
        result
            .poisoned_verify
            .contains("untrusted after a failed restore")
    );
    assert_eq!(result.refreshed_verify, "success");
    assert!(
        result
            .stale_expected_verify
            .contains("is not on the authenticated storage chain"),
        "{}",
        result.stale_expected_verify
    );
}

#[test]
fn retry_after_bookkeeping_failure_converges() {
    if env::var_os(WORKER_ENV).is_some() {
        run_push_worker(true);
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "retry_after_bookkeeping_failure_converges",
        temporary.path(),
        Some("checkout-progress"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: PushResult = load_result(temporary.path());
    assert_eq!(result.exit_code, Some(0), "{}", result.stderr);
    assert_eq!(result.retry_exit_code, Some(0), "{}", result.retry_stderr);
    assert_ne!(result.before, result.after);
    assert_eq!(result.after, result.after_retry, "retry published twice");
}

#[test]
fn expected_verification_keeps_the_default_traversal_budget() {
    if env::var_os(WORKER_ENV).is_some() {
        run_expected_verify_budget_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "expected_verification_keeps_the_default_traversal_budget",
        temporary.path(),
        None,
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: ExpectedVerifyResult = load_result(temporary.path());
    assert!(
        result.outcome.contains("budget exhausted"),
        "{}",
        result.outcome
    );
    assert_eq!(result.full_check_outcome, "success");
    assert!(
        result.outcome.contains(&format!(
            "git-e2ee verify <target> --expect {} --force-full-check",
            result.expected_id
        )),
        "{}",
        result.outcome
    );
    assert!(!result.outcome.contains("bootstrap"), "{}", result.outcome);
}

#[test]
fn expected_verification_finds_an_ancestor_older_than_the_floor() {
    if env::var_os(WORKER_ENV).is_some() {
        run_expected_verify_ancestor_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "expected_verification_finds_an_ancestor_older_than_the_floor",
        temporary.path(),
        None,
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: ExpectedVerifyResult = load_result(temporary.path());
    assert_eq!(result.outcome, "success", "{}", result.outcome);
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RecoverSyncResult {
    classification: String,
    floor_not_advanced: Option<String>,
    floor_before: String,
    floor_after: String,
    pinned_classification: String,
    pinned_floor_not_advanced: Option<String>,
}

fn run_recover_without_directory_sync_worker() {
    let root = PathBuf::from(env::var_os(ROOT_ENV).unwrap());
    let storage_path = root.join("directory-storage");
    let state_home = root.join("state");
    let owner = KeyFile::generate();
    let repository_root = owner.repository_root.clone();
    let storage = FilesystemStorage::new(&storage_path);
    let writer = EncryptedRepository::new(storage.clone(), owner.clone(), state_home.join("owner"));
    writer.initialize("owner").unwrap();
    let checkout = root.join("checkout");
    fs::create_dir_all(&checkout).unwrap();
    git(&checkout, &["init", "-q", "-b", "main"]);
    let checkout = git_remote_e2ee::gitcmd::GitRepository::open(&checkout).unwrap();

    let reader_state = state_home.join("reader");
    let reader_floor = reader_state.join(&repository_root).join("continuity.json");
    fs::create_dir_all(reader_floor.parent().unwrap()).unwrap();
    fs::copy(
        state_home
            .join("owner")
            .join(&repository_root)
            .join("continuity.json"),
        &reader_floor,
    )
    .unwrap();
    let reader = EncryptedRepository::new(storage.clone(), owner.clone(), &reader_state);
    let pinned = reader.recover(&checkout).unwrap();
    let floor_head = |path: &Path| -> String {
        let floor: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        floor["head_id"].as_str().unwrap().to_owned()
    };
    let floor_before = floor_head(&reader_floor);

    writer
        .add_device(
            KeyFile::generate_for_repository(repository_root)
                .unwrap()
                .public_device()
                .unwrap(),
            "reader",
            DeviceRoles::reader(),
        )
        .unwrap();
    let report = reader.recover(&checkout).unwrap();
    fs::write(
        result_path(&root),
        serde_json::to_vec(&RecoverSyncResult {
            classification: report.classification.name().to_owned(),
            floor_not_advanced: report.floor_not_advanced,
            floor_before,
            floor_after: floor_head(&reader_floor),
            pinned_classification: pinned.classification.name().to_owned(),
            pinned_floor_not_advanced: pinned.floor_not_advanced,
        })
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn recover_still_diagnoses_when_the_storage_directory_cannot_be_synced() {
    if env::var_os(WORKER_ENV).is_some() {
        run_recover_without_directory_sync_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "recover_still_diagnoses_when_the_storage_directory_cannot_be_synced",
        temporary.path(),
        Some("directory-floor-sync"),
    );
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: RecoverSyncResult = load_result(temporary.path());
    assert_eq!(result.classification, "valid");
    assert!(
        result
            .floor_not_advanced
            .as_deref()
            .is_some_and(|reason| reason.contains("could not be synced")),
        "{:?}",
        result.floor_not_advanced
    );
    assert_eq!(result.floor_after, result.floor_before);
    assert_eq!(result.pinned_classification, "valid");
    assert_eq!(result.pinned_floor_not_advanced, None);
}
