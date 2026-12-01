use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::policy::DeviceRoles;
use git_remote_e2ee::repository::EncryptedRepository;
use git_remote_e2ee::storage::{GitStorage, Storage};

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
    after: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CliBookkeepingResult {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    after: String,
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
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", test_name, "--nocapture"])
        .env(WORKER_ENV, "1")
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
    let carrier = root.join("carrier.git");
    git(&root, &["init", "--bare", "-q", carrier.to_str().unwrap()]);
    let key_path = root.join("repository.key.json");
    let owner = KeyFile::generate();
    owner.write_new(&key_path).unwrap();
    let state_home = root.join("state");
    let cache = root.join("carrier-cache");
    let repository = EncryptedRepository::new(
        GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap(),
        owner.clone(),
        state_home.join("git-e2ee"),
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

    let target = format!("e2ee::trusted-local:{}", carrier.display());
    let output = Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(&root)
        .args([
            "device-revoke",
            &target,
            &reader.device_id().unwrap(),
            "--key",
            key_path.to_str().unwrap(),
        ])
        .env("XDG_STATE_HOME", &state_home)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", &cache)
        .env(FAILPOINT_ENV, "continuity-floor")
        .output()
        .unwrap();
    let after = GitStorage::open_trusted_local(carrier.to_str().unwrap())
        .unwrap()
        .read_head()
        .unwrap()
        .unwrap();
    fs::write(
        result_path(&root),
        serde_json::to_vec(&RevokeResult {
            exit_code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            after,
        })
        .unwrap(),
    )
    .unwrap();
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
fn uncertain_publication_reports_unknown() {
    if env::var_os(WORKER_ENV).is_some() {
        run_push_worker(false);
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let output = child_test(
        "uncertain_publication_reports_unknown",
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
    assert_ne!(result.exit_code, Some(0), "{}", result.stdout);
    assert_ne!(result.before, result.after, "storage HEAD did not move");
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
        result.stderr.contains(&format!(
            "published {}, continuity floor not saved; run git fetch (or git-e2ee verify) to pin it before further pushes",
            result.after
        )),
        "{}",
        result.stderr
    );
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
