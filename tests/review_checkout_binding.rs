mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, mpsc};
use std::thread;
use std::time::Duration;

use git_remote_e2ee::crypto::{KeyFile, PublicDevice};
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::repository::{
    EncryptedRepository, PushMode, RecoveryClass, RefChange, RefPush,
};
use git_remote_e2ee::storage::{FilesystemStorage, GitStorage, ObjectKind, ObjectStage, Storage};
use support::PushRef;

fn git_output(repo: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap()
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = git_output(repo, args);
    assert!(
        output.status.success(),
        "git {:?}: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn git_e2ee(checkout: &Path, state_home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(checkout)
        .env("XDG_STATE_HOME", state_home)
        .env("XDG_CONFIG_HOME", state_home.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", state_home.join("cache"))
        .args(args)
        .output()
        .unwrap()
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

fn state_dir(repo: &Path, repository_root: &str) -> PathBuf {
    repo.join(".git/git-remote-e2ee").join(repository_root)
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

fn read_json(path: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn assert_binding(progress: &serde_json::Value, floor: &serde_json::Value) {
    assert_eq!(progress["format_version"], 3);
    assert_eq!(progress["binding"]["floor_id"], floor["floor_id"]);
    assert_eq!(progress["binding"]["head_id"], floor["head_id"]);
    assert_eq!(progress["binding"]["generation"], floor["generation"]);
    assert_eq!(
        progress["binding"]["policy_generation"],
        floor["policy_generation"]
    );
}

#[test]
fn fresh_clone_and_first_fetch_create_binding() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let writer_state = temporary.path().join("writer-state");
    let writer =
        EncryptedRepository::new(FilesystemStorage::new(&storage), key.clone(), &writer_state);
    writer.initialize("owner").unwrap();
    let source_head = commit(&source, "first generation\n", "first");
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

    let writer_floor = read_json(
        &writer_state
            .join(&key.repository_root)
            .join("continuity.json"),
    );
    let writer_progress =
        read_json(&state_dir(&source, &key.repository_root).join("progress.json"));
    assert_binding(&writer_progress, &writer_floor);

    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap();

    let floor = read_json(
        &machine_state
            .join(&key.repository_root)
            .join("continuity.json"),
    );
    let progress = read_json(&state_dir(&destination, &key.repository_root).join("progress.json"));
    assert_eq!(floor["format_version"], 3);
    assert_eq!(floor["generation"], 1);
    assert_eq!(floor["floor_id"].as_str().unwrap().len(), 32);
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/origin/main"]),
        source_head
    );
    assert_binding(&progress, &floor);
}

#[test]
fn returning_checkout_rejects_missing_floor() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let first_snapshot = temporary.path().join("first-snapshot");
    let state_home = temporary.path().join("state-home");
    initialize_git(&source);
    initialize_git(&destination);

    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    let first_commit = commit(&source, "first generation\n", "first");
    let first_head = writer
        .push_ref(
            &GitRepository::open(&source).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    copy_tree(&storage, &first_snapshot);
    let second_commit = commit(&source, "second generation\n", "second");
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

    let old_state_dir = state_home.join("git-e2ee");
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &old_state_dir,
    );
    reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap();
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/origin/main"]),
        second_commit
    );

    let old_progress_path = state_dir(&destination, &key.repository_root).join("progress.json");
    let mut old_progress = read_json(&old_progress_path);
    assert_eq!(old_progress["imported_generation"], 2);
    old_progress["format_version"] = 2.into();
    old_progress.as_object_mut().unwrap().remove("binding");
    fs::write(
        &old_progress_path,
        serde_json::to_vec_pretty(&old_progress).unwrap(),
    )
    .unwrap();

    fs::remove_dir_all(&storage).unwrap();
    copy_tree(&first_snapshot, &storage);
    fs::remove_dir_all(&state_home).unwrap();
    let replacement_state_dir = temporary.path().join("replacement-state/git-e2ee");
    let returning = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &replacement_state_dir,
    );
    let fetch_error = returning
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap_err();
    let fetch_message = format!("{fetch_error:#}");
    assert!(
        fetch_message.contains("continuity floor missing for previously used checkout"),
        "{fetch_message}"
    );
    assert!(fetch_message.contains(&replacement_state_dir.display().to_string()));
    assert!(fetch_message.contains("XDG_STATE_HOME"));
    assert_eq!(
        git(&destination, &["rev-parse", "refs/remotes/origin/main"]),
        second_commit
    );

    git(
        &destination,
        &["checkout", "-q", "-b", "main", "origin/main"],
    );
    let local_commit = commit(&destination, "local change\n", "local after rollback");
    let push_error = returning
        .push_ref(
            &GitRepository::open(&destination).unwrap(),
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap_err();
    assert!(
        format!("{push_error:#}").contains("continuity floor missing for previously used checkout")
    );
    assert_eq!(
        fs::read(storage.join("HEAD")).unwrap(),
        format!("{first_head}\n").as_bytes()
    );
    assert_ne!(local_commit, first_commit);
}

#[test]
fn list_only_observation_writes_binding() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    let source_head = commit(&source, "already local\n", "already local");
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
    git(
        temporary.path(),
        &[
            "clone",
            "--quiet",
            source.to_str().unwrap(),
            destination.to_str().unwrap(),
        ],
    );

    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let manifest = reader
        .observe_manifest(&GitRepository::open(&destination).unwrap())
        .unwrap();
    assert_eq!(manifest.refs["refs/heads/main"], source_head);
    let floor = read_json(
        &machine_state
            .join(&key.repository_root)
            .join("continuity.json"),
    );
    let progress = read_json(&state_dir(&destination, &key.repository_root).join("progress.json"));
    assert_eq!(progress["imported_generation"], manifest.generation);
    assert_eq!(progress["verified_refs"]["refs/heads/main"], source_head);
    assert_binding(&progress, &floor);
}

#[test]
fn recreated_floor_is_rejected() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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

    let checkout_reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    checkout_reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap();
    let progress_path = state_dir(&destination, &key.repository_root).join("progress.json");
    let prior_progress = read_json(&progress_path);
    let old_floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let old_floor = read_json(&old_floor_path);
    fs::remove_file(&old_floor_path).unwrap();

    EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    )
    .verify_ciphertext()
    .unwrap();
    let new_floor = read_json(&old_floor_path);
    assert_ne!(old_floor["floor_id"], new_floor["floor_id"]);

    let error = checkout_reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("continuity floor does not match this checkout"),
        "{error:#}"
    );
    assert_eq!(read_json(&progress_path), prior_progress);
}

#[test]
fn format2_floor_upgrades_in_place() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    )
    .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
    .unwrap();

    let floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let mut floor = read_json(&floor_path);
    let original = floor.clone();
    floor["format_version"] = 2.into();
    floor.as_object_mut().unwrap().remove("floor_id");
    fs::write(&floor_path, serde_json::to_vec_pretty(&floor).unwrap()).unwrap();

    EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    )
    .verify_ciphertext()
    .unwrap();
    let upgraded = read_json(&floor_path);
    assert_eq!(upgraded["format_version"], 3);
    assert_eq!(upgraded["repository_root"], original["repository_root"]);
    assert_eq!(upgraded["head_id"], original["head_id"]);
    assert_eq!(upgraded["generation"], original["generation"]);
    assert_eq!(upgraded["policy_generation"], original["policy_generation"]);
    assert_eq!(upgraded["anchor_manifest"], original["anchor_manifest"]);
    assert_eq!(upgraded["anchor_policy"], original["anchor_policy"]);
    assert_eq!(upgraded["floor_id"].as_str().unwrap().len(), 32);
}

#[test]
fn interrupted_first_use_resumes() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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

    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let checkout = GitRepository::open(&destination).unwrap();
    let manifest = reader.observe_manifest(&checkout).unwrap();
    let floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let floor_before = read_json(&floor_path);
    let progress_path = state_dir(&destination, &key.repository_root).join("progress.json");
    if progress_path.exists() {
        fs::remove_file(progress_path).unwrap();
    }

    reader.fetch_into(&checkout, "origin").unwrap();
    let floor_after = read_json(&floor_path);
    let progress = read_json(&state_dir(&destination, &key.repository_root).join("progress.json"));
    assert_eq!(floor_after["floor_id"], floor_before["floor_id"]);
    assert_eq!(progress["imported_generation"], manifest.generation);
    assert_binding(&progress, &floor_after);
}

#[test]
fn checkout_from_the_previous_release_fetches_and_gains_a_binding() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    let push = |contents: &str| {
        commit(&source, contents, contents.trim());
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
    };
    push("one\n");
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap();

    let floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let mut floor = read_json(&floor_path);
    let legacy_head = floor["head_id"].clone();
    floor["format_version"] = 2.into();
    floor.as_object_mut().unwrap().remove("floor_id");
    fs::write(&floor_path, serde_json::to_vec_pretty(&floor).unwrap()).unwrap();
    let progress_path = destination
        .join(".git/git-remote-e2ee")
        .join(&key.repository_root)
        .join("progress.json");
    let mut progress = read_json(&progress_path);
    progress["format_version"] = 2.into();
    progress.as_object_mut().unwrap().remove("binding");
    fs::write(
        &progress_path,
        serde_json::to_vec_pretty(&progress).unwrap(),
    )
    .unwrap();

    push("two\n");
    reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap();

    let floor = read_json(&floor_path);
    let progress = read_json(&progress_path);
    assert_eq!(floor["format_version"], 3);
    assert_eq!(floor["generation"], 2);
    assert_eq!(progress["format_version"], 3);
    assert_eq!(floor["upgraded_from_head_id"], legacy_head);
    assert_eq!(floor["upgraded_from_generation"], 1);
    assert_binding(&progress, &floor);
}

#[test]
fn admin_cli_in_checkout_refuses_missing_floor() {
    const CHILD_ENV: &str = "E2EE_TEST_ADMIN_CHECKOUT_CHILD";
    if std::env::var_os(CHILD_ENV).is_none() {
        let cache_home = tempfile::tempdir().unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "admin_cli_in_checkout_refuses_missing_floor",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env("GIT_REMOTE_E2EE_CACHE_DIR", cache_home.path().join("cache"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "worker failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let checkout = temporary.path().join("checkout");
    let storage = temporary.path().join("storage");
    let state_home = temporary.path().join("state-home");
    let key_path = temporary.path().join("owner.key.json");
    initialize_git(&source);
    initialize_git(&checkout);
    fs::create_dir_all(&storage).unwrap();
    git(&storage, &["init", "--bare", "-q", "--initial-branch=main"]);

    let key = KeyFile::generate();
    key.write_new(&key_path).unwrap();
    let writer = EncryptedRepository::new(
        GitStorage::open_trusted_local(&storage.display().to_string()).unwrap(),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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

    let existing = KeyFile::generate_for_repository(key.repository_root.clone()).unwrap();
    let existing_public_path = temporary.path().join("existing.public.json");
    existing
        .public_device()
        .unwrap()
        .write_new(&existing_public_path)
        .unwrap();
    writer
        .add_device(
            PublicDevice::read(&existing_public_path).unwrap(),
            "existing",
            git_remote_e2ee::policy::DeviceRoles::reader(),
        )
        .unwrap();

    let url = format!("e2ee::trusted-local:{}", storage.display());
    git(&checkout, &["remote", "add", "origin", &url]);
    git(
        &checkout,
        &[
            "config",
            "remote.origin.e2ee-key",
            key_path.to_str().unwrap(),
        ],
    );
    let branch_target = format!("{url}#main");
    let direct_verify = git_e2ee(
        &checkout,
        &state_home,
        &[
            "verify",
            &branch_target,
            "--key",
            key_path.to_str().unwrap(),
        ],
    );
    assert!(
        direct_verify.status.success(),
        "{}",
        String::from_utf8_lossy(&direct_verify.stderr)
    );
    assert!(
        state_dir(&checkout, &key.repository_root)
            .join("progress.json")
            .exists()
    );
    let original_head = GitStorage::open_trusted_local(&storage.display().to_string())
        .unwrap()
        .read_head()
        .unwrap();
    fs::remove_dir_all(state_home.join("git-e2ee")).unwrap();

    let added = KeyFile::generate_for_repository(key.repository_root.clone()).unwrap();
    let added_public_path = temporary.path().join("added.public.json");
    added
        .public_device()
        .unwrap()
        .write_new(&added_public_path)
        .unwrap();
    let added_id = PublicDevice::read(&added_public_path).unwrap().device_id;
    let add_output = git_e2ee(
        &checkout,
        &state_home,
        &[
            "device-add",
            "origin",
            added_public_path.to_str().unwrap(),
            "--label",
            "added",
            "--expected-device-id",
            &added_id,
            "--role",
            "read",
        ],
    );
    let revoke_output = git_e2ee(
        &checkout,
        &state_home,
        &["device-revoke", "origin", &added_id],
    );
    let list_output = git_e2ee(&checkout, &state_home, &["device-list", "origin"]);
    let verify_output = git_e2ee(&checkout, &state_home, &["verify", "origin"]);
    for output in [add_output, revoke_output, list_output, verify_output] {
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("continuity floor missing for previously used checkout"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            GitStorage::open_trusted_local(&storage.display().to_string())
                .unwrap()
                .read_head()
                .unwrap(),
            original_head
        );
    }

    for direct_target in [&url, &branch_target] {
        let output = git_e2ee(
            &checkout,
            &state_home,
            &["verify", direct_target, "--key", key_path.to_str().unwrap()],
        );
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("continuity floor missing for previously used checkout"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let other_storage = temporary.path().join("other-storage");
    let init_output = git_e2ee(
        &checkout,
        &state_home,
        &[
            "init",
            &format!("e2ee::dir:{}", other_storage.display()),
            "--key",
            key_path.to_str().unwrap(),
            "--name",
            "elsewhere",
        ],
    );
    assert!(!init_output.status.success());
    assert!(String::from_utf8_lossy(&init_output.stderr).contains("checkout already has progress"));
    assert!(!other_storage.join("HEAD").exists());
}

#[test]
fn named_remote_with_explicit_key_binds_checkout_without_remote_key_config() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let checkout = temporary.path().join("checkout");
    let storage = temporary.path().join("storage");
    let first_snapshot = temporary.path().join("first-snapshot");
    let state_home = temporary.path().join("state-home");
    let key_path = temporary.path().join("owner.key.json");
    initialize_git(&source);
    initialize_git(&checkout);

    let key = KeyFile::generate();
    key.write_new(&key_path).unwrap();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    let genesis_id = writer.initialize("owner").unwrap();
    copy_tree(&storage, &first_snapshot);
    commit(&source, "generation one\n", "first");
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

    git(
        &checkout,
        &[
            "remote",
            "add",
            "origin",
            &format!("e2ee::dir:{}", storage.display()),
        ],
    );
    let verify = git_e2ee(
        &checkout,
        &state_home,
        &["verify", "origin", "--key", key_path.to_str().unwrap()],
    );
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let floor = read_json(
        &state_home
            .join("git-e2ee")
            .join(&key.repository_root)
            .join("continuity.json"),
    );
    let progress = read_json(&state_dir(&checkout, &key.repository_root).join("progress.json"));
    assert_binding(&progress, &floor);

    fs::remove_dir_all(&storage).unwrap();
    copy_tree(&first_snapshot, &storage);
    fs::remove_dir_all(state_home.join("git-e2ee")).unwrap();
    let verify_after_floor_loss = git_e2ee(
        &checkout,
        &state_home,
        &["verify", "origin", "--key", key_path.to_str().unwrap()],
    );
    assert!(!verify_after_floor_loss.status.success());
    assert!(
        String::from_utf8_lossy(&verify_after_floor_loss.stderr)
            .contains("continuity floor missing for previously used checkout"),
        "{}",
        String::from_utf8_lossy(&verify_after_floor_loss.stderr)
    );
    assert_eq!(
        FilesystemStorage::new(&storage)
            .read_head()
            .unwrap()
            .as_deref(),
        Some(genesis_id.as_str())
    );
}

#[cfg(unix)]
struct ReadonlyAfterCasStorage {
    inner: FilesystemStorage,
    checkout_directory: PathBuf,
}

#[cfg(unix)]
impl Storage for ReadonlyAfterCasStorage {
    fn begin_object(&self, kind: ObjectKind) -> anyhow::Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(
        &self,
        kind: ObjectKind,
        id: &str,
    ) -> anyhow::Result<Box<dyn std::io::Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> anyhow::Result<Option<String>> {
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        self.inner.compare_and_swap_head(expected, next)?;
        let mut permissions = fs::metadata(&self.checkout_directory)?.permissions();
        permissions.set_mode(permissions.mode() & !0o222);
        fs::set_permissions(&self.checkout_directory, permissions)?;
        Ok(())
    }
}

#[cfg(unix)]
#[test]
fn published_operations_name_manifest_when_progress_write_fails() {
    use std::os::unix::fs::PermissionsExt;

    let effective_uid = Command::new("id").arg("-u").output().unwrap();
    assert!(effective_uid.status.success());
    if String::from_utf8_lossy(&effective_uid.stdout).trim() == "0" {
        eprintln!("skipping read-only-directory write failure check when running as root");
        return;
    }

    for operation in ["device-add", "push"] {
        let temporary = tempfile::tempdir().unwrap();
        let checkout_path = temporary.path().join("checkout");
        let storage_path = temporary.path().join("storage");
        let machine_state = temporary.path().join("machine-state/git-e2ee");
        initialize_git(&checkout_path);
        let key = KeyFile::generate();
        let checkout = GitRepository::open(&checkout_path).unwrap();
        let writer = EncryptedRepository::new(
            FilesystemStorage::new(&storage_path),
            key.clone(),
            &machine_state,
        );
        writer.initialize("owner").unwrap();
        commit(&checkout_path, "generation one\n", "first");
        writer
            .push_ref(
                &checkout,
                "refs/heads/main",
                RefChange::Update {
                    source: "refs/heads/main",
                    force: false,
                },
            )
            .unwrap();
        if operation == "push" {
            commit(&checkout_path, "generation two\n", "second");
        }

        let checkout_directory = state_dir(&checkout_path, &key.repository_root);
        let repository = EncryptedRepository::new(
            ReadonlyAfterCasStorage {
                inner: FilesystemStorage::new(&storage_path),
                checkout_directory: checkout_directory.clone(),
            },
            key.clone(),
            &machine_state,
        );
        let error = if operation == "device-add" {
            let added = KeyFile::generate_for_repository(key.repository_root.clone()).unwrap();
            repository
                .add_device_in_checkout(
                    &checkout,
                    added.public_device().unwrap(),
                    "reader",
                    git_remote_e2ee::policy::DeviceRoles::reader(),
                )
                .unwrap_err()
        } else {
            repository
                .push_ref(
                    &checkout,
                    "refs/heads/main",
                    RefChange::Update {
                        source: "refs/heads/main",
                        force: false,
                    },
                )
                .unwrap_err()
        };

        let mut permissions = fs::metadata(&checkout_directory).unwrap().permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(&checkout_directory, permissions).unwrap();

        let published_manifest = FilesystemStorage::new(&storage_path)
            .read_head()
            .unwrap()
            .unwrap();
        assert_eq!(
            read_json(
                &machine_state
                    .join(&key.repository_root)
                    .join("continuity.json")
            )["head_id"],
            published_manifest
        );
        assert!(
            format!("{error:#}").contains(&format!("published manifest {published_manifest}")),
            "{operation}: {error:#}"
        );
    }
}

#[test]
fn legacy_progress_refuses_format3_floor() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let checkout = GitRepository::open(&destination).unwrap();
    reader.fetch_into(&checkout, "origin").unwrap();

    commit(&source, "generation two\n", "second");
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

    let progress_path = state_dir(&destination, &key.repository_root).join("progress.json");
    let mut progress = read_json(&progress_path);
    progress["format_version"] = 2.into();
    progress.as_object_mut().unwrap().remove("binding");
    progress["imported_generation"] = 2.into();
    fs::write(
        &progress_path,
        serde_json::to_vec_pretty(&progress).unwrap(),
    )
    .unwrap();

    let error = reader.fetch_into(&checkout, "origin").unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("format-2 checkout progress has no binding"),
        "{message}"
    );
    assert!(
        message.contains(&progress_path.display().to_string()),
        "{message}"
    );
    assert!(
        message.contains("re-adopt it as a new checkout of this machine"),
        "{message}"
    );

    let floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let mut floor = read_json(&floor_path);
    let legacy_head = floor["head_id"].clone();
    floor["format_version"] = 2.into();
    floor.as_object_mut().unwrap().remove("floor_id");
    fs::write(&floor_path, serde_json::to_vec_pretty(&floor).unwrap()).unwrap();
    let error = reader.fetch_into(&checkout, "origin").unwrap_err();
    assert!(format!("{error:#}").contains("machine floor is only at generation 1"));
    assert_eq!(read_json(&floor_path)["format_version"], 2);

    progress["imported_generation"] = 1.into();
    fs::write(
        &progress_path,
        serde_json::to_vec_pretty(&progress).unwrap(),
    )
    .unwrap();
    reader.fetch_into(&checkout, "origin").unwrap();
    let floor = read_json(&floor_path);
    let progress = read_json(&progress_path);
    assert_eq!(floor["generation"], 2);
    assert_eq!(floor["upgraded_from_head_id"], legacy_head);
    assert_eq!(floor["upgraded_from_generation"], 1);
    assert_binding(&progress, &floor);
}

#[test]
fn legacy_progress_cannot_adopt_a_floor_upgraded_from_an_older_pin() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let other_checkout = temporary.path().join("other-checkout");
    let storage = temporary.path().join("storage");
    let first_snapshot = temporary.path().join("generation-one-storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    let first_commit = commit(&source, "generation one\n", "first");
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
    copy_tree(&storage, &first_snapshot);

    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let checkout = GitRepository::open(&destination).unwrap();
    reader.fetch_into(&checkout, "origin").unwrap();
    let floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let mut floor_v2 = read_json(&floor_path);
    floor_v2["format_version"] = 2.into();
    floor_v2.as_object_mut().unwrap().remove("floor_id");

    commit(&source, "generation two\n", "second");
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
    reader.fetch_into(&checkout, "origin").unwrap();
    let progress_path = state_dir(&destination, &key.repository_root).join("progress.json");
    let mut progress = read_json(&progress_path);
    assert_eq!(progress["imported_generation"], 2);
    progress["format_version"] = 2.into();
    progress.as_object_mut().unwrap().remove("binding");
    fs::write(
        &progress_path,
        serde_json::to_vec_pretty(&progress).unwrap(),
    )
    .unwrap();

    fs::remove_dir_all(&storage).unwrap();
    copy_tree(&first_snapshot, &storage);
    fs::write(&floor_path, serde_json::to_vec_pretty(&floor_v2).unwrap()).unwrap();

    git(
        &source,
        &["clone", "-q", ".", other_checkout.to_str().unwrap()],
    );
    git(&other_checkout, &["config", "user.name", "E2EE Test"]);
    git(
        &other_checkout,
        &["config", "user.email", "e2ee-test@example.invalid"],
    );
    git(
        &other_checkout,
        &["checkout", "-q", "-B", "main", &first_commit],
    );
    let other_writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    for (contents, message) in [
        ("alternate generation two\n", "alternate second"),
        ("alternate generation three\n", "alternate third"),
    ] {
        commit(&other_checkout, contents, message);
        other_writer
            .push_ref(
                &GitRepository::open(&other_checkout).unwrap(),
                "refs/heads/main",
                RefChange::Update {
                    source: "refs/heads/main",
                    force: true,
                },
            )
            .unwrap();
    }

    let error = reader.fetch_into(&checkout, "origin").unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("upgraded from generation 1"), "{message}");
    assert!(
        message.contains(&progress_path.display().to_string()),
        "{message}"
    );
    assert_eq!(read_json(&floor_path)["generation"], 3);
}

#[test]
fn interrupted_legacy_migration_resumes_from_upgrade_record() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let checkout = GitRepository::open(&destination).unwrap();
    reader.fetch_into(&checkout, "origin").unwrap();

    let floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let progress_path = state_dir(&destination, &key.repository_root).join("progress.json");
    let mut floor = read_json(&floor_path);
    let legacy_head = floor["head_id"].clone();
    let legacy_generation = floor["generation"].clone();
    floor["format_version"] = 2.into();
    floor.as_object_mut().unwrap().remove("floor_id");
    floor
        .as_object_mut()
        .unwrap()
        .remove("upgraded_from_head_id");
    floor
        .as_object_mut()
        .unwrap()
        .remove("upgraded_from_generation");
    fs::write(&floor_path, serde_json::to_vec_pretty(&floor).unwrap()).unwrap();

    let mut progress = read_json(&progress_path);
    progress["format_version"] = 2.into();
    progress.as_object_mut().unwrap().remove("binding");
    fs::write(
        &progress_path,
        serde_json::to_vec_pretty(&progress).unwrap(),
    )
    .unwrap();

    floor["format_version"] = 3.into();
    floor["floor_id"] = "ab".repeat(16).into();
    floor["upgraded_from_head_id"] = legacy_head;
    floor["upgraded_from_generation"] = legacy_generation;
    fs::write(&floor_path, serde_json::to_vec_pretty(&floor).unwrap()).unwrap();

    reader.fetch_into(&checkout, "origin").unwrap();
    let floor = read_json(&floor_path);
    let progress = read_json(&progress_path);
    assert_eq!(floor["upgraded_from_generation"], 1);
    assert_eq!(progress["format_version"], 3);
    assert_binding(&progress, &floor);
}

#[test]
fn binding_persists_when_pack_import_fails() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    let manifest = writer.current_manifest().unwrap().1;
    let pack_id = manifest.new_packs[0].id.clone();
    fs::remove_file(storage.join("packs").join(&pack_id[..2]).join(&pack_id)).unwrap();

    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let checkout = GitRepository::open(&destination).unwrap();
    let error = reader.import_packs(&checkout).unwrap_err();
    assert!(format!("{error:#}").contains("unavailable"));

    let floor = read_json(
        &machine_state
            .join(&key.repository_root)
            .join("continuity.json"),
    );
    let progress = read_json(&state_dir(&destination, &key.repository_root).join("progress.json"));
    assert_binding(&progress, &floor);
    assert!(progress["imported_generation"].is_null());
    assert!(progress["verified_refs"].as_object().unwrap().is_empty());
}

#[test]
fn recover_updates_binding_after_floor_advance() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let checkout = GitRepository::open(&destination).unwrap();
    reader.fetch_into(&checkout, "origin").unwrap();
    let imported_before = read_json(
        &state_dir(&destination, &key.repository_root).join("progress.json"),
    )["imported_generation"]
        .clone();

    commit(&source, "generation two\n", "second");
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
    let report = reader.recover(&checkout).unwrap();
    assert_eq!(report.classification, RecoveryClass::Valid);

    let floor = read_json(
        &machine_state
            .join(&key.repository_root)
            .join("continuity.json"),
    );
    let progress = read_json(&state_dir(&destination, &key.repository_root).join("progress.json"));
    assert_eq!(floor["generation"], 2);
    assert_binding(&progress, &floor);
    assert_eq!(progress["imported_generation"], imported_before);
}

#[test]
fn legacy_floor_upgrade_reauthenticates_from_genesis() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    let genesis_id = writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    reader
        .fetch_into(&GitRepository::open(&destination).unwrap(), "origin")
        .unwrap();

    let floor_path = machine_state
        .join(&key.repository_root)
        .join("continuity.json");
    let mut floor = read_json(&floor_path);
    floor["format_version"] = 2.into();
    floor.as_object_mut().unwrap().remove("floor_id");
    fs::write(&floor_path, serde_json::to_vec_pretty(&floor).unwrap()).unwrap();
    fs::remove_file(
        storage
            .join("manifests")
            .join(&genesis_id[..2])
            .join(&genesis_id),
    )
    .unwrap();

    let error = reader.list_devices().unwrap_err();
    assert!(format!("{error:#}").contains("unavailable"));
    let unchanged_floor = read_json(&floor_path);
    assert_eq!(unchanged_floor["format_version"], 2);
    assert!(unchanged_floor.get("floor_id").is_none());
}

#[test]
fn recover_candidates_require_bound_head() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let destination = temporary.path().join("destination");
    let storage = temporary.path().join("storage");
    let machine_state = temporary.path().join("machine-state/git-e2ee");
    initialize_git(&source);
    initialize_git(&destination);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    let reader = EncryptedRepository::new(
        FilesystemStorage::new(&storage),
        key.clone(),
        &machine_state,
    );
    let checkout = GitRepository::open(&destination).unwrap();
    reader.fetch_into(&checkout, "origin").unwrap();

    let progress_path = state_dir(&destination, &key.repository_root).join("progress.json");
    let mut progress = read_json(&progress_path);
    progress["binding"]["head_id"] = "a".repeat(64).into();
    fs::write(
        &progress_path,
        serde_json::to_vec_pretty(&progress).unwrap(),
    )
    .unwrap();
    fs::write(storage.join("HEAD"), b"invalid-head\n").unwrap();

    let report = reader.recover(&checkout).unwrap();
    assert_eq!(report.classification, RecoveryClass::Discontinuous);
    assert!(report.candidates.is_empty());
    assert!(report.reason.contains("bound head"));
}

struct PausingStorage {
    inner: FilesystemStorage,
    entered: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}

impl Storage for PausingStorage {
    fn begin_object(&self, kind: ObjectKind) -> anyhow::Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(
        &self,
        kind: ObjectKind,
        id: &str,
    ) -> anyhow::Result<Box<dyn std::io::Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> anyhow::Result<Option<String>> {
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> anyhow::Result<()> {
        self.inner.compare_and_swap_head(expected, next)?;
        self.entered.send(()).unwrap();
        self.resume.lock().unwrap().recv().unwrap();
        Ok(())
    }
}

struct SignalingStorage {
    inner: FilesystemStorage,
    read_head: Mutex<Option<mpsc::Sender<()>>>,
}

impl Storage for SignalingStorage {
    fn begin_object(&self, kind: ObjectKind) -> anyhow::Result<Box<dyn ObjectStage>> {
        self.inner.begin_object(kind)
    }

    fn open_object(
        &self,
        kind: ObjectKind,
        id: &str,
    ) -> anyhow::Result<Box<dyn std::io::Read + Send>> {
        self.inner.open_object(kind, id)
    }

    fn read_head(&self) -> anyhow::Result<Option<String>> {
        if let Some(signal) = self.read_head.lock().unwrap().take() {
            let _ = signal.send(());
        }
        self.inner.read_head()
    }

    fn compare_and_swap_head(&self, expected: Option<&str>, next: &str) -> anyhow::Result<()> {
        self.inner.compare_and_swap_head(expected, next)
    }
}

#[test]
fn concurrent_push_cannot_regress_binding() {
    let temporary = tempfile::tempdir().unwrap();
    let source = temporary.path().join("source");
    let checkout_path = temporary.path().join("checkout");
    let storage_path = temporary.path().join("storage");
    let state_a = temporary.path().join("state-a/git-e2ee");
    let state_b = temporary.path().join("state-b/git-e2ee");
    initialize_git(&source);
    initialize_git(&checkout_path);
    let key = KeyFile::generate();
    let writer = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        key.clone(),
        temporary.path().join("writer-state"),
    );
    writer.initialize("owner").unwrap();
    commit(&source, "generation one\n", "first");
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
    let checkout = GitRepository::open(&checkout_path).unwrap();
    let first_machine =
        EncryptedRepository::new(FilesystemStorage::new(&storage_path), key.clone(), &state_a);
    first_machine.fetch_into(&checkout, "origin").unwrap();
    copy_tree(
        &state_a.join(&key.repository_root),
        &state_b.join(&key.repository_root),
    );

    let two = commit(&checkout_path, "generation two\n", "second");
    git(&checkout_path, &["branch", "branch-a", &two]);
    let three = commit(&checkout_path, "generation three\n", "third");
    git(&checkout_path, &["branch", "branch-b", &three]);

    let (entered_tx, entered_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    let repo_a = EncryptedRepository::new(
        PausingStorage {
            inner: FilesystemStorage::new(&storage_path),
            entered: entered_tx,
            resume: Mutex::new(resume_rx),
        },
        key.clone(),
        &state_a,
    );
    let (read_tx, read_rx) = mpsc::channel();
    let repo_b = EncryptedRepository::new(
        SignalingStorage {
            inner: FilesystemStorage::new(&storage_path),
            read_head: Mutex::new(Some(read_tx)),
        },
        key.clone(),
        &state_b,
    );
    let checkout_a = checkout.clone();
    let (a_done_tx, a_done_rx) = mpsc::channel();
    let a = thread::spawn(move || {
        let result = repo_a
            .push(
                &checkout_a,
                &[RefPush {
                    destination: "refs/heads/alpha",
                    change: RefChange::Update {
                        source: "refs/heads/branch-a",
                        force: false,
                    },
                }],
                PushMode::Publish,
            )
            .map_err(|error| format!("{error:#}"))
            .and_then(|outcome| outcome.publication.map_err(|error| format!("{error:#}")));
        let _ = a_done_tx.send(result);
    });
    entered_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("first publication did not reach compare-and-swap");

    let checkout_b = checkout.clone();
    let (b_started_tx, b_started_rx) = mpsc::channel();
    let (b_done_tx, b_done_rx) = mpsc::channel();
    let b = thread::spawn(move || {
        let _ = b_started_tx.send(());
        let result = repo_b
            .push(
                &checkout_b,
                &[RefPush {
                    destination: "refs/heads/beta",
                    change: RefChange::Update {
                        source: "refs/heads/branch-b",
                        force: false,
                    },
                }],
                PushMode::Publish,
            )
            .map_err(|error| format!("{error:#}"))
            .and_then(|outcome| outcome.publication.map_err(|error| format!("{error:#}")));
        let _ = b_done_tx.send(result);
    });
    b_started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("second push did not start");
    let second_read_before_first_write = read_rx.recv_timeout(Duration::from_secs(2)).is_ok();
    let second_finished_before_first_write = if second_read_before_first_write {
        b_done_rx.recv_timeout(Duration::from_secs(10)).ok()
    } else {
        None
    };
    resume_tx.send(()).unwrap();

    let first_result = a_done_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("first push did not finish");
    let second_result = second_finished_before_first_write.unwrap_or_else(|| {
        b_done_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("second push did not finish")
    });
    a.join().unwrap();
    b.join().unwrap();
    let first_head = first_result.expect("first push failed");
    let second_error = second_result.expect_err("second push should see its stale floor");
    assert!(
        !second_read_before_first_write,
        "second push read its checkout binding while the first publication was incomplete"
    );
    assert!(
        second_error.contains("older than the bound head"),
        "{second_error}"
    );

    let progress =
        read_json(&state_dir(&checkout_path, &key.repository_root).join("progress.json"));
    let final_head = fs::read_to_string(storage_path.join("HEAD")).unwrap();
    assert_eq!(progress["binding"]["head_id"], final_head.trim());
    assert_eq!(progress["binding"]["head_id"], first_head);
}
