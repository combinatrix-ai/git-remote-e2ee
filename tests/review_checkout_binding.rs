mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::repository::{EncryptedRepository, RefChange};
use git_remote_e2ee::storage::FilesystemStorage;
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
    assert_binding(&progress, &floor);
}
