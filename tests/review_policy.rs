use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::policy::{DeviceRecord, DeviceRoles, PolicyState};

fn git(global_config: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", global_config)
        .output()
        .unwrap()
}

fn git_e2ee(
    root: &Path,
    worktree: &Path,
    state_home: &Path,
    cache: &Path,
    global_config: &Path,
    args: &[&str],
) -> Output {
    Command::new(env!("CARGO_BIN_EXE_git-e2ee"))
        .current_dir(worktree)
        .env("HOME", root.join("home"))
        .env("XDG_STATE_HOME", state_home)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("GIT_REMOTE_E2EE_CACHE_DIR", cache)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", global_config)
        .args(args)
        .output()
        .unwrap()
}

fn assert_success(output: &Output, action: &str) {
    assert!(
        output.status.success(),
        "{action}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_rejected_successor(
    parent: &PolicyState,
    owner: &KeyFile,
    devices: Vec<DeviceRecord>,
    change: &str,
) {
    let (successor, _) = PolicyState::successor(parent, devices, owner)
        .expect("administrator can sign a structurally valid successor");
    let error = successor
        .validate_successor(parent)
        .expect_err("existing device record changes must be rejected");
    assert!(error.to_string().contains("changed"), "{change}: {error}");
}

#[test]
fn non_owner_init_publishes_and_pins_nothing() {
    let temporary = tempfile::tempdir().unwrap();
    let worktree = temporary.path().join("worktree");
    fs::create_dir(&worktree).unwrap();
    let global_config = temporary.path().join("gitconfig");
    fs::write(&global_config, b"").unwrap();
    let initialized = git(
        &global_config,
        &["-C", worktree.to_str().unwrap(), "init", "-q", "-b", "main"],
    );
    assert_success(&initialized, "git init");

    let state_home = temporary.path().join("state");
    let cache = temporary.path().join("cache");
    fs::create_dir_all(temporary.path().join("keys")).unwrap();

    for (name, url, storage_path) in [
        (
            "directory",
            format!(
                "e2ee::dir:{}",
                temporary.path().join("directory-store").display()
            ),
            Some(temporary.path().join("directory-store")),
        ),
        (
            "carrier",
            format!(
                "e2ee::trusted-local:{}",
                temporary.path().join("carrier.git").display()
            ),
            None,
        ),
    ] {
        let owner = KeyFile::generate();
        let owner_key = temporary
            .path()
            .join("keys")
            .join(format!("{name}-owner.json"));
        owner.write_new(&owner_key).unwrap();
        let non_owner_key = temporary
            .path()
            .join("keys")
            .join(format!("{name}-device.json"));
        let owner_root = owner.repository_root.clone();
        let non_owner_key_arg = non_owner_key.to_string_lossy().into_owned();
        let owner_root_arg = owner_root.clone();
        let generated = git_e2ee(
            temporary.path(),
            &worktree,
            &state_home,
            &cache,
            &global_config,
            &[
                "keygen",
                "--repository-root",
                &owner_root_arg,
                "--output",
                &non_owner_key_arg,
            ],
        );
        assert_success(&generated, "git-e2ee keygen");
        let original_key = fs::read(&non_owner_key).unwrap();

        if name == "carrier" {
            let carrier_path = temporary.path().join("carrier.git");
            let initialized = git(
                &global_config,
                &["init", "--bare", "-q", carrier_path.to_str().unwrap()],
            );
            assert_success(&initialized, "git init --bare");
        }

        let key_arg = non_owner_key.to_string_lossy().into_owned();
        let output = git_e2ee(
            temporary.path(),
            &worktree,
            &state_home,
            &cache,
            &global_config,
            &["init", &url, "--name", name, "--key", &key_arg],
        );
        assert!(
            !output.status.success(),
            "non-owner init unexpectedly succeeded"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("genesis policy is not bound to the repository owner key"),
            "unexpected init error: {stderr}"
        );
        assert_eq!(fs::read(&non_owner_key).unwrap(), original_key);
        assert!(
            !state_home
                .join("git-e2ee")
                .join(&owner_root)
                .join("continuity.json")
                .exists(),
            "failed init must not pin a continuity floor"
        );
        let remote_url = git(
            &global_config,
            &[
                "-C",
                worktree.to_str().unwrap(),
                "config",
                "--get",
                &format!("remote.{name}.url"),
            ],
        );
        assert!(
            !remote_url.status.success(),
            "failed init added a Git remote"
        );

        if let Some(storage_path) = &storage_path {
            assert!(!storage_path.join("HEAD").exists());
            assert!(!storage_path.join("manifests").exists());
            assert!(!storage_path.join("packs").exists());
        } else {
            let carrier_path = temporary.path().join("carrier.git");
            let refs = git(
                &global_config,
                &[
                    "--git-dir",
                    carrier_path.to_str().unwrap(),
                    "show-ref",
                    "--heads",
                ],
            );
            assert!(
                !refs.status.success(),
                "failed init published a carrier ref"
            );
            let objects = git(
                &global_config,
                &[
                    "--git-dir",
                    carrier_path.to_str().unwrap(),
                    "count-objects",
                    "-v",
                ],
            );
            assert_success(&objects, "git count-objects");
            let counts = String::from_utf8_lossy(&objects.stdout);
            assert!(counts.lines().any(|line| line == "count: 0"), "{counts}");
            assert!(counts.lines().any(|line| line == "in-pack: 0"), "{counts}");
        }

        let owner_key_arg = owner_key.to_string_lossy().into_owned();
        let initialized = git_e2ee(
            temporary.path(),
            &worktree,
            &state_home,
            &cache,
            &global_config,
            &["init", &url, "--name", name, "--key", &owner_key_arg],
        );
        assert_success(&initialized, "owner init after rejected non-owner init");
        assert!(
            state_home
                .join("git-e2ee")
                .join(&owner_root)
                .join("continuity.json")
                .exists(),
            "owner init must pin the genesis floor"
        );
        let remote_url = git(
            &global_config,
            &[
                "-C",
                worktree.to_str().unwrap(),
                "config",
                "--get",
                &format!("remote.{name}.url"),
            ],
        );
        assert_success(&remote_url, "Git remote after owner init");
    }
}

#[test]
fn existing_device_roles_are_immutable_even_for_admin() {
    let owner = KeyFile::generate();
    let collaborator = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let collaborator_id = collaborator.device_id().unwrap();
    let (genesis, _) = PolicyState::genesis(&owner, "owner").unwrap();
    let mut devices = genesis.body.devices.clone();
    devices.push(DeviceRecord {
        public: collaborator.public_device().unwrap(),
        label: "collaborator".to_owned(),
        roles: DeviceRoles::collaborator(),
        revoked_at: None,
    });
    let (with_collaborator, _) = PolicyState::successor(&genesis, devices, &owner).unwrap();
    with_collaborator.validate_successor(&genesis).unwrap();

    let mut promoted = with_collaborator.body.devices.clone();
    promoted
        .iter_mut()
        .find(|device| device.public.device_id == collaborator_id)
        .unwrap()
        .roles = DeviceRoles::owner();
    assert_rejected_successor(&with_collaborator, &owner, promoted, "promotion");

    let mut demoted = with_collaborator.body.devices.clone();
    demoted
        .iter_mut()
        .find(|device| device.public.device_id == collaborator_id)
        .unwrap()
        .roles = DeviceRoles::reader();
    assert_rejected_successor(&with_collaborator, &owner, demoted, "demotion");

    let mut relabeled = with_collaborator.body.devices.clone();
    relabeled
        .iter_mut()
        .find(|device| device.public.device_id == collaborator_id)
        .unwrap()
        .label = "renamed".to_owned();
    assert_rejected_successor(&with_collaborator, &owner, relabeled, "label change");

    let mut revoked_devices = with_collaborator.body.devices.clone();
    revoked_devices
        .iter_mut()
        .find(|device| device.public.device_id == collaborator_id)
        .unwrap()
        .revoked_at = Some(with_collaborator.body.generation + 1);
    let (revoked, _) = PolicyState::successor(&with_collaborator, revoked_devices, &owner).unwrap();
    revoked.validate_successor(&with_collaborator).unwrap();

    let mut mutated_revoked = revoked.body.devices.clone();
    mutated_revoked
        .iter_mut()
        .find(|device| device.public.device_id == collaborator_id)
        .unwrap()
        .roles = DeviceRoles::reader();
    assert_rejected_successor(&revoked, &owner, mutated_revoked, "revoked device mutation");

    let added_reader = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
    let mut with_added_reader = with_collaborator.body.devices.clone();
    with_added_reader.push(DeviceRecord {
        public: added_reader.public_device().unwrap(),
        label: "reader".to_owned(),
        roles: DeviceRoles::reader(),
        revoked_at: None,
    });
    let (successor, _) =
        PolicyState::successor(&with_collaborator, with_added_reader, &owner).unwrap();
    successor.validate_successor(&with_collaborator).unwrap();
}
