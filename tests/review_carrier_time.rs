use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use git_remote_e2ee::crypto::KeyFile;
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::repository::{EncryptedRepository, RefChange};
use git_remote_e2ee::storage::GitStorage;
mod support;
use support::PushRef;

#[derive(serde::Serialize, serde::Deserialize)]
struct PushReport {
    inner_commit: String,
    carrier_commits: Vec<CarrierCommitDates>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CarrierCommitDates {
    author_unix: i64,
    committer_unix: i64,
    author: String,
    committer: String,
}

#[test]
fn carrier_dates_are_utc_under_non_utc_environment() {
    if std::env::var_os("REVIEW_CARRIER_TIME_WORKER").is_some() {
        run_worker();
        return;
    }

    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path();
    let source = root.join("source");
    let key_path = root.join("repository.key.json");
    initialize_source(&source);
    let source_commit = git(&source, &["rev-parse", "HEAD"]);
    KeyFile::generate().write_new(&key_path).unwrap();

    let baseline_before = unix_now();
    let baseline = run_case(root, "baseline", false);
    let baseline_after = unix_now();
    assert_eq!(baseline.inner_commit, source_commit);
    assert_current_times(&baseline, baseline_before, baseline_after);

    let tokyo_before = unix_now();
    let tokyo = run_case(root, "tokyo", true);
    let tokyo_after = unix_now();
    assert_eq!(tokyo.inner_commit, source_commit);
    assert_eq!(tokyo.inner_commit, baseline.inner_commit);
    assert_current_times(&tokyo, tokyo_before, tokyo_after);
    for commit in tokyo.carrier_commits {
        assert!(commit.author.ends_with(" +0000"), "{}", commit.author);
        assert!(commit.committer.ends_with(" +0000"), "{}", commit.committer);
    }
}

fn run_case(root: &Path, name: &str, non_utc: bool) -> PushReport {
    let run_root = root.join(name);
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            "carrier_dates_are_utc_under_non_utc_environment",
            "--nocapture",
        ])
        .env("REVIEW_CARRIER_TIME_WORKER", "1")
        .env("REVIEW_CARRIER_TIME_ROOT", root)
        .env("REVIEW_CARRIER_TIME_RUN", name)
        .env("GIT_REMOTE_E2EE_CACHE_DIR", run_root.join("cache"))
        .env("XDG_CONFIG_HOME", run_root.join("config"))
        .env("XDG_STATE_HOME", run_root.join("xdg-state"));
    if non_utc {
        command
            .env("TZ", "Asia/Tokyo")
            .env("GIT_AUTHOR_DATE", "2001-02-03T04:05:06+0900")
            .env("GIT_COMMITTER_DATE", "2001-02-03T04:05:06+0900");
    } else {
        command
            .env_remove("TZ")
            .env_remove("GIT_AUTHOR_DATE")
            .env_remove("GIT_COMMITTER_DATE");
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "worker failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&fs::read(run_root.join("result.json")).unwrap()).unwrap()
}

fn run_worker() {
    let root = std::path::PathBuf::from(std::env::var_os("REVIEW_CARRIER_TIME_ROOT").unwrap());
    let run = std::env::var("REVIEW_CARRIER_TIME_RUN").unwrap();
    let run_root = root.join(&run);
    fs::create_dir_all(&run_root).unwrap();
    let carrier = run_root.join("carrier.git");
    let initialized = Command::new("git")
        .args(["init", "--bare", "-q"])
        .arg(&carrier)
        .output()
        .unwrap();
    assert!(initialized.status.success());

    let key = KeyFile::read(&root.join("repository.key.json")).unwrap();
    let storage = GitStorage::open_trusted_local(carrier.to_str().unwrap()).unwrap();
    let repository = EncryptedRepository::new(storage, key, run_root.join("state"));
    repository.initialize("owner").unwrap();
    // Each run acts as a separate machine, so it needs its own checkout: a
    // checkout stays bound to the machine floor that first authenticated it.
    let checkout = run_root.join("source");
    let cloned = Command::new("git")
        .args(["clone", "-q"])
        .arg(root.join("source"))
        .arg(&checkout)
        .output()
        .unwrap();
    assert!(cloned.status.success());
    let source = GitRepository::open(&checkout).unwrap();
    repository
        .push_ref(
            &source,
            "refs/heads/main",
            RefChange::Update {
                source: "refs/heads/main",
                force: false,
            },
        )
        .unwrap();
    let (_, manifest) = repository.current_manifest().unwrap();
    let inner_commit = manifest.refs.get("refs/heads/main").unwrap().clone();

    let output = Command::new("git")
        .arg(format!("--git-dir={}", carrier.display()))
        .args([
            "log",
            "--format=%at%x00%ct%x00%ai%x00%ci",
            "refs/heads/main",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git log failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let carrier_commits = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| {
            let fields: Vec<_> = line.split('\0').collect();
            assert_eq!(fields.len(), 4);
            CarrierCommitDates {
                author_unix: fields[0].parse().unwrap(),
                committer_unix: fields[1].parse().unwrap(),
                author: fields[2].to_owned(),
                committer: fields[3].to_owned(),
            }
        })
        .collect();
    let report = PushReport {
        inner_commit,
        carrier_commits,
    };
    fs::write(
        run_root.join("result.json"),
        serde_json::to_vec(&report).unwrap(),
    )
    .unwrap();
}

fn assert_current_times(report: &PushReport, before: i64, after: i64) {
    assert_eq!(report.carrier_commits.len(), 2);
    for commit in &report.carrier_commits {
        assert!((before - 2..=after + 2).contains(&commit.author_unix));
        assert!((before - 2..=after + 2).contains(&commit.committer_unix));
    }
}

fn initialize_source(source: &Path) {
    fs::create_dir_all(source).unwrap();
    git(source, &["init", "-q", "-b", "main"]);
    git(source, &["config", "user.name", "E2EE Git Test"]);
    git(
        source,
        &["config", "user.email", "git-remote-e2ee@example.invalid"],
    );
    fs::write(source.join("note.md"), "inner commit\n").unwrap();
    git(source, &["add", "note.md"]);
    let output = Command::new("git")
        .arg("-C")
        .arg(source)
        .args(["commit", "-q", "-m", "initial"])
        .env("GIT_AUTHOR_DATE", "2020-01-02T03:04:05+0000")
        .env("GIT_COMMITTER_DATE", "2020-01-02T03:04:05+0000")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn git(repo: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo)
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

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}
