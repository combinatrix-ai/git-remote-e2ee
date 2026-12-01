use std::path::PathBuf;
use std::process::Command as Process;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};

use git_remote_e2ee::continuity::default_state_dir;
use git_remote_e2ee::crypto::{KeyFile, PublicDevice};
use git_remote_e2ee::error::{
    PublicationUnknown, PublishedContinuityFloorNotSaved, RevocationRecoveryNeeded,
};
use git_remote_e2ee::git::ensure_sha1_inner_repository;
use git_remote_e2ee::gitcmd::GitRepository;
use git_remote_e2ee::policy::{DeviceRoles, validate_device_label};
use git_remote_e2ee::repository::{EncryptedRepository, InitializeError, RecoveryReport};
use git_remote_e2ee::storage::{FilesystemStorage, GitStorage};
use git_remote_e2ee::url::{
    StorageUrl, redact_carrier_address, safe_diagnostic, safe_diagnostic_with_args,
};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DeviceRole {
    Read,
    Write,
    Admin,
}

impl From<DeviceRole> for DeviceRoles {
    fn from(role: DeviceRole) -> Self {
        match role {
            DeviceRole::Read => Self::reader(),
            DeviceRole::Write => Self::collaborator(),
            DeviceRole::Admin => Self::owner(),
        }
    }
}

/// Commands that act on existing storage take a TARGET: a Git remote name such
/// as `origin`, whose URL and key come from Git config, or a storage URL such
/// as `e2ee::https://host/you/repo.git` or `e2ee::dir:/srv/repo`.
#[derive(Subcommand)]
enum Command {
    /// Create a private device key
    Keygen {
        /// Defaults to $XDG_CONFIG_HOME/git-e2ee/keys/<repository-root>.json
        #[arg(long)]
        output: Option<PathBuf>,
        /// Create a key for another device of an existing repository
        #[arg(long)]
        repository_root: Option<String>,
    },
    /// Write the public half of a device key, to send to an administrator
    DeviceExport {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Initialize encrypted storage; inside a Git repository, also add it as a remote
    Init {
        /// Storage URL, for example https://host/you/repo.git or e2ee::dir:/srv/repo
        url: String,
        /// Key to use; created there if missing. Defaults to a new key under
        /// $XDG_CONFIG_HOME/git-e2ee/keys/
        #[arg(long)]
        key: Option<PathBuf>,
        /// Name of the Git remote to add
        #[arg(long, default_value = "origin")]
        name: String,
        /// Label shown for this device in `device-list`. Defaults to the hostname
        #[arg(long)]
        label: Option<String>,
    },
    /// Check the whole manifest chain and every pack
    Verify {
        target: String,
        #[arg(long)]
        expect: Option<String>,
        #[arg(long)]
        key: Option<PathBuf>,
        /// Permit the manifest chain to exceed normal traversal limits
        #[arg(long)]
        force_full_check: bool,
    },
    /// Explicitly authenticate and import a complete history beyond normal traversal limits
    Bootstrap {
        target: String,
        #[arg(long)]
        key: Option<PathBuf>,
        /// Git repository to populate; defaults to the current repository
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Remote-tracking ref name when TARGET is a URL
        #[arg(long, default_value = "origin")]
        name: String,
        /// Permit the full manifest chain to exceed normal cumulative limits
        #[arg(long)]
        force_full_check: bool,
    },
    DeviceAdd {
        target: String,
        /// Public device file from `git-e2ee device-export`
        device: PathBuf,
        /// Label shown in `device-list`; unique among active devices
        #[arg(long)]
        label: String,
        /// Device ID confirmed with its owner through a separate trusted channel
        #[arg(long)]
        expected_device_id: String,
        #[arg(long, value_enum)]
        role: DeviceRole,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    DeviceRevoke {
        target: String,
        device_id: String,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    DeviceList {
        target: String,
        #[arg(long)]
        key: Option<PathBuf>,
    },
    Recover {
        target: String,
        #[arg(long)]
        key: Option<PathBuf>,
        /// Repository whose remotes, key, and recovery state apply. Defaults
        /// to the repository Git selects for the current directory
        #[arg(long)]
        repo: Option<PathBuf>,
    },
}

struct Target {
    storage: StorageUrl,
    key: PathBuf,
    resolved_remote: bool,
}

impl Target {
    /// Resolves a remote name through `repository`'s configuration, or takes
    /// `target` as a storage URL.
    fn resolve(
        target: &str,
        key: Option<PathBuf>,
        repository: Option<&GitRepository>,
    ) -> Result<Self> {
        let configured = match repository {
            Some(repository) if !target.starts_with("e2ee::") => {
                git_config(repository, &format!("remote.{target}.url"), false)?
            }
            _ => None,
        };
        let resolved_remote = configured.is_some();
        let (url, configured_key) = match (configured, repository) {
            (Some(url), Some(repository)) if url.starts_with("e2ee::") => {
                let key = git_config(repository, &format!("remote.{target}.e2ee-key"), true)?;
                (url, key.map(PathBuf::from))
            }
            (Some(url), _) => bail!(
                "Git remote {target} is not an e2ee:: remote ({})",
                redact_carrier_address(&url)
            ),
            (None, _) if target.starts_with("e2ee::") || target.contains(['/', ':']) => {
                (target.to_owned(), None)
            }
            (None, _) => bail!(
                "no Git remote named {target}; give a storage URL such as e2ee::https://host/you/repo.git"
            ),
        };
        let key = key.or(configured_key).with_context(|| {
            format!(
                "no key configured for {}; pass --key <path>",
                redact_carrier_address(target)
            )
        })?;
        Ok(Self {
            storage: StorageUrl::parse(&url)?,
            key,
            resolved_remote,
        })
    }
}

fn checkout_for_target<'a>(
    local: Option<&'a GitRepository>,
    target: &Target,
) -> Result<Option<&'a GitRepository>> {
    let Some(local) = local else {
        return Ok(None);
    };
    if target.resolved_remote {
        return Ok(Some(local));
    }
    let target_root = KeyFile::read(&target.key)?.repository_root.clone();
    let progress_path = local
        .git_dir()
        .join("git-remote-e2ee")
        .join(&target_root)
        .join("progress.json");
    match std::fs::symlink_metadata(&progress_path) {
        Ok(_) => return Ok(Some(local)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect checkout progress {}", progress_path.display()));
        }
    }
    let output = local.git().args(["remote"]).output()?;
    if !output.status.success() {
        bail!("could not list Git remotes in the current checkout")
    }
    for remote_name in String::from_utf8(output.stdout)?.lines() {
        let Some(url) = git_config(local, &format!("remote.{remote_name}.url"), false)? else {
            continue;
        };
        if !url.starts_with("e2ee::") {
            continue;
        }
        let Some(key_path) = git_config(local, &format!("remote.{remote_name}.e2ee-key"), true)?
        else {
            continue;
        };
        if KeyFile::read(&PathBuf::from(key_path))
            .is_ok_and(|remote_key| remote_key.repository_root == target_root)
        {
            return Ok(Some(local));
        }
    }
    Ok(None)
}

/// Opens the target's storage with its key and evaluates `$body` with the
/// repository bound to `$repository`, whichever backend the URL names.
macro_rules! with_repository {
    ($target:expr, |$repository:ident| $body:expr) => {{
        let target: &Target = $target;
        let key = KeyFile::read(&target.key)?;
        let state_dir = default_state_dir()?;
        match &target.storage {
            StorageUrl::Directory(path) => {
                let $repository =
                    EncryptedRepository::new(FilesystemStorage::new(path), key, state_dir);
                $body
            }
            StorageUrl::Git(remote) => {
                let $repository =
                    EncryptedRepository::new(GitStorage::open(remote)?, key, state_dir);
                $body
            }
            StorageUrl::TrustedLocalGit(remote) => {
                let $repository = EncryptedRepository::new(
                    GitStorage::open_trusted_local(remote)?,
                    key,
                    state_dir,
                );
                $body
            }
        }
    }};
}

fn main() {
    if let Err(error) = run() {
        let message = error
            .downcast_ref::<RevocationRecoveryNeeded>()
            .map(ToString::to_string)
            .or_else(|| {
                error
                    .downcast_ref::<PublishedContinuityFloorNotSaved>()
                    .map(ToString::to_string)
            })
            .or_else(|| {
                error
                    .downcast_ref::<PublicationUnknown>()
                    .map(ToString::to_string)
            })
            .unwrap_or_else(|| safe_diagnostic(&format!("{error:?}")));
        eprintln!("Error: {message}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen {
            output,
            repository_root,
        } => {
            let key = match repository_root {
                Some(root) => KeyFile::generate_for_repository(root)?,
                None => KeyFile::generate(),
            };
            let output = match output {
                Some(path) => path,
                None => default_key_path(&key.repository_root)?,
            };
            key.write_new(&output)?;
            println!(
                "created {} for repository root {}",
                safe_diagnostic(&output.display().to_string()),
                key.repository_root
            );
        }
        Command::DeviceExport { key, output } => {
            let public = KeyFile::read(&key)?.public_device()?;
            public.write_new(&output)?;
            println!(
                "exported device {} to {}",
                public.device_id,
                safe_diagnostic(&output.display().to_string())
            );
        }
        Command::Init {
            url,
            key,
            name,
            label,
        } => {
            let storage = StorageUrl::parse(&url)?;
            let label = match label {
                Some(label) => label,
                None => default_owner_label(),
            };
            validate_device_label(&label)?;
            let local = GitRepository::from_environment()?;
            if let Some(local) = &local {
                ensure_sha1_inner_repository(local)?;
            }
            if let Some(local) = &local
                && git_config(local, &format!("remote.{name}.url"), false)?.is_some()
            {
                bail!("Git remote {name} already exists; choose another name with --name")
            }
            let mut created_key = None;
            let key = match key {
                Some(path) if path.exists() => path,
                requested => {
                    let generated = KeyFile::generate();
                    let path = match requested {
                        Some(path) => path,
                        None => default_key_path(&generated.repository_root)?,
                    };
                    generated.write_new(&path)?;
                    println!(
                        "created key {} (administrator)",
                        safe_diagnostic(&path.display().to_string())
                    );
                    created_key = Some(path.clone());
                    path
                }
            };
            let attempt = (|| -> Result<(Target, Result<String, InitializeError>)> {
                let target = Target {
                    storage,
                    key: std::path::absolute(key)?,
                    resolved_remote: false,
                };
                let outcome = with_repository!(&target, |repository| match &local {
                    Some(local) => repository.initialize_in_checkout(local, &label),
                    None => repository.initialize(&label),
                });
                Ok((target, outcome))
            })();
            let target = match attempt {
                Ok((target, Ok(_))) => target,
                Ok((_, Err(InitializeError::BeforePublication(error)))) | Err(error) => {
                    if let Some(path) = created_key {
                        let _ = std::fs::remove_file(path);
                    }
                    return Err(error);
                }
                Ok((target, Err(error))) => {
                    return Err(anyhow::Error::new(error).context(format!(
                        "kept key {}; it may be the only owner key for {}",
                        target.key.display(),
                        target.storage
                    )));
                }
            };
            println!("initialized {}", target.storage);
            if let Some(local) = &local {
                run_git(
                    local,
                    &["remote", "add", &name, &target.storage.to_config_string()],
                )?;
                run_git(
                    local,
                    &[
                        "config",
                        &format!("remote.{name}.e2ee-key"),
                        &target.key.to_string_lossy(),
                    ],
                )?;
                println!("added remote {}", safe_diagnostic(&name));
            }
        }
        Command::Verify {
            target,
            expect,
            key,
            force_full_check,
        } => {
            let local = GitRepository::from_environment()?;
            let target = Target::resolve(&target, key, local.as_ref())?;
            let checkout = checkout_for_target(local.as_ref(), &target)?;
            let manifest =
                with_repository!(&target, |repository| match (checkout, expect.as_deref(),) {
                    (Some(checkout), Some(expected)) => {
                        repository.verify_ciphertext_expect_in_checkout_with_full_check(
                            checkout,
                            expected,
                            force_full_check,
                        )?
                    }
                    (None, Some(expected)) => repository
                        .verify_ciphertext_expect_with_full_check(expected, force_full_check)?,
                    (Some(checkout), None) => repository
                        .verify_ciphertext_in_checkout_with_full_check(
                            checkout,
                            force_full_check
                        )?,
                    (None, None) =>
                        repository.verify_ciphertext_with_full_check(force_full_check)?,
                });
            println!(
                "verified generation {} ({} refs, {} packs)",
                manifest.generation,
                manifest.refs.len(),
                manifest.total_pack_count
            );
        }
        Command::Bootstrap {
            target,
            key,
            repo,
            name,
            force_full_check,
        } => {
            if !force_full_check {
                bail!("bootstrap requires --force-full-check")
            }
            let local = GitRepository::resolve(repo.as_deref())?
                .context("bootstrap needs a Git repository; run it inside one or pass --repo")?;
            let remote_name = if target.starts_with("e2ee::") || target.contains(['/', ':']) {
                name.as_str()
            } else {
                target.as_str()
            };
            let target = Target::resolve(&target, key, Some(&local))?;
            let manifest = with_repository!(&target, |repository| repository
                .bootstrap_into(&local, remote_name)?);
            println!(
                "bootstrapped generation {} ({} refs, {} packs) into {}",
                manifest.generation,
                manifest.refs.len(),
                manifest.total_pack_count,
                safe_diagnostic(remote_name)
            );
        }
        Command::DeviceAdd {
            target,
            device,
            label,
            expected_device_id,
            role,
            key,
        } => {
            let local = GitRepository::from_environment()?;
            let target = Target::resolve(&target, key, local.as_ref())?;
            let checkout = checkout_for_target(local.as_ref(), &target)?;
            let public = PublicDevice::read(&device)?;
            let device_id = public.device_id.clone();
            if device_id != expected_device_id {
                bail!(
                    "public device ID {device_id} does not match --expected-device-id {expected_device_id}"
                )
            }
            let roles = DeviceRoles::from(role);
            let (manifest, policy) = with_repository!(&target, |repository| {
                match checkout {
                    Some(checkout) => {
                        repository.add_device_in_checkout(checkout, public, &label, roles)?
                    }
                    None => repository.add_device(public, &label, roles)?,
                }
            });
            println!("added {device_id} ({label}); manifest {manifest}; policy {policy}");
        }
        Command::DeviceRevoke {
            target,
            device_id,
            key,
        } => {
            let local = GitRepository::from_environment()?;
            let target_name = target.clone();
            let key_argument = key.clone();
            let target = Target::resolve(&target, key, local.as_ref())?;
            let checkout = checkout_for_target(local.as_ref(), &target)?;
            let result = with_repository!(&target, |repository| match checkout {
                Some(checkout) => repository.revoke_device_in_checkout(checkout, &device_id),
                None => repository.revoke_device(&device_id),
            });
            let (manifest, policy) = match result {
                Ok(result) => result,
                Err(error) => {
                    if let Some(recovery) = error.downcast_ref::<RevocationRecoveryNeeded>() {
                        return Err(RevocationRecoveryNeeded::for_cli(
                            recovery.manifest_id.clone(),
                            recovery.kind,
                            &target_name,
                            key_argument.as_deref(),
                            error,
                        )
                        .into());
                    }
                    return Err(error);
                }
            };
            println!("revoked {device_id}; manifest {manifest}; policy {policy}");
        }
        Command::DeviceList { target, key } => {
            let local = GitRepository::from_environment()?;
            let target = Target::resolve(&target, key, local.as_ref())?;
            let checkout = checkout_for_target(local.as_ref(), &target)?;
            let own_id = KeyFile::read(&target.key)?.device_id()?;
            let devices = with_repository!(&target, |repository| match checkout {
                Some(checkout) => repository.list_devices_in_checkout(checkout)?,
                None => repository.list_devices()?,
            });
            for device in devices {
                println!(
                    "{}{}  {}  role={}  status={}",
                    if device.public.device_id == own_id {
                        "* "
                    } else {
                        "  "
                    },
                    device.public.device_id,
                    device.label,
                    role_name(&device.roles),
                    if device.active() { "active" } else { "revoked" }
                );
            }
        }
        Command::Recover { target, key, repo } => {
            let local = GitRepository::resolve(repo.as_deref())?
                .context("recover needs a Git repository; run it inside one or pass --repo")?;
            let target = Target::resolve(&target, key, Some(&local))?;
            let report = with_repository!(&target, |repository| repository.recover(&local)?);
            print_recovery_report(&report);
        }
    }
    Ok(())
}

fn default_key_path(repository_root: &str) -> Result<PathBuf> {
    let config_home = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(
            std::env::var_os("HOME").context("HOME is unset and XDG_CONFIG_HOME is unset")?,
        )
        .join(".config"),
    };
    let directory = config_home.join("git-e2ee/keys");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    // File names here are repository roots; keep the listing private too.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&directory)
        .with_context(|| format!("create {}", directory.display()))?;
    Ok(directory.join(format!("{repository_root}.json")))
}

fn default_owner_label() -> String {
    Process::new("hostname")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|hostname| hostname.trim().to_owned())
        .filter(|hostname| validate_device_label(hostname).is_ok())
        .unwrap_or_else(|| "owner".to_owned())
}

fn git_config(repository: &GitRepository, key: &str, path: bool) -> Result<Option<String>> {
    let mut command = repository.git();
    command.arg("config");
    if path {
        command.arg("--path");
    }
    let output = command.args(["--get", key]).output()?;
    if output.status.success() {
        Ok(Some(String::from_utf8(output.stdout)?.trim().to_owned()))
    } else {
        Ok(None)
    }
}

fn run_git(repository: &GitRepository, args: &[&str]) -> Result<()> {
    let output = repository.git().args(args).output()?;
    if !output.status.success() {
        if args.starts_with(&["remote", "add"]) {
            bail!("git remote add failed ({})", output.status)
        }
        bail!(
            "git {} failed: {}",
            args.iter()
                .map(|arg| redact_carrier_address(arg))
                .collect::<Vec<_>>()
                .join(" "),
            safe_diagnostic_with_args(String::from_utf8_lossy(&output.stderr).trim(), args)
        )
    }
    Ok(())
}

fn print_recovery_report(report: &RecoveryReport) {
    println!("{}", format_recovery_report(report));
}

fn format_recovery_report(report: &RecoveryReport) -> String {
    let mut lines = vec![if report.classification
        == git_remote_e2ee::repository::RecoveryClass::Valid
    {
        "storage head: valid".to_owned()
    } else {
        format!(
            "storage head: {} ({})",
            report.classification.name(),
            report.reason
        )
    }];
    if let Some(head) = &report.head_id {
        lines.push(format!("head manifest: {head}"));
    }
    if let Some(signer) = &report.claimed_signer {
        if report.classification.name() == "invalid" {
            lines.push(format!("claimed signer (signature not verified): {signer}"));
        } else {
            lines.push(format!("verified signer: {signer}"));
        }
    }
    if let (Some(floor), Some(generation)) = (&report.floor_id, report.floor_generation) {
        lines.push(format!(
            "continuity floor: {floor} (generation {generation})"
        ));
    } else {
        lines.push(
            "continuity floor: unavailable; freshness and fork identity are unverified".to_owned(),
        );
    }
    for candidate in &report.candidates {
        let outer = candidate
            .outer_commit
            .as_deref()
            .unwrap_or("directory backend");
        lines.push(format!(
            "candidate: {} generation={} outer={} verified-signer={}",
            candidate.manifest_id, candidate.generation, outer, candidate.verified_signer
        ));
    }
    for replay in &report.replays {
        lines.push(format!("replay: {replay}"));
    }
    if report.conflict {
        lines.push("conflict: authenticated history contains a fork".to_owned());
    }
    if report.classification != git_remote_e2ee::repository::RecoveryClass::Valid
        && let Some(limitation) = &report.blocked_reason
    {
        lines.push(format!("diagnosis limitation: {limitation}"));
    }
    lines.join("\n")
}

fn role_name(roles: &DeviceRoles) -> &'static str {
    if roles.administrator {
        "admin"
    } else if roles.writer {
        "write"
    } else if roles.reader {
        "read"
    } else {
        "none"
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::{Cli, Command, format_recovery_report};
    use git_remote_e2ee::repository::{RecoveryClass, RecoveryReport};

    #[test]
    fn recover_cli_has_no_publication_flags() {
        let cli = Cli::try_parse_from([
            "git-e2ee",
            "recover",
            "e2ee::dir:/tmp/storage",
            "--key",
            "/tmp/key.json",
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::Recover { .. }));
        for flag in [
            "--publish",
            "--base=deadbeef",
            "--discard-newer",
            "--accept-stale-floor",
        ] {
            assert!(Cli::try_parse_from(["git-e2ee", "recover", "origin", flag]).is_err());
        }
    }

    #[test]
    fn invalid_signer_output_is_labeled_as_a_claim() {
        let report = RecoveryReport {
            classification: RecoveryClass::Invalid,
            reason: "signature verification failed".to_owned(),
            head_id: Some("head-id".to_owned()),
            claimed_signer: Some("device-id".to_owned()),
            floor_id: None,
            floor_generation: None,
            candidates: Vec::new(),
            replays: Vec::new(),
            conflict: false,
            freshness_unverified: true,
            blocked_reason: None,
        };
        let output = format_recovery_report(&report);
        assert!(output.contains("claimed signer (signature not verified): device-id"));
    }
}
