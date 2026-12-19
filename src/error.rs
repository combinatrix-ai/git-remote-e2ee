//! Failures that recovery classifies. Recovery inspects these by type, never
//! by message text, because messages can carry storage-controlled strings.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// A required storage object is missing or could not be read.
#[derive(Debug, Error)]
#[error("{storage} object {id} is unavailable")]
pub struct ObjectUnavailable {
    pub storage: &'static str,
    pub id: String,
    #[source]
    pub source: Option<io::Error>,
}

/// Storage holds no HEAD at all.
#[derive(Debug, Error)]
#[error("encrypted repository has no storage HEAD")]
pub struct MissingStorageHead;

/// A format version or transition this implementation does not support.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct Unsupported(pub String);

/// No generation-key envelope opens for this device.
#[derive(Debug, Error)]
#[error(
    "device is not an active reader of the current generation (revoked, never added, or envelope malformed)"
)]
pub struct NotActiveReader;

/// The local key file and the manifest name different repository roots.
#[derive(Debug, Error)]
#[error("key file belongs to a different repository")]
pub struct ForeignRepository;

/// A fixed recovery budget ran out; recovery fails closed.
#[derive(Debug, Error)]
#[error("{0}")]
pub struct BudgetExhausted(pub String);

impl BudgetExhausted {
    pub(crate) fn manifest_chain_bytes() -> Self {
        Self("manifest chain byte budget exhausted; run git-e2ee bootstrap <target> --force-full-check to verify the full chain explicitly".to_owned())
    }

    pub(crate) fn expected_verify(manifest_id: &str) -> Self {
        Self(format!(
            "manifest chain budget exhausted; run git-e2ee verify <target> --expect {manifest_id} --force-full-check"
        ))
    }
}

/// Authenticated content is proven bad: it fails decryption, a signature,
/// a key commitment, or a content ID, or it is malformed or semantically
/// invalid. Recovery classifies a head as invalid only through this type;
/// every unrecognized failure blocks recovery.
#[derive(Debug, Error)]
#[error("authenticated repository state is invalid")]
pub struct InvalidState;

#[derive(Debug, Error)]
#[error(
    "continuity floor missing for previously used checkout at {path}; restore the correct XDG_STATE_HOME or a floor backup"
)]
pub struct MissingContinuityFloor {
    pub path: PathBuf,
}

#[derive(Debug, Error)]
#[error("continuity floor does not match this checkout: {0}")]
pub struct CheckoutFloorMismatch(pub String);

#[derive(Debug, Error)]
#[error("publication outcome unknown; fetch to see whether {manifest_id} was published")]
pub struct PublicationUnknown {
    pub manifest_id: String,
    #[source]
    pub source: anyhow::Error,
}

#[derive(Debug, Error)]
#[error(
    "published {manifest_id}, continuity floor not saved; run git fetch (or git-e2ee verify) to pin it before further pushes"
)]
pub struct PublishedContinuityFloorNotSaved {
    pub manifest_id: String,
    #[source]
    pub source: anyhow::Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationRecoveryKind {
    PublicationUnknown,
    ContinuityFloorNotSaved,
}

#[derive(Debug, Error)]
#[error("{message}")]
pub struct RevocationRecoveryNeeded {
    pub manifest_id: String,
    pub kind: RevocationRecoveryKind,
    pub message: String,
    #[source]
    pub source: anyhow::Error,
}

impl RevocationRecoveryNeeded {
    pub fn generic(
        manifest_id: String,
        kind: RevocationRecoveryKind,
        source: anyhow::Error,
    ) -> Self {
        let recovery = format!(
            "run: git-e2ee verify <target> --expect {manifest_id}\nuse the same target you used for this command and the key of a device that is still an active reader"
        );
        let message = match kind {
            RevocationRecoveryKind::PublicationUnknown => format!(
                "revoke publication outcome unknown for manifest {manifest_id}; stop automatic sync and run the verification below before any further pushes.\n{recovery}"
            ),
            RevocationRecoveryKind::ContinuityFloorNotSaved => format!(
                "published {manifest_id}, continuity floor not saved; stop automatic sync and run the verification below before any further pushes.\n{recovery}"
            ),
        };
        Self {
            manifest_id,
            kind,
            message,
            source,
        }
    }
}

// Release builds compile the failpoint out, so the variable cannot make a
// shipped binary misreport a publication.
#[cfg(debug_assertions)]
pub(crate) fn publication_failpoint(stage: &str) -> anyhow::Result<()> {
    if std::env::var("GIT_REMOTE_E2EE_TEST_FAIL_PUBLICATION")
        .is_ok_and(|value| value.split(',').any(|configured| configured == stage))
    {
        anyhow::bail!("injected publication failure at {stage}")
    }
    Ok(())
}

#[cfg(not(debug_assertions))]
pub(crate) fn publication_failpoint(_stage: &str) -> anyhow::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{RevocationRecoveryKind, RevocationRecoveryNeeded};

    #[test]
    fn revocation_recovery_guidance_uses_a_target_placeholder_without_secrets() {
        let manifest_id = "b".repeat(64);
        let error = RevocationRecoveryNeeded::generic(
            manifest_id.clone(),
            RevocationRecoveryKind::PublicationUnknown,
            anyhow::anyhow!(
                "failed for git-e2ee::https://alice:secret@host/team/repo.git using /private/tmp/device.key"
            ),
        );
        assert_eq!(
            error.message,
            format!(
                "revoke publication outcome unknown for manifest {manifest_id}; stop automatic sync and run the verification below before any further pushes.\nrun: git-e2ee verify <target> --expect {manifest_id}\nuse the same target you used for this command and the key of a device that is still an active reader"
            )
        );
        assert!(!error.message.contains("https://"));
        assert!(!error.message.contains("device.key"));
    }
}
