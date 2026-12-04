use std::collections::BTreeMap;
use std::fs;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use git_remote_e2ee::crypto::{
    KeyFile, SubkeyKind, derive_subkey, open_deterministic, open_with_key, random_seed,
    seal_deterministic, seal_with_key,
};
use git_remote_e2ee::error::Unsupported;
use git_remote_e2ee::manifest::{
    Manifest, ManifestAuthorization, ManifestHeader, PackDescriptor, seal_manifest,
    wrap_predecessor_key,
};
use git_remote_e2ee::policy::{DeviceRecord, DeviceRoles, PolicyState};
use git_remote_e2ee::repository::{EncryptedRepository, InitializeError};
use git_remote_e2ee::storage::FilesystemStorage;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize)]
struct TestEnvelope {
    header: String,
    sealed_header_ciphertext: String,
    body_ciphertext: String,
}

#[derive(Serialize, Deserialize)]
struct TestBody {
    refs: BTreeMap<String, String>,
    new_packs: Vec<PackDescriptor>,
    predecessor_key_wrap: Option<String>,
    introduced_policy: Option<String>,
}

fn policies_with_readers(count: usize) -> (KeyFile, Vec<(PolicyState, Vec<u8>)>) {
    let owner = KeyFile::generate();
    let (genesis, genesis_bytes) = PolicyState::genesis(&owner, "owner").unwrap();
    let mut states = vec![(genesis.clone(), genesis_bytes)];
    let mut records = genesis.body.devices.clone();
    for index in 1..count {
        let device = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
        records.push(DeviceRecord {
            public: device.public_device().unwrap(),
            label: format!("reader-{index}"),
            roles: DeviceRoles::reader(),
            revoked_at: None,
        });
        let (policy, bytes) = PolicyState::successor(&genesis, records.clone(), &owner).unwrap();
        records = policy.body.devices.clone();
        states.push((policy, bytes));
    }
    (owner, states)
}

fn policy_transition(
    owner: &KeyFile,
    policy: &PolicyState,
    policy_bytes: &[u8],
    generation: u64,
) -> Vec<u8> {
    let generation_key = [generation as u8 + 1; 32];
    let previous_key = [0x51; 32];
    let previous = "12".repeat(32);
    let manifest = Manifest {
        format_version: git_remote_e2ee::FORMAT_VERSION,
        repository_root: owner.repository_root.clone(),
        generation,
        previous: Some(previous.clone()),
        policy_id: policy.id.clone(),
        policy_generation: policy.body.generation,
        authorization: ManifestAuthorization::PolicyTransition,
        total_pack_count: 0,
        refs: Default::default(),
        new_packs: Vec::<PackDescriptor>::new(),
        predecessor_key_wrap: Some(
            wrap_predecessor_key(
                &generation_key,
                &previous_key,
                &owner.repository_root,
                generation,
                &previous,
            )
            .unwrap(),
        ),
        introduced_policy: Some(policy_bytes.to_vec()),
    };
    seal_manifest(
        owner,
        policy,
        &generation_key,
        ManifestAuthorization::PolicyTransition,
        manifest,
    )
    .unwrap()
}

fn field_len(bytes: &[u8], field: &str) -> usize {
    serde_json::from_slice::<serde_json::Value>(bytes).unwrap()[field]
        .as_str()
        .unwrap()
        .len()
}

fn mutate_sealed_region(
    bytes: &[u8],
    generation_key: &[u8; 32],
    mutate: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut envelope: TestEnvelope = serde_json::from_slice(bytes).unwrap();
    let exact_header = BASE64.decode(&envelope.header).unwrap();
    let header: ManifestHeader = serde_json::from_slice(&exact_header).unwrap();
    let sealed_key = derive_subkey(
        generation_key,
        &header.repository_root,
        header.generation,
        SubkeyKind::SealedHeader,
        0,
    )
    .unwrap();
    let nonce_key = derive_subkey(
        generation_key,
        &header.repository_root,
        header.generation,
        SubkeyKind::SealedHeaderNonce,
        0,
    )
    .unwrap();
    let ciphertext = BASE64.decode(&envelope.sealed_header_ciphertext).unwrap();
    let mut region =
        open_deterministic(&sealed_key, &nonce_key, &ciphertext, &exact_header).unwrap();
    mutate(&mut region);
    envelope.sealed_header_ciphertext =
        BASE64.encode(seal_deterministic(&sealed_key, &nonce_key, &region, &exact_header).unwrap());
    serde_json::to_vec(&envelope).unwrap()
}

fn body_aad(root: &str, generation: u64) -> Vec<u8> {
    let mut aad = b"git-remote-e2ee manifest body v9\0".to_vec();
    aad.extend_from_slice(&(root.len() as u32).to_le_bytes());
    aad.extend_from_slice(root.as_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}

fn mutate_policy_region(
    bytes: &[u8],
    generation_key: &[u8; 32],
    mutate: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut envelope: TestEnvelope = serde_json::from_slice(bytes).unwrap();
    let old_header_bytes = BASE64.decode(&envelope.header).unwrap();
    let mut header: ManifestHeader = serde_json::from_slice(&old_header_bytes).unwrap();
    let body_key = derive_subkey(
        generation_key,
        &header.repository_root,
        header.generation,
        SubkeyKind::ManifestBody,
        0,
    )
    .unwrap();
    let body_aad = body_aad(&header.repository_root, header.generation);
    let old_body_ciphertext = BASE64.decode(&envelope.body_ciphertext).unwrap();
    let body_bytes = open_with_key(&body_key, &old_body_ciphertext, &body_aad).unwrap();
    let mut body: TestBody = serde_json::from_slice(&body_bytes).unwrap();
    let mut region = BASE64
        .decode(body.introduced_policy.as_deref().unwrap())
        .unwrap();
    mutate(&mut region);
    body.introduced_policy = Some(BASE64.encode(region));
    let body_bytes = serde_json::to_vec(&body).unwrap();
    let body_ciphertext = seal_with_key(&body_key, &body_bytes, &body_aad).unwrap();
    header.body_digest = hex::encode(Sha256::digest(&body_ciphertext));
    let new_header_bytes = serde_json::to_vec(&header).unwrap();

    let sealed_key = derive_subkey(
        generation_key,
        &header.repository_root,
        header.generation,
        SubkeyKind::SealedHeader,
        0,
    )
    .unwrap();
    let nonce_key = derive_subkey(
        generation_key,
        &header.repository_root,
        header.generation,
        SubkeyKind::SealedHeaderNonce,
        0,
    )
    .unwrap();
    let old_sealed_ciphertext = BASE64.decode(&envelope.sealed_header_ciphertext).unwrap();
    let sealed_region = open_deterministic(
        &sealed_key,
        &nonce_key,
        &old_sealed_ciphertext,
        &old_header_bytes,
    )
    .unwrap();
    let sealed_ciphertext =
        seal_deterministic(&sealed_key, &nonce_key, &sealed_region, &new_header_bytes).unwrap();
    envelope.header = BASE64.encode(new_header_bytes);
    envelope.sealed_header_ciphertext = BASE64.encode(sealed_ciphertext);
    envelope.body_ciphertext = BASE64.encode(body_ciphertext);
    serde_json::to_vec(&envelope).unwrap()
}

#[test]
fn sealed_header_length_depends_only_on_reader_bucket() {
    let (owner, states) = policies_with_readers(9);
    let lengths: Vec<_> = states
        .iter()
        .enumerate()
        .map(|(index, (policy, bytes))| {
            let encrypted = policy_transition(&owner, policy, bytes, index as u64 + 1);
            field_len(&encrypted, "sealed_header_ciphertext")
        })
        .collect();

    assert!(lengths[..4].iter().all(|length| *length == lengths[0]));
    assert!(lengths[4..8].iter().all(|length| *length == lengths[4]));
    assert_ne!(lengths[3], lengths[4]);
    assert_ne!(lengths[7], lengths[8]);
}

#[test]
fn policy_body_length_depends_only_on_history_bucket() {
    let (owner, states) = policies_with_readers(9);
    for count in [2, 4, 5, 8, 9] {
        let (added_policy, added_bytes) = &states[count - 1];
        let add_manifest = policy_transition(
            &owner,
            added_policy,
            added_bytes,
            added_policy.body.generation,
        );

        let parent = &states[count - 1].0;
        let mut records = parent.body.devices.clone();
        let revoked = records
            .iter_mut()
            .find(|record| record.roles.reader && !record.roles.administrator)
            .unwrap();
        let revoke_generation = parent.body.generation + 1;
        revoked.revoked_at = Some(revoke_generation);
        let (revoked_policy, revoked_bytes) =
            PolicyState::successor(parent, records, &owner).unwrap();
        let revoke_manifest =
            policy_transition(&owner, &revoked_policy, &revoked_bytes, revoke_generation);

        assert_eq!(
            field_len(&add_manifest, "body_ciphertext"),
            field_len(&revoke_manifest, "body_ciphertext"),
            "history bucket for {count} records"
        );
    }
}

#[test]
fn noncanonical_padding_is_rejected() {
    let key = KeyFile::generate();
    let (policy, policy_bytes) = PolicyState::genesis(&key, "owner").unwrap();
    let generation_key = [0x73; 32];
    let manifest = Manifest::genesis(key.repository_root.clone(), &policy, policy_bytes);
    let encrypted = seal_manifest(
        &key,
        &policy,
        &generation_key,
        ManifestAuthorization::PolicyTransition,
        manifest,
    )
    .unwrap();
    assert_eq!(
        BASE64
            .decode(
                serde_json::from_slice::<TestEnvelope>(&encrypted)
                    .unwrap()
                    .sealed_header_ciphertext,
            )
            .unwrap()
            .len(),
        5120 + 256 * 4 + 48
    );

    let nonzero_padding = mutate_sealed_region(&encrypted, &generation_key, |region| {
        *region.last_mut().unwrap() = 1;
    });
    assert!(git_remote_e2ee::manifest::open_manifest(&nonzero_padding, &generation_key).is_err());

    let wrong_declared_length = mutate_sealed_region(&encrypted, &generation_key, |region| {
        region[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    assert!(
        git_remote_e2ee::manifest::open_manifest(&wrong_declared_length, &generation_key).is_err()
    );

    let wrong_total_length = mutate_sealed_region(&encrypted, &generation_key, |region| {
        region.pop();
    });
    assert!(
        git_remote_e2ee::manifest::open_manifest(&wrong_total_length, &generation_key).is_err()
    );

    let nonzero_policy_padding = mutate_policy_region(&encrypted, &generation_key, |region| {
        *region.last_mut().unwrap() = 1;
    });
    assert!(
        git_remote_e2ee::manifest::open_manifest(&nonzero_policy_padding, &generation_key).is_err()
    );

    let wrong_policy_length = mutate_policy_region(&encrypted, &generation_key, |region| {
        region[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    });
    assert!(
        git_remote_e2ee::manifest::open_manifest(&wrong_policy_length, &generation_key).is_err()
    );

    let wrong_policy_total_length = mutate_policy_region(&encrypted, &generation_key, |region| {
        region.pop();
    });
    assert!(
        git_remote_e2ee::manifest::open_manifest(&wrong_policy_total_length, &generation_key)
            .is_err()
    );

    let noncanonical_policy = mutate_policy_region(&encrypted, &generation_key, |region| {
        let declared = u32::from_le_bytes(region[..4].try_into().unwrap()) as usize;
        let content_end = 4 + declared;
        region.insert(content_end, b' ');
        region.pop();
        region[..4].copy_from_slice(&((declared + 1) as u32).to_le_bytes());
    });
    assert!(
        git_remote_e2ee::manifest::open_manifest(&noncanonical_policy, &generation_key).is_err()
    );
}

#[test]
fn worst_case_header_fits_bucket() {
    let owner = KeyFile::generate();
    let owner_label = format!("o0{}", r##"\""##.repeat(31));
    let (genesis, _) = PolicyState::genesis(&owner, &owner_label).unwrap();
    let mut records = genesis.body.devices.clone();
    for index in 1..1024 {
        let device = KeyFile::generate_for_repository(owner.repository_root.clone()).unwrap();
        let label = format!("{index:04}{}", r##"\""##.repeat(30));
        records.push(DeviceRecord {
            public: device.public_device().unwrap(),
            label,
            roles: DeviceRoles::reader(),
            revoked_at: None,
        });
    }
    let mut overflow = records.clone();
    let mut retired = overflow[0].clone();
    retired.revoked_at = Some(1);
    overflow.push(retired);
    assert!(
        PolicyState::successor(&genesis, overflow, &owner)
            .unwrap_err()
            .to_string()
            .contains("1024")
    );
    let (mut policy, bytes) = PolicyState::successor(&genesis, records, &owner).unwrap();
    assert!(
        policy
            .body
            .devices
            .iter()
            .all(|device| device.label.len() == 64)
    );
    policy.body.generation = u64::MAX - 1;
    let mut manifest = Manifest::genesis(owner.repository_root.clone(), &policy, bytes);
    manifest.generation = u64::MAX - 1;
    manifest.previous = Some("34".repeat(32));
    manifest.policy_generation = u64::MAX - 1;
    manifest.total_pack_count = u64::MAX;

    let encrypted = seal_manifest(
        &owner,
        &policy,
        &random_seed(),
        ManifestAuthorization::PolicyTransition,
        manifest,
    )
    .unwrap();
    let sealed_len = BASE64
        .decode(
            serde_json::from_slice::<TestEnvelope>(&encrypted)
                .unwrap()
                .sealed_header_ciphertext,
        )
        .unwrap()
        .len();
    assert_eq!(sealed_len, 5120 + 256 * 1024 + 48);
    assert!(encrypted.len() < 16 * 1024 * 1024);
}

#[test]
fn v8_storage_is_refused_as_unsupported() {
    let temporary = tempfile::tempdir().unwrap();
    let storage_path = temporary.path().join("remote");
    fs::create_dir_all(&storage_path).unwrap();
    fs::write(storage_path.join("FORMAT"), b"git-remote-e2ee storage 8\n").unwrap();
    let repository = EncryptedRepository::new(
        FilesystemStorage::new(&storage_path),
        KeyFile::generate(),
        temporary.path().join("state"),
    );

    let InitializeError::BeforePublication(error) = repository.initialize("owner").unwrap_err()
    else {
        panic!("format mismatch must stop before publication")
    };
    assert!(
        error
            .chain()
            .any(|cause| cause.downcast_ref::<Unsupported>().is_some()),
        "{error:#}"
    );
}
