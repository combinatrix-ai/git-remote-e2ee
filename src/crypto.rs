use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::time::Instant;

use aead_stream::{DecryptorBE32, EncryptorBE32, Nonce, StreamBE32};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib;
use hpke::rand_core::SeedableRng;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use ml_dsa::MlDsa65;
use rand::RngCore;
use rand::rngs::OsRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bounded::{self, Bounded};
use crate::error::Unsupported;
use crate::trace;

const SYMMETRIC_MAGIC: &[u8] = concat!("E2EES0", format_version!(), "\0").as_bytes();
const PACK_STREAM_MAGIC: &[u8] = concat!("E2EEPK", format_version!(), "\0").as_bytes();
const HPKE_INFO: &[u8] = concat!("git-remote-e2ee generation key v", format_version!()).as_bytes();
const KEY_COMMITMENT_DOMAIN: &[u8] = domain!("generation key commitment");
const SUBKEY_SALT: &[u8] = domain!("subkey derivation");
const SYNTHETIC_NONCE_SALT: &[u8] = domain!("synthetic nonce");
pub const HPKE_ENCAPSULATED_KEY_SIZE: usize = 1120;
pub const HPKE_CIPHERTEXT_SIZE: usize = 32 + 16;
pub const PACK_STREAM_CHUNK_SIZE: usize = 1024 * 1024;
const MAX_PUBLIC_DEVICE_FILE_BYTES: u64 = 8 * 1024;
const PACK_STREAM_NONCE_SIZE: usize = 19;
const PACK_STREAM_TAG_SIZE: usize = 16;
const PACK_STREAM_HEADER_SIZE: usize = PACK_STREAM_MAGIC.len() + 4 + PACK_STREAM_NONCE_SIZE;
const VERIFIED_PACK_MEMORY_BYTES: usize = 8 * 1024 * 1024;

type HpkeKem = XWingRejectNonContrib;
pub(crate) const HYBRID_SIGNATURE_BYTES: usize = 64 + 3309;
const SIGNING_PUBLIC_BYTES: usize = 32 + 1952;
const SIGNATURE_SUITE: &[u8] = domain!("Ed25519+ML-DSA-65");
type HpkeKdf = HkdfSha256;
type HpkeAead = ChaCha20Poly1305;

pub type SecretKey = Zeroizing<[u8; 32]>;
type KeyJsonBuffer = Zeroizing<Vec<u8>>;
type PrivateKeyByteBuffer = Zeroizing<Vec<u8>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SubkeyKind {
    ManifestBody = 1,
    Pack = 2,
    PredecessorLink = 3,
    SealedHeader = 4,
    SealedHeaderNonce = 5,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicDevice {
    pub repository_root: String,
    pub device_id: String,
    pub signing_public_key: String,
    pub wrapping_public_key: String,
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub format_version: u32,
    pub repository_root: String,
    signing_private_key: String,
    wrapping_private_key: String,
}

impl KeyFile {
    pub fn generate() -> Self {
        Self::generate_keys(None)
    }

    pub fn generate_for_repository(repository_root: String) -> Result<Self> {
        validate_root(&repository_root)?;
        Ok(Self::generate_keys(Some(repository_root)))
    }

    fn generate_keys(root: Option<String>) -> Self {
        let mut seeds = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(seeds.as_mut());
        let (private, public) = HpkeKem::gen_keypair();
        let wrapping_secret = Zeroizing::new(private.to_bytes());
        let repository_root = root.unwrap_or_else(|| {
            let (ed, pq) = signing_keys(&seeds);
            repository_root_for_public_keys(&signing_public_bytes(&ed, &pq), &public.to_bytes())
        });
        Self {
            format_version: 4,
            repository_root,
            signing_private_key: BASE64.encode(seeds.as_ref()),
            wrapping_private_key: BASE64.encode(wrapping_secret.as_slice()),
        }
    }

    pub fn write_new(&self, path: &Path) -> Result<()> {
        let bytes: KeyJsonBuffer = Zeroizing::new(serde_json::to_vec_pretty(self)?);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .with_context(|| format!("create key file {}", path.display()))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self> {
        let mut file =
            fs::File::open(path).with_context(|| format!("read key file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = file.metadata()?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                bail!(
                    "key file {} is accessible to other users (mode {mode:o}); run chmod 600 on it",
                    path.display()
                )
            }
        }
        let mut bytes = KeyJsonBuffer::new(Vec::new());
        file.read_to_end(&mut bytes)
            .with_context(|| format!("read key file {}", path.display()))?;
        let key: Self = serde_json::from_slice(&bytes).context("parse key file")?;
        if key.format_version != 4 {
            bail!(Unsupported(format!(
                "unsupported key file format {}",
                key.format_version
            )))
        }
        validate_root(&key.repository_root)?;
        key.signing_keys()?;
        key.wrapping_private_key()?;
        Ok(key)
    }

    pub fn public_device(&self) -> Result<PublicDevice> {
        let (ed, pq) = self.signing_keys()?;
        let signing_public = signing_public_bytes(&ed, &pq);
        let wrapping_private = self.wrapping_private_key()?;
        let wrapping_public = HpkeKem::sk_to_pk(&wrapping_private).to_bytes();
        Ok(PublicDevice {
            repository_root: self.repository_root.clone(),
            device_id: device_id_for_public_keys(&signing_public, wrapping_public.as_slice()),
            signing_public_key: BASE64.encode(signing_public),
            wrapping_public_key: BASE64.encode(wrapping_public),
        })
    }

    pub fn device_id(&self) -> Result<String> {
        Ok(self.public_device()?.device_id)
    }

    pub fn sign_domain(&self, domain: &[u8], exact_bytes: &[u8]) -> Result<Vec<u8>> {
        let message = signature_message(domain, &self.device_id()?, exact_bytes);
        let (ed, pq) = self.signing_keys()?;
        let mut signature = ed.sign(&message).to_bytes().to_vec();
        let second = pq
            .expanded_key()
            .sign_randomized(&message, b"", &mut getrandom::SysRng)
            .map_err(|_| anyhow::anyhow!("ML-DSA signing failed"))?;
        signature.extend_from_slice(&second.encode());
        Ok(signature)
    }

    pub fn unwrap_generation_key(
        &self,
        encapsulated_key: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<SecretKey> {
        open_generation_key(
            &self.wrapping_private_key()?,
            encapsulated_key,
            ciphertext,
            aad,
        )
    }

    fn signing_keys(&self) -> Result<(SigningKey, ml_dsa::SigningKey<MlDsa65>)> {
        let bytes = Zeroizing::new(BASE64.decode(&self.signing_private_key)?);
        Ok(signing_keys(
            bytes
                .as_slice()
                .try_into()
                .context("invalid hybrid signing key length")?,
        ))
    }

    pub(crate) fn wrapping_private_key(&self) -> Result<<HpkeKem as Kem>::PrivateKey> {
        let bytes: PrivateKeyByteBuffer =
            Zeroizing::new(BASE64.decode(&self.wrapping_private_key)?);
        <HpkeKem as Kem>::PrivateKey::from_bytes(bytes.as_slice())
            .map_err(|_| anyhow::anyhow!("invalid HPKE private key"))
    }
}

impl PublicDevice {
    pub fn write_new(&self, path: &Path) -> Result<()> {
        validate_public_device(self)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        let mut file = options
            .open(path)
            .with_context(|| format!("create public device file {}", path.display()))?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn read(path: &Path) -> Result<Self> {
        let bytes = match bounded::read_regular_bounded(path, MAX_PUBLIC_DEVICE_FILE_BYTES)
            .with_context(|| format!("read public device file {}", path.display()))?
        {
            Bounded::Within(bytes) => bytes,
            Bounded::Absent => bail!("public device file {} does not exist", path.display()),
            Bounded::Oversized => bail!(
                "public device file {} exceeds {MAX_PUBLIC_DEVICE_FILE_BYTES} bytes",
                path.display()
            ),
            Bounded::NotRegular => {
                bail!(
                    "public device file {} is not a regular file",
                    path.display()
                )
            }
        };
        let public: Self = serde_json::from_slice(&bytes).context("parse public device file")?;
        validate_public_device(&public)?;
        Ok(public)
    }
}

pub(crate) fn open_generation_key(
    private: &<HpkeKem as Kem>::PrivateKey,
    encapsulated_key: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<SecretKey> {
    let encapsulated = <HpkeKem as Kem>::EncappedKey::from_bytes(encapsulated_key)
        .map_err(|_| anyhow::anyhow!("invalid HPKE encapsulated key"))?;
    let plaintext = Zeroizing::new(
        hpke::single_shot_open::<HpkeAead, HpkeKdf, HpkeKem>(
            &OpModeR::Base,
            private,
            &encapsulated,
            HPKE_INFO,
            ciphertext,
            aad,
        )
        .map_err(|_| anyhow::anyhow!("device is not able to unwrap the generation key"))?,
    );
    let key: SecretKey = Zeroizing::new(
        plaintext
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid generation key length"))?,
    );
    Ok(key)
}

fn signing_keys(seeds: &[u8; 64]) -> (SigningKey, ml_dsa::SigningKey<MlDsa65>) {
    let (ed, pq) = seeds.split_at(32);
    let ed = SigningKey::from_bytes(ed.try_into().expect("32-byte Ed25519 seed"));
    let pq = ml_dsa::SigningKey::from_seed(pq.try_into().expect("32-byte ML-DSA seed"));
    (ed, pq)
}

fn signing_public_bytes(ed: &SigningKey, pq: &ml_dsa::SigningKey<MlDsa65>) -> Vec<u8> {
    let mut bytes = ed.verifying_key().to_bytes().to_vec();
    bytes.extend_from_slice(&pq.as_ref().encode());
    bytes
}

fn signature_message(domain: &[u8], signer_id: &str, exact_bytes: &[u8]) -> Vec<u8> {
    [
        SIGNATURE_SUITE,
        domain,
        signer_id.as_bytes(),
        &Sha256::digest(exact_bytes),
    ]
    .concat()
}

pub fn verify_domain(
    signer: &PublicDevice,
    domain: &[u8],
    exact_bytes: &[u8],
    signature: &[u8],
) -> Result<()> {
    if signature.len() != HYBRID_SIGNATURE_BYTES {
        bail!("invalid hybrid signature length");
    }
    let bytes = decode_signing_public(&signer.signing_public_key)?;
    let ed = VerifyingKey::from_bytes(bytes[..32].try_into()?)?;
    let pq = ml_dsa::VerifyingKey::<MlDsa65>::decode(bytes[32..].try_into()?);
    let (first, second) = signature.split_at(64);
    let message = signature_message(domain, &signer.device_id, exact_bytes);
    ed.verify_strict(&message, &Signature::from_slice(first)?)
        .context("Ed25519 signature verification failed")?;
    let second = ml_dsa::Signature::try_from(second)
        .map_err(|_| anyhow::anyhow!("invalid ML-DSA signature"))?;
    if !pq.verify_with_context(&message, b"", &second) {
        bail!("ML-DSA signature verification failed")
    }
    Ok(())
}

pub fn random_seed() -> [u8; 32] {
    let mut seed = [0_u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

pub fn wrap_generation_key_with_seed(
    public_key: &str,
    generation_key: &[u8; 32],
    aad: &[u8],
    seed: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let public = decode_wrapping_public(public_key)?;
    let mut rng = ChaCha20Rng::from_seed(*seed);
    let (encapsulated, ciphertext) = hpke::single_shot_seal_with_rng::<HpkeAead, HpkeKdf, HpkeKem>(
        &OpModeS::Base,
        &public,
        HPKE_INFO,
        generation_key,
        aad,
        &mut rng,
    )
    .map_err(|_| anyhow::anyhow!("HPKE generation-key wrapping failed"))?;
    Ok((encapsulated.to_bytes().to_vec(), ciphertext))
}

/// Builds a padding envelope that is a genuine HPKE seal of a random key to a
/// throwaway recipient, so its encapsulated key is a real X-Wing ciphertext and
/// storage cannot tell it apart from an envelope addressed to a device.
pub fn dummy_generation_envelope() -> Result<(Vec<u8>, Vec<u8>)> {
    let mut rng = ChaCha20Rng::from_seed(random_seed());
    let (_, public) = HpkeKem::gen_keypair();
    let key = random_key();
    let (encapsulated, ciphertext) = hpke::single_shot_seal_with_rng::<HpkeAead, HpkeKdf, HpkeKem>(
        &OpModeS::Base,
        &public,
        HPKE_INFO,
        key.as_slice(),
        &random_seed(),
        &mut rng,
    )
    .map_err(|_| anyhow::anyhow!("HPKE dummy envelope sealing failed"))?;
    Ok((encapsulated.to_bytes().to_vec(), ciphertext))
}

pub fn random_key() -> SecretKey {
    let mut key = [0_u8; 32];
    OsRng.fill_bytes(&mut key);
    Zeroizing::new(key)
}

pub fn commit_key(key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(KEY_COMMITMENT_DOMAIN);
    hasher.update(key);
    hex::encode(hasher.finalize())
}

pub fn verify_key_commitment(key: &[u8; 32], commitment: &str) -> Result<()> {
    let expected = hex::decode(commitment).context("decode generation key commitment")?;
    let actual = hex::decode(commit_key(key)).expect("hex digest");
    if expected.len() != actual.len() || !bool::from(expected.ct_eq(&actual)) {
        bail!("generation key does not match the signed commitment")
    }
    Ok(())
}

pub fn derive_subkey(
    generation_key: &[u8; 32],
    repository_root: &str,
    generation: u64,
    kind: SubkeyKind,
    ordinal: u64,
) -> Result<SecretKey> {
    let root = hex::decode(repository_root).context("decode repository root for HKDF")?;
    if root.len() != 32 {
        bail!("invalid repository root length for HKDF")
    }
    let hkdf = Hkdf::<Sha256>::new(Some(SUBKEY_SALT), generation_key);
    let mut info = Vec::with_capacity(32 + 8 + 1 + 8);
    info.extend_from_slice(&root);
    info.extend_from_slice(&generation.to_le_bytes());
    info.push(kind as u8);
    info.extend_from_slice(&ordinal.to_le_bytes());
    let mut output = [0_u8; 32];
    hkdf.expand(&info, &mut output)
        .map_err(|_| anyhow::anyhow!("HKDF subkey derivation failed"))?;
    Ok(Zeroizing::new(output))
}

pub fn seal_with_key(key: &[u8; 32], plaintext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0_u8; 24];
    OsRng.fill_bytes(&mut nonce);
    seal_with_nonce(key, &nonce, plaintext, associated_data)
}

/// Seals with a nonce derived from `nonce_key`, the associated data, and the
/// plaintext, so one input has exactly one ciphertext. `nonce_key` must be
/// used for nothing else, and `key` must not seal with random nonces.
pub fn seal_deterministic(
    key: &[u8; 32],
    nonce_key: &[u8; 32],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    let nonce = synthetic_nonce(nonce_key, plaintext, associated_data)?;
    seal_with_nonce(key, &nonce, plaintext, associated_data)
}

/// Opens an envelope and requires it to be the one `seal_deterministic`
/// produces for its plaintext.
pub fn open_deterministic(
    key: &[u8; 32],
    nonce_key: &[u8; 32],
    envelope: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    let plaintext = open_with_key(key, envelope, associated_data)?;
    let expected = synthetic_nonce(nonce_key, &plaintext, associated_data)?;
    let nonce = &envelope[SYMMETRIC_MAGIC.len()..SYMMETRIC_MAGIC.len() + 24];
    if !bool::from(expected.ct_eq(nonce)) {
        bail!("encrypted object does not use its derived nonce")
    }
    Ok(plaintext)
}

fn synthetic_nonce(
    nonce_key: &[u8; 32],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<[u8; 24]> {
    let mut hasher = Sha256::new();
    hasher.update((associated_data.len() as u64).to_le_bytes());
    hasher.update(associated_data);
    hasher.update(plaintext);
    let hkdf = Hkdf::<Sha256>::new(Some(SYNTHETIC_NONCE_SALT), nonce_key);
    let mut nonce = [0_u8; 24];
    hkdf.expand(&hasher.finalize(), &mut nonce)
        .map_err(|_| anyhow::anyhow!("HKDF nonce derivation failed"))?;
    Ok(nonce)
}

fn seal_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    associated_data: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce: &XNonce = nonce
        .as_slice()
        .try_into()
        .expect("XChaCha20-Poly1305 nonce has the fixed expected size");
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: associated_data,
            },
        )
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    let mut envelope = Vec::with_capacity(SYMMETRIC_MAGIC.len() + nonce.len() + ciphertext.len());
    envelope.extend_from_slice(SYMMETRIC_MAGIC);
    envelope.extend_from_slice(nonce);
    envelope.extend_from_slice(&ciphertext);
    Ok(envelope)
}

pub fn open_with_key(key: &[u8; 32], envelope: &[u8], associated_data: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() < SYMMETRIC_MAGIC.len() + 24 + 16
        || &envelope[..SYMMETRIC_MAGIC.len()] != SYMMETRIC_MAGIC
    {
        bail!("invalid encrypted object envelope")
    }
    let nonce_start = SYMMETRIC_MAGIC.len();
    let nonce_end = nonce_start + 24;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce: &XNonce = envelope[nonce_start..nonce_end]
        .try_into()
        .expect("validated encrypted object has the fixed nonce size");
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: &envelope[nonce_end..],
                aad: associated_data,
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypted object authentication failed"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamSealResult {
    pub object_id: String,
    pub plaintext_size: u64,
    pub ciphertext_size: u64,
}

struct DigestWriter<W> {
    inner: W,
    hasher: Sha256,
    count: u64,
    stage_write: trace::Io,
    sha256: trace::Io,
}

impl<W: Write> DigestWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            count: 0,
            stage_write: trace::Io::new("pack_ciphertext_stage_write"),
            sha256: trace::Io::new("pack_ciphertext_sha256"),
        }
    }

    fn finish(self) -> (String, u64) {
        (hex::encode(self.hasher.finalize()), self.count)
    }
}

impl<W: Write> Write for DigestWriter<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let write_started = self.stage_write.is_active().then(Instant::now);
        let written = self.inner.write(data)?;
        if let Some(started) = write_started {
            self.stage_write
                .record(written, started.elapsed().as_nanos());
        }
        let hash_started = self.sha256.is_active().then(Instant::now);
        self.hasher.update(&data[..written]);
        if let Some(started) = hash_started {
            self.sha256.record(written, started.elapsed().as_nanos());
        }
        self.count += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn pack_stream_aad(base_aad: &[u8], header: &[u8]) -> Vec<u8> {
    let mut aad = domain!("pack stream").to_vec();
    aad.extend_from_slice(&(base_aad.len() as u32).to_le_bytes());
    aad.extend_from_slice(base_aad);
    aad.extend_from_slice(&(header.len() as u32).to_le_bytes());
    aad.extend_from_slice(header);
    aad
}

fn read_chunk(reader: &mut impl Read, input: &mut trace::Io) -> Result<Vec<u8>> {
    let mut chunk = vec![0_u8; PACK_STREAM_CHUNK_SIZE];
    let mut filled = 0;
    while filled < chunk.len() {
        let read_started = input.is_active().then(Instant::now);
        let read_result = reader.read(&mut chunk[filled..]);
        if let (Some(started), Ok(read)) = (read_started, &read_result) {
            input.record(*read, started.elapsed().as_nanos());
        }
        match read_result {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    chunk.truncate(filled);
    Ok(chunk)
}

pub fn seal_pack_stream(
    key: &[u8; 32],
    mut plaintext: impl Read,
    ciphertext: impl Write,
    base_aad: &[u8],
) -> Result<StreamSealResult> {
    trace::report_chacha20_backend();
    let mut nonce = [0_u8; PACK_STREAM_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    let mut header = Vec::with_capacity(PACK_STREAM_HEADER_SIZE);
    header.extend_from_slice(PACK_STREAM_MAGIC);
    header.extend_from_slice(&(PACK_STREAM_CHUNK_SIZE as u32).to_le_bytes());
    header.extend_from_slice(&nonce);
    let aad = pack_stream_aad(base_aad, &header);
    let stream_nonce =
        Nonce::<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>::try_from(nonce.as_slice())
            .expect("pack stream nonce has the fixed expected size");
    let mut encryptor = EncryptorBE32::<XChaCha20Poly1305>::new(key.into(), &stream_nonce);
    let mut output = DigestWriter::new(ciphertext);
    let mut input = trace::Io::new("pack_plaintext_pipe_read");
    let mut encryption = trace::Io::new("pack_stream_chacha20poly1305");
    output.write_all(&header)?;

    let mut current = read_chunk(&mut plaintext, &mut input)?;
    if current.is_empty() {
        bail!("cannot encrypt an empty pack stream")
    }
    let mut plaintext_size = 0_u64;
    let mut segments = 0_u64;
    loop {
        let next = read_chunk(&mut plaintext, &mut input)?;
        plaintext_size = plaintext_size
            .checked_add(current.len() as u64)
            .context("pack plaintext size overflow")?;
        segments += 1;
        if segments >= u32::MAX as u64 {
            bail!("pack stream exceeds segment counter limit")
        }
        if next.is_empty() {
            let encrypt_started = encryption.is_active().then(Instant::now);
            encryptor
                .encrypt_last_in_place(&aad, &mut current)
                .map_err(|_| anyhow::anyhow!("pack stream encryption failed"))?;
            if let Some(started) = encrypt_started {
                encryption.record(current.len(), started.elapsed().as_nanos());
            }
            output.write_all(&current)?;
            break;
        }
        let encrypt_started = encryption.is_active().then(Instant::now);
        encryptor
            .encrypt_next_in_place(&aad, &mut current)
            .map_err(|_| anyhow::anyhow!("pack stream encryption failed"))?;
        if let Some(started) = encrypt_started {
            encryption.record(current.len(), started.elapsed().as_nanos());
        }
        output.write_all(&current)?;
        current = next;
    }
    output.flush()?;
    let (object_id, ciphertext_size) = output.finish();
    Ok(StreamSealResult {
        object_id,
        plaintext_size,
        ciphertext_size,
    })
}

pub fn open_pack_stream(
    key: &[u8; 32],
    mut ciphertext: impl Read,
    mut plaintext: impl Write,
    base_aad: &[u8],
    plaintext_size: u64,
    expected_id: &str,
) -> Result<u64> {
    trace::report_chacha20_backend();
    if plaintext_size == 0 {
        bail!("pack plaintext size must be nonzero")
    }
    let mut header = [0_u8; PACK_STREAM_HEADER_SIZE];
    ciphertext
        .read_exact(&mut header)
        .context("truncated pack stream header")?;
    if &header[..PACK_STREAM_MAGIC.len()] != PACK_STREAM_MAGIC {
        bail!("invalid pack stream magic")
    }
    let chunk_size_start = PACK_STREAM_MAGIC.len();
    let chunk_size = u32::from_le_bytes(
        header[chunk_size_start..chunk_size_start + 4]
            .try_into()
            .expect("fixed chunk size field"),
    ) as usize;
    if chunk_size != PACK_STREAM_CHUNK_SIZE {
        bail!(Unsupported("unsupported pack stream chunk size".to_owned()))
    }
    let (segments, expected_ciphertext_size) = pack_stream_layout(plaintext_size)?;

    let mut hasher = Sha256::new();
    hasher.update(header);
    let aad = pack_stream_aad(base_aad, &header);
    let nonce_start = chunk_size_start + 4;
    let stream_nonce =
        Nonce::<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>::try_from(&header[nonce_start..])
            .expect("validated pack stream header has the fixed nonce size");
    let mut decryptor = Some(DecryptorBE32::<XChaCha20Poly1305>::new(
        key.into(),
        &stream_nonce,
    ));
    let mut remaining = plaintext_size;
    let mut ciphertext_count = PACK_STREAM_HEADER_SIZE as u64;
    // Every segment authenticates under the pack key, which each reader
    // holds. Only the ID check ties the stream to the manifest, so the final
    // segment, which carries the pack trailer Git needs to accept the pack,
    // is released after that check.
    let mut held_final = Vec::new();
    for segment in 0..segments {
        let plain_len = remaining.min(PACK_STREAM_CHUNK_SIZE as u64) as usize;
        let cipher_len = plain_len + PACK_STREAM_TAG_SIZE;
        let mut chunk = vec![0_u8; cipher_len];
        ciphertext
            .read_exact(&mut chunk)
            .with_context(|| format!("truncated pack stream segment {segment}"))?;
        hasher.update(&chunk);
        ciphertext_count += chunk.len() as u64;
        if segment + 1 == segments {
            decryptor
                .take()
                .expect("final pack segment is processed once")
                .decrypt_last_in_place(&aad, &mut chunk)
                .map_err(|_| anyhow::anyhow!("pack stream authentication failed"))?;
        } else {
            decryptor
                .as_mut()
                .expect("pack stream decryptor is active")
                .decrypt_next_in_place(&aad, &mut chunk)
                .map_err(|_| anyhow::anyhow!("pack stream authentication failed"))?;
        }
        if chunk.len() != plain_len {
            bail!("pack stream segment length mismatch")
        }
        remaining -= plain_len as u64;
        if segment + 1 == segments {
            held_final = chunk;
        } else {
            plaintext.write_all(&chunk)?;
        }
    }
    let mut trailing = [0_u8; 1];
    loop {
        match ciphertext.read(&mut trailing) {
            Ok(0) => break,
            Ok(_) => bail!("pack stream has trailing data"),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    if remaining != 0 || ciphertext_count != expected_ciphertext_size {
        bail!("pack stream size mismatch")
    }
    let actual_id = hex::encode(hasher.finalize());
    if actual_id != expected_id {
        bail!("pack ciphertext hash mismatch for {expected_id}")
    }
    plaintext.write_all(&held_final)?;
    plaintext.flush()?;
    Ok(ciphertext_count)
}

pub(crate) fn pack_stream_ciphertext_size(plaintext_size: u64) -> Result<u64> {
    Ok(pack_stream_layout(plaintext_size)?.1)
}

fn pack_stream_layout(plaintext_size: u64) -> Result<(u64, u64)> {
    if plaintext_size == 0 {
        bail!("pack plaintext size must be nonzero")
    }
    let segments = plaintext_size.div_ceil(PACK_STREAM_CHUNK_SIZE as u64);
    if segments >= u32::MAX as u64 {
        bail!("pack stream exceeds segment counter limit")
    }
    let tag_bytes = segments
        .checked_mul(PACK_STREAM_TAG_SIZE as u64)
        .context("pack stream tag size overflow")?;
    let length = (PACK_STREAM_HEADER_SIZE as u64)
        .checked_add(plaintext_size)
        .and_then(|size| size.checked_add(tag_bytes))
        .context("pack ciphertext size overflow")?;
    Ok((segments, length))
}

/// Pins the complete ciphertext named by a signed descriptor before a Git
/// parser is started. The snapshot is encrypted and spills to a private,
/// unlinked temporary file only for larger packs.
pub(crate) fn snapshot_verified_pack_ciphertext(
    key: &[u8; 32],
    ciphertext: impl Read,
    base_aad: &[u8],
    plaintext_size: u64,
    expected_id: &str,
) -> Result<tempfile::SpooledTempFile> {
    let mut snapshot = tempfile::spooled_tempfile(VERIFIED_PACK_MEMORY_BYTES);
    open_pack_stream(
        key,
        CapturingReader {
            source: ciphertext,
            snapshot: &mut snapshot,
        },
        io::sink(),
        base_aad,
        plaintext_size,
        expected_id,
    )?;
    snapshot.rewind()?;
    Ok(snapshot)
}

struct CapturingReader<'a, R> {
    source: R,
    snapshot: &'a mut tempfile::SpooledTempFile,
}

impl<R: Read> Read for CapturingReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.source.read(buffer)?;
        self.snapshot.write_all(&buffer[..read])?;
        Ok(read)
    }
}

pub fn object_id(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn decode_signing_public(value: &str) -> Result<Vec<u8>> {
    let bytes = BASE64.decode(value)?;
    if bytes.len() != SIGNING_PUBLIC_BYTES {
        bail!("invalid hybrid signing public key length")
    }
    Ok(bytes)
}

fn decode_wrapping_public(value: &str) -> Result<<HpkeKem as Kem>::PublicKey> {
    let bytes = BASE64.decode(value)?;
    let public = <HpkeKem as Kem>::PublicKey::from_bytes(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid X-Wing public key"))?;
    let x: [u8; 32] = bytes[1184..].try_into()?;
    let mut modulus = [0xff; 32];
    modulus[0] = 0xed;
    modulus[31] = 0x7f;
    if x.iter().rev().ge(modulus.iter().rev()) || x25519_dalek::x25519([0x42; 32], x) == [0; 32] {
        bail!("invalid X-Wing X25519 component")
    }
    Ok(public)
}

pub fn validate_public_device(device: &PublicDevice) -> Result<()> {
    validate_root(&device.repository_root)?;
    let signing = decode_signing_public(&device.signing_public_key)?;
    if VerifyingKey::from_bytes(signing[..32].try_into()?)?.is_weak() {
        bail!("weak Ed25519 public key")
    }
    let wrapping = decode_wrapping_public(&device.wrapping_public_key)?;
    if device.device_id != device_id_for_public_keys(&signing, &wrapping.to_bytes()) {
        bail!("device id does not match its public keys")
    }
    Ok(())
}

pub fn repository_root_for_device(device: &PublicDevice) -> Result<String> {
    Ok(repository_root_for_public_keys(
        &decode_signing_public(&device.signing_public_key)?,
        &decode_wrapping_public(&device.wrapping_public_key)?.to_bytes(),
    ))
}

fn repository_root_for_public_keys(signing: &[u8], wrapping: &[u8]) -> String {
    let mut identity = Vec::with_capacity(32 + signing.len() + wrapping.len());
    identity.extend_from_slice(domain!("repository root"));
    identity.extend_from_slice(signing);
    identity.extend_from_slice(wrapping);
    hex::encode(Sha256::digest(identity))
}

fn device_id_for_public_keys(signing: &[u8], wrapping: &[u8]) -> String {
    let mut identity = Vec::with_capacity(32 + signing.len() + wrapping.len());
    identity.extend_from_slice(domain!("device id"));
    identity.extend_from_slice(signing);
    identity.extend_from_slice(wrapping);
    hex::encode(Sha256::digest(identity))
}

fn validate_root(root: &str) -> Result<()> {
    if root.len() != 64
        || !root
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        bail!("repository root must be a 32-byte lowercase hexadecimal value")
    }
    Ok(())
}

#[cfg(test)]
mod tests {

    #[test]
    fn public_device_reader_bounds_received_files() {
        let temporary = tempfile::tempdir().unwrap();
        let public = KeyFile::generate().public_device().unwrap();
        let path = temporary.path().join("device.public.json");
        public.write_new(&path).unwrap();
        assert_eq!(PublicDevice::read(&path).unwrap(), public);

        let mut bytes = fs::read(&path).unwrap();
        bytes.resize(MAX_PUBLIC_DEVICE_FILE_BYTES as usize, b' ');
        fs::write(&path, &bytes).unwrap();
        assert_eq!(PublicDevice::read(&path).unwrap(), public);

        bytes.push(b' ');
        fs::write(&path, &bytes).unwrap();
        let error = PublicDevice::read(&path).unwrap_err();
        assert!(format!("{error:#}").contains("exceeds 8192 bytes"));

        #[cfg(unix)]
        {
            let link = temporary.path().join("device-link.json");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            let error = PublicDevice::read(&link).unwrap_err();
            assert!(format!("{error:#}").contains("not a regular file"));

            let fifo = temporary.path().join("device-pipe.json");
            assert!(
                std::process::Command::new("mkfifo")
                    .arg(&fifo)
                    .status()
                    .unwrap()
                    .success()
            );
            let error = PublicDevice::read(&fifo).unwrap_err();
            assert!(format!("{error:#}").contains("not a regular file"));
        }
    }

    #[test]
    fn dummy_envelopes_have_the_xwing_wire_shape() {
        // A real X-Wing ciphertext never sets the top bit of its last byte.
        // Uniformly random padding would set it about half the time, letting
        // storage count real readers.
        for _ in 0..256 {
            let (encapsulated, ciphertext) = dummy_generation_envelope().unwrap();
            assert_eq!(encapsulated.len(), HPKE_ENCAPSULATED_KEY_SIZE);
            assert_eq!(ciphertext.len(), HPKE_CIPHERTEXT_SIZE);
            assert_eq!(encapsulated[HPKE_ENCAPSULATED_KEY_SIZE - 1] & 0x80, 0);
        }
    }
    use super::*;

    #[test]
    fn private_key_buffers_zeroize_on_success_and_error() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<KeyJsonBuffer>();
        assert_zeroize_on_drop::<PrivateKeyByteBuffer>();

        let key = KeyFile::generate();
        {
            let _signing_key = key.signing_keys().unwrap();
            let _wrapping_key = key.wrapping_private_key().unwrap();
        }

        let temporary = tempfile::tempdir().unwrap();
        let error_path = temporary.path().join("missing/key.json");
        assert!(key.write_new(&error_path).is_err());

        let malformed_signing = KeyFile {
            format_version: 4,
            repository_root: key.repository_root.clone(),
            signing_private_key: BASE64.encode([0_u8; 31]),
            wrapping_private_key: key.wrapping_private_key.clone(),
        };
        assert!(malformed_signing.signing_keys().is_err());

        let malformed_wrapping = KeyFile {
            format_version: 4,
            repository_root: key.repository_root.clone(),
            signing_private_key: key.signing_private_key.clone(),
            wrapping_private_key: BASE64.encode([0_u8; 31]),
        };
        assert!(malformed_wrapping.wrapping_private_key().is_err());
    }

    #[test]
    fn old_key_files_are_rejected_before_key_use() {
        let temporary = tempfile::tempdir().unwrap();
        let mut key = KeyFile::generate();
        key.format_version = 3;
        key.signing_private_key = BASE64.encode([0; 32]);
        let path = temporary.path().join("old.key.json");
        key.write_new(&path).unwrap();
        assert!(
            KeyFile::read(&path)
                .err()
                .unwrap()
                .downcast_ref::<Unsupported>()
                .is_some()
        );
    }

    #[test]
    fn key_v4_roundtrips_after_hardening() {
        let temporary = tempfile::tempdir().unwrap();
        let key = KeyFile::generate();
        let path = temporary.path().join("repository.key.json");
        key.write_new(&path).unwrap();

        let serialized: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(serialized["format_version"], 4);
        assert_eq!(serialized.as_object().unwrap().len(), 4);

        let restored = KeyFile::read(&path).unwrap();
        assert_eq!(restored.format_version, 4);
        assert_eq!(restored.repository_root, key.repository_root);
        assert_eq!(restored.signing_private_key, key.signing_private_key);
        assert_eq!(restored.wrapping_private_key, key.wrapping_private_key);
        assert_eq!(
            restored.public_device().unwrap(),
            key.public_device().unwrap()
        );
    }

    #[test]
    fn hybrid_policy_signature_matches_independent_circl_vector() {
        let key = KeyFile {
            format_version: 4,
            repository_root: "ab".repeat(32),
            signing_private_key: BASE64.encode([[4u8; 32], [5u8; 32]].concat()),
            wrapping_private_key: BASE64.encode([1u8; 32]),
        };
        let signature = BASE64
            .decode(include_str!("../tests/vectors/v9-policy-signature.b64").trim())
            .unwrap();
        verify_domain(
            &key.public_device().unwrap(),
            domain!("policy"),
            b"vector-policy",
            &signature,
        )
        .unwrap();
    }

    #[test]
    fn xwing_wrap_matches_independent_circl_vector() {
        // CIRCL v1.6.5 X-Wing and RFC 9180 Base, independently evaluated in Go.
        let sk = <HpkeKem as Kem>::PrivateKey::from_bytes(&[1; 32]).unwrap();
        let pk = HpkeKem::sk_to_pk(&sk).to_bytes();
        assert_eq!(
            object_id(&pk),
            "f37b99b2db732a7df55f61fa442606133b1aeea462df9f8225fb5c82674523db"
        );
        let (enc, ct) =
            wrap_generation_key_with_seed(&BASE64.encode(pk), &[3; 32], b"v9-vector", &[2; 32])
                .unwrap();
        assert_eq!(
            object_id(&enc),
            "eff16c160cf1bf19625a5b3b63849a340b0488450bfbdf3d2c172ec7917e463e"
        );
        assert_eq!(
            hex::encode(ct),
            "0ea08798c5dcd4576b24622123d740b374594b5fea5418ea19a2cdf4ba92c92a4baaee7d2371bc4e2837381c8124b54a"
        );
    }

    #[test]
    fn signatures_require_both_components_and_bind_device_and_purpose() {
        let key = KeyFile::generate();
        let mut signer = key.public_device().unwrap();
        let domain = domain!("manifest");
        let sig = key.sign_domain(domain, b"state").unwrap();
        verify_domain(&signer, domain, b"state", &sig).unwrap();
        for index in [0, 64] {
            let mut wrong = sig.clone();
            wrong[index] ^= 1;
            assert!(verify_domain(&signer, domain, b"state", &wrong).is_err());
        }
        for partial in [&sig[..64], &sig[64..]] {
            assert!(verify_domain(&signer, domain, b"state", partial).is_err());
        }
        assert!(verify_domain(&signer, domain!("policy"), b"state", &sig).is_err());
        signer.device_id = "0".repeat(64);
        assert!(verify_domain(&signer, domain, b"state", &sig).is_err());
    }

    #[test]
    fn enrollment_rejects_invalid_hybrid_components() {
        let device = KeyFile::generate().public_device().unwrap();
        let valid = BASE64.decode(&device.wrapping_public_key).unwrap();
        for x in [[0u8; 32], [0xff; 32]] {
            let mut bytes = valid.clone();
            bytes[1184..].copy_from_slice(&x);
            assert!(decode_wrapping_public(&BASE64.encode(bytes)).is_err());
        }
        let mut bad_modulus = valid;
        bad_modulus[..3].fill(0xff);
        assert!(decode_wrapping_public(&BASE64.encode(bad_modulus)).is_err());
    }

    fn pack_bytes(size: usize) -> Vec<u8> {
        (0..size).map(|index| (index % 251) as u8).collect()
    }

    fn seal_test_pack(plaintext: &[u8]) -> (SecretKey, Vec<u8>, StreamSealResult) {
        let key = random_key();
        let mut ciphertext = Vec::new();
        let sealed = seal_pack_stream(&key, plaintext, &mut ciphertext, b"test-pack").unwrap();
        (key, ciphertext, sealed)
    }

    fn open_test_pack(
        key: &[u8; 32],
        ciphertext: &[u8],
        plaintext_size: u64,
        id: &str,
    ) -> Result<Vec<u8>> {
        let mut plaintext = Vec::new();
        open_pack_stream(
            key,
            ciphertext,
            &mut plaintext,
            b"test-pack",
            plaintext_size,
            id,
        )?;
        Ok(plaintext)
    }

    #[test]
    fn symmetric_ciphertext_is_randomized_and_context_bound() {
        let key = random_key();
        let first = seal_with_key(&key, b"same", b"pack").unwrap();
        let second = seal_with_key(&key, b"same", b"pack").unwrap();
        assert_ne!(first, second);
        assert_eq!(open_with_key(&key, &first, b"pack").unwrap(), b"same");
        assert!(open_with_key(&key, &second, b"manifest").is_err());
    }

    #[test]
    fn deterministic_sealing_has_one_ciphertext_per_input() {
        let key = random_key();
        let nonce_key = random_key();
        let sealed = seal_deterministic(&key, &nonce_key, b"same", b"context").unwrap();
        assert_eq!(
            sealed,
            seal_deterministic(&key, &nonce_key, b"same", b"context").unwrap()
        );
        assert_ne!(
            sealed,
            seal_deterministic(&key, &nonce_key, b"other", b"context").unwrap()
        );
        assert_eq!(
            open_deterministic(&key, &nonce_key, &sealed, b"context").unwrap(),
            b"same"
        );

        // A key holder can re-encrypt under a nonce of its choosing.
        let re_encrypted = seal_with_key(&key, b"same", b"context").unwrap();
        assert_eq!(
            open_with_key(&key, &re_encrypted, b"context").unwrap(),
            b"same"
        );
        let error = open_deterministic(&key, &nonce_key, &re_encrypted, b"context").unwrap_err();
        assert!(error.to_string().contains("derived nonce"), "{error}");
    }

    #[test]
    fn hpke_generation_wrap_is_recipient_specific() {
        let first = KeyFile::generate();
        let second = KeyFile::generate_for_repository(first.repository_root.clone()).unwrap();
        let generation_key = random_key();
        let public = first.public_device().unwrap();
        let (enc, ciphertext) = wrap_generation_key_with_seed(
            &public.wrapping_public_key,
            &generation_key,
            b"manifest",
            &random_seed(),
        )
        .unwrap();
        assert_eq!(
            first
                .unwrap_generation_key(&enc, &ciphertext, b"manifest")
                .unwrap(),
            generation_key
        );
        assert!(
            second
                .unwrap_generation_key(&enc, &ciphertext, b"manifest")
                .is_err()
        );
    }

    #[test]
    fn derived_subkeys_are_context_separated_and_committed() {
        let key = random_key();
        let root = KeyFile::generate().repository_root.clone();
        let body = derive_subkey(&key, &root, 4, SubkeyKind::ManifestBody, 0).unwrap();
        let pack = derive_subkey(&key, &root, 4, SubkeyKind::Pack, 0).unwrap();
        let next_pack = derive_subkey(&key, &root, 4, SubkeyKind::Pack, 1).unwrap();
        assert_ne!(*body, *pack);
        assert_ne!(*pack, *next_pack);
        let commitment = commit_key(&key);
        verify_key_commitment(&key, &commitment).unwrap();
        let wrong = random_key();
        assert!(verify_key_commitment(&wrong, &commitment).is_err());
    }

    #[test]
    fn pack_stream_round_trips_chunk_boundaries() {
        for size in [
            1,
            PACK_STREAM_CHUNK_SIZE - 1,
            PACK_STREAM_CHUNK_SIZE,
            PACK_STREAM_CHUNK_SIZE + 1,
            PACK_STREAM_CHUNK_SIZE * 2,
        ] {
            let plaintext = pack_bytes(size);
            let (key, ciphertext, sealed) = seal_test_pack(&plaintext);
            assert_eq!(sealed.plaintext_size, size as u64);
            assert_eq!(sealed.ciphertext_size, ciphertext.len() as u64);
            assert_eq!(sealed.object_id, object_id(&ciphertext));
            assert_eq!(
                open_test_pack(&key, &ciphertext, size as u64, &sealed.object_id).unwrap(),
                plaintext
            );
        }
    }

    #[test]
    fn pack_stream_be32_wire_format_matches_previous_release() {
        let key = [0x42_u8; 32];
        let nonce = [0x24_u8; PACK_STREAM_NONCE_SIZE];
        let aad = b"git-remote-e2ee stream compatibility";
        let mut first = b"first old-format STREAM segment".to_vec();
        let mut last = b"last old-format STREAM segment".to_vec();
        let stream_nonce =
            Nonce::<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>>::try_from(nonce.as_slice())
                .unwrap();
        let mut encryptor = EncryptorBE32::<XChaCha20Poly1305>::new((&key).into(), &stream_nonce);
        encryptor.encrypt_next_in_place(aad, &mut first).unwrap();
        encryptor.encrypt_last_in_place(aad, &mut last).unwrap();

        let expected = "4bcfaa062cd22c76da334339c5ba90a0fd2a8f369e18458da2cde4848d0a662e656fddd69b2937ea72d3da289c7fb79c1afdeeff4cc3e234f31ac5454a7592e96c4dc99aa1a5473eb4dfe4dd821365b48c4738512eaf6264ee9e373823";
        assert_eq!(
            format!("{}{}", hex::encode(&first), hex::encode(&last)),
            expected
        );

        let ciphertext = hex::decode(expected).unwrap();
        let first_ciphertext_size = b"first old-format STREAM segment".len() + PACK_STREAM_TAG_SIZE;
        let (first_ciphertext, last_ciphertext) = ciphertext.split_at(first_ciphertext_size);
        let mut first_ciphertext = first_ciphertext.to_vec();
        let mut last_ciphertext = last_ciphertext.to_vec();
        let mut decryptor = DecryptorBE32::<XChaCha20Poly1305>::new((&key).into(), &stream_nonce);
        decryptor
            .decrypt_next_in_place(aad, &mut first_ciphertext)
            .unwrap();
        decryptor
            .decrypt_last_in_place(aad, &mut last_ciphertext)
            .unwrap();
        assert_eq!(first_ciphertext, b"first old-format STREAM segment");
        assert_eq!(last_ciphertext, b"last old-format STREAM segment");
    }

    #[test]
    fn pack_stream_is_randomized_and_context_bound() {
        let plaintext = pack_bytes(PACK_STREAM_CHUNK_SIZE + 1);
        let key = random_key();
        let mut first = Vec::new();
        let mut second = Vec::new();
        let first_result =
            seal_pack_stream(&key, plaintext.as_slice(), &mut first, b"context").unwrap();
        seal_pack_stream(&key, plaintext.as_slice(), &mut second, b"context").unwrap();
        assert_ne!(first, second);

        let mut output = Vec::new();
        assert!(
            open_pack_stream(
                &key,
                first.as_slice(),
                &mut output,
                b"other-context",
                plaintext.len() as u64,
                &first_result.object_id,
            )
            .is_err()
        );
        assert!(
            open_test_pack(
                &random_key(),
                &first,
                plaintext.len() as u64,
                &first_result.object_id,
            )
            .is_err()
        );

        let wrong_id = object_id(b"not this ciphertext");
        let mut authenticated_plaintext = Vec::new();
        let error = open_pack_stream(
            &key,
            first.as_slice(),
            &mut authenticated_plaintext,
            b"context",
            plaintext.len() as u64,
            &wrong_id,
        )
        .unwrap_err();
        assert!(error.to_string().contains("pack ciphertext hash mismatch"));
        assert_eq!(
            authenticated_plaintext,
            plaintext[..PACK_STREAM_CHUNK_SIZE],
            "the final segment must be withheld until the ID matches"
        );
    }

    #[test]
    fn pack_ciphertext_snapshot_rejects_changes_before_git_receives_plaintext() {
        let plaintext = pack_bytes(PACK_STREAM_CHUNK_SIZE + 1);
        let key = random_key();
        let mut encrypted = Vec::new();
        let sealed =
            seal_pack_stream(&key, plaintext.as_slice(), &mut encrypted, b"context").unwrap();
        let expected_size = pack_stream_ciphertext_size(sealed.plaintext_size).unwrap();
        assert_eq!(expected_size, encrypted.len() as u64);

        let wrong_id = object_id(b"different ciphertext");
        let error = snapshot_verified_pack_ciphertext(
            &key,
            encrypted.as_slice(),
            b"context",
            sealed.plaintext_size,
            &wrong_id,
        )
        .unwrap_err();
        assert!(error.to_string().contains("pack ciphertext hash mismatch"));
        let mut oversized = encrypted.clone();
        oversized.push(0);
        assert!(
            snapshot_verified_pack_ciphertext(
                &key,
                oversized.as_slice(),
                b"context",
                sealed.plaintext_size,
                &sealed.object_id
            )
            .is_err()
        );

        let snapshot = snapshot_verified_pack_ciphertext(
            &key,
            encrypted.as_slice(),
            b"context",
            sealed.plaintext_size,
            &sealed.object_id,
        )
        .unwrap();
        let mut output = Vec::new();
        open_pack_stream(
            &key,
            snapshot,
            &mut output,
            b"context",
            sealed.plaintext_size,
            &sealed.object_id,
        )
        .unwrap();
        assert_eq!(output, plaintext);
    }

    #[test]
    fn pack_snapshot_stops_at_first_failed_segment() {
        use std::cell::Cell;

        struct CountingReader<'a> {
            input: &'a [u8],
            count: &'a Cell<usize>,
        }

        impl Read for CountingReader<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let read = self.input.read(buffer)?;
                self.count.set(self.count.get() + read);
                Ok(read)
            }
        }

        let plaintext = pack_bytes(VERIFIED_PACK_MEMORY_BYTES + PACK_STREAM_CHUNK_SIZE);
        let key = random_key();
        let mut encrypted = Vec::new();
        let sealed =
            seal_pack_stream(&key, plaintext.as_slice(), &mut encrypted, b"context").unwrap();
        assert!(encrypted.len() > VERIFIED_PACK_MEMORY_BYTES);
        encrypted[PACK_STREAM_HEADER_SIZE + 17] ^= 1;
        let count = Cell::new(0);
        let error = snapshot_verified_pack_ciphertext(
            &key,
            CountingReader {
                input: &encrypted,
                count: &count,
            },
            b"context",
            sealed.plaintext_size,
            &sealed.object_id,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("pack stream authentication failed")
        );
        assert_eq!(
            count.get(),
            PACK_STREAM_HEADER_SIZE + PACK_STREAM_CHUNK_SIZE + PACK_STREAM_TAG_SIZE
        );
    }

    #[test]
    fn pack_stream_rejects_tamper_reorder_duplicate_truncation_and_trailing_data() {
        let plaintext = pack_bytes(PACK_STREAM_CHUNK_SIZE * 2 + 7);
        let (key, ciphertext, sealed) = seal_test_pack(&plaintext);
        let first_segment = PACK_STREAM_CHUNK_SIZE + PACK_STREAM_TAG_SIZE;

        let mut tampered = ciphertext.clone();
        tampered[PACK_STREAM_HEADER_SIZE + 17] ^= 1;
        assert!(open_test_pack(&key, &tampered, sealed.plaintext_size, &sealed.object_id).is_err());

        let mut reordered = ciphertext.clone();
        let segments = &mut reordered[PACK_STREAM_HEADER_SIZE..];
        let (first, rest) = segments.split_at_mut(first_segment);
        let second = &mut rest[..first_segment];
        first.swap_with_slice(second);
        assert!(
            open_test_pack(&key, &reordered, sealed.plaintext_size, &sealed.object_id).is_err()
        );

        let mut duplicated = ciphertext[..PACK_STREAM_HEADER_SIZE + first_segment].to_vec();
        duplicated.extend_from_slice(&ciphertext[PACK_STREAM_HEADER_SIZE..]);
        assert!(
            open_test_pack(&key, &duplicated, sealed.plaintext_size, &sealed.object_id).is_err()
        );

        let mut truncated = ciphertext.clone();
        truncated.pop();
        assert!(
            open_test_pack(&key, &truncated, sealed.plaintext_size, &sealed.object_id).is_err()
        );

        let mut trailing = ciphertext.clone();
        trailing.push(0);
        assert!(open_test_pack(&key, &trailing, sealed.plaintext_size, &sealed.object_id).is_err());
    }

    #[test]
    fn pack_stream_rejects_forged_header_size_and_legacy_magic() {
        let plaintext = pack_bytes(1234);
        let (key, ciphertext, sealed) = seal_test_pack(&plaintext);

        for wrong_size in [sealed.plaintext_size - 1, sealed.plaintext_size + 1] {
            assert!(open_test_pack(&key, &ciphertext, wrong_size, &sealed.object_id).is_err());
        }

        let mut forged_chunk_size = ciphertext.clone();
        forged_chunk_size[PACK_STREAM_MAGIC.len()..PACK_STREAM_MAGIC.len() + 4]
            .copy_from_slice(&4096_u32.to_le_bytes());
        assert!(
            open_test_pack(
                &key,
                &forged_chunk_size,
                sealed.plaintext_size,
                &sealed.object_id,
            )
            .is_err()
        );

        let mut legacy = ciphertext;
        legacy[..PACK_STREAM_MAGIC.len()].copy_from_slice(b"E2EEPK5\0");
        assert!(open_test_pack(&key, &legacy, sealed.plaintext_size, &sealed.object_id).is_err());
    }

    #[test]
    fn pack_stream_rejects_empty_plaintext() {
        let mut ciphertext = Vec::new();
        assert!(seal_pack_stream(&random_key(), &[][..], &mut ciphertext, b"test-pack").is_err());
    }

    #[test]
    fn repository_root_must_be_lowercase_hex() {
        validate_root(&"ab".repeat(32)).unwrap();
        assert!(validate_root(&"AB".repeat(32)).is_err());
    }
}
