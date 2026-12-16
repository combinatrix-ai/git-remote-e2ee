# Protocol specification

> [!WARNING]
> This document specifies the experimental v9 format implemented by the current
> prototype. It does not read v8 or earlier repositories (section 14.2). Keep
> an independent plaintext copy and every device key.

## 1. Requirements

The protocol keeps Git semantics on trusted clients and reduces an untrusted
storage provider to immutable object storage plus one compare-and-swap pointer.

It is designed to satisfy all of the following:

1. Every user has a repository-specific device private key. Collaborators
   exchange public device records, not private keys.
2. Disclosing one content capability does not grant perpetual future access.
   Future leakage requires either compromise/disclosure of an active device
   private key or continued cooperation that releases each later generation
   key or plaintext.
3. A publication never rewrites or retransmits historical Git packs.
4. Pack ciphertext is stored once, independent of reader count. Key envelopes
   scale with the padded reader count; policy transitions carry a policy
   region padded to the historical-device bucket.
5. A newly admitted reader receives full history by default.
6. Concurrent publications have exactly one visible winner, provided storage
   honors the compare-and-swap contract.

The protocol provides confidentiality, authenticity, integrity, and continuity
from state pinned by the same client. It does not provide global freshness or
prevent an authorized reader from exporting plaintext.

## 2. Terminology

- **Inner repository**: the decrypted Git repository used locally.
- **Carrier**: an ordinary Git repository used to transport protocol objects.
- **Generation**: one successful `HEAD` publication. Every content push and
  every membership-only transition advances the generation exactly once.
- **Generation root key**, `K_t`: a fresh random 256-bit secret for generation
  `t`.
- **Generation envelope**: an HPKE encryption of `K_t` to one active reader.
- **Object subkey**: an HKDF-derived key used for one manifest body, pack, or
  predecessor-key link.
- **Predecessor link**: authenticated encryption of `K_(t-1)` under a dedicated
  subkey derived from `K_t`.
- **Policy**: the signed device registry and role assignment.
- **Manifest**: the signed generation transition, containing an encrypted body.
- **Sealed header**: Kₜ-encrypted manifest metadata, including policy selection,
  signer, transition type, pack count, envelope audit, and signature.
- **Padded reader count**: the number of envelopes after padding to the next
  power of two, with a minimum of four.
- **Repository root**: the stable identity derived from the genesis owner's
  hybrid signing and X-Wing public keys.
- **Device ID**: a domain-separated digest of one device's two public keys.

## 3. Cryptographic construction

The v9 format uses:

- Ed25519 and ML-DSA-65 signatures (both required);
- X-Wing (ML-KEM-768 and X25519)/HKDF-SHA-256/ChaCha20-Poly1305 HPKE Base mode;
- HKDF-SHA-256 for object subkeys, including a distinct sealed-header subkey;
- XChaCha20-Poly1305 for manifest and predecessor-link encryption;
- XChaCha20-Poly1305 STREAM with a big-endian 32-bit counter for packs;
- SHA-256 for content IDs and generation-key commitments.

Every format marker carries the one format number, 9. The domain strings are
`git-remote-e2ee subkey derivation v9\0`,
`git-remote-e2ee generation key commitment v9\0`,
`git-remote-e2ee manifest v9\0`, `git-remote-e2ee policy v9\0`,
`git-remote-e2ee generation envelope v9\0`,
`git-remote-e2ee manifest body v9\0`,
`git-remote-e2ee predecessor link v9\0`, `git-remote-e2ee pack v9\0`, and
`git-remote-e2ee pack stream v9\0`.
A signing public key concatenates the 32-byte Ed25519 and 1,952-byte ML-DSA-65
public keys. Key file v4 encodes two independent 32-byte signing seeds in the
same order and a separate 32-byte X-Wing private key. Root and device ID are
lowercase hex SHA-256 of their respective domains (`repository root` or
`device id` in the v9 convention), the signing public key and the 1,216-byte
X-Wing public key. Received keys must have canonical lengths. Reject weak Ed25519
keys, invalid ML-KEM public keys and noncanonical or low-order X25519 components.

Both algorithms sign `suite || domain || signer_device_id_ascii || SHA-256(exact_bytes)`,
where suite is `git-remote-e2ee Ed25519+ML-DSA-65 v9\0`. Use pure ML-DSA-65 with
empty context and fresh signing randomness. The signature is Ed25519 (64 bytes)
followed by ML-DSA-65 (3,309 bytes). Check its exact length and require both
verifications, using strict Ed25519 verification. Signatures stay encrypted.
The SHA-256 identifiers and digests retain their own collision-security limits.

Symmetric
XChaCha20-Poly1305 envelopes are encoded as
`E2EES09\0 || nonce_24 || ciphertext`. Subkey kind values are
`manifest-body=1`, `pack=2`, `predecessor-link=3`, `sealed-header=4`, and
`sealed-header-nonce=5`.

Every successful publisher samples `K_t` independently from the operating
system CSPRNG. Repository content, commit IDs, previous keys, timestamps, or a
forward KDF MUST NOT be used as the entropy source. In particular, a holder of
`K_(t-1)` must not be able to compute `K_t`.

The publisher derives distinct subkeys using an injective, fixed-width context:

```text
HKDF-SHA-256(
  input_key = K_t,
  salt = "git-remote-e2ee subkey derivation v9\0",
  info = repository_root || generation_u64_le || kind_u8 || ordinal_u64_le
)
```

The defined kinds are `manifest-body`, `pack`, `predecessor-link`,
`sealed-header`, and `sealed-header-nonce`. A key is used for one logical
message only. Manifest-body and predecessor-link envelopes each carry a fresh
random 24-byte nonce. The sealed-header envelope carries a derived one:

```text
HKDF-SHA-256(
  input_key = sealed-header-nonce subkey,
  salt = "git-remote-e2ee synthetic nonce v9\0",
  info = SHA-256(aad_length_u64_le || aad || plaintext)
)[0..24]
```

For sealed headers, `plaintext` is the complete padded region defined in
section 7.1. Readers MUST recompute the nonce over that whole region after
decryption and reject a sealed header that carries any other nonce. After
checking the region framing and padding, readers MUST check that the extracted
content is the canonical JSON encoding of its `content` and `signature`
members. Every reader holds the sealed-header subkey, and the signature
travels inside the sealed header, so it cannot cover the ciphertext. With a
free nonce a reader could re-encrypt the sealed header and give one signed
state a second manifest ID. Pack streams carry a fresh random 19-byte nonce
prefix; the STREAM counter and final-segment marker complete the nonce.
Associated data binds the object's domain string, repository root, generation,
object kind, ordinal or parent manifest ID as applicable, and the complete
pack-stream header. Sealed-header AAD is the exact plaintext header bytes.

The signed manifest header contains the full, untruncated commitment:

```text
C_t = SHA-256("git-remote-e2ee generation key commitment v9\0" || K_t)
```

Generation envelopes use HPKE Base mode with info
`git-remote-e2ee generation key v9`. Their AAD binds the repository root,
format version, generation, `C_t`, and recipient device ID. The recipient ID
and AAD are not transmitted. AAD encoding is the envelope domain string,
then a little-endian `u32` length and bytes for repository root, format version
as little-endian `u32`, generation as little-endian `u64`, then a length and
bytes for the ASCII `C_t` and ASCII recipient device ID. Each real envelope uses an independent random
32-byte seed as a ChaCha20 key. Take the first 64 keystream bytes with zero
nonce and counter, using the first 32 as ML-KEM encapsulation randomness and
the rest as the X25519 ephemeral secret. Use HPKE Base with KEM 0x647a,
KDF 0x0001 and AEAD 0x0003. Reject non-contributory X25519 decapsulation.
The encapsulation is 1,120 bytes; the sealed generation key is 48 bytes. The seed is recorded only in the sealed
header audit. Commitments are compared in constant time before the corresponding
key is used for AEAD decryption. XChaCha20-Poly1305 itself is not treated as
key-committing.

## 4. Backward key chain

For every `t > 0`, the manifest body contains:

```text
Enc(derive(K_t, predecessor-link), K_(t-1))
```

The encryption direction is normative. `K_t` opens `K_(t-1)`; `K_(t-1)` never
opens or derives `K_t`.

After decrypting a predecessor link, a client MUST compare the recovered key
against `C_(t-1)` in the parent manifest's signed header before using it. The
link AAD binds the repository root, current generation, and exact parent
manifest ID. A missing link, extra link, wrong parent, or commitment mismatch is
fatal.

Consequences:

- `K_t` is a transferable snapshot capability for all history through `t`.
- A disclosed `K_t` grants no access to `t+1`.
- Continued future leakage requires disclosure of each later key/plaintext or
  compromise of a device private key that remains an active recipient.
- A new reader given `K_t` can traverse to genesis and therefore always gets
  full history.
- Future-only onboarding is not supported because the predecessor link is
  available to every reader of the current generation.

## 5. Stored objects

All objects except `HEAD` are immutable and named by SHA-256 of their exact
stored bytes:

```text
packs/<hash>         encrypted incremental Git packs
manifests/<hash>     plaintext discovery header plus encrypted sealed header and body
HEAD                 opaque newest-manifest ID
FORMAT               "git-remote-e2ee storage 9\n", the storage layout version
README.md            plaintext notice, written once at initialization
```

Both backends use this layout at the storage root (the directory, or the root
of the carrier branch). `FORMAT` and `README.md` are written in the same step
that creates the genesis `HEAD`. Every operation that reads storage state
checks `FORMAT` first: no `HEAD` and no `FORMAT` means uninitialized; a
`HEAD` without `FORMAT`, or any other `FORMAT` content, fails with
`storage at <location> uses format <found or "5 or earlier">; this
git-remote-e2ee reads format 9`. `FORMAT` is unauthenticated and only selects
that message; authenticity comes from the signed manifests.

On a Git carrier, `HEAD` and `FORMAT` MUST each be regular files with tree mode
`100644`. Mode `100755`, symlinks, trees, gitlinks, and other non-regular entries
are rejected.

A manifest object MUST be the exact byte encoding its writer produced: one
JSON object with the members `header`, `sealed_header_ciphertext`, and
`body_ciphertext` in that order and no insignificant whitespace. Readers MUST
reject any other encoding. The signature covers what those members carry, not
the object's bytes, so a second accepted encoding would let storage present
one signed state under a second manifest ID, and a client that pinned that ID
would see the writers' own chain as a fork.

Private device keys and decrypted generation keys are never stored remotely or
in client continuity pins. A policy is included in the encrypted body of the
manifest that introduces it; there are no separate `policies/` objects.

The plaintext manifest header contains only format version, repository root,
generation, previous manifest ID, `C_t`, the anonymous padded envelope list, and
digests for the encrypted body and sealed-header content. Policy data, device
public keys and IDs, roles, signer, authorization type, pack count, audit, and
signature are encrypted. Inner refs, Git object IDs, paths, authors, messages,
pack contents, generation keys, and predecessor-link plaintext remain
encrypted.

## 6. Policy

A policy contains:

- format version 9, repository root, generation, and previous policy ID;
- administrator threshold and signature array;
- immutable historical device records with public keys, a label, roles, and
  optional revocation generation.

A device label is a human-readable name chosen by the administrator who adds
the device. It is confidential to readers because the policy travels only
inside the encrypted manifest body, and it is covered by the policy signature.
Labels MUST NOT select or authorize anything; device IDs and roles do. Every
received policy, genesis and successor alike, MUST be rejected unless each
label:

- is 1 to 64 bytes of UTF-8 with no leading or trailing whitespace;
- contains no Unicode control character (general category Cc) and none of the
  invisible or formatting characters U+00AD, U+061C, U+180E, U+200B–U+200F,
  U+202A–U+202E, U+2060–U+206F, or U+FEFF;
- differs, by exact case-sensitive comparison, from the label of every other
  active record (a revoked record's label may be reused);
- equals the label of the same record in the parent policy, when the record
  already existed there.

Roles are:

- **reader**: receives generation-key envelopes;
- **writer**: signs ordinary manifests;
- **administrator**: signs direct child policies and policy-transition
  manifests.

Every active writer and administrator MUST also be an active reader because a
publisher needs the current generation key to construct the next predecessor
link. A policy must retain at least one active reader and administrator. The
complete signed policy bytes are carried inside the encrypted manifest body
that introduces them: genesis and each add, revoke, or rotate transition.
Ordinary manifests do not repeat the policy; their sealed header names its
policy ID and generation.

Genesis has exactly one active owner with all three roles and is self-signed.
Every child policy is signed by an administrator in its direct parent, never
solely by authority introduced in the child. The format supports threshold 1 and one
signature; other thresholds fail closed. A future M-of-N format must count
distinct parent administrators under the parent's threshold.

## 7. Manifest

### 7.1 Plaintext and sealed headers

The plaintext header contains only:

- format version 9, repository root, generation, and exact previous manifest
  ID;
- `C_t`;
- the generation-envelope list, with no recipient IDs;
- the SHA-256 digest of the encrypted body;
- the SHA-256 digest of the sealed-header content without its signature.

The envelope list length MUST be a power of two from 4 through 1024. Publishers
wrap `K_t` once for each active reader, add indistinguishable dummy entries
(each a genuine HPKE Base-mode seal of a fresh random 32-byte key, under a
random AAD, to a freshly generated throwaway X-Wing recipient; uniformly random
bytes MUST NOT be used because the X25519 suffix of a real X-Wing encapsulation
has its top bit clear) until the list
reaches the next power of two, with a minimum of four, then sort by raw
encapsulated-key bytes. Encapsulated keys and ciphertexts MUST have their
protocol-defined lengths. Duplicate or non-increasing encapsulated keys are
invalid. If padding would exceed 1024 entries, publication fails.

A reader tries its private key against each envelope in the current head until
HPKE opens a 32-byte key matching `C_t`. This is the only trial-decryption pass;
older keys come from predecessor links. If no envelope opens to a key matching
`C_t`, the client MUST report that it is not an active reader of the current
generation, which may mean revoked, never added, or a malformed envelope.

The decrypted sealed region is `u32_le(len) || canonical JSON || zero padding`.
The canonical JSON is the sealed header envelope containing the signed content
and signature. Before encryption, the publisher prefixes its exact bytes with
their length and pads the result with zeros. The plaintext region is exactly
`5120 + 256 * P` bytes, where `P` is the padded envelope count in the public
header. Readers check canonical JSON on the extracted bytes, after validating
the declared length, total region length, and zero padding. The deterministic
nonce covers the complete padded region, including its length prefix and
padding. The signed content contains policy ID and generation, signer device
ID, transition type, cumulative pack count, and one audit entry per envelope.
The entry is either `(recipient device ID, 32-byte encapsulation seed)` or a
dummy marker. Every real entry's seed MUST be sampled freshly from the
operating system CSPRNG and MUST NOT be reused. Audit entries correspond
position-for-position to the sorted envelope list.

The canonical signed header MUST fit in the selected bucket. If it does not,
publication fails before storage is changed. Labels are not part of the sealed
header, but are included in the policy-region bound below.

The signature covers the exact plaintext header bytes, the exact sealed-header
content bytes without the signature, and the encrypted body digest. The signed
encoding length-prefixes each value. The encrypted body digest and sealed
content digest MUST match their exact bytes. Verifiers MUST NOT verify a
re-serialized interpretation. The deterministic nonce is derived from the
complete padded plaintext; after decryption, verifiers MUST check the exact
bucket length, the declared content length, zero padding, and canonical signed
content encoding. A malformed length or any nonzero padding byte is invalid.

After opening its own envelope, every verifier MUST validate the complete
sealed audit. For each real entry it repeats the section 3 encapsulation from the 32-byte seed and seals `K_t` to that
device's HPKE public key using the envelope AAD, and requires byte equality
with the corresponding stored envelope. Real audit device IDs MUST equal the
policy's active-reader set exactly: no missing, duplicate, extra, or revoked
readers. A publisher MUST make each dummy entry by sealing a random value, not
the generation key, to a freshly generated recipient key that it discards. A verifier can check the real entries exactly, but it cannot
check that a dummy maps to no reader: a writer can still seal a dummy to a
revoked device, which is no stronger than handing that device the key through
another channel, so it stays within the writer trust of section 13. HPKE Base mode does not
authenticate the sender itself; signer authorization and the signature provide
that property.

### 7.2 Encrypted delta body

The body contains:

- complete current inner refs;
- only pack descriptors introduced by this generation;
- exactly one predecessor-key link, except at genesis;
- a separate padded policy region when this manifest introduces a policy.

For a policy region, let `Q = max(4, next_power_of_two(total device records))`,
counting revoked records. A root supports at most 1,024 historical records, including revoked devices. The region is exactly `5120 + 6656 * Q` bytes and
contains `u32_le(actual_len) || exact signed policy bytes || zero padding`.
Ordinary content manifests MUST NOT carry a policy region. A publisher MUST
reject a policy region whose signed policy bytes do not fit. Readers MUST
parse the policy's record count, require the exact bucket length, check the
declared length and zero padding, and reject non-canonical policy-object or
policy-body encodings.

When at least one active device can be revoked while retaining an active
reader and administrator, before publishing any push the publisher MUST check
that such a successor policy can fit in the existing `Q` bucket and that its
policy-transition manifest, with the current refs and no new packs, remains
within the 16 MiB manifest-object limit. The check uses the current padded
reader count as an upper bound for the successor header. If the revocation
cannot fit, the push MUST fail before publication with a clear capacity error.

A Git-carrier publisher MUST keep the carrier tree, counting directories and
files, at or below 100,000 entries. Publications other than a device
revocation MUST NOT take it above 96,928 entries. The 3,072 remaining entries
hold one revocation manifest of at most three entries for each of the 1,024
lifetime device records. Readers do not enforce the lower bound.

Genesis and policy-transition manifests MUST contain exactly one introduced
policy. Ordinary writer manifests MUST contain none. The policy ID in the
sealed header is SHA-256 of the exact policy object bytes. Verifiers MUST check
that the introduced policy matches this ID and validate its signature and
direct-parent relationship before accepting the manifest.

A pack descriptor contains ciphertext ID, plaintext size, creation generation,
and a dense generation-local ordinal beginning at zero. Its subkey and AAD bind
that generation and ordinal. Descriptor IDs must be unique within every chain
segment a client authenticates or imports from, and plaintext size must be
nonzero. A returning client that validates only the segment above its floor
does not re-read older descriptors, so it cannot reject a signed successor
that repeats an older pack ID; such a descriptor still cannot be used, because
its ciphertext was sealed under a different generation and ordinal and fails
authentication when imported. A client that walks further back, for a full
bootstrap, a re-import, or `verify`, rejects the repetition.

The manifest chain is the append-only pack inventory. Manifests do not repeat
historical descriptors, avoiding quadratic cumulative-inventory metadata.

### 7.3 Pack stream framing

Each pack is encoded as:

```text
"E2EEPK9\0" || chunk_size_u32_le || nonce_prefix_19 || segments...
```

`chunk_size` MUST equal 1,048,576 bytes. Every non-final plaintext segment is
exactly that size; the final segment is 1 through 1,048,576 bytes. Each stored
segment adds a 16-byte Poly1305 tag. The signed descriptor plaintext size
determines the exact segment count and ciphertext geometry. There must be at
least one and fewer than `2^32-1` segments.

The decoder MUST authenticate every segment, invoke the STREAM final operation
exactly once, consume the exact computed ciphertext length, reject trailing
bytes, and verify SHA-256 of the complete stored stream against the descriptor
ID. A malformed header, size mismatch, counter overflow, short read, reordered
or duplicated segment, authentication failure, trailing byte, or hash mismatch
is fatal. Before starting `git index-pack`, a reader MUST verify the complete
stored ciphertext against the signed descriptor ID in a stable, size-bounded
snapshot. The verified ciphertext may then be decrypted into Git. No checkout
import progress or remote ref may move until all cryptographic,
content-address, process, and Git-connectivity checks succeed.
Listing an authenticated, continuous manifest chain advances the machine
continuity floor even if a later pack or Git-connectivity check fails. A
publisher advances its own floor after its compare-and-swap succeeds.

Immutable writes MUST be staged within the storage backend and become visible
under their ciphertext ID only after the complete streamed hash matches that
ID. A process killed before finalization can leave an unreachable `.stage-*`
artifact; an implementation may delete stale stages only when it can establish
that no live writer owns them. Stage cleanup never changes a published object
or `HEAD`.

### 7.4 Transition types

Every successor is exactly one of:

1. **Ordinary**: selected policy is unchanged; signer is an active writer in
   that policy; refs may change; zero or more new pack deltas may be added.
2. **Policy transition**: selected policy is the direct authorized child of the
   parent's policy; signer is an administrator in the parent policy; refs and
   cumulative pack count are unchanged; the delta contains no packs.
3. **Checkpoint**: reserved for future compaction and garbage collection.
   Current implementations MUST reject it as unsupported.

For every successor:

- generation equals parent generation plus one;
- `previous` equals the parent's content-addressed manifest ID;
- cumulative pack count equals parent count plus delta length;
- policy never moves backward or sideways;
- the predecessor link recovers the key committed by the parent header.

Genesis is generation 0, uses the defined null previous value, selects the
genesis policy, contains empty refs and no packs, and has no predecessor link.

## 8. Repository lifecycle

### 8.1 Normal content publication

1. Fetch and validate the current manifest/policy chain to the local pin or
   genesis.
2. Enforce Git fast-forward rules locally unless force was explicit.
3. Create only the incremental Git pack needed for the accepted updates,
   excluding objects reachable from the parent's ref tips held locally.
4. Sample `K_t`, derive the pack, body, and sealed-header subkeys, and encrypt
   the new data.
5. Encrypt the previous generation key under the predecessor-link subkey.
6. HPKE-wrap `K_t` once to every active reader using a fresh audit seed, add
   dummy envelopes sealed to throwaway recipients up to the padded count, sort by encapsulated-key bytes,
   and put the corresponding audit entries in the sealed header.
7. Upload the immutable pack and manifest.
8. Compare-and-swap `HEAD` from the observed parent ID to the new manifest ID.

One push batch publishes at most one generation with a single pack delta.
Every ref change in the batch is checked against the same parent; a rejected
change is reported for its own ref and does not block the others, and the
accepted changes share one successor manifest. A batch whose accepted changes
leave the refs unchanged publishes nothing. If publication fails, every
accepted change fails with it and no part of the batch is published.

The writer MUST verify the complete local object graph of every ref it adds or
changes, so that its pack makes those refs complete for a reader holding the
parent's graphs. Refs carried over unchanged inherit the parent's state; the
writer need not fetch them first, and readers verify them on fetch (§9).

### 8.2 Add a device

The new device sends only its repository-specific public record to an
administrator. The administrator creates a child policy and a membership-only
generation whose envelopes include the new active reader. No historical pack
or manifest is rewritten. The new device unwraps the newest generation key and
walks the predecessor chain for full history.

### 8.3 Revoke a device

Revocation immediately publishes a membership-only generation selecting a
child policy without the device. The revoked device retains plaintext and keys
through the parent generation but receives no envelope for the child key and
cannot derive it from the parent key. Historical objects are unchanged.

The departing administrator necessarily knows the child key it publishes. A
revocation racing another valid push has an inherent race window: a losing CAS
candidate can contain content encrypted to the pre-revocation reader set. It is
unreachable from `HEAD` but not confidentiality-inert if storage colludes with
that reader. Garbage collection should remove losing candidates when safe.

### 8.4 Rotate a device key

Not implemented as one transition. Today a rotation is two policy transitions
in separate generations: add the replacement device (8.2), then revoke the old
record (8.3). Other users keep their device private keys, and no pack is
rewritten. An atomic rotation is a planned extension (14.4).

### 8.5 Inner Git refs

The remote helper advertises refs in `refs/heads/*` and `refs/tags/*`. All other
namespaces MUST be rejected before publication. Branch refs MUST resolve to
commits and retain the fast-forward check unless the writer explicitly forces
the update. Lightweight and annotated tags MAY point to any Git object. The
writer MUST verify the complete object graph, including annotated tag objects,
of every ref it adds or changes; the encrypted pack MUST carry every object of
that graph not reachable from the parent's ref tips, and receiving clients
verify the result. An existing tag MUST remain unchanged unless the update is
forced.

Every ref in a manifest MUST have a name `git check-ref-format` accepts and a
target that is a full lowercase hexadecimal SHA-1 object ID (40 digits). This
version supports only SHA-1 inner Git repositories. Chain authentication
rejects a manifest that breaks either rule as invalid, before any ref reaches
Git: Git would resolve other target text as a revision expression in each
reader's own repository.

Deleting an existing branch or tag publishes a signed writer manifest with the
complete ref map minus that ref. A deletion introduces no pack and does not
increase the cumulative pack count. The helper advertises `refs/heads/main` as
the remote `HEAD` when present and MUST refuse to delete it while it is
advertised as the default branch. Returning clones can remove stale local
tracking refs with Git's `--prune` and `--prune-tags` fetch options.

## 9. Delta traversal and Git connectivity

A fresh clone traverses manifest and key links from `HEAD` to genesis,
validates each hop, collects pack deltas, decrypts packs with their creation
generation keys, and imports them oldest-first.

Every normal traversal applies a fixed cumulative budget before retaining or
decrypting each predecessor. This version limits each traversal to 64 MiB of
encrypted manifest data and 1,000,000 estimated cryptographic operations.
An over-limit traversal is rejected without advancing the machine continuity
floor. Explicit `bootstrap --force-full-check` and `verify --force-full-check`
authenticate the full chain without these cumulative limits, while retaining
per-object limits; their time and memory costs grow with history length.

A returning client whose format-3 machine floor contains the authenticated
manifest and policy traverses from `HEAD` to that exact manifest ID, validates
each new hop using the cached policy, and imports only the deltas of generations
newer than its recorded import progress. Older floor formats are rejected
without migration. Import progress is local cache state, not an authorization
source. The floor's cached manifest and policy are the trusted validation
anchor and MUST be updated atomically with its ID and generation.

After importing the required deltas, the client MUST verify that every current
ref resolves to a complete local Git object graph before moving remote-tracking
refs or recording checkout import progress. The machine continuity floor
advances when the signed manifest chain authenticates and passes continuity,
even if the fetch later finds missing packs or an incomplete Git graph. Such a
fetch fails without changing refs or import progress. A writer publishing a
successor verifies only the refs it adds or changes (§8.1); refs it carries
over unchanged keep the parent's state and are verified by readers on fetch.

Each machine (per OS user) keeps one continuity floor per repository root:
repository root, manifest ID and generation, and policy generation. Every
client operation that reads or publishes storage state (listing, fetch, push
and its dry run, initialization, membership listing and changes,
verification, and recovery) MUST hold that floor's exclusive lock, require the
authenticated storage chain to pass through the floor, and, after it succeeds,
advance the floor to the head it accepted or published. The floor never moves
backward; a different head at the floor's generation is a fork. Because every
operation shares the floor, a rollback that hides a state seen by any
operation on the machine, including a revocation published by
`device-revoke`, is rejected by every later operation, whichever checkout runs
it. Holding the lock across validation and publication serializes processes
on one machine.

The floor records what storage has shown, not what a checkout has imported.
Import progress (imported generation and the verified frontier below) is kept per checkout and never substitutes for the floor. A
signed head whose packs are missing still advances the floor once it
authenticates and descends from it; import progress stays where it was until
a fetch succeeds.

A client MAY satisfy that requirement incrementally. After a successful full
or incremental connectivity check, it records the exact checked ref tips as a
verified frontier. On a later fetch it first requires every frontier tip to
still exist locally, then walks the current tips while excluding objects
reachable from the verified frontier. Content-addressed Git objects reachable
from that frontier were already checked and cannot be changed in place, so an
inductive check of only the newly reachable range establishes completeness of
the new state. The frontier advances only after pack authentication, import,
and the incremental connectivity check all succeed.

Imported pack IDs do not prove that their objects remain in the local object
database; deleting a remote-tracking ref and pruning removes them. When the
incremental check fails, the client MUST re-import every pack of the
authenticated chain and run a full connectivity walk before failing. The
recorded import progress moves only after a successful check.

A missing frontier requires a full connectivity walk. Local state in an
unknown format is not accepted. The incremental rule assumes the trusted
client's existing object database has not been corrupted outside this
protocol; explicit full verification remains available to check local storage.

### Explicit recovery

`git-e2ee recover` is a read-only diagnostic. It MUST NOT change storage; it
MAY advance the local floor to an authenticated continuous head. It MUST
classify the observed storage head as valid, invalid, unverifiable,
unsupported, unavailable, or discontinuous. A head is invalid only when its content is positively proven bad:
a content-ID, decryption, key-commitment, or signature failure, malformed
bytes, or a failed semantic validation. Any other failure MUST be classified
unverifiable. A manifest or policy whose format version, authorization
variant, or administrator threshold is unknown is unsupported, and the version
MUST be read before the full schema so a future schema is not mistaken for
malformed bytes. In particular, a device that cannot open the current envelope
MUST report it as unverifiable, because the head may be a valid revocation.
A signer ID extracted before successful signature verification
MUST be labelled as a claim, not as the signer.

On carrier Git, discovery MUST inspect bounded outer history and MUST refuse
to proceed if that history contains any merge commit: every legitimate
publication is a single-parent fast-forward, and a merge can hide a legitimate
state behind a non-first parent. Discovery MUST deduplicate manifest IDs and
validate candidates against the authenticated policy and predecessor chain. The byte, outer-commit, candidate, and
cryptographic-operation budgets MUST be fixed. Exhaustion MUST fail closed.
Reading a historical manifest MUST try each
stored copy in that bounded history newest first and use the first whose
content ID matches, so a corrupt copy cannot hide an older valid one. Bytes
read from rejected copies count against the byte budget.
Discovery MUST report authenticated descendants and replays. If authenticated
descendants conflict, the report MUST state the fork. A replayed older
manifest MUST NOT be treated as a newer candidate. A historical head in the
floor's authenticated chain is a replay and MUST be recognised without opening
it, because a device added after genesis cannot open older generations. Any
other historical head that is not proven invalid and is not an authenticated
descendant of the floor MUST be reported as discontinuous. Directory storage
has no outer history and reports only the pinned floor.

Recovery publication is deliberately absent. Publishing from a base older
than an update the client never saw could omit a revocation and hand new keys
to an excluded device. To resume after an invalid head, a writer with a
healthy clone initializes new storage with the members it chooses and pushes
the clone there.

Recovery MUST record invalid rejected heads as bounded diagnostic evidence
separate from client continuity state. That evidence MUST NOT lower the floor
or make an unverifiable or unavailable head ineligible for a later valid
operation. Recovery MUST NOT run from remote-helper `list` or `list for-push`,
and an ordinary `git push` MUST NOT trigger it.

Force pushes append a normal pack delta and new ref state. Like any other
push, the delta excludes objects reachable from the parent's ref tips held
locally, which every reader that accepted the parent already holds, so a force
push uploads only the rewritten objects. Older packs remain in historical
manifests and may become unreachable in the inner Git graph.

## 10. Concurrency

The server does not inspect encrypted inner commit parents. Two writers read
the same opaque `HEAD`, create immutable candidates, and attempt the same CAS.
Against storage that honors the CAS contract, exactly one wins. Malicious or
noncompliant storage can report outcomes inconsistently; that is outside the
guarantees, and a noncooperating writer to directory storage can also cause an
ABA change of the compared `HEAD` value.

- Filesystem storage uses locking. `HEAD` is published by rename inside the
  storage root. Immutable objects are hard-linked from `.staging` into
  `packs/<prefix>/` on the same filesystem and are not replaced. New
  directories and the parent of a published name are flushed; a flush error
  fails the operation. Limits are in [durability.md](durability.md).
- Carrier Git uses a normal fast-forward push of the carrier branch
  (`refs/heads/main`, or the branch named by `#<branch>`); receive-pack ref
  update is the CAS. Initialization refuses a branch that already exists.

The losing client fetches/decrypts the winner and uses the inner Git DAG to
decide whether to retry, merge, or rebase. Administrative CAS failures are
never automatically rebased; authorization and membership must be reevaluated.
Unreachable losing objects require later GC.

## 11. Continuity and invitations

Each machine pins, per repository root, the root, manifest ID and generation,
policy generation, and the authenticated manifest and policy needed to resume
validation (section 9). The pinned manifest ID binds the cached policy through
the manifest's sealed header. The floor advances after manifest-chain
authentication or publication, even if a later pack import fails.
It rejects rollback, a non-descendant manifest, policy rollback/sideways
movement, root substitution, and generation gaps. Floor updates are serialized
and monotonic across concurrent processes.

A client that observes a head other than its pinned one MUST ask storage to
make that head durable before pinning it. Otherwise a power cut that undoes
another process's unflushed publication leaves the floor ahead of storage, and
the client rejects the restored head as a rollback. If the request fails, the
client warns and pins the head anyway, because leaving the floor behind would
let storage replay an older head. `verify --expect` fails instead, and
`recover` reports the failure without advancing the floor.

Each checkout additionally records, in its progress file, the floor
identifier and the last head it authenticated. A checkout that has progress but
finds no floor, a floor with another identifier, or a floor older than its
record stops instead of re-pinning: losing the floor must not turn a known
device into a trust-on-first-use one.

A fresh device, with neither a floor nor checkout progress, authenticates the
whole chain from the owner-bound genesis of the repository root it was given.
That root, delivered through a channel the user trusts, is the bootstrap trust
anchor. Storage alone cannot prevent freeze, present different valid forks to
isolated clients, or prove global freshness to such a device; an
administrator-signed invitation checkpoint carrying a minimum manifest and
policy is a planned extension (14.4), and gossip or transparency anchoring is a
separate layer.

## 12. Cost model

Let `N` be active readers, `P` the padded envelope count, `R` the number of
historical device records, `Q` its padded bucket, `G` one small HPKE envelope,
and `S` newly encrypted pack bytes. `P` and `Q` are each the next power of two
at least 4 and at least their respective counts.

| Operation | Upload delta | Remote storage delta |
| --- | ---: | ---: |
| Content push | `S + P*G + O(1)` | `S + P*G + O(1)` |
| Add/revoke/rotate | `P*G + O(Q)` | `P*G + O(Q)` |

Large-content storage is `sum(pack ciphertext sizes)`, independent of `N`.
Envelope metadata is linear in the padded reader count per generation and
accumulates as approximately `O(generations * P * G)`. A membership transition
also carries the signed policy history in a region sized to its padded bucket
`Q`. Full bootstrap work is linear in manifest generations.

## 13. Security limits

- An authorized reader can export plaintext or the current snapshot key.
- Disclosure of `K_t` exposes all repository history through `t`, not only one
  pack. It exposes no later generation.
- Compromise of an active device private key is stronger: the attacker can
  unwrap later generation keys while the device remains active.
- Old immutable headers retain anonymous envelopes. Later device-key compromise
  can retroactively expose every generation addressed to that device. The format has no
  forward secrecy for stored history.
- Full-history onboarding is mandatory; future-only access requires a new
  format or an explicit compartment.
- Storage observes the padded reader bucket `P`, the padded historical-device
  bucket `Q`, object sizes, upload timing, generation count, pack presence,
  total growth, and the opaque repository root. Within the same `P` and `Q`
  buckets and with the same Git-side content, ciphertext length does not reveal
  the exact reader count or whether a policy transition added or revoked a
  device. Bucket crossings, policy-change timing, pack presence, and host access
  logs remain observable. Device public keys and IDs, roles, signer identity,
  and the exact policy remain encrypted. Format 8 does not change metadata
  already exposed by format 7 history.
- Storage can delete, freeze, or deny service.
- One signed state has one manifest ID for storage and for readers. This property requires that neither signature can be transformed into a second valid encoding by readers. Its
  signer can still sign the same state again and obtain a second ID, which is
  one of the forks an authorized writer can always author.
- Writers can author destructive Git history; force remains explicit.
- Global rollback/equivocation detection requires an external anchor.

## 14. Format evolution and migration

### 14.1 Guarantees that hold across formats

Every later format MUST keep the following, so that a client of one format
stops cleanly on storage of another and the requirements for new identities are explicit:

- `FORMAT` stays a small regular file at the storage root (the directory, or
  the root of the carrier branch) containing `git-remote-e2ee storage <N>\n`.
  A client reads it before anything else and stops with the section 5 message
  when `N` is not its own format. It never writes into storage of another
  format.
- Manifests and policies keep `format_version` readable before the rest of the
  schema, and a client reports an unknown version as unsupported, never as
  malformed or invalid (section 9, explicit recovery).
- Every domain-separation string and ciphertext magic carries the format
  number, so material of one format never authenticates or decrypts as
  another.
- v9 changes both the private key format and the root/device ID derivation.
  The v9 identity domains are specified in section 3. A later version must
  either preserve these exact identity domains and encodings, or document a
  new key migration.

### 14.2 Moving a v8 repository to v9

This is a key migration as well as a storage migration. Old clients must stop
at the v9 marker. v9 refuses v8 storage and format-3 keys. Use the procedure
in [the operator guide](guide.md#moving-from-v8-to-v9). The new genesis records
a new owner, trust anchor and policy history. Re-encrypting content cannot
protect copies already collected from v8 or restore confidentiality to an old reader.

### 14.3 Earlier formats

All earlier storage versions are unsupported. A format-4 carrier used the
`e2ee/` directory on a separate branch; the helper still detects this layout
and refuses to initialize over it. Independent storage requires a new root.

### 14.4 Planned extensions

1. checkpoint/compaction and garbage collection with explicit authority, and
   administrator-signed invitation checkpoints for fresh devices;
2. atomic device-key rotation as one transition;
3. M-of-N administrator authorization and recovery;
4. automatic stale-push retry with explicit merge behavior;
5. S3 backend with conditional-write compatibility tests;
6. optional gossip or transparency-log anchoring.
