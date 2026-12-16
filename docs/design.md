# Design

This document summarizes the implemented v9 architecture. [`spec.md`](spec.md)
defines the protocol invariants and security claims in detail.

## Goal

Provide ordinary Git synchronization while an untrusted storage provider cannot
read the inner repository contents, refs, commit IDs, paths, authors, or
messages. Users keep independent device private keys. A one-time leaked content
key reveals a bounded repository snapshot, not perpetual future updates.

## Generation key regression

Every successful `HEAD` publication samples a fresh random generation root key
`K_t`. The manifest header HPKE-wraps that key once to every active reader. The
manifest body and packs created in that generation use distinct HKDF-derived
subkeys.

For `t > 0`, the encrypted body contains a backward link:

```text
K_t --authenticated encryption--> K_(t-1)
```

The recovered predecessor key must match the commitment in the parent
manifest's signed header. A current reader can walk to genesis; a revoked
reader holding `K_(t-1)` cannot derive `K_t`.

This deliberately makes `K_t` a snapshot capability for all history through
generation `t`. Future access still requires a later generation key or the
private key of a device that remains active.

## Immutable object model

```text
packs/<ciphertext hash>        encrypted incremental Git pack
manifests/<object hash>        plaintext discovery header + encrypted sealed header and body
HEAD                           opaque newest-manifest pointer
```

Only `HEAD` is mutable. Updating it requires compare-and-swap against the exact
value observed by the publisher.

The manifest body contains complete current refs, only packs introduced by its
generation, the predecessor-key link, and the complete signed policy when that
manifest introduces one. Historical pack descriptors are not copied into
every new manifest. The signed manifest chain is the append-only pack delta
log; there are no separate `policies/` objects.

## Cryptography

- Ed25519 + ML-DSA-65 exact-byte signatures
- X-Wing/HKDF-SHA-256/ChaCha20-Poly1305 HPKE generation-key envelopes
- HKDF-SHA-256 domain-separated object subkeys
- XChaCha20-Poly1305 authenticated encryption, using the STREAM construction
  for Git packs
- SHA-256 content IDs and generation-key commitments

The plaintext header contains only format version, repository root, generation,
previous manifest ID, generation-key commitment, anonymous padded envelopes,
and the digests of the encrypted body and sealed-header content. The
K_t-encrypted sealed header contains policy ID and generation, signer device
ID, transition type, cumulative pack count, envelope audit, and Ed25519 + ML-DSA-65
signature. The signature covers the exact plaintext header bytes, the sealed
header content without the signature, and the encrypted body digest.

Each envelope hides its recipient ID. Publishers pad the envelope list to the
next power of two with a minimum of four, sort by encapsulated-key bytes, and
make each dummy a genuine HPKE seal of a random key to a throwaway X-Wing
recipient, so its encapsulated key is a real curve point. A device trial
decrypts only the head list; predecessor links provide older keys. Every
verifier uses the v9 ChaCha20 encapsulation coins from each audited seed to
re-seal K_t and check byte equality, then requires exactly one real envelope
for each active reader in the encrypted policy.

Subkey contexts use the repository root, fixed-width generation, object kind,
and dense generation-local ordinal. Pack AAD binds the same identity. Keys are
zeroized on drop where practical and never written to continuity state.

## Policy and roles

Each repository has per-device Ed25519 + ML-DSA-65 signing and HPKE recipient keys. Policy
roles are independent, with two liveness constraints:

- a writer must also be a reader;
- an administrator must also be a reader.

Readers receive generation envelopes. Writers sign ordinary manifest updates.
Administrators sign direct child policies and policy-transition manifests.
The signed policy bytes travel only in the encrypted body of the manifest that
introduces them. Later manifests name the current policy in their sealed header.

The repository root is derived from the genesis owner's two public keys.
Genesis contains exactly that active owner with reader, writer, and
administrator roles and is self-signed. Child policies are authorized by an
administrator in the parent policy.

The format retains an administrator threshold and signature array, but
accepts threshold 1 and one signature only. Unsupported thresholds fail closed.

## Device operations

- **Add:** create a child policy and a membership-only generation whose fresh
  key is wrapped to the new active-reader set. The new reader walks backward for
  full history. No historical object changes.
- **Revoke:** create a child policy and immediately publish a fresh generation
  excluding the device. The device keeps the parent snapshot but cannot derive
  the child key. No historical object changes.
- **Rotate:** add a replacement identity and revoke the old one in one policy
  transition.

Administrative changes contain no Git pack delta and preserve refs. A lost
administrative CAS is never automatically rebased.

## Git semantics

- New data is generated with `git pack-objects --stdout --revs`.
- Pack output is encrypted as 1 MiB authenticated segments directly into a
  backend-owned stage; it is never collected into a whole-pack Rust buffer.
- Pack ciphertext hashing uses `sha2`'s runtime-selected hardware assembly
  when available, with its portable fallback otherwise. The ChaCha20 backend
  selects NEON automatically on supported AArch64 targets, including for
  `cargo install --git` builds. The STREAM implementation is provided by
  RustCrypto's `aead-stream` crate; switching to it preserves the BE32
  construction. These code-generation choices do not change the stream format
  or affect Git configuration in the user's inner repository.
  `GIT_REMOTE_E2EE_TRACE=1` reports the compiled ChaCha20 backend.
- Existing remote tips present locally are pack exclusions.
- Packs are decrypted segment by segment directly into `git index-pack`
  oldest-first.
- After import, every advertised ref must resolve to a complete local Git
  object graph before the checkout's import progress or remote-tracking refs
  move.
- One continuity floor per repository root per machine,
  `$XDG_STATE_HOME/git-e2ee/<root>/continuity.json`, is the only continuity
  authority. Listing, fetch, push and dry-run push, `init`, `device-*`,
  `verify`, and `recover` take its exclusive lock, require the authenticated
  chain to pass through it, and advance it after authentication and continuity,
  even if a later pack check fails. Processes on one machine serialize. Git
  omits the fetch command when nothing needs to be
  transferred (after a membership change, a deletion, or a tag pointing at an
  existing object), so a floor that waited for fetch would never pin such a
  state.
- Each checkout's import progress (`.git/git-remote-e2ee/<root>/progress.json`)
  records the imported generation and verified ref frontier. It is a cache under its own lock, taken after the floor's, and is
  never consulted for continuity.
- The helper advertises `refs/heads/*` and `refs/tags/*`; every other ref
  namespace is rejected before publication.
- Branch updates require fast-forward ancestry unless force is explicit. Tags
  may be created freely, but an existing tag is moved only by a forced push.
  Lightweight and annotated tag objects are included in the encrypted pack.
- Branch and tag deletion publish a signed generation with the complete ref set
  minus the deleted ref and no pack delta. `refs/heads/main` cannot be deleted
  while it is advertised as the remote `HEAD`.

A fresh clone traverses the manifest/key chain to genesis. A returning client
traverses to its pinned manifest and imports only unseen pack IDs. The client
pin records IDs and generations, never decryption keys.

## Storage contract

The backend-neutral trait uses staged immutable writes:

```text
begin_object(kind) -> writable stage; stage.finish(id)
open_object(kind, id) -> reader
read_head()
compare_and_swap_head(expected, next)
```

The ciphertext digest is computed during the write. `finish(id)` validates the
digest and publishes the staged object by hard-linking it from `.staging` into
`packs/<prefix>/`. Those are different directories on the same filesystem.
An existing object id is not replaced. Filesystem storage serializes CAS with
an advisory lock and publishes `HEAD` by renaming a temporary file in the
storage root. File contents are flushed before the name is published. A
directory created for that publication is flushed through the preexisting
ancestor, and the parent directory is flushed again after the new name is
published. A flush error fails the call. Immutable objects are durable before
the pointer moves, within the limits in [`durability.md`](durability.md).
Abandoned `.stage-*` files are unreachable; automatic cleanup is deferred to
future GC.
Manifest objects still use bounded buffered parsing with a 16 MiB hard limit;
large pack objects always use the streaming path. Policy bytes are parsed from
the decrypted manifest body and are not separate storage objects.

An S3 backend can use create-if-absent immutable writes and a conditional HEAD
write, but requires a provider capability test; the label "S3 compatible" does
not guarantee correct compare-and-swap behavior.

## Carrier Git mapping

The carrier backend maps protocol objects to normal blobs at the branch root,
in the same layout as the directory backend, split into a dense canonical
sequence of 32 MiB chunks, on the carrier branch (`refs/heads/main`, or the
branch named by a `#<branch>` suffix on the remote). The genesis commit also
adds `README.md`, `FORMAT`, and `.gitattributes`; initialization refuses a
branch that already exists, since it can only hold someone else's content. Each protocol publication creates an outer commit.
A normal fast-forward push is the CAS: two candidates from the same parent
cannot both win.

The host sees outer commit timing, chunk sizes/counts, update frequency, the
padded reader and historical-device buckets, and total growth. Public keys,
device IDs, roles, signer identity, and policy contents are encrypted. Inner
Git metadata remains encrypted.

Each helper process fetches the carrier branch into a persistent bare object
cache, then creates a disposable Git directory with an alternate pointing at
the cache. It seeds a process-local index from the base commit with `git
read-tree`, without checking out or copying the historical ciphertext files.
A streamed listing limits carrier tree traversal and each index to 100,000
entries and 16 MiB of path bytes before `read-tree` or publication. Tree entries
include directories, so even compact trees with no files are bounded. Pushes
and device additions stop at 96,928 entries; the rest is reserved so that every
device can still be revoked. Only the publishing client enforces the
reserve. The host, modified clients, and v0.2.0 and earlier can ignore it, so it
protects against ordinary growth once every writer has upgraded, not against a
malicious writer filling the tree.
Carrier object reads stream blobs through `git cat-file --batch`; publication
stages only the new chunk paths and `HEAD` with a NUL-delimited path list, so
Git does not scan the complete carrier tree. The temporary index keeps
concurrent helper processes from sharing mutable checkout state.

The cache is keyed by the SHA-256 of a normalized remote URL and the carrier
branch; a file lock
serializes cache updates and publications across helper processes. Automatic
garbage collection is disabled so borrowed objects remain available. During a
publication, Git writes new objects and the commit into the locked cache object
database. Only after the normal fast-forward push wins does the cache's carrier
ref advance to the new commit. A lost CAS can leave unreachable ciphertext in
the cache, but it does not move the ref. The carrier branch is fetched again
immediately before each CAS, so a stale cache cannot authorize a write against
an outdated branch tip.

Carrier Git repositories touched by the helper set `core.compression=0`,
`core.looseCompression=0`, `pack.compression=0`, `pack.window=0`,
`pack.depth=0`, and `core.bigFileThreshold=1m`. The committed root
`.gitattributes` marks `*` as `-delta`. These settings avoid spending CPU
compressing or deltifying ciphertext, which is already encrypted and
incompressible. They are performance settings, not integrity assumptions;
normal object IDs and the signed manifest checks remain in force. A Git server
must consult that attribute tree for its own `upload-pack` delta search to
avoid server-side deltification. The benchmark's local bare receiver sets
`attr.tree=refs/heads/main`; hosted servers control this setting and
may have different server-side pack behavior.

Rebuilding a corrupt cache publishes a fresh cache generation instead of replacing objects that
an in-flight temporary checkout may still borrow. Obsolete generations are
retained so those checkouts remain valid; repeated cache corruption can therefore
consume additional local disk space.

The cache contains carrier Git objects and metadata only. It never stores keys,
plaintext, or decrypted repository data. Its default location and the
`GIT_REMOTE_E2EE_CACHE_DIR` override are documented in the [user guide](guide.md#git-host-as-storage-carrier-git-backend).

## Concurrency

Race detection uses the opaque outer `HEAD`, not encrypted inner commit
parents. A losing writer fetches and decrypts the winner, then uses the inner
Git DAG to decide whether to retry, merge, or rebase.

Losing candidates can leave unreachable ciphertext. They are integrity-inert
but not always confidentiality-inert: a push racing revocation can have valid
envelopes to the old reader set. This is part of the revocation race window and
motivates future garbage collection.

## Continuity and limits

The machine floor pins repository root, manifest ID/generation, and policy
generation. It rejects rollback, non-descendant state, policy rollback, and
root substitution. The library takes the state directory as an argument
(`EncryptedRepository::new(storage, key, state_dir)`); only the binaries read
`XDG_STATE_HOME`. There is no code path that publishes or fetches without the
floor.

A single machine-wide floor closes a gap that per-checkout pins left open: a
revocation seen only by `device-revoke` used to protect administrative
commands but not a checkout that had not fetched it, so a replayed
pre-revocation state could receive a new push readable by the revoked device.

The floor file is replaced with the flushed temporary-file, rename, and
parent-directory sync path. Its stable `continuity.json.lock` sibling is held
from validation through advancement. Floor writes are monotonic: a lower
generation is ignored and a different head at the same generation is a fork.

Before pinning a head it has not pinned yet, the client calls the storage
contract's `sync_head_parent_before_floor_advance`. Directory storage flushes
the directory holding `HEAD`, because a reader can see a renamed `HEAD` that
the writer has not flushed. Carrier Git has nothing to flush.

Storage alone still cannot prevent:

- a fresh client receiving an old valid chain without an invitation checkpoint;
- different valid forks shown to isolated clients;
- freeze, deletion, or denial of service;
- destructive history authored by an authorized writer;
- plaintext or snapshot-key export by an authorized reader.

Old manifest headers retain device envelopes. Later compromise of a device
private key can retroactively expose every generation addressed to that device.
There is no forward secrecy for stored history.

## Recovering from an unverifiable HEAD

Anyone with storage write access can point `HEAD` at something conforming
clients reject: bytes that fail to parse, a manifest signed by a reader-only
device, or a manifest that fails any other check. Clients refuse such a state
and stop. This is denial of service, which storage writers can cause anyway by
deleting data.

`git-e2ee recover` diagnoses the situation and never writes to storage. It
never derives a base, refs, policy, keys, or pack inventory from the rejected
state.

### Classifying the head

| Class | Meaning |
|---|---|
| valid | authenticated, authorized, continuous with the floor |
| invalid | demonstrably bad: unparseable, bad signature, signer not authorized under the authenticated policy, broken audit, commitment, or predecessor link |
| unverifiable | this device cannot open any envelope; a valid revocation looks exactly like this to the revoked device |
| unsupported | unknown format version or transition type, even if the parser reports it as a parse error |
| unavailable | objects missing or a storage error, including failure to read a historical object |
| discontinuous | authenticated but older than, or diverging from, the floor: detected rollback or equivocation |

A signer ID read from a sealed header is reported as the claimed signer until
its signature verifies against a device record in the authenticated policy.

### Discovery

A continuous, authenticated current head advances the local floor, even if a
pack is missing. On the carrier backend, `recover` walks the outer commit
history back to the floor's manifest and lists every authenticated manifest
that descends from the floor, with its generation, outer commit, verified
signer, and whether candidates conflict. A replay of an older manifest found
in outer history is reported, never treated as newer. History containing a
merge commit is refused, since legitimate publications are always
single-parent and a merge could hide a legitimate state behind its second
parent. Discovery works within budgets of 2,048 outer commits, 256 distinct
heads, 64 MiB of manifest bytes, and 1,000,000 estimated cryptographic
operations, counting rejected copies and diagnostic reads; an exhausted budget
fails closed. Invalid heads are recorded as bounded diagnostic evidence next to
the client state, separate from the floor. Fresh clones have no floor, so the
report states that freshness and fork identity are unverified.

### Why recovery does not publish

An earlier version could publish a successor to the floor or to a discovered
descendant. The danger is an update this client never saw: if a legitimate
state `L` followed the floor and storage later hid it, continuing from the
floor would drop `L`, and if `L` revoked a device, would deliver new keys to
that device again. Directory storage has no history to look for `L` at all.
Rather than keep a special publication path whose safety depends on the
operator's choice of base, service resumes the ordinary way: a writer with a
healthy clone initializes new storage with the members it currently trusts and
pushes the clone there. Commit IDs and history are preserved; other devices
switch their remote URL.

## Anonymous recipients

Storage does not see device public keys, roles, or the exact membership list.
Format v4 exposed them for a structural reason: envelopes carried a recipient
device ID so a device could find its own, and verifiers compared that ID set
with a plaintext policy. The padded format hides the exact active-reader count and
historical-device count inside padded buckets, similar to the recipient
privacy provided by `gpg --throw-keyids` in git-remote-gcrypt.

### How it works

1. **Anonymous, padded envelopes.** The plaintext header carries a list of
   HPKE envelopes with no recipient ID. The list is padded with dummy
   envelopes to the next power of two, with a minimum of four. A dummy is a
   genuine HPKE seal of a random key to a throwaway X-Wing recipient, so it is
   indistinguishable from a real envelope without the recipient private key.
   Uniformly random bytes would not do: a real encapsulation ends with an X25519
   public key whose top bit is always clear.
   The list is sorted by encapsulated-key bytes, so position carries no
   identity across generations. The HPKE AAD still binds the repository root,
   format, generation, `C_t`, and the recipient's device ID. The recipient
   knows its own ID, and the AAD is not transmitted.
2. **Trial decryption, once per fetch.** A device tries its HPKE key against
   each envelope of the newest manifest until one opens and the result matches
   `C_t`. Older generation keys come from the backward link chain, so
   only the head generation costs trial decryption: O(padded reader count)
   X-Wing opens per fetch, not per generation. The list length is capped
   (1024) to bound work on malicious input. If nothing opens, the client
   reports that this device is not an active reader of the current generation:
   it was revoked, was never added, or its envelope is malformed.
3. **Sealed header.** Everything that identifies devices stays out of the
   plaintext header and inside a sealed header, encrypted under a `K_t`-derived
   subkey: policy ID and policy generation, signer device ID, transition type,
   cumulative pack count, the envelope audit (item 5), and the Ed25519 + ML-DSA-65
   signature. The signature covers the plaintext header bytes, the sealed
   header content without the signature, and the encrypted body digest. The
   plaintext header keeps only the format version, repository root,
   generation, previous manifest ID, `C_t`, the envelope list, and the digests
   needed to locate and authenticate the sealed parts.
4. **Policy inside the transition manifest.** There are no separate
   plaintext `policies/` objects. A policy travels inside the encrypted body of
   the manifest that introduces it: genesis, device add, revoke, or rotate.
   Later manifests reference it by policy ID inside their sealed header, and
   readers reach it through the backward key chain. The policy region is padded
   to its historical-device bucket. Storage can see when a policy transition
   occurs, but within the same reader and history buckets and same Git-side
   content, ciphertext length does not reveal the exact reader count or whether
   the transition added or revoked a device.
5. **Envelope audit.** Without visible recipient IDs, verifiers cannot compare
   an envelope ID set with the active-reader set, so a malicious writer could
   corrupt one reader's envelope unnoticed by everyone else. The sealed header
   therefore records, for each envelope, either the recipient device ID and a
   fresh 32-byte seed that initializes the HPKE encapsulation RNG, or a dummy marker. After
   opening its own envelope, every verifier deterministically re-seals `K_t`
   for each real entry with that seed and the recipient's public key from the
   policy. It requires byte equality with the stored envelope and exactly one
   envelope per active reader. Dummy entries only need to be absent from the
   reader mapping. A seed reveals only the shared secret for that envelope,
   which yields `K_t`, and every verifier already holds `K_t`. The seed is
   never reused.

### What storage still learns

The padded reader bucket `P`, the historical-device bucket `Q`, object sizes,
upload timing, generation count, pack presence, total growth, and the opaque
repository root. Bucket crossings, policy-change timing, pack presence, and
host access logs remain observable. Device public keys and IDs, roles, signer
identity, and exact policy contents stay encrypted. Earlier format histories retain their original protections.

### Costs and limits

- Format break: v9 requires a new root. See [migration from v8](guide.md#moving-from-v8-to-v9).
- For four or more active readers, padding adds fewer than 2x envelope metadata;
  one to three readers use the four-entry minimum.
- A device that cannot open any envelope cannot tell revocation from
  corruption. Continuity pins still reject rollback for returning clients.
- A reader can still see the complete policy after decryption.
- The revocation race window, retroactive exposure on device-key compromise,
  and the absence of forward secrecy are unchanged.

## Cost model

For new encrypted pack bytes `S`, padded reader count `P`, and a small envelope
`G`:

```text
content push delta       S + P*G + O(1)
membership change       P*G + O(policy size)
large content storage   sum(pack ciphertext sizes), independent of N
```

Envelope metadata remains linear in padded readers per generation. A policy
transition also carries the signed policy history in its encrypted body. Fresh
full bootstrap time is linear in generations. The wire format reserves a
checkpoint transition, but current clients reject it as unimplemented.
