# User guide

This guide covers everyday use. For why the tool exists and how it compares to
alternatives, see the [README](../README.md). For the protocol, see
the [design overview](design.md) and the [specification](spec.md).

## Install

The project builds two binaries:

- `git-e2ee`: key generation, repository setup, device management, and
  diagnostics
- `git-remote-git-e2ee`: the remote helper Git runs automatically for `git-e2ee::` URLs

```console
cargo install --locked git-e2ee
git-e2ee --help
```

`--locked` builds the dependency versions recorded in `Cargo.lock`, which CI
tests and checks for advisories. Without it, Cargo picks newer, untested ones.

On AArch64 (Apple Silicon or 64-bit Arm Linux), the ChaCha20 dependency selects
its NEON backend automatically, including for `cargo install --git` builds.
Other architectures use the backend selected for their target.

From a checkout, use `cargo install --locked --path .` instead. Both binaries must be on
`PATH` for Git to find the helper.

## Upgrading to 0.3.0

The new Git transport is `git-e2ee::`. Only `git-remote-git-e2ee` is shipped.
For a **v9** remote, keep the same storage address, branch suffix, key and
checkout. Replace only the leading `e2ee::` in each configured remote URL.
For example, for a single origin without a separate push URL:

```console
git remote set-url origin git-e2ee::https://github.com/you/notes-encrypted.git
git e2ee verify origin
git ls-remote origin
```

Update scripts and other checkouts too. Keep the old binaries in a separate
directory until verification succeeds. Never delete a continuity record to
bypass a format error. Legacy local floors and checkout progress below
format 3 are rejected. For **v8**, keep the old binaries and follow
[Moving from v8 to v9](#moving-from-v8-to-v9) before switching.

## Storage URLs

A `git-e2ee::` URL is followed by the storage address:

| URL | Storage |
|---|---|
| `git-e2ee::https://host/you/repo.git`, `git-e2ee::git@host:you/repo.git`, `git-e2ee::ssh://…` | A network Git repository used as carrier. |
| `git-e2ee::trusted-local:/absolute/carrier.git` | A local Git carrier whose receive hooks you trust to run as your user. |
| `git-e2ee::dir:/srv/encrypted/example` | A directory (filesystem backend). |

Git carrier transport refuses Git's `ext::` command transport, including when
Git configuration would otherwise allow it. Direct `name::address` remote
helper URLs and unknown `scheme://` URLs are also refused; local Git
configuration remains trusted.
The directory backend resolves relative paths against the directory the
command runs in. Local Git carrier paths and `file://` carrier URLs require
the explicit `trusted-local:` form with an absolute path. Use `dir:` for
local storage that another user can modify.
Git can rewrite a remote URL before starting this helper; a rewrite to a plain
Git URL bypasses encryption. Treat your local Git configuration as trusted and
do not set URL rewrites or push URLs for `git-e2ee::` remotes.

## Keys

`git-e2ee keygen` writes a private device key file, by default to
`$XDG_CONFIG_HOME/git-e2ee/keys/<repository-root>.json`. The first key created for a
repository is its administrator. The key path is stored only in local Git
configuration. The key file is never written to the encrypted remote and must
never be committed. It is created with mode 0600 in a 0700 directory, and on
Unix every command refuses a key file that other users can access; run
`chmod 600` on a key you copied from elsewhere.

Each machine keeps one continuity floor per repository root at
`$XDG_STATE_HOME/git-e2ee/<repository-root>/continuity.json` (by default under
`~/.local/state`). `XDG_STATE_HOME` and the fallback `HOME` must be absolute
paths so the floor cannot change with the working directory. `git fetch`,
`git push`, `init`, `device-add`,
`device-revoke`, `device-list`, `verify`, and `recover` all check the storage
head against this floor and then advance it, so once anything on this machine
has seen a state, storage cannot show an older one. For example, after
`device-revoke` no checkout on this machine will push onto a replayed
pre-revocation state, even one that never fetched the revocation.

An authenticated newer head advances the floor even if a required encrypted
pack is missing and the fetch or verification then fails. Restore the missing
pack before retrying; the older head remains rejected.

Moving or renaming the key file, renaming a Git remote, or adding a second
remote or clone for the same repository keeps the floor. Every remote for one
repository root shares it, so a mirror that lags behind the newest state you
have seen is reported as rolled back. Back up that file together with the key.
An existing checkout whose progress remains but floor is missing or has a
different identity stops instead of establishing a new floor. Restore the
correct `XDG_STATE_HOME` or a floor backup before continuing.

Each clone records its import progress and its binding to the last authenticated
head under `.git/git-remote-e2ee/<repository-root>/`. Deleting
`progress.json` causes a full re-import and removes evidence used to detect a
missing or replaced machine floor. Checkout progress uses format 3 and must
include a binding to the machine floor. Older progress and floor formats are
rejected without migration.

## Git host as storage (carrier-Git backend)

Any ordinary Git repository can carry the ciphertext: GitHub, GitLab, or a bare
repository. `git-e2ee` stores everything on one branch, `main` by
default. Append `#<branch>` to the URL to use another branch, for example
`git-e2ee::https://git.example/user/notes.git#vault`. Initialization refuses a
branch that already exists, such as the `main` a hosting provider creates
with an initial README; use an empty repository or pick another branch. Other
branches of the repository are never touched.

Run `init` inside the repository you want to protect:

```console
git-e2ee init https://git.example/user/encrypted-carrier.git
git push -u origin main
```

`init` creates an administrator key at
`$XDG_CONFIG_HOME/git-e2ee/keys/<repository-root>.json` (default `~/.config`),
initializes the storage, adds it as the Git remote `origin`, and records the key
as `remote.origin.e2ee-key`. If `origin` already exists, `init` stops before
creating anything; pick another name with `--name private`. Pass
`--key <path>` to use an existing key or to create the new key elsewhere.
`--label <label>` names this device in `device-list`; it defaults to the
machine's hostname, or `owner` when the hostname is not a valid label. Run
outside a Git repository, `init` only creates the key and the storage.

The carrier holds only this outer structure:

```text
refs/heads/main
├── README.md        plaintext notice: encrypted repository, do not edit
├── FORMAT           "git-remote-e2ee storage 9"
├── .gitattributes   "* -delta"
├── HEAD
├── packs/aa/<opaque-id>/00000000
└── manifests/bb/<opaque-id>/00000000
```

The directory backend uses the same root layout without `.gitattributes`.
`FORMAT` names the storage layout version so an incompatible client stops with
a clear message instead of an authentication failure. It is not
authenticated; integrity still comes from the signed manifests.

Ciphertext is split into 32 MiB chunks so it can be stored as ordinary Git
blobs. The host can still observe outer commit times, chunk counts and sizes,
update frequency, and total growth.

Each helper process fetches the carrier branch into a persistent local bare
object cache, then uses a disposable checkout that borrows those cached Git
objects. The cache is shared by helper and `git-e2ee` processes for the same
normalized remote URL and carrier branch. It is stored at
`$XDG_CACHE_HOME/git-remote-e2ee/carrier/<sha256-of-remote-and-branch>` or, when
`XDG_CACHE_HOME` is unset, `~/.cache/git-remote-e2ee/carrier/<sha256-of-remote-and-branch>`.
Set `GIT_REMOTE_E2EE_CACHE_DIR` to override the parent directory that contains
the per-remote cache directories; tests and isolated runs should set it to a
temporary directory. Fetches are serialized across processes, and each refresh
downloads only missing carrier objects. The cache stores carrier Git objects
and metadata only: no keys, plaintext, or decrypted data.

## Directory as storage (filesystem backend)

A local or mounted directory can hold the encrypted repository:

```console
git-e2ee init git-e2ee::dir:/srv/encrypted/example
git push -u origin main
```

Do not point two machines at the same directory through a file-sync service.
Concurrent writers rely on the backend's atomic compare-and-swap, which a sync
service does not provide across machines. Use the carrier-Git backend instead.

## Clone

Supply the key path once:

```console
git -c e2ee.key=/safe/place/notes.key.json clone \
  'git-e2ee::https://git.example/user/encrypted-carrier.git'
```

The helper saves the path as `remote.origin.e2ee-key` in the new clone. Later
`git fetch`, `git pull`, and `git push` need nothing extra.

## Add a second device

Each device has its own private key, and only the small public device file ever
leaves it. The reader accepts at most 4 KiB of regular-file content. If machine
A created the repository, set up machine B like this. Substitute the repository
root printed by A's `keygen`.

```console
# Machine B
git-e2ee keygen --repository-root <repository-root>
git-e2ee device-export \
  --key ~/.config/git-e2ee/keys/<repository-root>.json \
  --output machine-b.public.json

# Machine B: tell A the full device ID printed by device-export through a
# separate authenticated channel.

# Machine A, inside its clone, after receiving machine-b.public.json and its ID
git-e2ee device-add origin machine-b.public.json \
  --expected-device-id <machine-b-device-id> --role write --label machine-b
```

The expected ID must come from machine B over a separately authenticated
channel; copying it from the received JSON does not detect a substituted file.
`--label` is required. It names the device in `device-list` and is stored in
the policy, which travels only inside the encrypted manifest body. A label is
1 to 64 bytes of UTF-8 with no leading or trailing whitespace and no control
or invisible formatting characters (such as zero-width spaces or bidirectional
overrides). It must differ from every active device's label; a revoked
device's label can be reused. A label never changes once added.

Commands that act on existing storage (`verify`, `device-add`, `device-list`,
`device-revoke`, `recover`) take a target. Inside a clone it can be a Git remote
name such as `origin`, and the URL and key come from that remote's
configuration. Anywhere, it can be a storage URL with `--key`:

```console
git-e2ee device-list git-e2ee::https://git.example/user/encrypted-carrier.git \
  --key /safe/place/notes.key.json
```

Machine B can then clone with its own key, as shown above.

`device-add --role` grants one of three roles: `read` can clone, fetch, and
pull; `write` adds push access; and `admin` also allows device membership
changes. The role must be chosen explicitly. Use `--role read` for a device
that does not need to push.

`device-list` prints one line per device, current and revoked, and marks the
device whose key you used with `*`:

```text
* 3f9c…e1a0  laptop     role=admin  status=active
  8b02…77d4  machine-b  role=write  status=active
  c51e…0b9f  old-phone  role=read   status=revoked
```

The real output shows each full 64-character device ID, separated from the
label and fields by two spaces.

## Revoke a device

Find the device in `git-e2ee device-list` by its label, then revoke it by its
full device ID:

```console
git-e2ee device-revoke origin <device-id>
```

A label is the claim of the administrator who added the device, made for
people reading the list. It never selects a device or authorizes anything;
commands take the device ID, and authority comes only from the signed roles.

Adding or revoking a device publishes a fresh generation key in a single
compare-and-swap. The new generation carries one small envelope per active
reader, and all historical manifests and packs stay unchanged. A newly added
device can use the current key's authenticated backward links to decrypt the
complete history. A revoked device keeps what it could already decrypt, but it
receives no key for the new generation or any later one.

Membership changes need one administrator signature. This is deliberately
**not multisig** yet: the wire format has an administrator threshold and a
signature array so a future version can add M-of-N approval, but this version
refuses any threshold other than 1.

The administrative CLI does not retry automatically when it loses a
compare-and-swap race. Inspect the winning state and run the command again.

## Recover from a broken HEAD

If a storage writer replaces `HEAD` with an invalid manifest, normal fetches
and pushes stop. `recover` explains what happened without changing storage:

```console
cd /work/my-clone
git-e2ee recover origin
```

It classifies the storage head (valid, invalid, unverifiable, unsupported,
unavailable, or discontinuous). With a local continuity floor, it lists the
verified descendants, replays, and forks visible in the backend's bounded
history, including when the current head is invalid or discontinuous. A
carrier report says discovery is incomplete if its visible history omits the
floor. A valid head is reported as healthy without a candidate search; the
report may advance this machine's local floor. The floor is this machine's
`$XDG_STATE_HOME/git-e2ee/<repository-root>/continuity.json`; a machine that
never used the repository has none, and the report says freshness and fork
identity are unverified. A signer read from an invalid head is labelled only
as a claim until its signature is verified.

To resume work after an invalid head, move to new storage from a healthy clone
instead of repairing the old one in place:

1. On a writer machine with a complete, up-to-date clone, rename the old
   remote (for example `git remote rename origin broken`), then run
   `git-e2ee init` against new storage. This creates a new repository root and
   administrator key; do not reuse the old key, because every machine's
   continuity floor for the old root still points at the old history.
2. Push every branch and tag from that clone to the new remote.
3. Enroll the other devices as in the first setup: each runs `keygen` for the
   new repository root and `device-export`, and you `device-add` the ones you
   want to keep. Membership starts from your current decision, not from what
   the broken storage recorded.
4. On each other device, point the remote and `e2ee-key` at the new storage
   and key, and fetch.

Commit IDs and history are preserved. Changes that existed only in the broken
storage and on no healthy clone are lost.

## Moving from v8 to v9

1. Keep both binaries separately. Stop writes to v8 and run the v8
   `git-e2ee verify origin` from a trusted checkout. Keep an independent
   backup. Inventory every branch and tag, including remote-tracking branches
   that have no local branch. Materialize the intended refs in a clean local
   repository and record their object IDs before publication.
2. With the v9 binaries on PATH, run `git-e2ee init --name pq <new-storage-url>`
   from that repository. Use an empty storage destination. This creates a fresh
   owner key and root. Confirm the new root out of band.
3. Push the intended branches and tags to `pq`, then run `git-e2ee verify pq`.
   Each participating device, including recovery administrators, generates a
   new key for the new root. Verify the device ID on a separate channel, add
   just the intended roles, and test the recovery key before cutover.
4. Clone with a newly authorized device and compare the full branch/tag
   names and object IDs to the inventory. Run `git fsck --full` and verify
   the encrypted history. Only then direct writers to the new storage.
   A ref changed on v8 after the inventory must be reconciled before cutover.

The Git history is preserved; the encrypted generation chain, authorization
history and local continuity anchor start at the new root. Previously collected
v8 ciphertext retains its original protection. Each new device consumes one
of 1,024 lifetime records even if later revoked. After exhausting the slots,
move to a fresh root. The 16 MiB manifest limit includes refs and reserved
space for revocation. Ordinary discovery retains its 64 MiB budget; use the
explicit full bootstrap when a long gap exceeds it. At 1,024 active readers,
an ordinary manifest already costs about 2.54 MB before refs and packs, so
roughly 26 such generations exhaust 64 MiB. At five readers (eight padded
slots) the corresponding size is about 28 KB. Policy transitions consume
more bytes, and refs reduce the available space for other metadata.

## Limits today

- Pushes support branches under `refs/heads/*` and tags under `refs/tags/*`;
  other namespaces are rejected. Branches keep fast-forward checks, while an
  existing tag needs `--force` to move. Branch and tag deletion publish a new
  encrypted generation without a pack. The helper advertises `main` as the
  default branch while it exists, so it refuses to delete `refs/heads/main`.
- After deleting a remote ref, use `git fetch --prune --prune-tags` on a
  returning clone to remove its stale local remote-tracking branch or tag.
- A push that loses a race with another writer fails. Fetch, integrate, and
  push again.
- A new or deleted local carrier cache downloads the complete carrier branch.
  Later operations reuse its objects and fetch only new carrier objects.
  `GIT_REMOTE_E2EE_CACHE_DIR` overrides the cache parent directory.
- Normal manifest traversal stops after 64 MiB of encrypted manifest data or
  1,000,000 estimated cryptographic operations. Returning devices use their
  authenticated local floor as a validation anchor. For a fresh checkout with
  a longer legitimate history, run `git-e2ee bootstrap origin --force-full-check`
  inside an initialized Git repository with its key configured or passed as
  `--key`. This verifies and imports the full history; it does not skip
  cryptographic validation. Time and memory use grow with history length.
- A device upgraded from a release whose floor did not cache its authenticated
  manifest and policy authenticates the chain from genesis once, checks that
  it reaches the pinned head, and rewrites the floor. If that walk exceeds the
  normal limits, run `bootstrap --force-full-check` on that device.
- A Git carrier accepts pushes and new devices until its tree holds 96,928
  entries. A typical push adds about four, so this is roughly 24,000 pushes.
  Publications warn from 90,000 entries. After the limit, fetches and
  `git-e2ee device-revoke` still work, but further pushes need a new repository
  root. The directory backend has no such limit. Clients up to v0.2.0 do not
  stop at 96,928 and can use up the space kept for revocation, so upgrade every
  device that pushes.
- Tree-tag connectivity checks stop after 256 distinct tree roots or 4,000,000
  expanded entries per operation. Tree tags require Git 2.36 or newer.
- Recovery discovery has fixed limits of 2,048 carrier commits, 256 distinct
  heads, 64 MiB of manifest data, and 1,000,000 estimated cryptographic
  operations. It fails closed if any limit is exhausted. These limits cover
  each walk back to genesis, so recovery cannot examine a history longer than
  the normal traversal limits. Fetch, push, and `verify` on a device with a
  floor are not affected.
- Shallow and partial clones are not supported. Pushing from a shallow
  repository is refused before anything is published; run
  `git fetch --unshallow` first. A fresh clone downloads and verifies the
  complete history. A configured partial-clone promisor is rejected before
  encrypted ref IDs are passed to local Git object lookups.

## Storage contract

Backends implement four logical operations. Immutable object writes are staged
so the final ciphertext ID can be learned while streaming:

```text
begin_object(kind) -> writable stage; stage.finish(id)
open_object(kind, id) -> reader
read_head()
compare_and_swap_head(expected, next)
```

The filesystem backend implements head compare-and-swap with an advisory lock
and a rename in the storage root. Object publication hard-links a staged file
from `.staging` into `packs/<prefix>/` on the same filesystem and never
replaces an existing ID. File contents are flushed before a name is published,
new directories are flushed through the preexisting ancestor, and the parent
directory is flushed again afterwards; a flush error fails the call. Crash and
power-loss limits are in [durability.md](durability.md). The carrier-Git
backend implements compare-and-swap as a normal fast-forward push to the outer
branch. A future S3 backend can use multipart upload plus conditional writes,
but each provider must be capability-tested: "S3 compatible" does not by itself
promise correct compare-and-swap behavior.

A killed filesystem writer can leave an unreachable file under `.staging/`.
Nothing published points to it, and stale `.stage-*` entries may be deleted
when no writer is running. Automatic cleanup belongs to future garbage
collection.
