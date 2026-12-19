#!/usr/bin/env bash
# Exercise the packaged pair without borrowing a configured checkout or key.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/bin"
tar -xzf "$1" -C "$tmp/bin"
export HOME="$tmp" XDG_CONFIG_HOME="$tmp/config" XDG_STATE_HOME="$tmp/state"
export XDG_CACHE_HOME="$tmp/cache" GIT_CONFIG_NOSYSTEM=1 PATH="$tmp/bin:$PATH"
unset GIT_DIR GIT_WORK_TREE GIT_EXEC_PATH GIT_REMOTE_E2EE_CACHE_DIR
cd "$tmp"
test "$(git e2ee --version)" = "git-e2ee $2"
test -x bin/git-remote-e2ee
test "$(find bin -type f -name 'git-*' | wc -l)" -eq 2
git init -q --bare carrier
git init -q -b main source
cd source
git -c user.name=Test -c user.email=test@example.invalid commit -qm first --allow-empty
git tag first
url="e2ee::trusted-local:$tmp/carrier"
git e2ee init "$url" --key "$tmp/test.key"
test "$(git remote get-url origin)" = "$url"
git push origin main --tags
git e2ee verify origin
cd ..
git -c e2ee.key="$tmp/test.key" clone -b main "$url" restored
git -C restored e2ee verify origin
git -C restored fsck --full
test "$(git -C restored rev-parse first)" = "$(git -C source rev-parse HEAD)"
