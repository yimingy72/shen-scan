#!/bin/sh
# Build the pinned upstream plus the reviewed Fetch stylesheet/module fixes.
# Run under the site's build lock; reuse BUILD_DIRECTORY for Cargo's cache.
set -eu
scripts=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=${1:?usage: build.sh BUILD_DIRECTORY OUTPUT_DIRECTORY}
output=${2:?usage: build.sh BUILD_DIRECTORY OUTPUT_DIRECTORY}
test "$(uname -s):$(uname -m)" = Linux:x86_64
pin() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$scripts/runtime.json" "$1"; }
revision=$(pin revision)
test "$(rustc --version | awk '{print $2}')" = "$(pin rust)"
test "$(sha256sum "$scripts/fetch-stylesheets.patch" | awk '{print $1}')" = "$(pin patch_sha256)"
if [ ! -d "$work/.git" ]; then
  test ! -e "$work"
  git clone --depth 1 --branch "v$(pin upstream_version)" https://github.com/h4ckf0r0day/obscura.git "$work"
fi
test "$(git -C "$work" rev-parse HEAD)" = "$revision"
if git -C "$work" diff --quiet HEAD; then
  git -C "$work" apply --check "$scripts/fetch-stylesheets.patch"
  git -C "$work" apply "$scripts/fetch-stylesheets.patch"
fi
# Refuse unrelated local edits instead of discarding them or building a moving tree.
test "$(git -C "$work" diff --binary HEAD | sha256sum | awk '{print $1}')" = "$(pin patch_sha256)"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1
OBSCURA_VERSION=$(pin version)
export OBSCURA_VERSION
(cd "$work" && cargo build --locked --release -p obscura-cli --bin obscura --features render)
mkdir -p "$output"
install -m 0755 "$work/target/release/obscura" "$output/obscura"
test "$("$output/obscura" --version)" = "obscura $OBSCURA_VERSION"
cp "$scripts/runtime.json" "$scripts/LICENSE.obscura" "$output/"
(cd "$output" && sha256sum obscura > obscura.sha256)
printf '%s\n' 'Built pinned Obscura. Keep obscura, obscura.sha256 and runtime.json together.'
