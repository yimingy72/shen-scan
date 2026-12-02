#!/bin/sh
# Diagnostic baseline only: this upstream binary lacks the stylesheet Fetch fix.
set -eu
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
output=${1:?usage: download-upstream.sh OUTPUT_DIRECTORY}
mkdir -p "$output"
output=$(CDPATH= cd -- "$output" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
url=https://github.com/h4ckf0r0day/obscura/releases/download/v0.2.8/obscura-x86_64-linux.tar.gz
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 180 --retry 2 "$url" -o "$scratch/obscura.tar.gz"
printf '%s  %s\n' f651a7f478affbc386d2b1a64b8583893b7d81760fb00de7b1ce75a7f8c244ec "$scratch/obscura.tar.gz" | sha256sum -c -
tar -xzf "$scratch/obscura.tar.gz" -C "$scratch" obscura
install -m 0755 "$scratch/obscura" "$output/obscura"
cp "$source_dir/LICENSE.obscura" "$output/"
printf '%s\n' 'Upstream baseline only; install.sh intentionally rejects this unpatched binary.'
