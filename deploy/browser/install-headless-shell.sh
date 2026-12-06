#!/bin/sh
# Install an authenticated, pinned CfT bundle supplied by the administrator.
# No automatic network download, renderer selection or Chrome replacement.
set -eu
test "$(id -u)" -eq 0
rm -f /var/lib/shen-headless-shell-runtime.ready
scripts=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
archive=${1:?usage: install-headless-shell.sh CHROME_HEADLESS_SHELL_ZIP}
expected=a471489f6d63a8bf235009d2a74f4465e9adff3c79eb8620602775a284b999af
printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -
test "$(uname -s):$(uname -m)" = Linux:x86_64
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
python3 - "$archive" "$scratch" <<'PYTHON'
import pathlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    for item in archive.infolist():
        path = pathlib.PurePosixPath(item.filename)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError('unsafe archive member')
    archive.extractall(sys.argv[2])
PYTHON
source_dir=$scratch/chrome-headless-shell-linux64
chmod 0755 "$source_dir/chrome-headless-shell"
test "$("$source_dir/chrome-headless-shell" --version)" = 'Google Chrome for Testing 158.0.8127.107'
# Require the existing production Chrome installation's UID and firewall setup.
test "$(id -u shen-browser)" -gt 0
/usr/local/libexec/shen-browser-network --check
base=/usr/local/lib/shen-headless-shell
install -d -m 0755 "$base"
cp -R "$source_dir/." "$base/"
chown -R root:root "$base"
chmod -R go-w "$base"
chmod 0755 "$base/chrome-headless-shell"
(cd "$base" && sha256sum chrome-headless-shell > runtime.sha256)
install -m 0755 "$scripts/headless-shell.sh" /usr/local/libexec/shen-browser-headless-shell
install -m 0644 /dev/null /var/lib/shen-headless-shell-runtime.ready
/usr/local/libexec/shen-browser-headless-shell --shen-browser-isolation-check
printf '%s\n' 'Installed pinned headless shell; select WEB_SCREENSHOT_ENGINE=headless-shell explicitly.'
