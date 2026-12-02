#!/bin/sh
# Optional separate runtime. Does not require or install Chrome.
set -eu
umask 077
source_dir=${1:?usage: install.sh OBSCURA_SCRIPT_DIRECTORY [BUILT_BINARY_DIRECTORY]}
source_dir=$(CDPATH= cd -- "$source_dir" && pwd)
test "$(id -u)" -eq 0
test "$(uname -m)" = x86_64
. /etc/os-release
case "${ID:-}:${VERSION_ID:-}" in
 ubuntu:*) dpkg --compare-versions "$VERSION_ID" ge 22.04 ;;
 debian:*) dpkg --compare-versions "$VERSION_ID" ge 12 ;;
 *) printf '%s\n' 'Obscura installer supports Ubuntu >=22.04 or Debian >=12 amd64.' >&2; exit 1 ;;
esac
ready=/var/lib/shen-obscura-runtime.ready
rm -f "$ready"
finished=false
cleanup() {
 if [ "$finished" != true ]; then rm -f "$ready"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
binary_dir=${2:-"$source_dir"}
if [ ! -x "$binary_dir/obscura" ]; then
 printf '%s\n' 'Build deploy/obscura/build.sh first or supply a release bundle containing the patched runtime.' >&2
 exit 1
fi
sh "$source_dir/verify.sh" "$binary_dir"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends python3 ca-certificates iptables systemd util-linux fonts-dejavu-core
if ! id shen-browser >/dev/null 2>&1; then
 useradd --system --create-home --home-dir /var/lib/shen-browser --shell /usr/sbin/nologin shen-browser
fi
test "$(id -u shen-browser)" -gt 0
install -d -m 0755 /usr/local/lib/shen-obscura /usr/local/libexec
install -m 0755 "$binary_dir/obscura" /usr/local/lib/shen-obscura/obscura
install -m 0644 "$source_dir/launch.py" "$source_dir/verify-isolation.py" "$source_dir/runtime.json" "$source_dir/LICENSE.obscura" /usr/local/lib/shen-obscura/
install -m 0644 "$binary_dir/obscura.sha256" /usr/local/lib/shen-obscura/
install -m 0755 "$source_dir/obscura.sh" /usr/local/libexec/shen-obscura
install -m 0755 "$source_dir/../browser/network.sh" /usr/local/libexec/shen-browser-network
cat > /etc/systemd/system/shen-browser-network.service <<'UNIT'
[Unit]
Description=Restrict scanner renderer direct network egress
Before=scan-agent.service
After=network-pre.target

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/shen-browser-network
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable shen-browser-network.service
systemctl restart shen-browser-network.service
/usr/local/libexec/shen-browser-network --check
install -m 0644 /dev/null "$ready"
/usr/local/libexec/shen-obscura --shen-browser-isolation-check
finished=true
printf '%s\n' 'Obscura installed. Set WEB_SCREENSHOT_ENGINE=obscura on scan-agent and restart it.'
