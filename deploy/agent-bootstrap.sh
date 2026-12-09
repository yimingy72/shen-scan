#!/bin/sh
set -eu
umask 077

source_dir=${1:?usage: agent-bootstrap.sh EXTRACTED_DIRECTORY}
source_dir=$(readlink -f "$source_dir")
install_dir=/opt/scan-agent

test -d "$source_dir"
test -x "$source_dir/scan-agent"
test -x "$source_dir/masscan"
test -x "$source_dir/nuclei"
test -x "$source_dir/httpx"
test -x "$source_dir/web-probe-worker"
test -x "$source_dir/fingerprint-worker"
test -s "$source_dir/ca.crt"
test -f "$source_dir/agent.env"
test -x "$source_dir/cloud-fixture.sh"

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends masscan nmap iproute2 python3 ca-certificates
install -m 0755 "$source_dir/masscan" /usr/local/bin/masscan.next
mv -f /usr/local/bin/masscan.next /usr/local/bin/masscan
install -m 0755 "$source_dir/nuclei" /usr/local/bin/nuclei.next
mv -f /usr/local/bin/nuclei.next /usr/local/bin/nuclei
install -m 0755 "$source_dir/httpx" /usr/local/bin/httpx.next
mv -f /usr/local/bin/httpx.next /usr/local/bin/httpx
for helper in web-probe-worker fingerprint-worker; do
  install -m 0755 "$source_dir/$helper" "/usr/local/bin/$helper.next"
  mv -f "/usr/local/bin/$helper.next" "/usr/local/bin/$helper"
done

install -d -m 0755 "$install_dir"
if [ "$source_dir" != "$install_dir" ]; then
  install -m 0755 "$source_dir/scan-agent" "$install_dir/scan-agent"
  install -m 0755 "$source_dir/agent-bootstrap.sh" "$install_dir/agent-bootstrap.sh"
  install -m 0755 "$source_dir/cloud-fixture.sh" "$install_dir/cloud-fixture.sh"
  install -m 0644 "$source_dir/ca.crt" "$install_dir/ca.crt"
  install -m 0600 "$source_dir/agent.env" "$install_dir/agent.env"
  cp -R "$source_dir/licenses" "$install_dir/"
fi
chmod 0600 "$install_dir/agent.env"
test -s "$install_dir/ca.crt"
grep -Eq '^AGENT_CONTROL_URL=https://' "$install_dir/agent.env"
nmap --version > "$install_dir/nmap-version.txt"
test -s /usr/share/nmap/nmap-service-probes
fingerprint-worker --bundle > "$install_dir/fingerprint-bundle.txt"

metadata=$(/usr/bin/python3 <<'PY'
import time
import urllib.request

base = "http://100.100.100.200/latest"
token = ""
try:
    request = urllib.request.Request(base + "/api/token", method="PUT")
    request.add_header("X-aliyun-ecs-metadata-token-ttl-seconds", "21600")
    with urllib.request.urlopen(request, timeout=2) as response:
        token = response.read(4096).decode().strip()
except Exception:
    pass

def get(path, required):
    for _ in range(5):
        try:
            request = urllib.request.Request(base + "/meta-data/" + path)
            if token:
                request.add_header("X-aliyun-ecs-metadata-token", token)
            with urllib.request.urlopen(request, timeout=2) as response:
                return response.read(4096).decode().strip().replace("\n", "")
        except Exception:
            time.sleep(1)
    if required:
        raise SystemExit("required ECS instance metadata is unavailable")
    return ""

print(get("instance-id", True))
print(get("zone-id", False))
PY
)
instance_id=$(printf '%s\n' "$metadata" | sed -n '1p')
zone_id=$(printf '%s\n' "$metadata" | sed -n '2p')
test -n "$instance_id"

env_tmp=$(mktemp)
trap 'rm -f "$env_tmp"' EXIT
sed '/^AGENT_INSTANCE_ID=/d;/^AGENT_AZ=/d;/^AGENT_CA_FILE=/d' "$install_dir/agent.env" > "$env_tmp"
{
  printf 'AGENT_INSTANCE_ID=%s\n' "$instance_id"
  printf 'AGENT_AZ=%s\n' "$zone_id"
  printf 'AGENT_CA_FILE=%s\n' "$install_dir/ca.crt"
} >> "$env_tmp"
install -m 0600 "$env_tmp" "$install_dir/agent.env"
rm -f "$env_tmp"
trap - EXIT

fixture_enabled=$(sed -n 's/^AGENT_VALIDATION_FIXTURE=//p' "$install_dir/agent.env" | tail -n 1 | tr -d "'\"")
case "$fixture_enabled" in
  1|true|TRUE|yes|YES)
    AGENT_VALIDATION_FIXTURE=true "$install_dir/cloud-fixture.sh"
    ;;
  *)
    rm -f "$install_dir/fixture.env" /etc/systemd/system/scan-agent.service.d/validation-fixture.conf
    ;;
esac

# Bound the optional installer after required tools and instance identity are
# ready. Kill its entire process group at the deadline: TERM plus kill-after
# can leave grandchildren behind if the installer exits before the grace ends.
browser_status=0
browser_install_timeout=${SCAN_BROWSER_INSTALL_TIMEOUT:-15m}
timeout --signal=KILL "$browser_install_timeout" "$source_dir/browser/install.sh" "$source_dir/browser" || browser_status=$?
if [ "$browser_status" -ne 0 ]; then
  rm -f /var/lib/shen-browser-runtime.ready
  if [ "$browser_status" -eq 137 ]; then
    printf '%s\n' '{"browser_ready":false,"stage":"bootstrap-timeout","required_version":"","installed_version":""}' > /var/lib/shen-browser-install-status.json
    chmod 0644 /var/lib/shen-browser-install-status.json
  fi
  printf '%s\n' 'Browser setup unavailable; Agent and ordinary scanning will continue. See /var/lib/shen-browser-install-status.json.' >&2
fi

cat > /etc/systemd/system/scan-agent.service <<'UNIT'
[Unit]
Description=Scan Platform Worker Agent
After=network-online.target scan-fixture.service
Wants=network-online.target shen-browser-network.service
After=shen-browser-network.service

[Service]
Type=simple
CacheDirectory=scan-agent
Environment=HOME=/root
Environment=XDG_CACHE_HOME=/var/cache/scan-agent
Environment=FINGERPRINT_CACHE_DIR=/var/cache/scan-agent
EnvironmentFile=/opt/scan-agent/agent.env
EnvironmentFile=-/opt/scan-agent/fixture.env
Environment=WEB_BROWSER_EXECUTABLE=/usr/local/libexec/shen-browser-chrome
ExecStart=/opt/scan-agent/scan-agent
KillMode=control-group
TimeoutStopSec=5
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable scan-agent.service
systemctl restart scan-agent.service

