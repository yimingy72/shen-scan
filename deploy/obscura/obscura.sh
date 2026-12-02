#!/bin/sh
# Same UID network boundary as Chrome; no direct Obscura target/DNS sockets.
set -eu
test "$(id -u)" -eq 0
base=/usr/local/lib/shen-obscura
test -f /var/lib/shen-obscura-runtime.ready
test ! -L /var/lib/shen-obscura-runtime.ready
test "$(stat -c %u /var/lib/shen-obscura-runtime.ready)" -eq 0
/usr/local/libexec/shen-browser-network --check
uid=$(id -u shen-browser)
test "$uid" -gt 0
(cd "$base" && sha256sum --status -c obscura.sha256)
if [ "$#" -eq 1 ] && [ "$1" = --shen-browser-isolation-check ]; then
  printf '{"isolation":"uid-firewall-v1","uid":%s,"verified":true,"cdp_port":19222}\n' "$uid"
  exit 0
fi
profile=
for argument in "$@"; do
  case "$argument" in
    --user-data-dir=*) test -z "$profile"; profile=${argument#--user-data-dir=} ;;
  esac
done
case "$profile" in /tmp/shen-browser-*) ;; *) exit 1 ;; esac
test -d "$profile"
test ! -L "$profile"
test "$(readlink -f "$profile")" = "$profile"
owner=$(stat -c %u "$profile")
test "$owner" -eq 0 -o "$owner" -eq "$uid"
chmod 0700 "$profile"
chown shen-browser:shen-browser "$profile"
# No credentials/proxy overrides or persisted home from the Agent reach V8.
exec /usr/sbin/runuser -u shen-browser -- /usr/bin/env -i HOME="$profile" TMPDIR="$profile" PATH=/usr/bin:/bin /usr/bin/nice -n 10 /usr/bin/python3 "$base/launch.py" "$@"
