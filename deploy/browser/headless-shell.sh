#!/bin/sh
# Explicit optional renderer; use exactly the Chrome UID/firewall boundary.
set -eu
test "$(id -u)" -eq 0
base=/usr/local/lib/shen-headless-shell
binary=$base/chrome-headless-shell
test -f /var/lib/shen-headless-shell-runtime.ready
test ! -L /var/lib/shen-headless-shell-runtime.ready
test "$(stat -c %u /var/lib/shen-headless-shell-runtime.ready)" -eq 0
test -x "$binary"
test ! -L "$binary"
test "$(stat -c %u "$binary")" -eq 0
test -z "$(find "$base" \( ! -uid 0 -o -perm /022 -o -type l \) -print -quit)"
(cd "$base" && sha256sum --status -c runtime.sha256)
/usr/local/libexec/shen-browser-network --check
uid=$(id -u shen-browser)
test "$uid" -gt 0
if [ "$#" -eq 1 ] && [ "$1" = --shen-browser-isolation-check ]; then
  printf '{"isolation":"uid-firewall-v1","uid":%s,"verified":true,"cdp_port":19222}\n' "$uid"
  exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = --version ]; then
  exec /usr/sbin/runuser -u shen-browser -- /usr/bin/env -i PATH=/usr/bin:/bin "$binary" --version
fi
profile=
port=
address=
for argument in "$@"; do
  case "$argument" in
    --no-sandbox*|--disable-setuid-sandbox*|--disable-web-security*) exit 1 ;;
    --user-data-dir=*) test -z "$profile"; profile=${argument#--user-data-dir=} ;;
    --remote-debugging-port=*) test -z "$port"; port=${argument#--remote-debugging-port=} ;;
    --remote-debugging-address=*) test -z "$address"; address=${argument#--remote-debugging-address=} ;;
  esac
done
test "$port" = 19222
test "$address" = 127.0.0.1
case "$profile" in /*/shen-browser-*) ;; *) exit 1 ;; esac
test -d "$profile"
test ! -L "$profile"
test "$(readlink -f "$profile")" = "$profile"
owner=$(stat -c %u "$profile")
test "$owner" -eq 0 -o "$owner" -eq "$uid"
chmod 0700 "$profile"
chown shen-browser:shen-browser "$profile"
exec /usr/sbin/runuser -u shen-browser -- /usr/bin/env -i HOME="$profile" TMPDIR="$profile" PATH=/usr/bin:/bin /usr/bin/nice -n 10 "$binary" "$@"
