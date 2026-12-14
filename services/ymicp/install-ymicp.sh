#!/usr/bin/env bash
# Install YMICP (third_party/ICP_Query plus workbench patches) as a host
# process managed by systemd. This does not modify upstream or patch files.
#
# Default layout matches Dockerfile.ymicp:
#   /opt/ymicp/                  <- src/python
#   /opt/ymicp/{config.yml,templates,static}
#   /opt/ymicp/{ymicp.py,routes/query_routes.py,routes/batch_routes.py,...}
#   /opt/ymicp/venv              <- Python virtualenv
#
# Run as root for the normal install:
#   sudo scripts/install-ymicp.sh
#
# Idempotent: re-running updates app files, keeps an existing config.yml and
# /etc/default/ymicp, reinstalls dependencies only when requirements change,
# then restarts ymicp.
set -Eeuo pipefail
# Git checkouts and root shells sometimes use 0077; service files must remain
# readable by the unprivileged ymicp user. Sensitive config is tightened below.
umask 0022

YMICP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ICW_ROOT="$(cd -- "${YMICP_ROOT}/../icw" && pwd)"
APP_DIR="${YMICP_APP_DIR:-/opt/ymicp}"
VENV_DIR="${YMICP_VENV_DIR:-}"
SERVICE_NAME="${YMICP_SERVICE_NAME:-ymicp}"
SERVICE_USER="${YMICP_USER:-ymicp}"
SERVICE_GROUP=""
ENV_FILE="${YMICP_ENV_FILE:-/etc/default/ymicp}"
UNIT_PATH="${YMICP_UNIT_FILE:-/etc/systemd/system/${SERVICE_NAME}.service}"
MANAGE_SYSTEMD="${YMICP_SYSTEMD:-1}"
INSTALL_PACKAGES="${YMICP_INSTALL_PACKAGES:-1}"
START_SERVICE="${YMICP_START:-1}"
PYTHON_BIN="${YMICP_PYTHON:-}"
REQUIREMENTS="$YMICP_ROOT/requirements-ymicp.txt"

usage() {
    cat <<'EOF'
Usage: install-ymicp.sh [options]

Options:
  --app-dir DIR       application directory (default /opt/ymicp)
  --venv-dir DIR      virtualenv directory (default APP_DIR/venv)
  --user USER         service user (default ymicp)
  --python PATH       Python >= 3.11 interpreter (default: python3.12/3.11/3)
  --no-systemd        install files only; do not create user/unit or start
  --no-packages       skip apt package installation
  --no-start          install/enable the unit but do not restart it now
  -h, --help          show this help

Environment:
  YMICP_APP_DIR, YMICP_VENV_DIR, YMICP_USER, YMICP_PYTHON,
  YMICP_SYSTEMD=0, YMICP_INSTALL_PACKAGES=0, YMICP_START=0,
  YMICP_FORCE_DEPS=1, YMICP_HEALTH_URL=http://127.0.0.1:16181/
EOF
}

log() { printf '[ymicp-install] %s\n' "$*"; }
warn() { printf '[ymicp-install] WARNING: %s\n' "$*" >&2; }
die() { printf '[ymicp-install] ERROR: %s\n' "$*" >&2; exit 1; }

trap 'printf "[ymicp-install] failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR

while (($#)); do
    case "$1" in
        --app-dir) APP_DIR="${2:?missing value for --app-dir}"; shift 2 ;;
        --venv-dir) VENV_DIR="${2:?missing value for --venv-dir}"; shift 2 ;;
        --user) SERVICE_USER="${2:?missing value for --user}"; shift 2 ;;
        --python) PYTHON_BIN="${2:?missing value for --python}"; shift 2 ;;
        --no-systemd) MANAGE_SYSTEMD=0; shift ;;
        --no-packages) INSTALL_PACKAGES=0; shift ;;
        --no-start) START_SERVICE=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1 (use --help)" ;;
    esac
done

if [[ -z "$VENV_DIR" ]]; then
    VENV_DIR="$APP_DIR/venv"
fi
[[ "$APP_DIR" == /* ]] || die "--app-dir must be an absolute path"
[[ "$VENV_DIR" == /* ]] || die "--venv-dir must be an absolute path"
[[ "$VENV_DIR" != "/" ]] || die "refusing to use / as venv dir"

if [[ "$MANAGE_SYSTEMD" == "1" && $EUID -ne 0 ]]; then
    die "systemd installation needs root; re-run with sudo or pass --no-systemd for a file-only install"
fi

select_python() {
    local candidate path
    local -a candidates=()
    if [[ -n "$PYTHON_BIN" ]]; then
        candidates=("$PYTHON_BIN")
    else
        candidates=(python3.12 python3.11 python3)
    fi
    for candidate in "${candidates[@]}"; do
        path="$(command -v "$candidate" 2>/dev/null || true)"
        [[ -n "$path" ]] || continue
        if "$path" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
            printf '%s\n' "$path"
            return 0
        fi
        warn "$path is older than Python 3.11; skipped"
    done
    return 1
}

PYTHON="$(select_python || true)"
if [[ -z "$PYTHON" ]]; then
    die "Python >= 3.11 is required (YMICP uses asyncio.timeout). Install python3.12 and pass --python /path/to/python3.12, or set YMICP_PYTHON."
fi
PYTHON_VERSION="$("$PYTHON" -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
log "using $PYTHON (Python $PYTHON_VERSION)"

# --- packages ------------------------------------------------------------
if [[ "$INSTALL_PACKAGES" == "1" ]]; then
    if [[ $EUID -eq 0 ]] && command -v apt-get >/dev/null 2>&1; then
        log "installing build/runtime packages (gcc, Python headers, venv)"
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            ca-certificates curl gcc libc6-dev python3 python3-venv python3-dev
        # Matching dev/venv packages are needed when the selected interpreter
        # is not the distro default (e.g. python3.12 on Ubuntu 22.04).
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            "python${PYTHON_VERSION}-dev" "python${PYTHON_VERSION}-venv" >/dev/null 2>&1 || true
    elif [[ $EUID -eq 0 ]]; then
        warn "apt-get not found; install gcc and Python $PYTHON_VERSION development headers manually"
    else
        warn "not root; skipping apt. quickjs normally has wheels, otherwise install gcc and Python headers."
    fi
fi

# --- service user --------------------------------------------------------
if [[ "$MANAGE_SYSTEMD" == "1" ]]; then
    if ! getent group "$SERVICE_USER" >/dev/null; then
        groupadd --system "$SERVICE_USER"
    fi
    if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
        useradd --system --gid "$SERVICE_USER" --home-dir "$APP_DIR" \
            --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
    fi
    SERVICE_GROUP="$(id -gn "$SERVICE_USER")"
else
    SERVICE_GROUP="$(id -gn)"
fi

# --- application files ---------------------------------------------------
log "installing application files into $APP_DIR"
install -d -m 0755 "$APP_DIR"
cp -a "$YMICP_ROOT/third_party/ICP_Query/src/python/." "$APP_DIR/"
install -d "$APP_DIR/templates" "$APP_DIR/static" "$APP_DIR/routes"
cp -a "$YMICP_ROOT/third_party/ICP_Query/templates/." "$APP_DIR/templates/"
cp -a "$YMICP_ROOT/third_party/ICP_Query/static/." "$APP_DIR/static/"

# Keep the pristine file for reference, but preserve an operator-edited
# config.yml across re-installs. The retry adjustment and loopback bind are enforced.
install -m 0644 "$YMICP_ROOT/third_party/ICP_Query/config.yml" "$APP_DIR/config.yml.dist"
if [[ ! -f "$APP_DIR/config.yml" ]]; then
    install -m 0644 "$YMICP_ROOT/third_party/ICP_Query/config.yml" "$APP_DIR/config.yml"
fi
sed -i 's/^[[:space:]]*host:[[:space:]]*0\.0\.0\.0[[:space:]]*$/  host: 127.0.0.1/' "$APP_DIR/config.yml"
sed -i 's/retry_times: 10/retry_times: 3/' "$APP_DIR/config.yml"
if grep -qE '^[[:space:]]*retry_times:[[:space:]]*10[[:space:]]*$' "$APP_DIR/config.yml"; then
    die "failed to set captcha.retry_times to 3 in $APP_DIR/config.yml"
fi

install -m 0644 "$YMICP_ROOT/ymicp_jsl.py" "$APP_DIR/ymicp_jsl.py"
install -m 0644 "$YMICP_ROOT/ymicp_patched.py" "$APP_DIR/ymicp.py"
install -m 0644 "$YMICP_ROOT/query_routes_patched.py" "$APP_DIR/routes/query_routes.py"
install -m 0644 "$YMICP_ROOT/batch_routes_patched.py" "$APP_DIR/routes/batch_routes.py"
install -m 0644 "$ICW_ROOT/app/icp_budget.py" "$APP_DIR/icp_budget.py"
install -m 0644 "$YMICP_ROOT/ymicp_icp_budget.py" "$APP_DIR/ymicp_icp_budget.py"

# cp -a preserves the checkout mode. Files checked out under umask 0077 are
# 0600 and would be unreadable to the ymicp service user, so normalize the
# application tree. Only config.yml is kept group-readable.
chmod 0755 "$APP_DIR"
chmod -R a+rX "$APP_DIR"
chmod 0640 "$APP_DIR/config.yml"

# --- virtualenv ----------------------------------------------------------
if [[ -x "$VENV_DIR/bin/python" ]]; then
    if ! "$VENV_DIR/bin/python" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
        warn "existing venv uses Python < 3.11; recreating $VENV_DIR"
        rm -rf -- "$VENV_DIR"
    fi
fi
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
    log "creating virtualenv at $VENV_DIR"
    "$PYTHON" -m venv "$VENV_DIR"
fi

REQ_HASH="$(sha256sum "$REQUIREMENTS" | awk '{print $1}')"
REQ_MARKER="$VENV_DIR/.ymicp-requirements.sha256"
if [[ "${YMICP_FORCE_DEPS:-0}" != "1" && -f "$REQ_MARKER" && "$(cat "$REQ_MARKER")" == "$REQ_HASH" ]]; then
    log "Python requirements unchanged; skipping pip install"
else
    log "installing Python requirements (quickjs may compile; needs gcc + headers)"
    "$VENV_DIR/bin/python" -m pip install --no-cache-dir --disable-pip-version-check \
        --requirement "$REQUIREMENTS"
    printf '%s\n' "$REQ_HASH" > "$REQ_MARKER"
fi

# A venv created under umask 0077 has 0700 directories (and pip metadata may be
# 0600). Make it readable/executable for the service user without making
# anything writable by group/other.
chmod -R a+rX "$VENV_DIR"

# --- ownership -----------------------------------------------------------
if [[ "$MANAGE_SYSTEMD" == "1" && $EUID -eq 0 ]]; then
    chown -R -h root:root "$APP_DIR"
    chown -R -h root:root "$VENV_DIR" 2>/dev/null || true
    # YMICP's upstream Database() writes icp_history.db relative to the working
    # directory, so the app directory needs group write for the service user.
    # Source files stay root-owned 0644; sticky prevents deleting them.
    chown root:"$SERVICE_GROUP" "$APP_DIR"
    chmod 1775 "$APP_DIR" 2>/dev/null || chmod 0775 "$APP_DIR"
    install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 0750 "$APP_DIR/logs"
    # The upstream config UI can rewrite config.yml; the service user owns it.
    chown "$SERVICE_USER:$SERVICE_GROUP" "$APP_DIR/config.yml"
    chmod 0640 "$APP_DIR/config.yml"
    if [[ -f "$APP_DIR/icp_history.db" ]]; then
        chown "$SERVICE_USER:$SERVICE_GROUP" "$APP_DIR/icp_history.db"
        chmod 0640 "$APP_DIR/icp_history.db"
    fi
fi

# --- systemd unit and environment file ----------------------------------
if [[ "$MANAGE_SYSTEMD" == "1" ]]; then
    log "installing systemd unit $UNIT_PATH"
    UNIT_TMP="$(mktemp)"
    sed \
        -e "s|/opt/ymicp/venv|$VENV_DIR|g" \
        -e "s|/opt/ymicp|$APP_DIR|g" \
        -e "s|^User=ymicp$|User=$SERVICE_USER|" \
        -e "s|^Group=ymicp$|Group=$SERVICE_GROUP|" \
        -e "s|/etc/default/ymicp|$ENV_FILE|g" \
        "$YMICP_ROOT/ymicp.service" > "$UNIT_TMP"
    install -m 0644 "$UNIT_TMP" "$UNIT_PATH"
    rm -f -- "$UNIT_TMP"

    if [[ ! -f "$ENV_FILE" ]]; then
        install -d -m 0755 "$(dirname "$ENV_FILE")"
        install -m 0640 -o root -g "$SERVICE_GROUP" \
            "$YMICP_ROOT/ymicp.default" "$ENV_FILE"
        log "created $ENV_FILE (edit it, then systemctl restart $SERVICE_NAME)"
    else
        chown root:"$SERVICE_GROUP" "$ENV_FILE" 2>/dev/null || true
        chmod 0640 "$ENV_FILE" 2>/dev/null || true
        log "keeping existing $ENV_FILE"
    fi

    systemctl daemon-reload
    systemctl enable "$SERVICE_NAME" >/dev/null

    if [[ "$START_SERVICE" == "1" ]]; then
        log "restarting $SERVICE_NAME"
        systemctl restart "$SERVICE_NAME"
        HEALTH_URL="${YMICP_HEALTH_URL:-http://127.0.0.1:16181/}"
        healthy=0
        for _ in $(seq 1 30); do
            if curl -fsS --noproxy '*' --max-time 2 "$HEALTH_URL" >/dev/null 2>&1; then
                healthy=1
                break
            fi
            sleep 1
        done
        if [[ "$healthy" != "1" ]]; then
            systemctl --no-pager --full status "$SERVICE_NAME" || true
            journalctl -u "$SERVICE_NAME" -n 50 --no-pager || true
            die "$SERVICE_NAME did not answer $HEALTH_URL; inspect journalctl -u $SERVICE_NAME"
        fi
        log "service is healthy at $HEALTH_URL"
    fi
else
    log "file-only install complete; start with:"
    printf '  %s/bin/python -u %s/icpApi.py\n' "$VENV_DIR" "$APP_DIR"
fi

log "app dir:  $APP_DIR"
log "venv:     $VENV_DIR"
log "entry:    $VENV_DIR/bin/python -u $APP_DIR/icpApi.py"
if [[ "$MANAGE_SYSTEMD" == "1" ]]; then
    log "unit:     $UNIT_PATH"
    log "env file: $ENV_FILE"
    log "logs:     journalctl -u $SERVICE_NAME -f"
fi
