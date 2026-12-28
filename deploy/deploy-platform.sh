#!/usr/bin/env bash
set -euo pipefail

# Shen-Scan 控制面与本机 Worker 一键部署 / 原地升级脚本（幂等、零云环境变量）
# 默认在 Linux amd64 + root/systemd 环境下同时部署控制面 (scan-platform.service)
# 与本机扫描节点 (scan-agent.service + 工具链 + Chrome 隔离运行环境)。
# 部署完成后直接打开浏览器登录平台 -> Workers，即可使用本机节点或配置阿里云弹性节点。

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

HOST=""
INSTALL_DIR="/opt/scan-platform"
RELEASE_DIR="${REPO_DIR}/bin/release"
WEB_DIST_DIR="${REPO_DIR}/web/dist"
LISTEN_ADDR=":8443"
DATABASE_URL=""
SERVICE_NAME="scan-platform"
AGENT_SERVICE_NAME="scan-agent"
SERVICE_USER="scanplatform"
CUSTOM_TLS_CERT=""
CUSTOM_TLS_KEY=""
CUSTOM_CA_FILE=""
SKIP_SYSTEMD=0
SKIP_DB=0
SKIP_LOCAL_AGENT=0
SKIP_LOCAL_BROWSER=0
WITHOUT_ICW=0
WITH_ICW=0
NO_START=0
LOCAL_AGENT_DEPLOYED=0
LOCAL_BROWSER_STATUS="skipped"
ICW_DEPLOYED=0
ICW_PYTHON_BIN=""
ICW_STATUS="skipped"

usage() {
  cat <<'EOF'
用法: deploy/deploy-platform.sh [选项]

选项:
  --host <IP或域名>        控制面公网 IP 或域名（用于生成自签名 TLS SAN 及展示访问地址）
  --install-dir <目录>     安装目录（默认: /opt/scan-platform）
  --release-dir <目录>     发布产物目录（默认: <repo>/bin/release）
  --web-dist <目录>        前端构建产物目录（默认: <repo>/web/dist）
  --listen-addr <地址>     监听地址（默认: :8443）
  --database-url <URL>     PostgreSQL 连接串（首次安装未指定时自动使用 compose 启动本地库）
  --service-name <名称>    systemd 服务名（默认: scan-platform）
  --user <用户名>          运行服务的系统用户（默认: scanplatform）
  --tls-cert <路径>        使用已有 TLS 证书（需与 --tls-key 同时指定）
  --tls-key <路径>         使用已有 TLS 私钥
  --ca-file <路径>         使用已有公开 CA 证书（用于 Worker 信任控制面）
  --skip-db                不自动拉起 deploy/compose.yaml PostgreSQL
  --skip-local-agent       仅部署控制面，不在本机安装 scan-agent.service
  --skip-local-browser     安装本机 scan-agent，但跳过 Chrome 与网络隔离安装
  --without-icw            跳过信息收集工作台（ICW API/Worker 与 YMICP）部署
  --with-icw               强制部署信息收集工作台（缺少 Python >= 3.11 / venv 时直接报错）
  --skip-systemd           仅部署文件、证书与运行配置，不安装或重启 systemd 服务
  --no-start               安装 systemd 单元但不立即启动服务
  -h, --help               显示本帮助信息

说明:
  - 首次安装会自动生成 CA/TLS、公开 CA（downloads/shen-scan-ca.crt）和精简 runtime.env。
  - 默认在 Linux amd64 + root/systemd 环境下同时安装本机 scan-agent.service 与 Chrome 隔离环境
    （默认超时 SCAN_BROWSER_INSTALL_TIMEOUT=15m；浏览器安装失败或超时时降级警告，不影响控制面与基础扫描）。
  - 本机 Agent 安装按以下顺序查找产物：
      1. <release-dir>/scan-agent-linux-amd64.tar.gz
      2. <install-dir>/downloads/scan-agent-linux-amd64.tar.gz
      3. 本地构建产物（bin/scan-agent、bin/web-probe-worker、bin/fingerprint-worker 及可选工具）
  - 原地升级会完整保留已有 runtime.env、agent.env、令牌、TLS/CA 证书、云凭据密钥、Worker 维护状态与数据库数据。
  - 全程无需设置 SCAN_CLOUD_* / SCAN_POOL_ID / SCAN_AGENT_PACKAGE_* 环境变量；
    部署完成后直接进入平台 UI -> Workers，即可启用本机节点或填写阿里云 AK/SK。
EOF
}

log() {
  printf '[deploy] %s\n' "$*"
}

warn() {
  printf '[deploy][WARN] %s\n' "$*" >&2
}

die() {
  printf '[deploy][ERROR] %s\n' "$*" >&2
  exit 1
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "缺少必需命令: $1"
}

validate_public_ca() {
  local file="$1"
  [[ -s "$file" ]] || die "公开 CA 文件不存在或为空: $file"
  grep -q 'BEGIN CERTIFICATE' "$file" || die "公开 CA 文件缺少 PEM 证书内容: $file"
  if grep -q 'PRIVATE KEY' "$file"; then
    die "安全校验失败：公开 CA 文件绝不能包含私钥: $file"
  fi
}

is_ipv4() {
  [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]
}

is_ipv6() {
  [[ "$1" == *:* ]]
}

random_hex() {
  local bytes="${1:-32}"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  else
    od -An -tx1 -N "$bytes" /dev/urandom | tr -d ' \n'
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --host)
        [[ $# -ge 2 ]] || die "--host 需要参数"
        HOST="$2"
        shift 2
        ;;
      --install-dir)
        [[ $# -ge 2 ]] || die "--install-dir 需要参数"
        INSTALL_DIR="$2"
        shift 2
        ;;
      --release-dir)
        [[ $# -ge 2 ]] || die "--release-dir 需要参数"
        RELEASE_DIR="$2"
        shift 2
        ;;
      --web-dist)
        [[ $# -ge 2 ]] || die "--web-dist 需要参数"
        WEB_DIST_DIR="$2"
        shift 2
        ;;
      --listen-addr)
        [[ $# -ge 2 ]] || die "--listen-addr 需要参数"
        LISTEN_ADDR="$2"
        shift 2
        ;;
      --database-url)
        [[ $# -ge 2 ]] || die "--database-url 需要参数"
        DATABASE_URL="$2"
        shift 2
        ;;
      --service-name)
        [[ $# -ge 2 ]] || die "--service-name 需要参数"
        SERVICE_NAME="$2"
        shift 2
        ;;
      --user)
        [[ $# -ge 2 ]] || die "--user 需要参数"
        SERVICE_USER="$2"
        shift 2
        ;;
      --tls-cert)
        [[ $# -ge 2 ]] || die "--tls-cert 需要参数"
        CUSTOM_TLS_CERT="$2"
        shift 2
        ;;
      --tls-key)
        [[ $# -ge 2 ]] || die "--tls-key 需要参数"
        CUSTOM_TLS_KEY="$2"
        shift 2
        ;;
      --ca-file)
        [[ $# -ge 2 ]] || die "--ca-file 需要参数"
        CUSTOM_CA_FILE="$2"
        shift 2
        ;;
      --skip-db)
        SKIP_DB=1
        shift
        ;;
      --skip-local-agent)
        SKIP_LOCAL_AGENT=1
        shift
        ;;
      --skip-local-browser)
        SKIP_LOCAL_BROWSER=1
        shift
        ;;
      --without-icw)
        WITHOUT_ICW=1
        shift
        ;;
      --with-icw)
        WITH_ICW=1
        shift
        ;;
      --skip-systemd)
        SKIP_SYSTEMD=1
        shift
        ;;
      --no-start)
        NO_START=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        die "未知参数: $1（使用 --help 查看帮助）"
        ;;
    esac
  done

  if [[ -n "$CUSTOM_TLS_CERT" || -n "$CUSTOM_TLS_KEY" ]]; then
    [[ -n "$CUSTOM_TLS_CERT" && -n "$CUSTOM_TLS_KEY" ]] || die "--tls-cert 与 --tls-key 必须同时指定"
  fi
  if [[ "$WITHOUT_ICW" -eq 1 && "$WITH_ICW" -eq 1 ]]; then
    die "--without-icw 与 --with-icw 不能同时指定"
  fi
}

detect_default_host() {
  if [[ -n "$HOST" ]]; then
    return
  fi
  local detected=""
  if command -v ip >/dev/null 2>&1; then
    detected="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  fi
  if [[ -z "$detected" ]] && command -v hostname >/dev/null 2>&1; then
    detected="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [[ -n "$detected" ]]; then
    HOST="$detected"
    log "未指定 --host，自动识别本机地址: ${HOST}"
  else
    HOST="127.0.0.1"
    warn "未指定 --host 且无法识别本机公网地址，临时使用 ${HOST}（生产环境建议显式传入 --host <公网IP或域名>）"
  fi
}

ensure_service_user() {
  if [[ "$(id -u)" -ne 0 ]]; then
    SERVICE_USER="$(id -un)"
    return
  fi
  if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    log "创建系统用户: ${SERVICE_USER}"
    if command -v useradd >/dev/null 2>&1; then
      useradd --system --home-dir "$INSTALL_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
    elif command -v adduser >/dev/null 2>&1; then
      adduser --system --group --home "$INSTALL_DIR" --no-create-home "$SERVICE_USER"
    else
      die "无法创建用户 ${SERVICE_USER}，请手动创建后重试"
    fi
  fi
}

prepare_directories() {
  log "准备安装目录: ${INSTALL_DIR}"
  install -d -m 0755 \
    "$INSTALL_DIR" \
    "$INSTALL_DIR/downloads" \
    "$INSTALL_DIR/web" \
    "$INSTALL_DIR/tools"
  if [[ "$SKIP_LOCAL_AGENT" -eq 0 ]]; then
    install -d -m 0755 "$INSTALL_DIR/agent" "$INSTALL_DIR/agent/bin"
  fi
  install -d -m 0750 "$INSTALL_DIR/tls"
  install -d -m 0700 "$INSTALL_DIR/data" "$INSTALL_DIR/backups"
}

prepare_tls_and_ca() {
  local ca_key="${INSTALL_DIR}/tls/ca.key"
  local ca_crt="${INSTALL_DIR}/tls/ca.crt"
  local srv_key="${INSTALL_DIR}/tls/server.key"
  local srv_crt="${INSTALL_DIR}/tls/server.crt"
  local pub_ca="${INSTALL_DIR}/downloads/shen-scan-ca.crt"

  if [[ -n "$CUSTOM_TLS_CERT" ]]; then
    log "安装指定的 TLS 证书与密钥"
    install -m 0644 "$CUSTOM_TLS_CERT" "$srv_crt"
    install -m 0600 "$CUSTOM_TLS_KEY" "$srv_key"
    if [[ -n "$CUSTOM_CA_FILE" ]]; then
      validate_public_ca "$CUSTOM_CA_FILE"
      install -m 0644 "$CUSTOM_CA_FILE" "$ca_crt"
    else
      validate_public_ca "$CUSTOM_TLS_CERT"
      install -m 0644 "$CUSTOM_TLS_CERT" "$ca_crt"
    fi
  elif [[ -s "$ca_crt" && -s "$srv_crt" && -s "$srv_key" ]]; then
    log "保留已有 CA 与 TLS 证书（原地升级）"
    validate_public_ca "$ca_crt"
  else
    require_cmd openssl
    log "首次安装：自动生成控制面 Root CA 与服务端 TLS 证书（Host: ${HOST}）"
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "${tmp_dir:-}"; trap - RETURN' RETURN

    local san_entries="IP:127.0.0.1,DNS:localhost"
    if [[ -n "$HOST" && "$HOST" != "127.0.0.1" && "$HOST" != "localhost" ]]; then
      if is_ipv4 "$HOST" || is_ipv6 "$HOST"; then
        san_entries="${san_entries},IP:${HOST}"
      else
        san_entries="${san_entries},DNS:${HOST}"
      fi
    fi

    cat > "${tmp_dir}/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no

[dn]
CN = Shen-Scan Platform Root CA

[v3_ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
EOF

    cat > "${tmp_dir}/server.cnf" <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no

[dn]
CN = ${HOST}

[v3_req]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = ${san_entries}
EOF

    openssl genrsa -out "${tmp_dir}/ca.key" 4096 2>/dev/null
    openssl req -x509 -new -nodes -key "${tmp_dir}/ca.key" -sha256 -days 3650 \
      -config "${tmp_dir}/ca.cnf" -out "${tmp_dir}/ca.crt"

    openssl genrsa -out "${tmp_dir}/server.key" 2048 2>/dev/null
    openssl req -new -key "${tmp_dir}/server.key" -config "${tmp_dir}/server.cnf" -out "${tmp_dir}/server.csr"
    openssl x509 -req -in "${tmp_dir}/server.csr" -CA "${tmp_dir}/ca.crt" -CAkey "${tmp_dir}/ca.key" \
      -CAcreateserial -out "${tmp_dir}/server.crt" -days 1095 -sha256 \
      -extfile "${tmp_dir}/server.cnf" -extensions v3_req 2>/dev/null

    install -m 0600 "${tmp_dir}/ca.key" "$ca_key"
    install -m 0644 "${tmp_dir}/ca.crt" "$ca_crt"
    install -m 0600 "${tmp_dir}/server.key" "$srv_key"
    install -m 0644 "${tmp_dir}/server.crt" "$srv_crt"
  fi

  validate_public_ca "$ca_crt"
  install -m 0644 "$ca_crt" "$pub_ca"
  log "公开 CA 已同步至 ${pub_ca}"
}

ensure_postgres() {
  if [[ -n "$DATABASE_URL" || "$SKIP_DB" -eq 1 ]]; then
    return
  fi
  local pg_env="${INSTALL_DIR}/postgres.env"
  local pg_password=""
  if [[ -f "$pg_env" ]]; then
    pg_password="$(awk -F= '/^POSTGRES_PASSWORD=/{sub(/^[^=]*=/,""); print; exit}' "$pg_env")"
  fi
  if [[ -z "$pg_password" ]]; then
    pg_password="$(random_hex 24)"
    umask 077
    printf 'POSTGRES_PASSWORD=%s\n' "$pg_password" > "$pg_env"
    chmod 0600 "$pg_env"
  fi
  DATABASE_URL="postgres://scanner:${pg_password}@127.0.0.1:15439/scanner?sslmode=disable"

  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && [[ -f "${REPO_DIR}/deploy/compose.yaml" ]]; then
    log "启动或检查本地 PostgreSQL（deploy/compose.yaml）"
    POSTGRES_PASSWORD="$pg_password" docker compose -f "${REPO_DIR}/deploy/compose.yaml" up -d postgres
    local i
    for i in $(seq 1 30); do
      if POSTGRES_PASSWORD="$pg_password" docker compose -f "${REPO_DIR}/deploy/compose.yaml" exec -T postgres pg_isready -U scanner -d scanner >/dev/null 2>&1; then
        log "PostgreSQL 已就绪"
        return
      fi
      sleep 1
    done
    warn "等待 PostgreSQL 就绪超时，请检查 docker compose 日志"
  else
    warn "未检测到 docker compose；请在 ${INSTALL_DIR}/runtime.env 中确认 DATABASE_URL 可访问"
  fi
}

env_has_key() {
  local file="$1"
  local key="$2"
  grep -Eq "^[[:space:]]*${key}=" "$file"
}

env_get_val() {
  local file="$1"
  local key="$2"
  awk -F= -v k="$key" '$1 == k {sub(/^[^=]*=/, ""); print; exit}' "$file"
}

env_upsert() {
  local file="$1"
  local key="$2"
  local val="$3"
  local tmp
  tmp="$(mktemp)"
  if [[ -f "$file" ]]; then
    awk -F= -v k="$key" '$1 != k {print}' "$file" > "$tmp"
  fi
  printf '%s=%s\n' "$key" "$val" >> "$tmp"
  chmod 0600 "$tmp"
  mv "$tmp" "$file"
}

ensure_trailing_newline() {
  local file="$1"
  if [[ -s "$file" ]]; then
    local last_byte
    last_byte="$(tail -c 1 "$file" | od -An -tx1 | tr -d ' \n')"
    if [[ "$last_byte" != "0a" ]]; then
      printf '\n' >> "$file"
    fi
  fi
}

write_admin_credentials_file() {
  local admin_user="$1" admin_password="$2"
  local cred_file="${INSTALL_DIR}/admin-credentials"
  log "写入初始管理员凭据: ${cred_file}（0600，首次登录后请修改密码）"
  umask 077
  cat > "${cred_file}.next" <<EOF
# Shen-Scan 初始管理员凭据（仅用于首次初始化；登录后建议在平台修改密码）
SCAN_ADMIN_USERNAME=${admin_user}
SCAN_ADMIN_PASSWORD=${admin_password}
EOF
  chmod 0600 "${cred_file}.next"
  mv "${cred_file}.next" "$cred_file"
}

prepare_runtime_env() {
  local env_file="${INSTALL_DIR}/runtime.env"
  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"

  if [[ -f "$env_file" ]]; then
    log "检测到已有 runtime.env，执行非破坏性原地升级保留全部已有配置"
    cp -p "$env_file" "${INSTALL_DIR}/backups/runtime.env.${ts}"
    chmod 0600 "${INSTALL_DIR}/backups/runtime.env.${ts}"

    # 仅补齐缺失的核心路径键，不覆盖用户或历史配置，也不写入任何云环境变量。
    local appended=0
    local pairs=(
      "SCAN_LISTEN_ADDR=${LISTEN_ADDR}"
      "SCAN_TLS_CERT=${INSTALL_DIR}/tls/server.crt"
      "SCAN_TLS_KEY=${INSTALL_DIR}/tls/server.key"
      "SCAN_CONTROL_CA_FILE=${INSTALL_DIR}/tls/ca.crt"
      "SCAN_DOWNLOAD_DIR=${INSTALL_DIR}/downloads"
      "SCAN_STATIC_DIR=${INSTALL_DIR}/web/dist"
    )
    local kv key
    for kv in "${pairs[@]}"; do
      key="${kv%%=*}"
      if ! env_has_key "$env_file" "$key"; then
        if [[ "$appended" -eq 0 ]]; then
          ensure_trailing_newline "$env_file"
        fi
        printf '%s\n' "$kv" >> "$env_file"
        appended=1
      fi
    done
    # 若从旧版令牌部署升级且尚未配置初始管理员密码，则补齐以支持首次库内初始化（已有 DB 账号时不覆盖）。
    if ! env_has_key "$env_file" "SCAN_ADMIN_PASSWORD"; then
      local upg_user="admin" upg_password
      if env_has_key "$env_file" "SCAN_ADMIN_USERNAME"; then
        upg_user="$(env_get_val "$env_file" "SCAN_ADMIN_USERNAME")"
      else
        [[ "$appended" -eq 0 ]] && ensure_trailing_newline "$env_file"
        printf 'SCAN_ADMIN_USERNAME=%s\n' "$upg_user" >> "$env_file"
        appended=1
      fi
      upg_password="$(random_hex 16)"
      [[ "$appended" -eq 0 ]] && ensure_trailing_newline "$env_file"
      printf 'SCAN_ADMIN_PASSWORD=%s\n' "$upg_password" >> "$env_file"
      appended=1
      write_admin_credentials_file "$upg_user" "$upg_password"
    fi
    if [[ "$appended" -eq 1 ]]; then
      log "已补齐缺失的核心配置项到 ${env_file}"
    fi
    chmod 0600 "$env_file"
    FRESH_INSTALL=0
    return
  fi

  FRESH_INSTALL=1
  ensure_postgres
  if [[ -z "$DATABASE_URL" ]]; then
    DATABASE_URL="postgres://scanner:change-me@127.0.0.1:15439/scanner?sslmode=disable"
  fi

  local admin_user admin_password join_token
  admin_user="admin"
  admin_password="$(random_hex 16)"
  join_token="$(random_hex 32)"

  write_admin_credentials_file "$admin_user" "$admin_password"

  log "写入精简核心 ${env_file}（零云环境变量）"
  umask 077
  cat > "${env_file}.next" <<EOF
# Shen-Scan 核心运行配置（零云环境变量：阿里云账号与资源请直接在平台 UI 配置）
DATABASE_URL=${DATABASE_URL}
SCAN_ADMIN_USERNAME=${admin_user}
SCAN_ADMIN_PASSWORD=${admin_password}
SCAN_JOIN_TOKEN=${join_token}
SCAN_LISTEN_ADDR=${LISTEN_ADDR}
SCAN_TLS_CERT=${INSTALL_DIR}/tls/server.crt
SCAN_TLS_KEY=${INSTALL_DIR}/tls/server.key
SCAN_CONTROL_CA_FILE=${INSTALL_DIR}/tls/ca.crt
SCAN_DOWNLOAD_DIR=${INSTALL_DIR}/downloads
SCAN_STATIC_DIR=${INSTALL_DIR}/web/dist
EOF
  chmod 0600 "${env_file}.next"
  mv "${env_file}.next" "$env_file"
}

deploy_artifacts() {
  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"

  # 1. 控制面二进制 scan-server
  local server_bin="${RELEASE_DIR}/scan-server"
  if [[ ! -x "$server_bin" && -x "${REPO_DIR}/bin/scan-server" ]]; then
    server_bin="${REPO_DIR}/bin/scan-server"
  fi
  if [[ -x "$server_bin" ]]; then
    if [[ -f "${INSTALL_DIR}/scan-server" ]]; then
      cp -p "${INSTALL_DIR}/scan-server" "${INSTALL_DIR}/backups/scan-server.${ts}"
    fi
    install -m 0755 "$server_bin" "${INSTALL_DIR}/scan-server.next"
    mv "${INSTALL_DIR}/scan-server.next" "${INSTALL_DIR}/scan-server"
    log "已部署控制面二进制: ${INSTALL_DIR}/scan-server"
  else
    warn "未在 ${RELEASE_DIR} 找到 scan-server 二进制（请先执行构建或传入 --release-dir）"
  fi

  # 2. 指纹校验 helper（可选）
  if [[ -x "${RELEASE_DIR}/tools/fingerprint-worker" ]]; then
    install -m 0755 "${RELEASE_DIR}/tools/fingerprint-worker" "${INSTALL_DIR}/tools/fingerprint-worker.next"
    mv "${INSTALL_DIR}/tools/fingerprint-worker.next" "${INSTALL_DIR}/tools/fingerprint-worker"
    log "已部署工具: ${INSTALL_DIR}/tools/fingerprint-worker"
  fi

  # 3. 前端静态页 web/dist
  if [[ -f "${WEB_DIST_DIR}/index.html" ]]; then
    local stage_web="${INSTALL_DIR}/web/dist.next.${ts}"
    rm -rf "$stage_web"
    mkdir -p "$stage_web"
    cp -a "${WEB_DIST_DIR}/." "$stage_web/"
    if [[ -d "${INSTALL_DIR}/web/dist" ]]; then
      rm -rf "${INSTALL_DIR}/web/dist.prev"
      mv "${INSTALL_DIR}/web/dist" "${INSTALL_DIR}/web/dist.prev"
    fi
    mv "$stage_web" "${INSTALL_DIR}/web/dist"
    rm -rf "${INSTALL_DIR}/web/dist.prev"
    log "已部署前端静态资源: ${INSTALL_DIR}/web/dist"
  else
    warn "未在 ${WEB_DIST_DIR} 找到 index.html（请先在 web/ 执行 npm run build）"
  fi

  # 4. Agent 发布包（放入 downloads/ 后控制面自动扫描并计算缓存 SHA-256）
  local agent_pkg="${RELEASE_DIR}/scan-agent-linux-amd64.tar.gz"
  if [[ -s "$agent_pkg" ]]; then
    install -m 0644 "$agent_pkg" "${INSTALL_DIR}/downloads/scan-agent-linux-amd64.tar.gz.next"
    mv "${INSTALL_DIR}/downloads/scan-agent-linux-amd64.tar.gz.next" "${INSTALL_DIR}/downloads/scan-agent-linux-amd64.tar.gz"
    log "已部署 Agent 发布包: ${INSTALL_DIR}/downloads/scan-agent-linux-amd64.tar.gz（控制面自动识别并计算 SHA-256）"
  else
    warn "未在 ${RELEASE_DIR} 找到 scan-agent-linux-amd64.tar.gz（云 Worker 弹性扩容前请将其放入 ${INSTALL_DIR}/downloads/）"
  fi

  # 5. Masscan 对应源码与许可证（如存在）
  local masscan_src="${REPO_DIR}/bin/masscan/masscan-source-1.3.2-scan-platform.tar.gz"
  if [[ -s "$masscan_src" ]]; then
    install -m 0644 "$masscan_src" "${INSTALL_DIR}/downloads/masscan-source-1.3.2-scan-platform.tar.gz"
  fi
}

fix_ownership() {
  [[ -f "${INSTALL_DIR}/tls/ca.key" ]] && chmod 0600 "${INSTALL_DIR}/tls/ca.key"
  [[ -f "${INSTALL_DIR}/tls/server.key" ]] && chmod 0600 "${INSTALL_DIR}/tls/server.key"
  [[ -f "${INSTALL_DIR}/runtime.env" ]] && chmod 0600 "${INSTALL_DIR}/runtime.env"
  [[ -f "${INSTALL_DIR}/admin-credentials" ]] && chmod 0600 "${INSTALL_DIR}/admin-credentials"
  [[ -f "${INSTALL_DIR}/icw.env" ]] && chmod 0600 "${INSTALL_DIR}/icw.env"
  [[ -f "${INSTALL_DIR}/agent/agent.env" ]] && chmod 0600 "${INSTALL_DIR}/agent/agent.env"
  if [[ "$(id -u)" -ne 0 ]]; then
    return
  fi
  chown -R "root:${SERVICE_USER}" "$INSTALL_DIR/tls"
  chmod 0750 "$INSTALL_DIR/tls"
  [[ -f "${INSTALL_DIR}/tls/ca.key" ]] && chown root:root "${INSTALL_DIR}/tls/ca.key" && chmod 0600 "${INSTALL_DIR}/tls/ca.key"
  [[ -f "${INSTALL_DIR}/tls/server.key" ]] && chown "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/tls/server.key" && chmod 0600 "${INSTALL_DIR}/tls/server.key"
  chown -R "${SERVICE_USER}:${SERVICE_USER}" "$INSTALL_DIR/data"
  chown "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/runtime.env"
  chmod 0600 "${INSTALL_DIR}/runtime.env"
  if [[ -f "${INSTALL_DIR}/admin-credentials" ]]; then
    chown root:root "${INSTALL_DIR}/admin-credentials"
    chmod 0600 "${INSTALL_DIR}/admin-credentials"
  fi
  if [[ -f "${INSTALL_DIR}/icw.env" ]]; then
    chown "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/icw.env"
    chmod 0600 "${INSTALL_DIR}/icw.env"
  fi
  if [[ -f "${INSTALL_DIR}/agent/agent.env" ]]; then
    chown root:root "${INSTALL_DIR}/agent/agent.env"
    chmod 0600 "${INSTALL_DIR}/agent/agent.env"
  fi
}

detect_icw_python() {
  if [[ "$WITHOUT_ICW" -eq 1 ]]; then
    ICW_STATUS="skipped (--without-icw)"
    log "已跳过信息收集工作台（ICW / YMICP）部署（--without-icw）"
    return 1
  fi
  if [[ ! -d "${REPO_DIR}/services/icw/app" || ! -f "${REPO_DIR}/services/icw/requirements.txt" ]]; then
    ICW_STATUS="skipped (services/icw not present)"
    warn "未找到 services/icw，跳过 ICW 与 YMICP 部署"
    return 1
  fi

  local -a candidates=()
  if [[ -n "${ICW_PYTHON:-}" ]]; then
    candidates=("$ICW_PYTHON")
  else
    candidates=(python3.12 python3.11 python3)
  fi

  local cand path
  for cand in "${candidates[@]}"; do
    path="$(command -v "$cand" 2>/dev/null || true)"
    [[ -n "$path" ]] || continue
    if "$path" -c 'import sys, venv, ensurepip; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
      ICW_PYTHON_BIN="$path"
      return 0
    fi
  done

  if [[ "$WITH_ICW" -eq 1 ]]; then
    die "缺少可用的 Python >= 3.11 与 venv/ensurepip 模块（请安装 python3.11+ 与 python3-venv，或通过 ICW_PYTHON 指定路径）"
  fi
  ICW_STATUS="skipped (python3 >= 3.11 with venv unavailable)"
  warn "未检测到可用的 Python >= 3.11 + venv/ensurepip，跳过 ICW 与 YMICP 部署（可安装 python3-venv 后重试，或传入 --without-icw）"
  return 1
}

sync_pip_venv() {
  local python_bin="$1"
  local venv_dir="$2"
  local req_file="$3"
  local marker_name="$4"

  if [[ -x "${venv_dir}/bin/python" ]]; then
    if ! "${venv_dir}/bin/python" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
      warn "已有虚拟环境 ${venv_dir} Python 版本低于 3.11，重建中"
      rm -rf -- "$venv_dir"
    fi
  fi
  if [[ ! -x "${venv_dir}/bin/python" ]]; then
    log "创建 Python 虚拟环境: ${venv_dir}"
    "$python_bin" -m venv "$venv_dir"
  fi

  local req_hash marker_file
  req_hash="$(sha256sum "$req_file" | awk '{print $1}')"
  marker_file="${venv_dir}/${marker_name}"
  if [[ "${ICW_FORCE_DEPS:-0}" != "1" && -f "$marker_file" && "$(cat "$marker_file")" == "$req_hash" ]]; then
    log "Python 依赖未变更，跳过安装 (${venv_dir})"
  else
    log "安装 Python 依赖: ${req_file} -> ${venv_dir}"
    "${venv_dir}/bin/python" -m pip install --no-cache-dir --disable-pip-version-check \
      --requirement "$req_file"
    printf '%s\n' "$req_hash" > "$marker_file"
  fi
  chmod -R a+rX "$venv_dir"
}

deploy_icw_services() {
  if ! detect_icw_python; then
    return 0
  fi

  local icw_src="${REPO_DIR}/services/icw"
  local ymicp_src="${REPO_DIR}/services/ymicp"
  local icw_dir="${INSTALL_DIR}/icw"
  local ymicp_dir="${INSTALL_DIR}/ymicp"

  log "部署 ICW 后端到 ${icw_dir}（Python: ${ICW_PYTHON_BIN}）"
  install -d -m 0755 "$icw_dir"
  rm -rf "${icw_dir}/app.next" "${icw_dir}/migrations.next"
  cp -a "${icw_src}/app" "${icw_dir}/app.next"
  cp -a "${icw_src}/migrations" "${icw_dir}/migrations.next"
  find "${icw_dir}/app.next" -type d -name '__pycache__' -exec rm -rf {} +
  rm -rf "${icw_dir}/app.prev" "${icw_dir}/migrations.prev"
  [[ -d "${icw_dir}/app" ]] && mv "${icw_dir}/app" "${icw_dir}/app.prev"
  [[ -d "${icw_dir}/migrations" ]] && mv "${icw_dir}/migrations" "${icw_dir}/migrations.prev"
  mv "${icw_dir}/app.next" "${icw_dir}/app"
  mv "${icw_dir}/migrations.next" "${icw_dir}/migrations"
  rm -rf "${icw_dir}/app.prev" "${icw_dir}/migrations.prev"
  install -m 0644 "${icw_src}/requirements.txt" "${icw_dir}/requirements.txt"
  install -m 0644 "${icw_src}/pyproject.toml" "${icw_dir}/pyproject.toml"
  chmod -R a+rX "${icw_dir}/app" "${icw_dir}/migrations"

  sync_pip_venv "$ICW_PYTHON_BIN" "${icw_dir}/venv" "${icw_dir}/requirements.txt" ".icw-requirements.sha256"

  if [[ -d "${ymicp_src}/third_party/ICP_Query" ]]; then
    log "部署 YMICP 侧车到 ${ymicp_dir}"
    install -d -m 0755 "$ymicp_dir" "${ymicp_dir}/templates" "${ymicp_dir}/static" "${ymicp_dir}/routes" "${ymicp_dir}/logs"
    cp -a "${ymicp_src}/third_party/ICP_Query/src/python/." "${ymicp_dir}/"
    cp -a "${ymicp_src}/third_party/ICP_Query/templates/." "${ymicp_dir}/templates/"
    cp -a "${ymicp_src}/third_party/ICP_Query/static/." "${ymicp_dir}/static/"
    install -m 0644 "${ymicp_src}/third_party/ICP_Query/config.yml" "${ymicp_dir}/config.yml.dist"
    if [[ ! -f "${ymicp_dir}/config.yml" ]]; then
      install -m 0644 "${ymicp_src}/third_party/ICP_Query/config.yml" "${ymicp_dir}/config.yml"
    fi
    sed -i 's/^[[:space:]]*host:[[:space:]]*0\.0\.0\.0[[:space:]]*$/  host: 127.0.0.1/' "${ymicp_dir}/config.yml"
    sed -i 's/retry_times: 10/retry_times: 3/' "${ymicp_dir}/config.yml"

    install -m 0644 "${ymicp_src}/ymicp_jsl.py" "${ymicp_dir}/ymicp_jsl.py"
    install -m 0644 "${ymicp_src}/ymicp_patched.py" "${ymicp_dir}/ymicp.py"
    install -m 0644 "${ymicp_src}/query_routes_patched.py" "${ymicp_dir}/routes/query_routes.py"
    install -m 0644 "${ymicp_src}/batch_routes_patched.py" "${ymicp_dir}/routes/batch_routes.py"
    install -m 0644 "${icw_src}/app/icp_budget.py" "${ymicp_dir}/icp_budget.py"
    install -m 0644 "${ymicp_src}/ymicp_icp_budget.py" "${ymicp_dir}/ymicp_icp_budget.py"
    install -m 0644 "${ymicp_src}/requirements-ymicp.txt" "${ymicp_dir}/requirements-ymicp.txt"
    find "$ymicp_dir" -type d -name '__pycache__' -exec rm -rf {} +
    chmod -R a+rX "$ymicp_dir"

    sync_pip_venv "$ICW_PYTHON_BIN" "${ymicp_dir}/venv" "${ymicp_dir}/requirements-ymicp.txt" ".ymicp-requirements.sha256"

    if [[ "$(id -u)" -eq 0 ]]; then
      chown -R "${SERVICE_USER}:${SERVICE_USER}" "$ymicp_dir"
      chmod 0640 "${ymicp_dir}/config.yml"
    fi
  fi

  prepare_icw_env
  ICW_DEPLOYED=1
  ICW_STATUS="ready"
}

generate_fernet_key() {
  local icw_py="${INSTALL_DIR}/icw/venv/bin/python"
  if [[ -x "$icw_py" ]]; then
    "$icw_py" -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'
    return 0
  fi
  "$ICW_PYTHON_BIN" -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
}

prepare_icw_env() {
  local runtime_env="${INSTALL_DIR}/runtime.env"
  local icw_env="${INSTALL_DIR}/icw.env"
  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"

  local db_url=""
  if [[ -f "$runtime_env" ]]; then
    db_url="$(env_get_val "$runtime_env" "DATABASE_URL")"
  fi
  if [[ -z "$db_url" ]]; then
    db_url="$DATABASE_URL"
  fi

  if [[ -f "$icw_env" ]]; then
    cp -p "$icw_env" "${INSTALL_DIR}/backups/icw.env.${ts}"
    chmod 0600 "${INSTALL_DIR}/backups/icw.env.${ts}"
    log "检测到已有 icw.env，保留已有密钥与配置"
  else
    log "生成 ICW / YMICP 运行配置: ${icw_env}"
    umask 077
    cat <<'EOF' > "$icw_env"
# Optional Hunter proxy-source defaults (also configurable in Web UI -> 代理池设置):
# HUNTER_EGRESS_MODE=proxy
# HUNTER_SOURCE_DAILY_MAX_POINTS=0
EOF
  fi

  local proxy_secret=""
  if env_has_key "$icw_env" "ICW_INTERNAL_PROXY_SECRET"; then
    proxy_secret="$(env_get_val "$icw_env" "ICW_INTERNAL_PROXY_SECRET")"
  elif [[ -f "$runtime_env" ]] && env_has_key "$runtime_env" "ICW_INTERNAL_PROXY_SECRET"; then
    proxy_secret="$(env_get_val "$runtime_env" "ICW_INTERNAL_PROXY_SECRET")"
  else
    proxy_secret="$(random_hex 32)"
  fi

  local fernet_key=""
  if ! env_has_key "$icw_env" "SUBDOMAIN_CREDENTIALS_KEY"; then
    fernet_key="$(generate_fernet_key)"
  fi

  local ymicp_token=""
  if ! env_has_key "$icw_env" "ICP_PROXY_CONTROL_TOKEN"; then
    ymicp_token="$(random_hex 32)"
  fi

  local appended=0
  local kv key
  local pairs=(
    "DATABASE_URL=${db_url}"
    "ICW_DB_SCHEMA=icw"
    "ICW_INTERNAL_PROXY_SECRET=${proxy_secret}"
    "MIIT_API_URL=http://127.0.0.1:16181"
    "YMICP_BASE_URL=http://127.0.0.1:16181"
    "DATABASE_POOL_MIN_SIZE=1"
    "ICP_PROXY_CONCURRENCY_PER_NODE=1"
    "ICP_WARMUP_CONCURRENCY=16"
    "ICP_RECENT_PROBE_SKIP_SECONDS=900"
  )
  if [[ -n "$fernet_key" ]]; then
    pairs+=("SUBDOMAIN_CREDENTIALS_KEY=${fernet_key}")
  fi
  if [[ -n "$ymicp_token" ]]; then
    pairs+=("ICP_PROXY_CONTROL_TOKEN=${ymicp_token}")
  fi

  for kv in "${pairs[@]}"; do
    key="${kv%%=*}"
    if ! env_has_key "$icw_env" "$key"; then
      if [[ "$appended" -eq 0 ]]; then
        ensure_trailing_newline "$icw_env"
      fi
      printf '%s\n' "$kv" >> "$icw_env"
      appended=1
    fi
  done

  chmod 0600 "$icw_env"
  if [[ "$(id -u)" -eq 0 ]]; then
    chown "${SERVICE_USER}:${SERVICE_USER}" "$icw_env"
  fi

  if [[ -f "$runtime_env" ]]; then
    local rt_appended=0
    for kv in \
      "SCAN_ICW_UPSTREAM_URL=http://127.0.0.1:8000" \
      "ICW_INTERNAL_PROXY_SECRET=${proxy_secret}"; do
      key="${kv%%=*}"
      if ! env_has_key "$runtime_env" "$key"; then
        if [[ "$rt_appended" -eq 0 ]]; then
          ensure_trailing_newline "$runtime_env"
        fi
        printf '%s\n' "$kv" >> "$runtime_env"
        rt_appended=1
      fi
    done
    chmod 0600 "$runtime_env"
  fi
}

render_icw_systemd_unit() {
  local template_name="$1"
  local target_name="$2"
  local template_file="${REPO_DIR}/deploy/systemd/${template_name}"
  local unit_file="/etc/systemd/system/${target_name}"
  [[ -f "$template_file" ]] || die "缺少 systemd 模板: ${template_file}"

  log "写入 ICW systemd 单元: ${unit_file}"
  sed \
    -e "s|/opt/scan-platform|${INSTALL_DIR}|g" \
    -e "s|^User=scanplatform$|User=${SERVICE_USER}|" \
    -e "s|^Group=scanplatform$|Group=${SERVICE_USER}|" \
    "$template_file" > "${unit_file}.next"
  chmod 0644 "${unit_file}.next"
  mv "${unit_file}.next" "$unit_file"
}

install_icw_systemd_units() {
  if [[ "$ICW_DEPLOYED" -eq 0 ]]; then
    return 0
  fi
  if [[ "$SKIP_SYSTEMD" -eq 1 ]]; then
    log "已跳过 ICW / YMICP systemd 安装（--skip-systemd）"
    return 0
  fi
  [[ "$(id -u)" -eq 0 ]] || die "安装 ICW systemd 服务需要 root 权限（或使用 --skip-systemd / --without-icw）"
  require_cmd systemctl

  if [[ -d "${INSTALL_DIR}/ymicp" ]]; then
    render_icw_systemd_unit "shen-ymicp.service" "shen-ymicp.service"
  fi
  render_icw_systemd_unit "shen-icw-api.service" "shen-icw-api.service"
  render_icw_systemd_unit "shen-icw-worker.service" "shen-icw-worker.service"

  systemctl daemon-reload
  if [[ -d "${INSTALL_DIR}/ymicp" ]]; then
    systemctl enable shen-ymicp
  fi
  systemctl enable shen-icw-api shen-icw-worker

  if [[ "$NO_START" -eq 1 ]]; then
    log "已安装并启用 shen-icw-api / shen-icw-worker / shen-ymicp（未启动，--no-start）"
    return 0
  fi

  if [[ -d "${INSTALL_DIR}/ymicp" ]]; then
    log "启动/重启 YMICP 服务: shen-ymicp"
    systemctl restart shen-ymicp
  fi
  log "启动/重启 ICW API 服务: shen-icw-api"
  systemctl restart shen-icw-api
  log "启动/重启 ICW Worker 服务: shen-icw-worker"
  systemctl restart shen-icw-worker

  if command -v curl >/dev/null 2>&1; then
    local i icw_healthy=0
    for i in $(seq 1 30); do
      if curl -fsS --noproxy '*' --max-time 3 "http://127.0.0.1:8000/api/health" >/dev/null 2>&1; then
        icw_healthy=1
        break
      fi
      sleep 1
    done
    if [[ "$icw_healthy" -eq 1 ]]; then
      log "ICW API 健康检查通过: http://127.0.0.1:8000/api/health"
    else
      warn "ICW API 健康检查未就绪，请检查: journalctl -u shen-icw-api -n 100 --no-pager"
    fi
  fi
}

is_linux_amd64() {
  [[ "$(uname -s)" == "Linux" ]] || return 1
  case "$(uname -m)" in
    x86_64|amd64) return 0 ;;
    *) return 1 ;;
  esac
}

ensure_local_agent_deps() {
  if [[ "$(id -u)" -ne 0 ]] || ! command -v apt-get >/dev/null 2>&1; then
    return 0
  fi
  if command -v nmap >/dev/null 2>&1 && [[ -s /usr/share/nmap/nmap-service-probes ]] && command -v ip >/dev/null 2>&1; then
    return 0
  fi
  log "安装本机 Agent 所需系统依赖（nmap / iproute2 / ca-certificates）"
  if ! DEBIAN_FRONTEND=noninteractive apt-get update -qq || ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nmap iproute2 ca-certificates; then
    warn "系统依赖（nmap / iproute2）自动安装失败；若需 Nmap 兜底请手动执行 apt-get install -y nmap"
  fi
}

deploy_local_browser() {
  local browser_src="$1"
  if [[ "$SKIP_LOCAL_BROWSER" -eq 1 ]]; then
    LOCAL_BROWSER_STATUS="skipped (--skip-local-browser)"
    log "已跳过本机浏览器与隔离启动器安装（--skip-local-browser）"
    return 0
  fi
  if [[ "$SKIP_SYSTEMD" -eq 1 || "$(id -u)" -ne 0 ]] || ! is_linux_amd64; then
    LOCAL_BROWSER_STATUS="skipped (requires Linux amd64, root, and systemd)"
    warn "跳过本机浏览器隔离安装（需要 Linux amd64、root 与 systemd）"
    return 0
  fi
  if [[ ! -f "${browser_src}/install.sh" ]]; then
    LOCAL_BROWSER_STATUS="unavailable (missing browser/install.sh)"
    warn "未找到浏览器安装脚本 ${browser_src}/install.sh，跳过本机浏览器安装"
    return 0
  fi

  local browser_timeout="${SCAN_BROWSER_INSTALL_TIMEOUT:-15m}"
  local browser_rc=0
  log "安装本机 Chrome 与网络隔离启动器（超时上限: ${browser_timeout}）"
  if command -v timeout >/dev/null 2>&1; then
    timeout --signal=KILL "$browser_timeout" sh "${browser_src}/install.sh" "$browser_src" || browser_rc=$?
  else
    sh "${browser_src}/install.sh" "$browser_src" || browser_rc=$?
  fi
  if [[ "$browser_rc" -ne 0 ]]; then
    rm -f /var/lib/shen-browser-runtime.ready
    if [[ "$browser_rc" -eq 137 ]]; then
      printf '%s\n' '{"browser_ready":false,"stage":"bootstrap-timeout","required_version":"","installed_version":""}' > /var/lib/shen-browser-install-status.json
      chmod 0644 /var/lib/shen-browser-install-status.json
    fi
    LOCAL_BROWSER_STATUS="unavailable (see /var/lib/shen-browser-install-status.json)"
    warn "本机浏览器安装失败或超时（exit=${browser_rc}）；Agent 与基础扫描将继续运行，详见 /var/lib/shen-browser-install-status.json"
    return 0
  fi

  LOCAL_BROWSER_STATUS="ready"
  log "本机 Chrome 与网络隔离就绪（/usr/local/libexec/shen-browser-chrome）"
}

prepare_local_agent_env() {
  local agent_dir="${INSTALL_DIR}/agent"
  local agent_bin_dir="${agent_dir}/bin"
  local agent_env="${agent_dir}/agent.env"
  local runtime_env="${INSTALL_DIR}/runtime.env"
  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"

  local listen_val tls_cert_val join_token port scheme control_url pub_ca
  listen_val="$(env_get_val "$runtime_env" "SCAN_LISTEN_ADDR")"
  tls_cert_val="$(env_get_val "$runtime_env" "SCAN_TLS_CERT")"
  join_token="$(env_get_val "$runtime_env" "SCAN_JOIN_TOKEN")"
  [[ -n "$listen_val" ]] || listen_val="$LISTEN_ADDR"
  port="${listen_val##*:}"
  [[ -n "$port" ]] || port="8443"
  if [[ -n "$tls_cert_val" ]]; then
    scheme="https"
  else
    scheme="http"
  fi
  control_url="${scheme}://127.0.0.1:${port}"
  pub_ca="${INSTALL_DIR}/downloads/shen-scan-ca.crt"

  local host_short default_instance_id
  host_short="$(hostname -s 2>/dev/null || hostname 2>/dev/null || printf 'local-host')"
  host_short="${host_short//[^A-Za-z0-9._-]/_}"
  [[ -n "$host_short" ]] || host_short="local-host"
  default_instance_id="local-${host_short}"

  local nmap_bin=""
  nmap_bin="$(command -v nmap 2>/dev/null || true)"

  if [[ -f "$agent_env" ]]; then
    cp -p "$agent_env" "${INSTALL_DIR}/backups/agent.env.${ts}"
    chmod 0600 "${INSTALL_DIR}/backups/agent.env.${ts}"
    log "保留已有本机 agent.env 并同步控制面连接与 CA/Token"
  else
    log "生成本机 Agent 运行配置: ${agent_env}"
    umask 077
    : > "$agent_env"
  fi

  if ! env_has_key "$agent_env" "AGENT_CONTROL_URL"; then
    env_upsert "$agent_env" "AGENT_CONTROL_URL" "$control_url"
  fi
  if ! env_has_key "$agent_env" "AGENT_INSTANCE_ID"; then
    env_upsert "$agent_env" "AGENT_INSTANCE_ID" "$default_instance_id"
  fi
  if ! env_has_key "$agent_env" "AGENT_METADATA_URL"; then
    env_upsert "$agent_env" "AGENT_METADATA_URL" "off"
  fi
  env_upsert "$agent_env" "AGENT_CA_FILE" "$pub_ca"
  env_upsert "$agent_env" "SCAN_JOIN_TOKEN" "$join_token"

  [[ -x "${agent_bin_dir}/web-probe-worker" ]] && env_upsert "$agent_env" "WEB_PROBE_BINARY" "${agent_bin_dir}/web-probe-worker"
  [[ -x "${agent_bin_dir}/fingerprint-worker" ]] && env_upsert "$agent_env" "FINGERPRINT_WORKER_BINARY" "${agent_bin_dir}/fingerprint-worker"
  [[ -x "${agent_bin_dir}/httpx" ]] && env_upsert "$agent_env" "HTTPX_BINARY" "${agent_bin_dir}/httpx"
  [[ -x "${agent_bin_dir}/nuclei" ]] && env_upsert "$agent_env" "NUCLEI_BINARY" "${agent_bin_dir}/nuclei"
  [[ -n "$nmap_bin" ]] && ! env_has_key "$agent_env" "NMAP_BINARY" && env_upsert "$agent_env" "NMAP_BINARY" "$nmap_bin"

  chmod 0600 "$agent_env"
  if [[ "$(id -u)" -eq 0 ]]; then
    chown root:root "$agent_env"
  fi
}

deploy_local_agent() {
  if [[ "$SKIP_LOCAL_AGENT" -eq 1 ]]; then
    log "已跳过本机 scan-agent 部署（--skip-local-agent）"
    return 0
  fi
  if ! is_linux_amd64; then
    warn "当前平台非 Linux amd64（$(uname -s)/$(uname -m)），跳过本机 scan-agent 部署"
    return 0
  fi

  local agent_dir="${INSTALL_DIR}/agent"
  local agent_bin_dir="${agent_dir}/bin"
  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"

  local stage_dir=""
  trap 'rm -rf "${stage_dir:-}"; trap - RETURN' RETURN

  # 查找顺序：1) <release-dir>/scan-agent-linux-amd64.tar.gz -> 2) <install-dir>/downloads/scan-agent-linux-amd64.tar.gz -> 3) 本地构建二进制
  local tarball=""
  if [[ -s "${RELEASE_DIR}/scan-agent-linux-amd64.tar.gz" ]]; then
    tarball="${RELEASE_DIR}/scan-agent-linux-amd64.tar.gz"
  elif [[ -s "${INSTALL_DIR}/downloads/scan-agent-linux-amd64.tar.gz" ]]; then
    tarball="${INSTALL_DIR}/downloads/scan-agent-linux-amd64.tar.gz"
  fi

  local browser_src="${REPO_DIR}/deploy/browser"
  local source_mode=""
  local agent_bin="" web_probe_bin="" fp_worker_bin="" masscan_bin="" nuclei_bin="" httpx_bin=""

  if [[ -n "$tarball" ]]; then
    require_cmd tar
    stage_dir="$(mktemp -d)"
    tar -xzf "$tarball" -C "$stage_dir"
    if [[ -x "${stage_dir}/scan-agent" ]]; then
      source_mode="tarball (${tarball})"
      agent_bin="${stage_dir}/scan-agent"
      [[ -x "${stage_dir}/web-probe-worker" ]] && web_probe_bin="${stage_dir}/web-probe-worker"
      [[ -x "${stage_dir}/fingerprint-worker" ]] && fp_worker_bin="${stage_dir}/fingerprint-worker"
      [[ -x "${stage_dir}/masscan" ]] && masscan_bin="${stage_dir}/masscan"
      [[ -x "${stage_dir}/nuclei" ]] && nuclei_bin="${stage_dir}/nuclei"
      [[ -x "${stage_dir}/httpx" ]] && httpx_bin="${stage_dir}/httpx"
      [[ -f "${stage_dir}/browser/install.sh" ]] && browser_src="${stage_dir}/browser"
    else
      warn "发布包 ${tarball} 中缺少可执行 scan-agent，尝试回退到本地构建二进制"
    fi
  fi

  if [[ -z "$agent_bin" ]]; then
    for cand in "${RELEASE_DIR}/scan-agent" "${REPO_DIR}/bin/scan-agent"; do
      if [[ -x "$cand" ]]; then
        agent_bin="$cand"
        break
      fi
    done
    for cand in "${RELEASE_DIR}/tools/web-probe-worker" "${REPO_DIR}/bin/web-probe-worker"; do
      if [[ -x "$cand" ]]; then
        web_probe_bin="$cand"
        break
      fi
    done
    for cand in "${RELEASE_DIR}/tools/fingerprint-worker" "${REPO_DIR}/bin/fingerprint-worker" "${INSTALL_DIR}/tools/fingerprint-worker"; do
      if [[ -x "$cand" ]]; then
        fp_worker_bin="$cand"
        break
      fi
    done
    [[ -x "${REPO_DIR}/bin/masscan/masscan" ]] && masscan_bin="${REPO_DIR}/bin/masscan/masscan"
    [[ -x "${REPO_DIR}/bin/nuclei/nuclei" ]] && nuclei_bin="${REPO_DIR}/bin/nuclei/nuclei"
    [[ -x "${REPO_DIR}/bin/httpx/httpx" ]] && httpx_bin="${REPO_DIR}/bin/httpx/httpx"
    [[ -n "$agent_bin" ]] && source_mode="local binaries"
  fi

  if [[ -z "$agent_bin" ]]; then
    warn "未找到 scan-agent 发布包（${RELEASE_DIR}/scan-agent-linux-amd64.tar.gz 或 ${INSTALL_DIR}/downloads/）及本地二进制（bin/scan-agent），跳过本机 Agent 安装；可先运行 deploy/build-release.sh 或 go build -o bin/scan-agent ./cmd/agent"
    return 0
  fi

  log "部署本机 scan-agent（来源: ${source_mode}）"
  install -d -m 0755 "$agent_dir" "$agent_bin_dir"
  if [[ -f "${agent_dir}/scan-agent" ]]; then
    cp -p "${agent_dir}/scan-agent" "${INSTALL_DIR}/backups/scan-agent.${ts}"
  fi
  install -m 0755 "$agent_bin" "${agent_dir}/scan-agent.next"
  mv "${agent_dir}/scan-agent.next" "${agent_dir}/scan-agent"

  local tool_pair name src
  for tool_pair in \
    "web-probe-worker:${web_probe_bin}" \
    "fingerprint-worker:${fp_worker_bin}" \
    "masscan:${masscan_bin}" \
    "nuclei:${nuclei_bin}" \
    "httpx:${httpx_bin}"; do
    name="${tool_pair%%:*}"
    src="${tool_pair#*:}"
    if [[ -n "$src" && -x "$src" ]]; then
      install -m 0755 "$src" "${agent_bin_dir}/${name}.next"
      mv "${agent_bin_dir}/${name}.next" "${agent_bin_dir}/${name}"
    fi
  done

  if [[ -n "$stage_dir" && -d "${stage_dir}/licenses" ]]; then
    rm -rf "${agent_dir}/licenses.next"
    cp -a "${stage_dir}/licenses" "${agent_dir}/licenses.next"
    rm -rf "${agent_dir}/licenses"
    mv "${agent_dir}/licenses.next" "${agent_dir}/licenses"
  fi

  ensure_local_agent_deps
  prepare_local_agent_env
  deploy_local_browser "$browser_src"
  LOCAL_AGENT_DEPLOYED=1
}

install_local_agent_systemd_unit() {
  if [[ "$SKIP_LOCAL_AGENT" -eq 1 || "$LOCAL_AGENT_DEPLOYED" -eq 0 ]]; then
    return 0
  fi
  if [[ "$SKIP_SYSTEMD" -eq 1 ]]; then
    log "已跳过本机 scan-agent systemd 安装（--skip-systemd）"
    return 0
  fi
  [[ "$(id -u)" -eq 0 ]] || die "安装 ${AGENT_SERVICE_NAME} systemd 服务需要 root 权限（或使用 --skip-systemd / --skip-local-agent）"
  require_cmd systemctl

  local unit_file="/etc/systemd/system/${AGENT_SERVICE_NAME}.service"
  log "写入本机 Agent systemd 单元: ${unit_file}"
  cat > "${unit_file}.next" <<EOF
[Unit]
Description=Scan Platform Local Worker Agent
After=network-online.target ${SERVICE_NAME}.service shen-browser-network.service
Wants=network-online.target ${SERVICE_NAME}.service shen-browser-network.service

[Service]
Type=simple
CacheDirectory=scan-agent
WorkingDirectory=${INSTALL_DIR}/agent
Environment=HOME=/root
Environment=XDG_CACHE_HOME=/var/cache/scan-agent
Environment=FINGERPRINT_CACHE_DIR=/var/cache/scan-agent
Environment=PATH=${INSTALL_DIR}/agent/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
EnvironmentFile=${INSTALL_DIR}/agent/agent.env
Environment=WEB_BROWSER_EXECUTABLE=/usr/local/libexec/shen-browser-chrome
ExecStart=${INSTALL_DIR}/agent/scan-agent
KillMode=control-group
TimeoutStopSec=5
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${unit_file}.next"
  mv "${unit_file}.next" "$unit_file"
  systemctl daemon-reload
  systemctl enable "$AGENT_SERVICE_NAME"

  if [[ "$NO_START" -eq 1 ]]; then
    log "已安装并启用 ${AGENT_SERVICE_NAME}（未启动，--no-start）"
    return 0
  fi

  log "启动/重启本机 Agent 服务: ${AGENT_SERVICE_NAME}"
  systemctl restart "$AGENT_SERVICE_NAME"
  sleep 1
  if systemctl is-active --quiet "$AGENT_SERVICE_NAME"; then
    log "本机 Agent 服务运行中: ${AGENT_SERVICE_NAME}"
  else
    warn "本机 Agent 服务未处于 active 状态，请检查: journalctl -u ${AGENT_SERVICE_NAME} -n 100 --no-pager"
  fi
}

install_systemd_unit() {
  if [[ "$SKIP_SYSTEMD" -eq 1 ]]; then
    log "已跳过 systemd 安装（--skip-systemd）"
    return
  fi
  [[ "$(id -u)" -eq 0 ]] || die "安装 systemd 服务需要 root 权限（或使用 --skip-systemd）"
  require_cmd systemctl

  local unit_file="/etc/systemd/system/${SERVICE_NAME}.service"
  log "写入 systemd 单元: ${unit_file}"
  cat > "${unit_file}.next" <<EOF
[Unit]
Description=Scan Platform Control Plane
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/runtime.env
ExecStart=${INSTALL_DIR}/scan-server
Restart=on-failure
RestartSec=3
TimeoutStopSec=20
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR}/data

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${unit_file}.next"
  mv "${unit_file}.next" "$unit_file"
  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME"

  if [[ "$NO_START" -eq 1 ]]; then
    log "已安装并启用 ${SERVICE_NAME}（未启动，--no-start）"
    return
  fi

  log "启动/重启服务: ${SERVICE_NAME}"
  systemctl restart "$SERVICE_NAME"
  check_health
}

check_health() {
  local env_file="${INSTALL_DIR}/runtime.env"
  local listen_val tls_cert_val ca_val port scheme health_url
  listen_val="$(env_get_val "$env_file" "SCAN_LISTEN_ADDR")"
  tls_cert_val="$(env_get_val "$env_file" "SCAN_TLS_CERT")"
  ca_val="$(env_get_val "$env_file" "SCAN_CONTROL_CA_FILE")"
  [[ -n "$listen_val" ]] || listen_val="$LISTEN_ADDR"
  port="${listen_val##*:}"
  [[ -n "$port" ]] || port="8443"

  if [[ -n "$tls_cert_val" ]]; then
    scheme="https"
  else
    scheme="http"
  fi
  health_url="${scheme}://127.0.0.1:${port}/api/health"

  require_cmd curl
  log "检查健康状态: ${health_url}"
  local i
  for i in $(seq 1 30); do
    if [[ "$scheme" == "https" && -s "$ca_val" ]]; then
      if curl --cacert "$ca_val" -fsS --max-time 3 "$health_url" >/dev/null 2>&1; then
        log "控制面健康检查通过: ${health_url}"
        return 0
      fi
    elif [[ "$scheme" == "https" ]]; then
      if curl -k -fsS --max-time 3 "$health_url" >/dev/null 2>&1; then
        log "控制面健康检查通过: ${health_url}"
        return 0
      fi
    else
      if curl -fsS --max-time 3 "$health_url" >/dev/null 2>&1; then
        log "控制面健康检查通过: ${health_url}"
        return 0
      fi
    fi
    sleep 1
  done
  die "控制面健康检查超时，请执行: journalctl -u ${SERVICE_NAME} -n 100 --no-pager"
}

print_summary() {
  local env_file="${INSTALL_DIR}/runtime.env"
  local listen_val tls_cert_val port scheme access_url
  listen_val="$(env_get_val "$env_file" "SCAN_LISTEN_ADDR")"
  tls_cert_val="$(env_get_val "$env_file" "SCAN_TLS_CERT")"
  [[ -n "$listen_val" ]] || listen_val="$LISTEN_ADDR"
  port="${listen_val##*:}"
  if [[ -n "$tls_cert_val" ]]; then
    scheme="https"
  else
    scheme="http"
  fi
  if [[ ("$scheme" == "https" && "$port" == "443") || ("$scheme" == "http" && "$port" == "80") ]]; then
    access_url="${scheme}://${HOST}"
  else
    access_url="${scheme}://${HOST}:${port}"
  fi

  local agent_summary="未安装"
  if [[ "$LOCAL_AGENT_DEPLOYED" -eq 1 ]]; then
    agent_summary="已安装 (${AGENT_SERVICE_NAME}.service, 浏览器: ${LOCAL_BROWSER_STATUS})"
  elif [[ "$SKIP_LOCAL_AGENT" -eq 1 ]]; then
    agent_summary="已跳过 (--skip-local-agent)"
  fi

  local icw_summary="${ICW_STATUS}"
  if [[ "$ICW_DEPLOYED" -eq 1 ]]; then
    icw_summary="已安装 (shen-icw-api, shen-icw-worker, shen-ymicp; 配置文件: ${INSTALL_DIR}/icw.env)"
  fi

  local cred_file="${INSTALL_DIR}/admin-credentials"
  local cred_summary="${cred_file}（未生成，沿用既有数据库管理员账号）"
  if [[ -f "$cred_file" ]]; then
    cred_summary="${cred_file}（权限 0600；仅包含初始密码，如已在平台改密请以新密码为准）"
  fi

  cat <<EOF

============================================================
Shen-Scan 平台部署完成
============================================================
访问地址:   ${access_url}
安装目录:   ${INSTALL_DIR}
运行配置:   ${env_file}（未包含任何云环境变量）
初始凭据:   ${cred_summary}
信息收集:   ${icw_summary}
本机 Agent: ${agent_summary}
公开 CA:    ${INSTALL_DIR}/downloads/shen-scan-ca.crt
下载目录:   ${INSTALL_DIR}/downloads

下一步:
1. 打开工作台使用用户名与密码登录（首次安装初始凭据保存在 ${cred_file}；升级沿用既有数据库账号）。
2. 如已安装本机 Agent，可在「Workers -> 节点」直接启用调度并开始本机扫描。
3. 如需阿里云弹性扩容，进入「Workers -> 阿里云账号」输入 AK/SK 验证保存，
   并在「Workers -> 资源配置」点击「一键准备网络」即可就绪。
============================================================
EOF
}

main() {
  FRESH_INSTALL=0
  parse_args "$@"
  detect_default_host
  ensure_service_user
  prepare_directories
  prepare_tls_and_ca
  prepare_runtime_env
  deploy_artifacts
  deploy_icw_services
  deploy_local_agent
  fix_ownership
  install_systemd_unit
  install_icw_systemd_units
  install_local_agent_systemd_unit
  print_summary
}

main "$@"
