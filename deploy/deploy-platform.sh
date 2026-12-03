#!/usr/bin/env bash
set -euo pipefail

# Shen-Scan 控制面一键部署 / 原地升级脚本（幂等、零云环境变量）
# 部署完成后直接打开浏览器登录平台 -> Workers -> 阿里云账号，输入 AK/SK 即可完成配置。

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

HOST=""
INSTALL_DIR="/opt/scan-platform"
RELEASE_DIR="${REPO_DIR}/bin/release"
WEB_DIST_DIR="${REPO_DIR}/web/dist"
LISTEN_ADDR=":8443"
DATABASE_URL=""
SERVICE_NAME="scan-platform"
SERVICE_USER="scanplatform"
CUSTOM_TLS_CERT=""
CUSTOM_TLS_KEY=""
CUSTOM_CA_FILE=""
SKIP_SYSTEMD=0
SKIP_DB=0
NO_START=0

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
  --skip-systemd           仅部署文件、证书与 runtime.env，不安装或重启 systemd 服务
  --no-start               安装 systemd 单元但不立即启动服务
  -h, --help               显示本帮助信息

说明:
  - 首次安装会自动生成 CA/TLS、公开 CA（downloads/shen-scan-ca.crt）和精简 runtime.env。
  - 原地升级会完整保留已有 runtime.env、令牌、TLS/CA 证书、云凭据密钥和数据库数据。
  - 全程无需设置 SCAN_CLOUD_* / SCAN_POOL_ID / SCAN_AGENT_PACKAGE_* 环境变量；
    部署完成后直接进入平台 UI -> Workers -> 阿里云账号，填写 AK/SK 即可启用阿里云。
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
    if [[ "$appended" -eq 1 ]]; then
      log "已补齐缺失的核心路径项到 ${env_file}"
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

  local admin_token join_token
  admin_token="$(random_hex 32)"
  join_token="$(random_hex 32)"

  log "写入精简核心 ${env_file}（零云环境变量）"
  umask 077
  cat > "${env_file}.next" <<EOF
# Shen-Scan 核心运行配置（零云环境变量：阿里云账号与资源请直接在平台 UI 配置）
DATABASE_URL=${DATABASE_URL}
SCAN_ADMIN_TOKEN=${admin_token}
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

  cat <<EOF

============================================================
Shen-Scan 平台部署完成
============================================================
访问地址:   ${access_url}
安装目录:   ${INSTALL_DIR}
运行配置:   ${env_file}（未包含任何云环境变量）
公开 CA:    ${INSTALL_DIR}/downloads/shen-scan-ca.crt
下载目录:   ${INSTALL_DIR}/downloads

下一步:
1. 从 ${env_file} 中读取 SCAN_ADMIN_TOKEN 登录工作台。
2. 进入「Workers -> 阿里云账号」，直接输入 AccessKey ID 与 AccessKey Secret，
   点击「验证并保存」即可启用阿里云弹性调度（无需修改环境变量或重启服务）。
3. 进入「Workers -> 资源配置」，镜像/实例规格/带宽/超时等均带默认值且可选自定义，
   点击「一键准备网络」即可就绪。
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
  fix_ownership
  install_systemd_unit
  print_summary
}

main "$@"
