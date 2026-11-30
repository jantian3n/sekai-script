#!/usr/bin/env bash
# SEKAI_MANAGED_SCRIPT=1
#
# Sekai Xray / Naive 共存版单文件管理脚本
#   1. Cloudflare CDN：VLESS + XHTTP + TLS
#   2. REALITY 高速直连：VLESS + RAW + REALITY + Vision
#   3. REALITY XHTTP 直连：VLESS + XHTTP + REALITY
#   4. 原版 NaiveProxy：Caddy forwardproxy@naive
#   5. 出站 IP 优先级：自动 / 仅 IPv4 / 仅 IPv6（菜单 11 / sekai outbound）
#   v4：Naive 伪装首页升级为老式国产工业企业风格中文官网（零外部请求、无品牌痕迹）
#   v4.1：伪装首页去 AI 化，回归 2005 年代手工企业站风格（日期脚本、站内搜索、混杂排版）
#   v4.2：伪装首页改为 Wayback Machine 真实老站快照净化版（2012 年破碎机企业站，身份信息已虚构化，图片/CSS 随脚本内置）
#   v5（5.0.0）：
#     - 供应链固定：xcaddy / Caddy / forwardproxy 由浮动版本改为固定版本（见下方常量）
#     - Naive Caddyfile 站点地址改为 domain:port 单地址（非 443 端口不再隐式监听 443）
#     - inbound 监听地址改为 "::"（IPv4/IPv6 双栈）
#     - CF profile TLS minVersion 提到 1.3；XHTTP 显式传输参数（可调常量）
#     - routing 新增私有地址拦截规则（消除 block 死配置，防 SSRF 式回连）
#     - 私钥/分享链接等敏感值改经临时文件传入 jq，不再出现在进程命令行
#     - 备份保留最近 10 份；新增 Naive Caddy 固定版本重建/升级通道（菜单 13 / sekai naive-upgrade）
#     - check_os 增加 OpenSSL >= 1.1.1 校验；邻居扫描限流改用 wait -n
#     - 交互菜单执行完动作后返回菜单；卸载清理 BBR 配置并提示 ufw 规则
#     - 多处健壮性修复（八进制陷阱、apt 报错、ufw/ACME 提示、等待预算等）
#   v6（6.0.0）：
#     - 完整 IPv6 支持：valid_ipv6 校验、公网 IPv6 自动探测回退、分享链接与探测目标 [IPv6]:port 自动括号格式化
#     - Cloudflare 优选地址扩展：支持填入优选 IPv4、IPv6 或优选 CNAME 域名
#     - NaiveProxy SSRF 防护对称化：Caddyfile forward_proxy 显式写入 acl 私有/回环/云元数据网段拦截规则
#     - 构建与卸载优化：校验已安装 xcaddy 版本；Go 构建缓存（GOPATH/GOCACHE）隔离至临时目录防占满磁盘；卸载时同步清理 xcaddy
#     - 状态感知与快捷修改：重装时默认沿用已有 UUID 与端口；新增 sekai modify（菜单 14）支持免重装快速修改监听端口或更换 REALITY 目标/SNI
#     - 体验与结构优化：show_log 限制最近 100 行；只读命令与 uninstall 不再触发自安装；邻居扫描精简并发等待；4000 行伪装站静态资源下沉至脚本末尾
#   v6.0.1：修复 Naive 站点 Host 匹配拦截 CONNECT；通配入口与证书域名使用同一端口，端口修改同步更新两者。

#   v7（7.0.0）：Naive / Xray 分端口共存、独立状态与回滚；REALITY 默认 8443，可选本机 Naive 伪装站。
#   v8（8.0.0）：
#     - Xray 多用户与月度双向流量配额（StatsService + HandlerService 本机回环 API + systemd timer 自动同步/超额热踢出/按账单日自动恢复）
#     - 新增 sekai users / user / quota-day / quota-sync / restore 命令与交互子菜单
#     - 体验与健壮性优化：菜单顶部实时状态栏与分组、子壳容错不踢出菜单、sekai link [xray|naive]、依赖快速检测、Naive 重启 30s 超时修复、Naive 配置先校验后替换、CF 非 443 改端口自动清理 H3 副链接、status/doctor 增强

#   v8.0.1：Naive 构建使用磁盘临时目录，菜单操作结束即清理，候选结果写入失败时提示存储错误。
#   v8.0.2：Naive 分享链接适配 v2rayN 剪贴板（naive+https://）与小火箭 HTTP2+填充（http2://），naive-client.json 保留原版 https://。

set -Eeuo pipefail

SCRIPT_VERSION="8.0.2"
SCRIPT_MARKER="SEKAI_MANAGED_SCRIPT=1"
SEKAI_BIN="/usr/local/bin/sekai"
SEKAI_DIR="/usr/local/etc/sekai"
SERVICE_CONTEXT="xray"
SEKAI_STATE="${SEKAI_DIR}/xray-state.json"
SEKAI_LINKS="${SEKAI_DIR}/xray-links.txt"
SEKAI_BACKUPS="${SEKAI_DIR}/backups"
SEKAI_STAGING="${SEKAI_DIR}/staging"
XRAY_USERS_FILE="${SEKAI_DIR}/xray-users.json"
XRAY_USERS_LOCK="${SEKAI_DIR}/.xray-users.lock"
XRAY_API_ADDR="127.0.0.1"
XRAY_API_PORT="10085"
XRAY_API_SERVER="${XRAY_API_ADDR}:${XRAY_API_PORT}"
SEKAI_QUOTA_SERVICE="/etc/systemd/system/sekai-quota.service"
SEKAI_QUOTA_TIMER="/etc/systemd/system/sekai-quota.timer"

XRAY_CONFIG_DIR="/usr/local/etc/xray"
XRAY_CONFIG="${XRAY_CONFIG_DIR}/config.json"
XRAY_CERT_DIR="${XRAY_CONFIG_DIR}/cert"
XRAY_CERT="${XRAY_CERT_DIR}/cert.pem"
XRAY_KEY="${XRAY_CERT_DIR}/key.pem"
XRAY_SERVICE_USER="xray"

NAIVE_CONFIG_DIR="/usr/local/etc/caddy-naive"
NAIVE_CONFIG="${NAIVE_CONFIG_DIR}/Caddyfile"
NAIVE_CERT_DIR="${NAIVE_CONFIG_DIR}/cert"
NAIVE_CERT="${NAIVE_CERT_DIR}/cert.pem"
NAIVE_KEY="${NAIVE_CERT_DIR}/key.pem"
NAIVE_DATA_DIR="/var/lib/caddy-naive"
NAIVE_SITE_ROOT="/var/www/sekai-naive"
NAIVE_CLIENT_CONFIG="${SEKAI_DIR}/naive-client.json"
NAIVE_BIN="/usr/local/bin/caddy-naive"
NAIVE_XCADDY_BIN="/usr/local/bin/xcaddy"
NAIVE_GO_DIR="/usr/local/lib/sekai-go"
NAIVE_GO_BIN="${NAIVE_GO_DIR}/bin/go"
NAIVE_BUILD_ROOT="/var/tmp"
NAIVE_GO_RELEASES_URL="https://go.dev/dl/?mode=json"
NAIVE_UNIT="/etc/systemd/system/caddy-naive.service"
NAIVE_SERVICE="caddy-naive"
NAIVE_SERVICE_USER="caddy-naive"
# 供应链固定版本（2026-09-19 通过 GitHub API 查询并固定；升级时手工更新后需重新部署）
XCADDY_VERSION="v0.4.7"
CADDY_VERSION="v2.11.4"
FORWARDPROXY_COMMIT="d62c80d3dd2c706b6b87579844d2397bddd18317"
NAIVE_FORWARDPROXY_MODULE="github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@${FORWARDPROXY_COMMIT}"

# Xray 固定版本：2026-11-17 核验 XTLS/Xray-core 稳定 release，经用户确认固定 v26.11.9。
XRAY_VERSION="v26.11.9"
INSTALLER_COMMIT="e741a4f56d368afbb9e5be3361b40c4552d3710d"
INSTALLER_SHA256="7f70c95f6b418da8b4f4883343d602964915e28748993870fd554383afdbe555"
INSTALLER_URL="https://raw.githubusercontent.com/XTLS/Xray-install/${INSTALLER_COMMIT}/install-release.sh"

# XHTTP 传输参数（写入 xhttpSettings，可按需调整）
#   scMaxEachPostBytes：上行每个 POST 请求的最大字节数
#   scStreamUpServerSecs：stream-up 上行单连接存活秒数范围（随机选取）
#   xPaddingBytes：下行填充字节数范围（随机选取，用于流量整形）
XHTTP_MAX_EACH_POST_BYTES="1000000"
XHTTP_STREAM_UP_SERVER_SECS="20-80"
XHTTP_PADDING_BYTES="100-1000"

CF_HTTPS_PORTS=(443 2053 2083 2087 2096 8443)
NEIGHBOR_CONCURRENCY=24
NEIGHBOR_TIMEOUT=2
PROBE_TIMEOUT=5

PROFILE_CF="cf-xhttp-tls"
PROFILE_REALITY_RAW="reality-raw-vision"
PROFILE_REALITY_XHTTP="reality-xhttp"
PROFILE_NAIVE="naive"

COLOR_RED='\033[31m'
COLOR_GREEN='\033[32m'
COLOR_YELLOW='\033[33m'
COLOR_BLUE='\033[36m'
COLOR_BOLD='\033[1m'
COLOR_DIM='\033[90m'
COLOR_RESET='\033[0m'

PROMPT_RESULT=""
SELECTED_PROFILE=""
REALITY_TARGET_SOURCE="external"
REALITY_TARGET_HOST=""
REALITY_TARGET_PORT="443"
REALITY_SERVER_NAME=""
REALITY_PRIVATE_KEY=""
REALITY_PUBLIC_KEY=""
REALITY_SHORT_ID=""
PRIMARY_LINK=""
SECONDARY_LINK=""
BACKUP_PATH=""
NAIVE_DOMAIN=""
NAIVE_USERNAME=""
NAIVE_PASSWORD=""
NAIVE_TLS_MODE=""
NAIVE_TLS_EMAIL=""
OUTBOUND_PRIORITY="auto"

red()    { printf '%b%s%b\n' "$COLOR_RED" "$*" "$COLOR_RESET"; }
green()  { printf '%b%s%b\n' "$COLOR_GREEN" "$*" "$COLOR_RESET"; }
yellow() { printf '%b%s%b\n' "$COLOR_YELLOW" "$*" "$COLOR_RESET"; }
blue()   { printf '%b%s%b\n' "$COLOR_BLUE" "$*" "$COLOR_RESET"; }
bold()   { printf '%b%s%b\n' "$COLOR_BOLD" "$*" "$COLOR_RESET"; }
dim()    { printf '%b%s%b\n' "$COLOR_DIM" "$*" "$COLOR_RESET"; }
info()   { green "[信息] $*"; }
warn()   { yellow "[警告] $*"; }
err()    { red "[错误] $*"; }
die()    { err "$*"; exit 1; }

cleanup_paths=()
cleanup() {
  local path
  for path in "${cleanup_paths[@]-}"; do
    [[ -n "$path" && -e "$path" ]] || continue
    case "$path" in
      "${NAIVE_BUILD_ROOT}"/sekai.build.??????|/tmp/sekai.*|"${SEKAI_STAGING}/"*|"${SEKAI_DIR}/.sekai-file."*|"${XRAY_CONFIG_DIR}/.sekai-file."*|"${XRAY_CERT_DIR}/.sekai-file."*|"${NAIVE_CONFIG_DIR}/.sekai-file."*|"${NAIVE_CERT_DIR}/.sekai-file."*|"${NAIVE_SITE_ROOT}/.sekai-file."*|/etc/systemd/system/.sekai-file.*|/usr/local/bin/.sekai.*|/usr/local/bin/.sekai-file.*)
        chmod -R u+w -- "$path" 2>/dev/null || true
        rm -rf -- "$path"
        ;;
    esac
  done
}
trap cleanup EXIT

usage() {
  cat <<'EOF'
用法：sekai [命令]

  install       安装 / 重配 Xray 或 Naive（两者可共存）
  modify [xray|naive] 快速修改指定服务（监听端口 / REALITY 目标与 SNI）
  users         查看 Xray 多用户与本月双向流量配额使用情况
  user <动作>   管理 Xray 用户：add|del|quota|reset|disable|enable|link
  quota-day [1-28] 查看或设置 Xray 每月流量重置日（默认 1 号）
  quota-sync    同步 Xray 流量并执行月度重置与超额热踢出（定时器自动调用）
  link [xray|naive] 查看分享链接与二维码（默认显示全部）
  status        查看受管服务状态、出站与用户概览
  restart [xray|naive] 重启指定服务
  log [xray|naive] 查看指定服务日志
  doctor        执行只读诊断（配置、监听、UFW、证书有效期、配额定时器）
  restore       从历史备份恢复配置
  remove [xray|naive] 删除指定服务配置，保留 Xray、Naive Caddy 与 sekai
  port [端口]   查看并按确认流程清理端口（默认 443）
  outbound [auto|ipv4|ipv6] 设置 Xray 出站 IP 优先级
  upgrade       检查并修复 Xray 固定版本
  naive-upgrade 按固定版本重建 / 升级 Naive Caddy
  version       显示 Sekai、Xray 与 Naive Caddy 版本
  uninstall     卸载 Xray、Naive Caddy 与 sekai 命令
  help          显示帮助

不带命令时显示交互菜单。
EOF
}

require_root_or_sudo() {
  if [[ "$(id -u)" -eq 0 ]]; then
    return
  fi
  if command -v sudo >/dev/null 2>&1; then
    exec sudo -- bash "${BASH_SOURCE[0]}" "$@"
  fi
  die "需要 root 权限，请使用 sudo 运行。"
}

is_managed_script() {
  local path="$1"
  [[ -f "$path" ]] && grep -qF "$SCRIPT_MARKER" "$path" 2>/dev/null
}

install_self() {
  [[ "${SEKAI_SKIP_SELF_INSTALL:-0}" == "1" ]] && return
  local source_path="${BASH_SOURCE[0]}"
  if [[ "$source_path" == "$SEKAI_BIN" ]]; then
    return
  fi
  if [[ ! -f "$source_path" ]]; then
    die "请先将脚本下载为本地文件再运行（例如：curl -fsSL <URL> -o /tmp/sekai.sh && bash /tmp/sekai.sh），不要使用 bash <(curl ...) 管道方式，以免无法自安装 ${SEKAI_BIN}。"
  fi
  if [[ -e "$SEKAI_BIN" ]] && ! is_managed_script "$SEKAI_BIN"; then
    die "${SEKAI_BIN} 已存在且不属于 Sekai，已拒绝覆盖。"
  fi
  install -d -m 755 "$(dirname "$SEKAI_BIN")"
  local temporary
  temporary="$(mktemp "$(dirname "$SEKAI_BIN")/.sekai.XXXXXX")"
  cleanup_paths+=("$temporary")
  install -m 755 "$source_path" "$temporary"
  mv -f -- "$temporary" "$SEKAI_BIN"
  info "已安装命令：${SEKAI_BIN}"
}

ensure_directories() {
  install -d -m 700 "$SEKAI_DIR" "$SEKAI_BACKUPS" "$SEKAI_STAGING"
  install -d -m 755 "$XRAY_CONFIG_DIR"
  install -d -m 755 "$NAIVE_CONFIG_DIR" "$NAIVE_CERT_DIR" "$NAIVE_DATA_DIR" "$NAIVE_SITE_ROOT"
}

check_os() {
  [[ -f /etc/debian_version ]] || die "当前版本仅支持 Debian/Ubuntu 系统。"
  # shellcheck disable=SC1091
  source /etc/os-release 2>/dev/null || true
  info "系统：${PRETTY_NAME:-Debian 系}"
  command -v systemctl >/dev/null 2>&1 || die "当前版本需要 systemd。"
  [[ -d /run/systemd/system ]] || die "systemd 未运行，无法管理 Xray 服务。"
  check_openssl_version
}

check_openssl_version() {
  command -v openssl >/dev/null 2>&1 || return 0
  local openssl_version ov_major ov_minor ov_patch
  openssl_version="$(openssl version 2>/dev/null | sed -nE 's/^OpenSSL ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')"
  if [[ -z "$openssl_version" ]]; then
    warn "无法识别 OpenSSL 版本；脚本依赖 OpenSSL 1.1.1+ 的 -verify_hostname / -addext / -checkhost 等特性。"
    return 0
  fi
  IFS=. read -r ov_major ov_minor ov_patch <<<"$openssl_version"
  if (( 10#$ov_major < 1 || (10#$ov_major == 1 && (10#$ov_minor < 1 || (10#$ov_minor == 1 && 10#$ov_patch < 1))) )); then
    die "OpenSSL 版本过低（${openssl_version}）：脚本需要 OpenSSL 1.1.1 或更高版本（依赖 -verify_hostname / -addext / -checkhost 等特性），请升级系统 openssl 后重试。"
  fi
}

install_dependencies() {
  local command_name missing=0
  for command_name in curl openssl jq timeout ss sha256sum sysctl tar flock qrencode; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
      missing=1
      break
    fi
  done
  if (( missing == 0 )); then
    info "必需依赖已就绪，跳过 apt-get 更新。"
    return 0
  fi
  info "安装必需依赖……"
  export DEBIAN_FRONTEND=noninteractive
  if ! apt-get update -y >/dev/null; then
    die "apt-get update 失败：请检查网络连接与 /etc/apt 软件源配置后重试。"
  fi
  apt-get install -y curl ca-certificates openssl jq coreutils iproute2 procps util-linux >/dev/null
  if ! command -v qrencode >/dev/null 2>&1; then
    apt-get install -y qrencode >/dev/null 2>&1 || warn "qrencode 安装失败，将不显示二维码。"
  fi
  for command_name in curl openssl jq timeout ss sha256sum sysctl tar flock; do
    command -v "$command_name" >/dev/null 2>&1 || die "缺少必需命令：${command_name}"
  done
}

install_naive_dependencies() {
  info "安装 Naive Caddy 构建依赖……"
  export DEBIAN_FRONTEND=noninteractive
  apt-get install -y golang-go >/dev/null 2>&1 || true
  if command -v go >/dev/null 2>&1 && go_supports_toolchain_directive "$(command -v go)"; then
    return
  fi
  if [[ -x "$NAIVE_GO_BIN" ]] && go_supports_toolchain_directive "$NAIVE_GO_BIN"; then
    info "使用已安装的 Sekai Go 工具链：$($NAIVE_GO_BIN version | head -n 1)"
    return
  fi
  install_naive_go_toolchain
}

go_supports_toolchain_directive() {
  local go_command="$1" version major minor
  version="$($go_command version 2>/dev/null || true)"
  [[ "$version" =~ go([0-9]+)\.([0-9]+) ]] || return 1
  major="${BASH_REMATCH[1]}"
  minor="${BASH_REMATCH[2]}"
  (( major > 1 || (major == 1 && minor >= 21) ))
}

naive_go_arch() {
  case "$(dpkg --print-architecture 2>/dev/null || true)" in
    amd64) printf '%s\n' amd64 ;;
    arm64) printf '%s\n' arm64 ;;
    armhf) printf '%s\n' armv6l ;;
    i386) printf '%s\n' 386 ;;
    ppc64el) printf '%s\n' ppc64le ;;
    riscv64) printf '%s\n' riscv64 ;;
    s390x) printf '%s\n' s390x ;;
    *) die "暂不支持当前 Debian 架构的 Go 工具链下载：$(dpkg --print-architecture 2>/dev/null || uname -m)" ;;
  esac
}

with_naive_build_workspace() (
  local work
  work="$(mktemp -d "${NAIVE_BUILD_ROOT}/sekai.build.XXXXXX")" \
    || die "无法在 ${NAIVE_BUILD_ROOT} 创建构建目录，请检查可用空间和权限。"
  cleanup_paths=("$work")
  trap cleanup EXIT
  export TMPDIR="$work"
  "$@" "$work"
)

install_naive_go_toolchain() {
  with_naive_build_workspace download_naive_go_toolchain
}

download_naive_go_toolchain() {
  local work="$1" arch metadata version release filename sha256 archive
  arch="$(naive_go_arch)"
  info "系统 Go 版本过旧，准备安装兼容 Go 1.21+ 的官方工具链……"
  metadata="$(curl -fsSL --proto '=https' --tlsv1.2 "$NAIVE_GO_RELEASES_URL")" \
    || die "无法读取 Go 官方发布清单。"
  version="$(jq -r 'map(select(.stable == true))[0].version // empty' <<<"$metadata")"
  [[ "$version" =~ ^go[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || die "Go 官方发布清单中未找到稳定版本。"
  release="$(jq -r --arg version "$version" --arg arch "$arch" '
    .[] | select(.version == $version) | .files[]
    | select(.os == "linux" and .arch == $arch and .kind == "archive" and (.filename | endswith(".tar.gz")))
    | [.filename, .sha256] | @tsv
  ' <<<"$metadata" | head -n 1)"
  IFS=$'\t' read -r filename sha256 <<<"$release"
  [[ -n "${filename:-}" && -n "${sha256:-}" ]] \
    || die "Go 官方发布清单中未找到 linux/${arch} 安装包。"
  archive="${work}/${filename}"
  curl -fL --proto '=https' --tlsv1.2 "https://go.dev/dl/${filename}" -o "$archive" \
    || die "Go 工具链下载失败。"
  printf '%s  %s\n' "$sha256" "$archive" | sha256sum -c - >/dev/null \
    || die "Go 工具链 SHA-256 校验失败。"
  tar -xzf "$archive" -C "$work" \
    || die "Go 工具链解压失败。"
  if [[ -e "$NAIVE_GO_DIR" && ! -x "$NAIVE_GO_BIN" ]]; then
    [[ "$NAIVE_GO_DIR" == "/usr/local/lib/sekai-go" ]] \
      || die "拒绝清理异常 Go 工具链路径。"
    rm -rf -- "$NAIVE_GO_DIR"
  fi
  if [[ ! -e "$NAIVE_GO_DIR" ]]; then
    install -d -m 755 "$(dirname "$NAIVE_GO_DIR")"
    mv -- "$work/go" "$NAIVE_GO_DIR"
  fi
  [[ -x "$NAIVE_GO_BIN" ]] \
    || die "Go 工具链安装后不可执行。"
  info "$($NAIVE_GO_BIN version | head -n 1)"
}

naive_go_command() {
  if command -v go >/dev/null 2>&1 && go_supports_toolchain_directive "$(command -v go)"; then
    command -v go
  elif [[ -x "$NAIVE_GO_BIN" ]] && go_supports_toolchain_directive "$NAIVE_GO_BIN"; then
    printf '%s\n' "$NAIVE_GO_BIN"
  else
    return 1
  fi
}

fetch_installer() {
  local destination="$1"
  curl -fL --proto '=https' --tlsv1.2 "$INSTALLER_URL" -o "$destination"
  printf '%s  %s\n' "$INSTALLER_SHA256" "$destination" | sha256sum -c - >/dev/null
}

installed_xray_version() {
  command -v xray >/dev/null 2>&1 || return 1
  xray version 2>/dev/null | head -n 1
}

reject_xray_downgrade() {
  local current="$1" installed target
  installed="$(sed -nE 's/^[^0-9]*([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' <<<"$current")"
  target="${XRAY_VERSION#v}"
  [[ -n "$installed" ]] || return 0
  if awk -v installed="$installed" -v target="$target" 'BEGIN {
    split(installed,a,"."); split(target,b,".")
    for(i=1;i<=3;i++) { if(a[i]+0>b[i]+0) exit 0; if(a[i]+0<b[i]+0) exit 1 }
    exit 1
  }'; then
    die "检测到较新 Xray ${installed}；本脚本固定 ${XRAY_VERSION}，已拒绝自动降级。请确认版本策略后再操作。"
  fi
}

install_xray() {
  local current=""
  current="$(installed_xray_version || true)"
  reject_xray_downgrade "$current"
  if [[ "$current" == *"${XRAY_VERSION#v}"* ]]; then
    info "Xray 已固定在 ${XRAY_VERSION}。"
    ensure_xray_service_user
    return
  fi
  info "安装固定版本 Xray ${XRAY_VERSION}……"
  local installer
  installer="$(mktemp /tmp/sekai.installer.XXXXXX)"
  cleanup_paths+=("$installer")
  fetch_installer "$installer" || die "安装脚本下载或 SHA-256 校验失败。"
  bash "$installer" install --version "$XRAY_VERSION" || die "Xray 安装失败。"
  ensure_xray_service_user
  current="$(installed_xray_version || true)"
  [[ "$current" == *"${XRAY_VERSION#v}"* ]] || die "Xray 版本校验失败：${current:-未安装}"
  info "$current"
}

installed_naive_caddy_version() {
  [[ -x "$NAIVE_BIN" ]] || return 1
  "$NAIVE_BIN" version 2>/dev/null | head -n 1
}

installed_xcaddy_version() {
  [[ -x "$NAIVE_XCADDY_BIN" ]] || return 1
  "$NAIVE_XCADDY_BIN" version 2>/dev/null | head -n 1
}

ensure_naive_service_user() {
  if ! getent group "$NAIVE_SERVICE_USER" >/dev/null 2>&1; then
    groupadd --system "$NAIVE_SERVICE_USER"
  fi
  if ! id -u "$NAIVE_SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --gid "$NAIVE_SERVICE_USER" \
      --home-dir "$NAIVE_DATA_DIR" --shell /usr/sbin/nologin "$NAIVE_SERVICE_USER"
  fi
  install -d -m 750 "$NAIVE_CONFIG_DIR" "$NAIVE_CERT_DIR"
  install -d -o "$NAIVE_SERVICE_USER" -g "$NAIVE_SERVICE_USER" -m 750 \
    "$NAIVE_DATA_DIR" "$NAIVE_SITE_ROOT"
}

install_caddy_naive() {
  local current
  current="$(installed_naive_caddy_version || true)"
  if [[ -n "$current" ]] && "$NAIVE_BIN" list-modules --skip-standard 2>/dev/null \
      | grep -F 'http.handlers.forward_proxy' >/dev/null; then
    info "Naive Caddy 已安装：${current}。"
    ensure_naive_service_user
    return
  fi
  install_naive_dependencies
  build_naive_caddy_binary
}

build_naive_caddy_binary() {
  with_naive_build_workspace compile_naive_caddy
}

compile_naive_caddy() {
  local work="$1" stage_bin go_command xcaddy_current
  go_command="$(naive_go_command)" || die "没有可用的 Go 1.21+ 工具链。"
  info "构建 Caddy ${CADDY_VERSION}（forwardproxy@${FORWARDPROXY_COMMIT}）……"
  export GOTMPDIR="$work" GOPATH="${work}/gopath" GOCACHE="${work}/gocache"
  export GOMODCACHE="${GOPATH}/pkg/mod" GOTOOLCHAIN=auto
  install -d -m 700 "$GOPATH" "$GOCACHE" || die "无法创建 Go 构建缓存。"
  xcaddy_current="$(installed_xcaddy_version || true)"
  if [[ ! -x "$NAIVE_XCADDY_BIN" || "$xcaddy_current" != *"${XCADDY_VERSION}"* ]]; then
    GOBIN="$(dirname "$NAIVE_XCADDY_BIN")" \
      "$go_command" install "github.com/caddyserver/xcaddy/cmd/xcaddy@${XCADDY_VERSION}" \
      || die "xcaddy 安装失败。"
  fi
  [[ -x "$NAIVE_XCADDY_BIN" ]] || die "xcaddy 安装后不可执行。"
  stage_bin="${work}/caddy"
  if ! (cd "$work" && PATH="$(dirname "$go_command"):${PATH}" \
      "$NAIVE_XCADDY_BIN" build "$CADDY_VERSION" \
      --output "$stage_bin" \
      --with "$NAIVE_FORWARDPROXY_MODULE"); then
    die "Naive Caddy 构建失败。构建目录位于 ${NAIVE_BUILD_ROOT}，请检查上方编译错误和该分区的剩余空间。"
  fi
  [[ -x "$stage_bin" ]] || die "Naive Caddy 构建产物不存在。"
  "$stage_bin" list-modules --skip-standard 2>/dev/null \
    | grep -F 'http.handlers.forward_proxy' >/dev/null \
    || die "构建完成但未发现 forward_proxy 模块。"
  atomic_install_file "$stage_bin" "$NAIVE_BIN" 755 || die "无法安装构建完成的 Caddy。"
  info "$(installed_naive_caddy_version)"
  ensure_naive_service_user
}

write_naive_service_unit() {
  local stage
  stage="$(mktemp /tmp/sekai.caddy-naive-unit.XXXXXX)" || return 1
  cleanup_paths+=("$stage")
  cat >"$stage" <<EOF || return 1
[Unit]
Description=Sekai NaiveProxy Caddy
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
User=${NAIVE_SERVICE_USER}
Group=${NAIVE_SERVICE_USER}
WorkingDirectory=${NAIVE_DATA_DIR}
ExecStart=${NAIVE_BIN} run --environ --config ${NAIVE_CONFIG} --adapter caddyfile
ExecReload=${NAIVE_BIN} reload --config ${NAIVE_CONFIG} --adapter caddyfile
Restart=on-failure
RestartSec=3s
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=${NAIVE_CONFIG_DIR} ${NAIVE_DATA_DIR} ${NAIVE_SITE_ROOT}
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  atomic_install_file "$stage" "$NAIVE_UNIT" 644 || return 1
  systemctl daemon-reload >/dev/null 2>&1 || return 1
}

fix_naive_runtime_permissions() {
  [[ "${SEKAI_TEST_MODE:-0}" == "1" ]] && return
  ensure_naive_service_user || return 1
  chown root:"$NAIVE_SERVICE_USER" "$NAIVE_CONFIG_DIR" 2>/dev/null || return 1
  chmod 750 "$NAIVE_CONFIG_DIR" || return 1
  if [[ -f "$NAIVE_CONFIG" ]]; then
    chown root:"$NAIVE_SERVICE_USER" "$NAIVE_CONFIG" 2>/dev/null || return 1
    chmod 640 "$NAIVE_CONFIG" || return 1
  fi
  if [[ -d "$NAIVE_CERT_DIR" ]]; then
    chown root:"$NAIVE_SERVICE_USER" "$NAIVE_CERT_DIR" 2>/dev/null || return 1
    chmod 750 "$NAIVE_CERT_DIR" || return 1
    [[ -f "$NAIVE_CERT" ]] && { chown root:"$NAIVE_SERVICE_USER" "$NAIVE_CERT" 2>/dev/null || return 1; chmod 640 "$NAIVE_CERT" || return 1; }
    [[ -f "$NAIVE_KEY" ]] && { chown root:"$NAIVE_SERVICE_USER" "$NAIVE_KEY" 2>/dev/null || return 1; chmod 640 "$NAIVE_KEY" || return 1; }
  fi
  chown "$NAIVE_SERVICE_USER":"$NAIVE_SERVICE_USER" "$NAIVE_DATA_DIR" "$NAIVE_SITE_ROOT" 2>/dev/null || return 1
  chmod 750 "$NAIVE_DATA_DIR" "$NAIVE_SITE_ROOT" || return 1
}

valid_port() {
  local value="$1"
  [[ "$value" =~ ^[0-9]+$ ]] && (( 10#$value >= 1 && 10#$value <= 65535 ))
}

valid_ipv4() {
  local value="$1" a b c d extra
  IFS=. read -r a b c d extra <<<"$value"
  [[ -z "${extra:-}" && -n "${a:-}" && -n "${b:-}" && -n "${c:-}" && -n "${d:-}" ]] || return 1
  local octet
  for octet in "$a" "$b" "$c" "$d"; do
    [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
    (( 10#$octet >= 0 && 10#$octet <= 255 )) || return 1
  done
}

valid_ipv6() {
  local value="$1"
  [[ -n "$value" && "$value" == *:* ]] || return 1
  [[ "$value" != :[^:]* && "$value" != *[^:]: && "$value" != *:::* ]] || return 1
  local without_dc="${value/::/}"
  [[ "$without_dc" != *::* ]] || return 1
  local group_count=0 seg rest="$value"
  while [[ -n "$rest" ]]; do
    if [[ "$rest" == *:* ]]; then
      seg="${rest%%:*}"
      rest="${rest#*:}"
    else
      seg="$rest"
      rest=""
    fi
    [[ -z "$seg" ]] && continue
    [[ "$seg" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
    group_count=$((group_count + 1))
  done
  if [[ "$value" == *::* ]]; then
    (( group_count >= 1 && group_count <= 7 )) || [[ "$value" == "::" ]]
  else
    (( group_count == 8 ))
  fi
}

ipv4_in_cidr() {
  local ip="$1" cidr="$2" network prefix a b c d e f g h
  network="${cidr%/*}"
  prefix="${cidr#*/}"
  [[ "$network" != "$cidr" && "$prefix" =~ ^[0-9]{1,2}$ && 10#$prefix -le 32 ]] || return 1
  valid_ipv4 "$ip" && valid_ipv4 "$network" || return 1
  IFS=. read -r a b c d <<<"$ip"
  IFS=. read -r e f g h <<<"$network"
  local ip_int net_int mask
  ip_int=$(( (10#$a << 24) | (10#$b << 16) | (10#$c << 8) | 10#$d ))
  net_int=$(( (10#$e << 24) | (10#$f << 16) | (10#$g << 8) | 10#$h ))
  mask=$(( (0xFFFFFFFF << (32 - 10#$prefix)) & 0xFFFFFFFF ))
  (( (ip_int & mask) == (net_int & mask) ))
}

ipv4_in_cloudflare_ranges() {
  local target="$1" ranges range
  ranges="$(curl -fsL --max-time 10 --proto '=https' https://www.cloudflare.com/ips-v4 2>/dev/null)" || {
    warn "无法获取 Cloudflare 官方 IPv4 段列表，跳过归属校验。"
    return 0
  }
  while IFS= read -r range; do
    [[ -n "$range" ]] || continue
    if ipv4_in_cidr "$target" "$range"; then
      return 0
    fi
  done <<<"$ranges"
  return 1
}

lowercase() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

valid_domain() {
  local value label
  value="$(lowercase "$1")"
  [[ ${#value} -le 253 && "$value" == *.* ]] || return 1
  [[ "$value" =~ ^[a-z0-9.-]+$ ]] || return 1
  [[ "$value" != .* && "$value" != *. && "$value" != *..* ]] || return 1
  IFS=. read -ra labels <<<"$value"
  for label in "${labels[@]}"; do
    [[ ${#label} -ge 1 && ${#label} -le 63 ]] || return 1
    [[ "$label" =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || return 1
  done
}

valid_email() {
  local value="$1"
  [[ ${#value} -le 254 && "$value" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]
}

valid_host() {
  valid_ipv4 "$1" || valid_ipv6 "$1" || valid_domain "$1"
}

valid_uuid() {
  [[ "$1" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]
}

valid_path() {
  local value="$1"
  [[ ${#value} -ge 4 && ${#value} -le 160 ]] || return 1
  [[ "$value" == /* && "$value" =~ ^/[A-Za-z0-9._~/-]+$ ]] || return 1
  [[ "$value" != *..* && "$value" != /cdn-cgi/* ]]
}

valid_naive_credential() {
  local value="$1"
  [[ ${#value} -ge 1 && ${#value} -le 64 ]] || return 1
  [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._~-]*$ ]]
}

valid_outbound_priority() {
  case "$1" in
    auto|ipv4|ipv6) return 0 ;;
    *) return 1 ;;
  esac
}

outbound_priority_label() {
  case "$1" in
    ipv4) printf '%s\n' "仅 IPv4（UseIPv4，推荐解锁 ChatGPT / 优化线路）" ;;
    ipv6) printf '%s\n' "仅 IPv6（UseIPv6）" ;;
    *) printf '%s\n' "自动（系统解析，可能优先 IPv6）" ;;
  esac
}

outbound_priority_dns_json() {
  case "$OUTBOUND_PRIORITY" in
    ipv4) printf '%s' '{"servers":["localhost"],"queryStrategy":"UseIPv4"}' ;;
    ipv6) printf '%s' '{"servers":["localhost"],"queryStrategy":"UseIPv6"}' ;;
    *) printf '%s' '{}' ;;
  esac
}

outbound_priority_direct_json() {
  case "$OUTBOUND_PRIORITY" in
    ipv4) printf '%s' '{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}}' ;;
    ipv6) printf '%s' '{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv6"}}' ;;
    *) printf '%s' '{"tag":"direct","protocol":"freedom"}' ;;
  esac
}

load_outbound_priority() {
  local saved=""
  saved="$(saved_state_field outbound)"
  if valid_outbound_priority "$saved"; then
    OUTBOUND_PRIORITY="$saved"
  else
    OUTBOUND_PRIORITY="auto"
  fi
}


# Only these two contexts own deployment metadata. Never infer from live services.
set_service_context() {
  case "$1" in
    xray) SERVICE_CONTEXT=xray ;;
    naive|caddy-naive) SERVICE_CONTEXT=naive ;;
    *) die "服务无效：$1（可选 xray|naive）" ;;
  esac
  SEKAI_STATE="${SEKAI_DIR}/${SERVICE_CONTEXT}-state.json"
  SEKAI_LINKS="${SEKAI_DIR}/${SERVICE_CONTEXT}-links.txt"
}

# Read-only commands can inspect a v6 installation before the first v7 write.
service_state_path() {
  local slot="$1" path legacy="${SEKAI_DIR}/state.json" profile
  [[ "$slot" == caddy-naive ]] && slot=naive
  path="${SEKAI_DIR}/${slot}-state.json"
  if [[ ! -f "$path" && ! -e "${SEKAI_DIR}/.legacy-migrated" && -f "$legacy" ]]; then
    profile="$(jq -r '.profile // empty' "$legacy" 2>/dev/null || true)"
    case "$slot:$profile" in
      naive:naive|xray:cf-xhttp-tls|xray:reality-raw-vision|xray:reality-xhttp) path="$legacy" ;;
    esac
  fi
  printf '%s\n' "$path"
}

service_links_path() {
  local slot="$1"
  [[ "$slot" == caddy-naive ]] && slot=naive
  if [[ "$(service_state_path "$slot")" == "${SEKAI_DIR}/state.json" && ! -f "${SEKAI_DIR}/${slot}-links.txt" ]]; then
    printf '%s\n' "${SEKAI_DIR}/share-links.txt"
  else
    printf '%s\n' "${SEKAI_DIR}/${slot}-links.txt"
  fi
}

service_state_field() {
  local path
  path="$(service_state_path "$1")"
  [[ -f "$path" ]] || return 0
  jq -r --arg key "$2" '.[$key] // empty' "$path" 2>/dev/null || true
}

migrate_legacy_state() {
  local legacy="${SEKAI_DIR}/state.json" slot profile destination
  [[ ! -e "${SEKAI_DIR}/.legacy-migrated" ]] || return 0
  [[ -f "$legacy" ]] || return 0
  profile="$(jq -r '.profile // empty' "$legacy" 2>/dev/null || true)"
  case "$profile" in
    naive) slot=naive ;;
    cf-xhttp-tls|reality-raw-vision|reality-xhttp) slot=xray ;;
    *) die "旧版 state.json 无法识别，已保留原文件并拒绝迁移。" ;;
  esac
  destination="${SEKAI_DIR}/${slot}-state.json"
  # Existing v7 metadata is authoritative, including its missing link file.
  if [[ ! -e "$destination" ]]; then
    atomic_install_file "$legacy" "$destination" 600
    if [[ -f "${SEKAI_DIR}/share-links.txt" && ! -e "${SEKAI_DIR}/${slot}-links.txt" ]]; then
      atomic_install_file "${SEKAI_DIR}/share-links.txt" "${SEKAI_DIR}/${slot}-links.txt" 600
    fi
  fi
  # A permanent tombstone prevents later removal from resurrecting v6 records.
  touch "${SEKAI_DIR}/.legacy-migrated"
  chmod 600 "${SEKAI_DIR}/.legacy-migrated" "$legacy"
  [[ ! -f "${SEKAI_DIR}/share-links.txt" ]] || chmod 600 "${SEKAI_DIR}/share-links.txt"
}

service_is_configured() {
  local slot="$1"
  [[ -n "$(service_state_field "$slot" profile)" ]] && return 0
  case "$slot" in
    xray) [[ -f "$XRAY_CONFIG" ]] ;;
    naive) [[ -f "$NAIVE_CONFIG" ]] ;;
  esac
}

select_managed_service() {
  local requested="${1:-}" x=0 n=0
  if [[ -n "$requested" ]]; then
    set_service_context "$requested"
    service_is_configured "$SERVICE_CONTEXT" || die "尚未配置服务：${SERVICE_CONTEXT}"
    return
  fi
  service_is_configured xray && x=1
  service_is_configured naive && n=1
  if (( x && n )); then
    [[ -t 0 ]] || die "已配置两项服务，请显式指定 xray|naive。"
    echo '  1) Xray'; echo '  2) Naive'
    select_number "选择服务" 1 2 1
    [[ "$PROMPT_RESULT" == 1 ]] && set_service_context xray || set_service_context naive
  elif (( n )); then
    set_service_context naive
  elif (( x )); then
    set_service_context xray
  else
    die "尚未配置受管服务。"
  fi
}

naive_has_reality_dependency() {
  [[ "$(service_state_field xray realityTargetSource)" == naive ]] && return 0
  # Older metadata does not record dependencies. Inspect the deployed target too.
  [[ -f "$XRAY_CONFIG" ]] || return 1
  local port
  port="$(service_state_field naive port)"
  valid_port "$port" || return 1
  jq -e --arg port "$port" '
    [.inbounds[]?.streamSettings.realitySettings.target // empty] |
    any(. == ("127.0.0.1:" + $port) or . == ("localhost:" + $port) or . == ("[::1]:" + $port))
  ' "$XRAY_CONFIG" >/dev/null 2>&1
}

assert_naive_change_safe() {
  local port="${1:-}" domain="${2:-}"
  naive_has_reality_dependency || return 0
  if [[ "$port" != "$(service_state_field naive port)" || "$domain" != "$(service_state_field naive domain)" ]]; then
    die "Naive 正被 REALITY 用作本机目标；请先修改 Xray REALITY 目标，再删除或改变 Naive 域名/端口。"
  fi
}

select_local_naive_target() {
  local domain port rtt
  domain="$(service_state_field naive domain)"
  port="$(service_state_field naive port)"
  [[ -f "$NAIVE_CONFIG" ]] && valid_domain "$domain" && valid_port "$port" \
    || die "请先配置具有有效证书域名与端口的 Naive。"
  naive_service_is_active || die "本机 Naive 必须正在运行。"
  rtt="$(probe_reality_target 127.0.0.1 "$domain" "$port" || true)"
  [[ -n "$rtt" ]] || die "本机 Naive 未通过 TLS 1.3、HTTP/2、X25519 和证书校验。"
  REALITY_TARGET_HOST=127.0.0.1
  REALITY_TARGET_PORT="$port"
  REALITY_SERVER_NAME="$domain"
  REALITY_TARGET_SOURCE=naive
  info "已选择本机 Naive：127.0.0.1:${port}（SNI：${domain}）。"
}

load_effective_reality_target() {
  local target
  REALITY_TARGET_HOST="$(saved_state_field realityTargetHost)"
  REALITY_TARGET_PORT="$(saved_state_field realityTargetPort)"
  if [[ -n "$REALITY_TARGET_HOST" ]] && valid_port "$REALITY_TARGET_PORT"; then
    return 0
  fi
  # v6 state has no target metadata; the deployed config retains its actual target.
  target="$(jq -r '.inbounds[0].streamSettings.realitySettings.target // empty' "$XRAY_CONFIG" 2>/dev/null || true)"
  if [[ "$target" =~ ^\[([^]]+)\]:([0-9]+)$ ]]; then
    REALITY_TARGET_HOST="${BASH_REMATCH[1]}"
    REALITY_TARGET_PORT="${BASH_REMATCH[2]}"
  elif [[ "$target" =~ ^([^:]+):([0-9]+)$ ]]; then
    REALITY_TARGET_HOST="${BASH_REMATCH[1]}"
    REALITY_TARGET_PORT="${BASH_REMATCH[2]}"
  else
    die "无法从现有 Xray 配置识别 REALITY 目标，请先修复目标配置。"
  fi
  valid_host "$REALITY_TARGET_HOST" && valid_port "$REALITY_TARGET_PORT" \
    || die "现有 REALITY 目标地址或端口无效。"
}

validate_reality_target_for_listener() {
  local listen_port="$1" host address
  [[ "$REALITY_TARGET_PORT" == "$listen_port" ]] || return 0
  host="$(lowercase "$REALITY_TARGET_HOST")"
  case "$host" in
    localhost|127.*|::1|0.0.0.0|::|::ffff:127.*) die "REALITY 目标不能回环到 Xray 自身监听端口。" ;;
  esac
  # Domain names and public local interface addresses may also loop back.
  while IFS= read -r address; do
    [[ -n "$address" ]] || continue
    if [[ "$host" == "$address" ]] || getent ahosts "$host" 2>/dev/null | awk '{print $1}' | grep -Fxq "$address"; then
      die "REALITY 目标不能回环到本机 Xray 监听端口。"
    fi
  done < <(ip -o addr show 2>/dev/null | awk '{split($4,a,"/"); print a[1]}')
}

update_state_reality_target() {
  local stage
  stage="$(mktemp "${SEKAI_STAGING}/state.XXXXXX")"; cleanup_paths+=("$stage")
  jq --arg source "$REALITY_TARGET_SOURCE" --arg host "$REALITY_TARGET_HOST" \
    --arg port "$REALITY_TARGET_PORT" --arg sni "$REALITY_SERVER_NAME" \
    '. + {realityTargetSource:$source,realityTargetHost:$host,realityTargetPort:($port|tonumber),realityServerName:$sni}' \
    "$SEKAI_STATE" >"$stage" || return 1
  atomic_install_file "$stage" "$SEKAI_STATE" 600
}

saved_state_field() { service_state_field "$SERVICE_CONTEXT" "$1"; }

default_listen_port() {
  local saved
  saved="$(saved_state_field port)"
  if valid_port "$saved"; then printf '%s\n' "$saved"
  elif [[ "$SERVICE_CONTEXT" == naive || "${SELECTED_PROFILE:-}" == "$PROFILE_CF" ]]; then printf '443\n'
  else printf '8443\n'; fi
}

update_state_outbound() {
  local priority="$1" stage version
  version="${SCRIPT_VERSION}"
  [[ -f "$SEKAI_STATE" ]] || return 0
  stage="$(mktemp "${SEKAI_STAGING}/state.XXXXXX")"
  cleanup_paths+=("$stage")
  jq --arg outbound "$priority" --arg version "$version" \
    '. + {"outbound": $outbound, "scriptVersion": $version}' "$SEKAI_STATE" >"$stage" || return 1
  atomic_install_file "$stage" "$SEKAI_STATE" 600
}

update_state_port() {
  local port="$1" stage version
  version="${SCRIPT_VERSION}"
  [[ -f "$SEKAI_STATE" ]] || return 0
  stage="$(mktemp "${SEKAI_STAGING}/state.XXXXXX")"
  cleanup_paths+=("$stage")
  jq --argjson port "$port" --arg version "$version" --arg updatedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '. + {"port": $port, "scriptVersion": $version, "updatedAt": $updatedAt}' "$SEKAI_STATE" >"$stage" || return 1
  atomic_install_file "$stage" "$SEKAI_STATE" 600
}

update_state_timestamp() {
  local stage version
  version="${SCRIPT_VERSION}"
  [[ -f "$SEKAI_STATE" ]] || return 0
  stage="$(mktemp "${SEKAI_STAGING}/state.XXXXXX")"
  cleanup_paths+=("$stage")
  jq --arg version "$version" --arg updatedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '. + {"scriptVersion": $version, "updatedAt": $updatedAt}' "$SEKAI_STATE" >"$stage" || return 1
  atomic_install_file "$stage" "$SEKAI_STATE" 600
}

apply_outbound_priority_patch() {
  local source="$1" destination="$2" priority="$3"
  case "$priority" in
    auto)
      jq 'del(.dns) | .outbounds |= map(if .tag == "direct" then del(.settings) else . end)' "$source" >"$destination"
      ;;
    ipv4)
      jq '.dns = {servers: ["localhost"], queryStrategy: "UseIPv4"} | .outbounds |= map(if .tag == "direct" then . + {settings: {domainStrategy: "UseIPv4"}} else . end)' "$source" >"$destination"
      ;;
    ipv6)
      jq '.dns = {servers: ["localhost"], queryStrategy: "UseIPv6"} | .outbounds |= map(if .tag == "direct" then . + {settings: {domainStrategy: "UseIPv6"}} else . end)' "$source" >"$destination"
      ;;
    *) return 1 ;;
  esac
}

apply_xray_port_patch() {
  local source="$1" destination="$2" new_port="$3"
  valid_port "$new_port" || return 1
  jq --argjson port "$new_port" '.inbounds[0].port = $port' "$source" >"$destination"
}

apply_naive_port_patch() {
  local source="$1" destination="$2" new_port="$3"
  valid_port "$new_port" || return 1
  awk -v port="$new_port" '
    !replaced && /^[[:space:]]*(https:\/\/:[0-9]+,[[:space:]]+|:[0-9]+,[[:space:]]+)?[A-Za-z0-9.-]+:[0-9]+[[:space:]]*\{/ {
      domain = ($1 ~ /,$/) ? $2 : $1
      sub(/:[0-9]+$/, "", domain)
      printf "https://:%s, %s:%s {\n", port, domain, port
      replaced=1
      next
    }
    { print }
    END { if (!replaced) exit 1 }
  ' "$source" >"$destination"
}

apply_reality_target_patch() {
  local source="$1" destination="$2" target="$3" sni="$4"
  valid_domain "$sni" || return 1
  jq --arg target "$target" --arg sni "$sni" \
    '.inbounds[0].streamSettings.realitySettings.target = $target | .inbounds[0].streamSettings.realitySettings.serverNames = [$sni]' \
    "$source" >"$destination"
}

rewrite_links_port() {
  local source="$1" destination="$2" new_port="$3"
  valid_port "$new_port" || return 1
  local line encoded suffix b64_std pad_len decoded rewritten reencoded
  : >"$destination" || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    if [[ "$line" == http2://* && "$line" != http2://*:*@* ]]; then
      encoded="${line#http2://}"
      suffix=""
      if [[ "$encoded" == *[\?#]* ]]; then
        suffix="${encoded#"${encoded%%[\?#]*}"}"
        encoded="${encoded%%[\?#]*}"
      fi
      b64_std="$(printf '%s' "$encoded" | tr '_-' '/+')"
      pad_len=$(( (4 - ${#b64_std} % 4) % 4 ))
      while (( pad_len > 0 )); do
        b64_std="${b64_std}="
        pad_len=$((pad_len - 1))
      done
      if decoded="$(printf '%s' "$b64_std" | base64 -d 2>/dev/null)" && [[ "$decoded" == *@*:* ]]; then
        rewritten="$(printf '%s' "$decoded" | sed -E "s/@(\[[0-9a-fA-F:]+\]|[^:@/?#]+):[0-9]+/@\1:${new_port}/")"
        reencoded="$(printf '%s' "$rewritten" | base64 | tr '+/' '-_' | tr -d '\r\n')"
        printf 'http2://%s%s\n' "$reencoded" "$suffix" >>"$destination"
        continue
      fi
    fi
    printf '%s\n' "$line" | sed -E "s/@(\[[0-9a-fA-F:]+\]|[^:@/?#]+):[0-9]+/@\1:${new_port}/" >>"$destination"
  done <"$source"
}

rewrite_links_sni() {
  local source="$1" destination="$2" new_sni="$3" encoded_sni
  valid_domain "$new_sni" || return 1
  encoded_sni="$(urlencode "$new_sni")"
  sed -E "s/([?&]sni=)[^&#]*/\1${encoded_sni}/g" "$source" >"$destination"
}

is_cf_port() {
  local wanted="$1" item
  for item in "${CF_HTTPS_PORTS[@]}"; do
    [[ "$wanted" == "$item" ]] && return 0
  done
  return 1
}

prompt_with_validator() {
  local message="$1" default_value="$2" validator="$3" input=""
  while true; do
    if [[ -n "$default_value" ]]; then
      read -r -p "${message} [默认 ${default_value}]: " input || die "输入已中断。"
      input="${input:-$default_value}"
    else
      read -r -p "${message}: " input || die "输入已中断。"
    fi
    if "$validator" "$input"; then
      PROMPT_RESULT="$input"
      return
    fi
    warn "输入格式无效，请重新输入。"
  done
}

select_number() {
  local message="$1" minimum="$2" maximum="$3" default_value="${4:-}" input=""
  while true; do
    if [[ -n "$default_value" ]]; then
      read -r -p "${message} [默认 ${default_value}]: " input || die "输入已中断。"
      input="${input:-$default_value}"
    else
      read -r -p "${message}: " input || die "输入已中断。"
    fi
    if [[ "$input" =~ ^[0-9]+$ ]] && (( 10#$input >= 10#$minimum && 10#$input <= 10#$maximum )); then
      PROMPT_RESULT="$input"
      return
    fi
    warn "请输入 ${minimum}-${maximum}。"
  done
}

yes_no() {
  local message="$1" default_yes="${2:-yes}" input=""
  if [[ "$default_yes" == "yes" ]]; then
    read -r -p "${message} [Y/n]: " input || return 1
    [[ -z "$input" || "$input" =~ ^[yY]$ ]]
  else
    read -r -p "${message} [y/N]: " input || return 1
    [[ "$input" =~ ^[yY]$ ]]
  fi
}

random_path() {
  printf '/%s\n' "$(openssl rand -hex 16)"
}

new_uuid() {
  local value
  value="$(xray uuid 2>/dev/null | tr -d '\r\n')"
  valid_uuid "$value" || die "Xray 未能生成有效 UUID。"
  printf '%s\n' "$value"
}

prompt_uuid() {
  local saved generated input
  saved="$(saved_state_field uuid)"
  generated="$(new_uuid)"
  while true; do
    if valid_uuid "$saved"; then
      read -r -p "请输入 UUID [回车沿用当前 ${saved}，输入 new 重新生成]: " input || die "输入已中断。"
      if [[ -z "$input" ]]; then
        input="$saved"
      elif [[ "$(lowercase "$input")" == "new" ]]; then
        input="$generated"
        info "已生成新 UUID：${input}"
      fi
    else
      read -r -p "请输入 UUID [回车自动生成 ${generated}]: " input || die "输入已中断。"
      input="${input:-$generated}"
    fi
    if valid_uuid "$input"; then
      PROMPT_RESULT="$(lowercase "$input")"
      return
    fi
    warn "UUID 格式无效。"
  done
}

prompt_naive_password() {
  local generated input
  generated="$(openssl rand -hex 16)"
  while true; do
    read -r -s -p "请输入 Naive 密码 [回车自动生成]: " input || die "输入已中断。"
    printf '\n'
    input="${input:-$generated}"
    if valid_naive_credential "$input"; then
      PROMPT_RESULT="$input"
      return
    fi
    warn "密码只能包含字母、数字、点、下划线、短横线或波浪线，长度 1-64。"
  done
}

urlencode() {
  jq -rn --arg value "$1" '$value|@uri'
}

format_url_host() {
  local host="$1"
  if valid_ipv6 "$host"; then
    printf '[%s]\n' "$host"
  else
    printf '%s\n' "$host"
  fi
}

host_port() {
  printf '%s:%s\n' "$(format_url_host "$1")" "$2"
}

profile_label() {
  case "$1" in
    "$PROFILE_CF") printf '%s\n' "Cloudflare CDN · VLESS + XHTTP + TLS" ;;
    "$PROFILE_REALITY_RAW") printf '%s\n' "REALITY 高速直连 · VLESS + RAW + Vision" ;;
    "$PROFILE_REALITY_XHTTP") printf '%s\n' "REALITY XHTTP 直连 · VLESS + XHTTP" ;;
    "$PROFILE_NAIVE") printf '%s\n' "原版 NaiveProxy · Caddy forwardproxy@naive" ;;
    *) printf '%s\n' "未知协议" ;;
  esac
}

profile_service() {
  case "$1" in
    "$PROFILE_NAIVE") printf '%s\n' "$NAIVE_SERVICE" ;;
    *) printf '%s\n' "xray" ;;
  esac
}

service_label() {
  case "$1" in
    xray) printf '%s\n' "Xray" ;;
    "$NAIVE_SERVICE") printf '%s\n' "Naive Caddy" ;;
    *) printf '%s\n' "$1" ;;
  esac
}

choose_profile() {
  blue "----------------------- 选择要安装 / 重配的协议（Xray 与 Naive 共存） -----------------------"
  echo "  1) Cloudflare CDN：VLESS + XHTTP + TLS"
  echo "  2) REALITY 高速直连：VLESS + RAW + REALITY + Vision（推荐直连）"
  echo "  3) REALITY XHTTP 直连：VLESS + XHTTP + REALITY"
  echo "  4) 原版 NaiveProxy：Caddy forwardproxy@naive"
  echo "------------------------------------------------------------"
  select_number "请选择" 1 4 2
  case "$PROMPT_RESULT" in
    1) SELECTED_PROFILE="$PROFILE_CF" ;;
    2) SELECTED_PROFILE="$PROFILE_REALITY_RAW" ;;
    3) SELECTED_PROFILE="$PROFILE_REALITY_XHTTP" ;;
    4) SELECTED_PROFILE="$PROFILE_NAIVE" ;;
  esac
}

tls_output_has_required_features() {
  local output="$1"
  grep -Eqi 'TLSv1\.3|Protocol version:[[:space:]]*TLSv1\.3|Protocol[[:space:]]*:[[:space:]]*TLSv1\.3' <<<"$output" || return 1
  grep -Eqi 'ALPN protocol:[[:space:]]*h2|ALPN:[[:space:]]*h2' <<<"$output" || return 1
  grep -Eqi 'Server Temp Key:[[:space:]]*X25519|Negotiated TLS1\.3 group:[[:space:]]*X25519|Peer Temp Key:[[:space:]]*X25519' <<<"$output"
}

strip_null_bytes() {
  LC_ALL=C tr -d '\000'
}

probe_reality_target() {
  local endpoint="$1" server_name="$2" port="$3" output start end
  start="$(date +%s%3N)"
  if ! output="$(timeout "$PROBE_TIMEOUT" openssl s_client \
      -connect "$(host_port "$endpoint" "$port")" \
      -servername "$server_name" \
      -verify_return_error \
      -verify_hostname "$server_name" \
      -alpn h2 -tls1_3 -groups X25519 </dev/null 2>&1 | strip_null_bytes)"; then
    return 1
  fi
  tls_output_has_required_features "$output" || return 1
  grep -Fq 'Verify return code: 0 (ok)' <<<"$output" || return 1
  end="$(date +%s%3N)"
  printf '%s\n' "$((end - start))"
}

extract_first_certificate() {
  awk '
    /-----BEGIN CERTIFICATE-----/ { capture=1 }
    capture { print }
    /-----END CERTIFICATE-----/ { exit }
  '
}

extract_dns_sans() {
  openssl x509 -noout -ext subjectAltName 2>/dev/null \
    | grep -oE 'DNS:[^,[:space:]]+' \
    | sed 's/^DNS://' \
    | tr '[:upper:]' '[:lower:]'
}

normalize_san_candidate() {
  local value
  value="$(lowercase "$1")"
  if [[ "$value" == \*.* ]]; then
    value="www.${value#*.}"
  fi
  valid_domain "$value" || return 1
  printf '%s\n' "$value"
}

probe_candidate_worker() {
  local endpoint="$1" server_name="$2" port="$3" output_file="$4" rtt
  if rtt="$(probe_reality_target "$endpoint" "$server_name" "$port")"; then
    printf '%s|%s|%s|%s\n' "$rtt" "$endpoint" "$server_name" "$port" >"$output_file"
  fi
}

warn_if_risky_reality_sni() {
  local host="$1" sni="$2"
  if [[ "$host" =~ (^|\.)(apple|icloud|cdn-apple)\. || "$sni" =~ (^|\.)(apple|icloud|cdn-apple)\. ]]; then
    warn "Xray 官方提示：使用 apple / icloud 相关域名作为 REALITY 目标容易触发 GFW 封锁，建议更换其他目标。"
  fi
}

choose_from_result_directory() {
  local directory="$1" title="$2" combined line index=0 choice
  local rtt endpoint server_name candidate_port
  local selected_rtt selected_host selected_sni selected_port
  combined="${directory}/combined.txt"
  find "$directory" -maxdepth 1 -type f -name 'result.*' -exec cat {} + 2>/dev/null \
    | sort -n -t '|' -k1,1 \
    | awk -F'|' '!seen[$2 FS $3 FS $4]++' >"$combined" \
    || die "候选结果汇总失败，请检查 ${directory} 的可用空间和读写权限。"
  [[ -s "$combined" ]] || return 1
  blue "$title"
  while IFS='|' read -r rtt endpoint server_name candidate_port; do
    index=$((index + 1))
    printf '  %d) %-40s target=%-21s %sms\n' "$index" "$server_name" "$(host_port "$endpoint" "$candidate_port")" "$rtt"
  done <"$combined"
  select_number "选择目标" 1 "$index" 1
  choice="$PROMPT_RESULT"
  line="$(sed -n "${choice}p" "$combined")"
  IFS='|' read -r selected_rtt selected_host selected_sni selected_port <<<"$line"
  [[ "$selected_rtt" =~ ^[0-9]+$ ]] || die "候选目标延迟数据无效。"
  valid_host "$selected_host" || die "候选目标地址无效：${selected_host:-空}"
  valid_domain "$selected_sni" || die "候选目标 SNI 无效：${selected_sni:-空}"
  valid_port "$selected_port" || die "候选目标端口无效：${selected_port:-空}"
  REALITY_TARGET_HOST="$selected_host"
  REALITY_SERVER_NAME="$selected_sni"
  REALITY_TARGET_PORT="$selected_port"
  warn_if_risky_reality_sni "$REALITY_TARGET_HOST" "$REALITY_SERVER_NAME"
}

select_curated_target() {
  local candidates=(
    www.microsoft.com
    addons.mozilla.org
    www.debian.org
    www.kernel.org
    www.mozilla.org
    www.python.org
    nodejs.org
    www.freebsd.org
    www.openbsd.org
    download.opensuse.org
    archive.ubuntu.com
    store.steampowered.com
  )
  local directory domain index=0 pid write_failed=0
  local -a workers=()
  directory="$(mktemp -d /tmp/sekai.candidates.XXXXXX)" \
    || die "无法在 /tmp 创建候选结果目录，请检查可用空间和写入权限。"
  cleanup_paths+=("$directory")
  info "并发探测内置 REALITY 候选站……"
  for domain in "${candidates[@]}"; do
    index=$((index + 1))
    probe_candidate_worker "$domain" "$domain" 443 "${directory}/result.${index}" &
    workers+=("$!")
  done
  for pid in "${workers[@]}"; do
    wait "$pid" || write_failed=1
  done
  (( write_failed == 0 )) || die "候选结果写入失败，请检查 ${directory} 的可用空间和写入权限。"
  choose_from_result_directory "$directory" "可用 REALITY 目标（按握手延迟排序）" \
    || die "没有候选站同时满足 TLS 1.3、HTTP/2、X25519 和证书校验。"
}

detect_public_ipv4() {
  local value=""
  value="$(curl -4fsS --max-time 5 https://api.ipify.org 2>/dev/null || true)"
  if ! valid_ipv4 "$value"; then
    value="$(curl -4fsS --max-time 5 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | awk -F= '$1=="ip" {print $2; exit}' || true)"
  fi
  valid_ipv4 "$value" && printf '%s\n' "$value"
}

detect_public_ipv6() {
  local value=""
  value="$(curl -6fsS --max-time 5 https://api64.ipify.org 2>/dev/null || true)"
  if ! valid_ipv6 "$value"; then
    value="$(curl -6fsS --max-time 5 'https://[2606:4700:4700::1111]/cdn-cgi/trace' 2>/dev/null | awk -F= '$1=="ip" {print $2; exit}' || true)"
  fi
  valid_ipv6 "$value" && printf '%s\n' "$value"
}

detect_public_ip() {
  detect_public_ipv4 || detect_public_ipv6 || true
}

scan_neighbor_worker() {
  local ip="$1" output_file="$2" output cert sans san candidate rtt
  if ! output="$(timeout "$NEIGHBOR_TIMEOUT" openssl s_client \
      -connect "${ip}:443" -alpn h2 -tls1_3 -groups X25519 -showcerts </dev/null 2>&1 | strip_null_bytes)"; then
    return
  fi
  tls_output_has_required_features "$output" || return
  cert="$(extract_first_certificate <<<"$output")"
  [[ -n "$cert" ]] || return
  sans="$(extract_dns_sans <<<"$cert" || true)"
  while IFS= read -r san; do
    [[ -n "$san" ]] || continue
    candidate="$(normalize_san_candidate "$san" || true)"
    [[ -n "$candidate" ]] || continue
    if rtt="$(probe_reality_target "$ip" "$candidate" 443)"; then
      printf '%s|%s|%s|443\n' "$rtt" "$ip" "$candidate" >"$output_file"
      return
    fi
  done <<<"$sans"
}

select_neighbor_target() {
  local detected input a b c d directory last scanned=0
  detected="$(detect_public_ipv4 || true)"
  prompt_with_validator "服务器公网 IPv4" "$detected" valid_ipv4
  input="$PROMPT_RESULT"
  IFS=. read -r a b c d <<<"$input"
  warn "即将对 ${a}.${b}.${c}.0/24 的 254 个地址发起限速 TLS 握手。"
  warn "扫描可能触发云厂商风控；仅应在你获准测试的网络范围内使用。"
  local token=""
  read -r -p "输入 SCAN 继续: " token || die "输入已中断。"
  [[ "$token" == "SCAN" ]] || die "已取消邻居扫描。"

  directory="$(mktemp -d /tmp/sekai.neighbors.XXXXXX)" \
    || die "无法在 /tmp 创建候选结果目录，请检查可用空间和写入权限。"
  cleanup_paths+=("$directory")
  info "开始扫描 ${a}.${b}.${c}.0/24，并发 ${NEIGHBOR_CONCURRENCY}，单地址超时 ${NEIGHBOR_TIMEOUT}s……"
  for last in $(seq 1 254); do
    [[ "$last" == "$d" ]] && continue
    if (( scanned >= NEIGHBOR_CONCURRENCY )); then
      wait -n || true
    fi
    scan_neighbor_worker "${a}.${b}.${c}.${last}" "${directory}/result.${last}" &
    scanned=$((scanned + 1))
    if (( scanned % 32 == 0 )); then
      printf '\r[信息] 已提交 %d/253 个地址' "$scanned"
    fi
  done
  wait || true
  printf '\r[信息] 邻居扫描完成。%20s\n' ""
  choose_from_result_directory "$directory" "验证通过的邻居目标" \
    || die "该 /24 中没有发现验证通过的 REALITY 邻居目标。"
}

select_manual_target() {
  local rtt sni_default=""
  prompt_with_validator "REALITY 目标域名或 IP" "www.microsoft.com" valid_host
  REALITY_TARGET_HOST="$(lowercase "$PROMPT_RESULT")"
  prompt_with_validator "REALITY 目标端口" "443" valid_port
  REALITY_TARGET_PORT="$PROMPT_RESULT"
  if valid_domain "$REALITY_TARGET_HOST"; then
    sni_default="$REALITY_TARGET_HOST"
  fi
  prompt_with_validator "客户端 SNI" "$sni_default" valid_domain
  REALITY_SERVER_NAME="$(lowercase "$PROMPT_RESULT")"
  info "验证目标 TLS 能力和证书……"
  rtt="$(probe_reality_target "$REALITY_TARGET_HOST" "$REALITY_SERVER_NAME" "$REALITY_TARGET_PORT" || true)"
  [[ -n "$rtt" ]] || die "目标未同时通过 TLS 1.3、HTTP/2、X25519 和证书校验。"
  info "目标验证通过，握手约 ${rtt}ms。"
  warn_if_risky_reality_sni "$REALITY_TARGET_HOST" "$REALITY_SERVER_NAME"
}

select_reality_target() {
  REALITY_TARGET_SOURCE=external
  blue "--------------------- REALITY 目标来源 ---------------------"
  echo "  1) 自定义域名/IP 与 SNI"
  echo "  2) 探测内置 TLS 候选网站（默认）"
  echo "  3) 扫描服务器公网 IP 所在 /24 邻居"
  echo "  4) 本机 Naive 伪装站（要求运行且证书校验通过）"
  select_number "请选择" 1 4 2
  case "$PROMPT_RESULT" in
    1) select_manual_target ;;
    2) select_curated_target ;;
    3) select_neighbor_target ;;
    4) select_local_naive_target ;;
  esac
}

parse_reality_keys() {
  local output="$1"
  REALITY_PRIVATE_KEY="$(sed -nE 's/^(PrivateKey|Private key):[[:space:]]*//p' <<<"$output" | head -n 1)"
  REALITY_PUBLIC_KEY="$(sed -nE 's/^(Password( \(PublicKey\))?|PublicKey|Public key):[[:space:]]*//p' <<<"$output" | head -n 1)"
  [[ -n "$REALITY_PRIVATE_KEY" && -n "$REALITY_PUBLIC_KEY" ]]
}

generate_reality_keys() {
  local output
  output="$(xray x25519 2>/dev/null)" || die "Xray 无法生成 REALITY 密钥。"
  parse_reality_keys "$output" || die "无法解析 xray x25519 输出。"
  REALITY_SHORT_ID="$(openssl rand -hex 8)"
}

xray_stats_api_policy_json() {
  jq -n --arg listen "$XRAY_API_SERVER" '{
    stats: {},
    api: {
      tag: "api",
      listen: $listen,
      services: ["HandlerService", "StatsService"]
    },
    policy: {
      levels: {
        "0": {
          statsUserUplink: true,
          statsUserDownlink: true
        }
      },
      system: {
        statsInboundUplink: true,
        statsInboundDownlink: true
      }
    }
  }'
}

xray_render_clients_json() {
  local profile="$1" owner_uuid="$2" use_flow="false" uuid_file
  [[ "$profile" == "$PROFILE_REALITY_RAW" ]] && use_flow="true"
  if [[ -f "$XRAY_USERS_FILE" ]] && jq -e '.users | type == "array"' "$XRAY_USERS_FILE" >/dev/null 2>&1; then
    uuid_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
    cleanup_paths+=("$uuid_file")
    printf '%s' "$owner_uuid" >"$uuid_file"
    jq --rawfile ownerUuid "$uuid_file" --argjson useFlow "$use_flow" '
      [.users[] | select(.enabled == true and ((.quotaExceeded // false) | not)) |
        (if .name == "owner" and ($ownerUuid | length) > 0 then .uuid = $ownerUuid else . end) |
        if $useFlow then
          {id: .uuid, email: .name, level: 0, flow: "xtls-rprx-vision"}
        else
          {id: .uuid, email: .name, level: 0}
        end
      ]
    ' "$XRAY_USERS_FILE"
    return
  fi
  uuid_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  cleanup_paths+=("$uuid_file")
  printf '%s' "$owner_uuid" >"$uuid_file"
  jq -n --rawfile uuid "$uuid_file" --argjson useFlow "$use_flow" '
    if $useFlow then
      [{id: $uuid, email: "owner", level: 0, flow: "xtls-rprx-vision"}]
    else
      [{id: $uuid, email: "owner", level: 0}]
    end
  '
}

render_cf_config() {
  local destination="$1" uuid="$2" port="$3" domain="$4" path="$5" mode="$6"
  local clients_file stats_file
  clients_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  stats_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  cleanup_paths+=("$clients_file" "$stats_file")
  xray_render_clients_json "$PROFILE_CF" "$uuid" >"$clients_file"
  xray_stats_api_policy_json >"$stats_file"
  jq -n \
    --slurpfile clients "$clients_file" \
    --slurpfile statsApi "$stats_file" \
    --argjson port "$port" \
    --arg domain "$domain" \
    --arg path "$path" \
    --arg mode "$mode" \
    --arg cert "$XRAY_CERT" \
    --arg key "$XRAY_KEY" \
    --arg maxEachPost "$XHTTP_MAX_EACH_POST_BYTES" \
    --arg streamUpSecs "$XHTTP_STREAM_UP_SERVER_SECS" \
    --arg paddingBytes "$XHTTP_PADDING_BYTES" \
    --argjson outboundDns "$(outbound_priority_dns_json)" \
    --argjson directOutbound "$(outbound_priority_direct_json)" '
    (if ($outboundDns | length) > 0 then {dns: $outboundDns} else {} end)
    + $statsApi[0]
    + {
      log: {loglevel: "warning"},
      inbounds: [{
        tag: "vless-xhttp-tls",
        listen: "::",
        port: $port,
        protocol: "vless",
        settings: {clients: $clients[0], decryption: "none"},
        streamSettings: {
          network: "xhttp",
          security: "tls",
          tlsSettings: {
            serverName: $domain,
            rejectUnknownSni: true,
            alpn: ["h2", "http/1.1"],
            minVersion: "1.3",
            certificates: [{certificateFile: $cert, keyFile: $key}]
          },
          xhttpSettings: {
            host: $domain,
            path: $path,
            mode: $mode,
            scMaxEachPostBytes: $maxEachPost,
            scStreamUpServerSecs: $streamUpSecs,
            xPaddingBytes: $paddingBytes
          }
        },
        sniffing: {enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true}
      }],
      routing: {rules: [{type: "field", ip: ["geoip:private"], outboundTag: "block"}]},
      outbounds: [
        $directOutbound,
        {tag: "block", protocol: "blackhole"}
      ]
    }' >"$destination"
}

render_reality_raw_config() {
  local destination="$1" uuid="$2" port="$3" target="$4" sni="$5" private_key="$6" short_id="$7"
  local clients_file stats_file key_file
  clients_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  stats_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  key_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  cleanup_paths+=("$clients_file" "$stats_file" "$key_file")
  xray_render_clients_json "$PROFILE_REALITY_RAW" "$uuid" >"$clients_file"
  xray_stats_api_policy_json >"$stats_file"
  printf '%s' "$private_key" >"$key_file"
  jq -n \
    --slurpfile clients "$clients_file" \
    --slurpfile statsApi "$stats_file" \
    --argjson port "$port" \
    --arg target "$target" \
    --arg sni "$sni" \
    --rawfile privateKey "$key_file" \
    --arg shortId "$short_id" \
    --argjson outboundDns "$(outbound_priority_dns_json)" \
    --argjson directOutbound "$(outbound_priority_direct_json)" '
    (if ($outboundDns | length) > 0 then {dns: $outboundDns} else {} end)
    + $statsApi[0]
    + {
      log: {loglevel: "warning"},
      inbounds: [{
        tag: "vless-reality-raw",
        listen: "::",
        port: $port,
        protocol: "vless",
        settings: {
          clients: $clients[0],
          decryption: "none"
        },
        streamSettings: {
          network: "raw",
          security: "reality",
          realitySettings: {
            show: false,
            target: $target,
            xver: 0,
            serverNames: [$sni],
            privateKey: $privateKey,
            shortIds: [$shortId]
          }
        },
        sniffing: {enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true}
      }],
      routing: {rules: [{type: "field", ip: ["geoip:private"], outboundTag: "block"}]},
      outbounds: [
        $directOutbound,
        {tag: "block", protocol: "blackhole"}
      ]
    }' >"$destination"
}

render_reality_xhttp_config() {
  local destination="$1" uuid="$2" port="$3" target="$4" sni="$5" private_key="$6" short_id="$7" path="$8" mode="$9"
  local clients_file stats_file key_file
  clients_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  stats_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  key_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  cleanup_paths+=("$clients_file" "$stats_file" "$key_file")
  xray_render_clients_json "$PROFILE_REALITY_XHTTP" "$uuid" >"$clients_file"
  xray_stats_api_policy_json >"$stats_file"
  printf '%s' "$private_key" >"$key_file"
  jq -n \
    --slurpfile clients "$clients_file" \
    --slurpfile statsApi "$stats_file" \
    --argjson port "$port" \
    --arg target "$target" \
    --arg sni "$sni" \
    --rawfile privateKey "$key_file" \
    --arg shortId "$short_id" \
    --arg path "$path" \
    --arg mode "$mode" \
    --arg maxEachPost "$XHTTP_MAX_EACH_POST_BYTES" \
    --arg streamUpSecs "$XHTTP_STREAM_UP_SERVER_SECS" \
    --arg paddingBytes "$XHTTP_PADDING_BYTES" \
    --argjson outboundDns "$(outbound_priority_dns_json)" \
    --argjson directOutbound "$(outbound_priority_direct_json)" '
    (if ($outboundDns | length) > 0 then {dns: $outboundDns} else {} end)
    + $statsApi[0]
    + {
      log: {loglevel: "warning"},
      inbounds: [{
        tag: "vless-reality-xhttp",
        listen: "::",
        port: $port,
        protocol: "vless",
        settings: {clients: $clients[0], decryption: "none"},
        streamSettings: {
          network: "xhttp",
          security: "reality",
          realitySettings: {
            show: false,
            target: $target,
            xver: 0,
            serverNames: [$sni],
            privateKey: $privateKey,
            shortIds: [$shortId]
          },
          xhttpSettings: {
            path: $path,
            mode: $mode,
            scMaxEachPostBytes: $maxEachPost,
            scStreamUpServerSecs: $streamUpSecs,
            xPaddingBytes: $paddingBytes
          }
        },
        sniffing: {enabled: true, destOverride: ["http", "tls", "quic"], routeOnly: true}
      }],
      routing: {rules: [{type: "field", ip: ["geoip:private"], outboundTag: "block"}]},
      outbounds: [
        $directOutbound,
        {tag: "block", protocol: "blackhole"}
      ]
    }' >"$destination"
}

render_naive_caddyfile() {
  local destination="$1" domain="$2" port="$3" username="$4" password="$5" tls_mode="$6" tls_email="$7"
  {
    printf '%s\n' '{'
    printf '%s\n' '    order forward_proxy before file_server'
    printf '%s\n' '    log {'
    printf '%s\n' '        exclude http.log.error'
    printf '%s\n' '    }'
    if [[ "$tls_mode" == "certificate" ]]; then
      printf '%s\n' '    auto_https disable_redirects'
    fi
    printf '%s\n' '}'
    # CONNECT 的 Host 是目标网站，必须先提供不限制 Host 的 HTTPS 入口。
    # 域名地址保留证书自动化；两项显式使用同一端口，避免额外监听 443。
    printf '\nhttps://:%s, %s:%s {\n' "$port" "$domain" "$port"
    if [[ "$tls_mode" == "acme" ]]; then
      printf '    tls %s\n' "$tls_email"
    else
      printf '    tls %s %s\n' "$NAIVE_CERT" "$NAIVE_KEY"
    fi
    printf '%s\n' '    encode'
    printf '%s\n' '    forward_proxy {'
    printf '        basic_auth %s %s\n' "$username" "$password"
    printf '%s\n' '        hide_ip'
    printf '%s\n' '        hide_via'
    printf '%s\n' '        probe_resistance'
    printf '%s\n' '        acl {'
    printf '%s\n' '            deny 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 ::1/128 fc00::/7 fe80::/10 localhost'
    printf '%s\n' '            allow all'
    printf '%s\n' '        }'
    printf '%s\n' '    }'
    printf '%s\n' '    file_server {'
    printf '        root %s\n' "$NAIVE_SITE_ROOT"
    printf '%s\n' '    }'
    printf '%s\n' '}'
  } >"$destination"
}

build_cf_link() {
  local uuid="$1" address="$2" port="$3" domain="$4" path="$5" mode="$6" alpn="$7" remark="$8"
  printf 'vless://%s@%s?encryption=none&security=tls&sni=%s&fp=chrome&alpn=%s&type=xhttp&host=%s&path=%s&mode=%s#%s\n' \
    "$uuid" "$(host_port "$address" "$port")" "$(urlencode "$domain")" "$(urlencode "$alpn")" \
    "$(urlencode "$domain")" "$(urlencode "$path")" "$(urlencode "$mode")" "$(urlencode "$remark")"
}

build_reality_raw_link() {
  local uuid="$1" address="$2" port="$3" sni="$4" public_key="$5" short_id="$6"
  printf 'vless://%s@%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&spx=%s&type=tcp#%s\n' \
    "$uuid" "$(host_port "$address" "$port")" "$(urlencode "$sni")" "$(urlencode "$public_key")" \
    "$(urlencode "$short_id")" "$(urlencode /)" "$(urlencode 'Sekai-REALITY-RAW')"
}

build_reality_xhttp_link() {
  local uuid="$1" address="$2" port="$3" sni="$4" public_key="$5" short_id="$6" path="$7" mode="$8"
  printf 'vless://%s@%s?encryption=none&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&spx=%s&type=xhttp&path=%s&mode=%s#%s\n' \
    "$uuid" "$(host_port "$address" "$port")" "$(urlencode "$sni")" "$(urlencode "$public_key")" \
    "$(urlencode "$short_id")" "$(urlencode /)" "$(urlencode "$path")" "$(urlencode "$mode")" \
    "$(urlencode 'Sekai-REALITY-XHTTP')"
}

build_naive_link() {
  local username="$1" password="$2" address="$3" port="$4"
  printf 'naive+https://%s:%s@%s?security=tls&sni=%s&padding=true#%s\n' \
    "$(urlencode "$username")" "$(urlencode "$password")" \
    "$(host_port "$address" "$port")" "$(urlencode "$address")" \
    "$(urlencode 'Sekai-Naive')"
}

build_naive_shadowrocket_link() {
  local username="$1" password="$2" address="$3" port="$4" payload
  payload="$(printf '%s:%s@%s' "$username" "$password" "$(host_port "$address" "$port")" | base64 | tr '+/' '-_' | tr -d '\r\n')"
  printf 'http2://%s?peer=%s&padding=1#%s\n' \
    "$payload" "$(urlencode "$address")" "$(urlencode 'Sekai-Naive')"
}

naive_client_proxy_from_link() {
  local link="$1"
  link="${link#naive+}"
  link="${link%%#*}"
  link="${link%%\?*}"
  printf '%s' "$link"
}

save_naive_client_config() {
  local stage proxy_file proxy_url
  stage="$(mktemp "${SEKAI_STAGING}/naive-client.XXXXXX")"
  cleanup_paths+=("$stage")
  proxy_file="$(mktemp /tmp/sekai.jqarg.XXXXXX)"
  cleanup_paths+=("$proxy_file")
  proxy_url="$(naive_client_proxy_from_link "$PRIMARY_LINK")"
  printf '%s' "$proxy_url" >"$proxy_file"
  jq -n \
    --arg listen "socks://127.0.0.1:1080" \
    --rawfile proxy "$proxy_file" \
    '{"listen":$listen,"proxy":$proxy,"log":""}' >"$stage" || return 1
  atomic_install_file "$stage" "$NAIVE_CLIENT_CONFIG" 600
}

certificate_key_match() {
  local cert="$1" key="$2" cert_hash key_hash
  cert_hash="$(openssl x509 -in "$cert" -pubkey -noout \
    | openssl pkey -pubin -outform DER 2>/dev/null \
    | sha256sum | awk '{print $1}')" || return 1
  key_hash="$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null \
    | sha256sum | awk '{print $1}')" || return 1
  [[ -n "$cert_hash" && "$cert_hash" == "$key_hash" ]]
}

prepare_existing_certificate() {
  local domain="$1" stage_cert="$2" stage_key="$3" cert_path key_path
  while true; do
    read -r -p "证书 PEM 文件路径: " cert_path || die "输入已中断。"
    [[ -f "$cert_path" ]] || { warn "证书文件不存在。"; continue; }
    break
  done
  while true; do
    read -r -p "私钥 PEM 文件路径: " key_path || die "输入已中断。"
    [[ -f "$key_path" ]] || { warn "私钥文件不存在。"; continue; }
    break
  done
  openssl x509 -in "$cert_path" -noout >/dev/null 2>&1 || die "证书 PEM 无效。"
  openssl pkey -in "$key_path" -noout >/dev/null 2>&1 || die "私钥 PEM 无效或带有未解锁口令。"
  openssl x509 -in "$cert_path" -noout -checkhost "$domain" 2>/dev/null | grep -q 'does match' \
    || die "证书 SAN 不覆盖 ${domain}。"
  certificate_key_match "$cert_path" "$key_path" || die "证书与私钥不匹配。"
  install -m 600 "$cert_path" "$stage_cert"
  install -m 600 "$key_path" "$stage_key"
}

prepare_self_signed_certificate() {
  local domain="$1" stage_cert="$2" stage_key="$3"
  openssl ecparam -genkey -name prime256v1 -out "$stage_key" >/dev/null 2>&1
  openssl req -new -x509 -sha256 -days 3650 \
    -key "$stage_key" -out "$stage_cert" \
    -subj "/CN=${domain}" \
    -addext "subjectAltName=DNS:${domain}" \
    -addext "keyUsage=digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1
  chmod 600 "$stage_key" "$stage_cert"
}

ensure_xray_service_user() {
  [[ "${SEKAI_TEST_MODE:-0}" == "1" ]] && return 0
  if ! getent group "$XRAY_SERVICE_USER" >/dev/null 2>&1; then
    groupadd --system "$XRAY_SERVICE_USER"
  fi
  if ! id -u "$XRAY_SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --gid "$XRAY_SERVICE_USER" \
      --home-dir /var/log/xray --no-create-home --shell /usr/sbin/nologin "$XRAY_SERVICE_USER"
  fi
  if [[ -d /var/log/xray ]]; then
    chown -R "$XRAY_SERVICE_USER":"$XRAY_SERVICE_USER" /var/log/xray 2>/dev/null || true
  fi
  local unit_file stage
  for unit_file in /etc/systemd/system/xray.service /etc/systemd/system/xray@.service; do
    [[ -f "$unit_file" ]] || continue
    if grep -q '^User=nobody$' "$unit_file" 2>/dev/null; then
      stage="$(mktemp /tmp/sekai.xray-unit.XXXXXX)"
      cleanup_paths+=("$stage")
      sed 's/^User=nobody$/User='"$XRAY_SERVICE_USER"'/' "$unit_file" >"$stage"
      atomic_install_file "$stage" "$unit_file" 644
    fi
  done
  systemctl daemon-reload >/dev/null 2>&1 || true
}

xray_service_user_group() {
  local user group
  user="$(systemctl show -p User --value xray.service 2>/dev/null || true)"
  user="${user:-nobody}"
  group="$(id -gn "$user" 2>/dev/null || true)"
  printf '%s:%s\n' "$user" "${group:-nogroup}"
}

fix_runtime_permissions() {
  ensure_xray_service_user
  local identity group
  identity="$(xray_service_user_group)"
  group="${identity#*:}"
  if [[ -f "$XRAY_CONFIG" ]]; then
    chown "root:${group}" "$XRAY_CONFIG" 2>/dev/null || true
    chmod 640 "$XRAY_CONFIG"
  fi
  if [[ -d "$XRAY_CERT_DIR" ]]; then
    chown "root:${group}" "$XRAY_CERT_DIR" 2>/dev/null || true
    chmod 750 "$XRAY_CERT_DIR"
    [[ -f "$XRAY_CERT" ]] && { chown "root:${group}" "$XRAY_CERT" 2>/dev/null || true; chmod 640 "$XRAY_CERT"; }
    [[ -f "$XRAY_KEY" ]] && { chown "root:${group}" "$XRAY_KEY" 2>/dev/null || true; chmod 640 "$XRAY_KEY"; }
  fi
}

make_backup() {
  ensure_directories
  local scope="${1:-$SERVICE_CONTEXT}" stamp
  stamp="$(date -u +%Y%m%dT%H%M%SZ).$$"
  BACKUP_PATH="$(mktemp -d "${SEKAI_BACKUPS}/${stamp}.XXXXXX")"
  chmod 700 "$BACKUP_PATH"
  printf '%s\n' "$scope" >"${BACKUP_PATH}/scope"
  if [[ "$scope" == all || "$scope" == xray ]] && [[ -f "$XRAY_CONFIG" ]]; then
    cp -p "$XRAY_CONFIG" "${BACKUP_PATH}/config.json"
    touch "${BACKUP_PATH}/had-config"
  fi
  if [[ "$scope" == all || "$scope" == xray ]] && [[ -d "$XRAY_CERT_DIR" ]]; then
    cp -a "$XRAY_CERT_DIR" "${BACKUP_PATH}/cert"
    touch "${BACKUP_PATH}/had-cert"
  fi
  if [[ "$scope" == all || "$scope" == naive ]] && [[ -f "$NAIVE_CONFIG" ]]; then
    cp -p "$NAIVE_CONFIG" "${BACKUP_PATH}/naive-Caddyfile"
    touch "${BACKUP_PATH}/had-naive-config"
  fi
  if [[ "$scope" == all || "$scope" == naive ]] && [[ -f "$NAIVE_UNIT" ]]; then
    cp -p "$NAIVE_UNIT" "${BACKUP_PATH}/caddy-naive.service"
    touch "${BACKUP_PATH}/had-naive-unit"
  fi
  if [[ "$scope" == all || "$scope" == naive ]] && [[ -d "$NAIVE_CERT_DIR" && ( -f "$NAIVE_CERT" || -f "$NAIVE_KEY" ) ]]; then
    cp -a "$NAIVE_CERT_DIR" "${BACKUP_PATH}/naive-cert"
    touch "${BACKUP_PATH}/had-naive-cert"
  fi
  if [[ "$scope" == all || "$scope" == naive ]] && [[ -d "$NAIVE_SITE_ROOT" && -n "$(find "$NAIVE_SITE_ROOT" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
    cp -a "$NAIVE_SITE_ROOT" "${BACKUP_PATH}/naive-site"
    touch "${BACKUP_PATH}/had-naive-site"
  fi
  if [[ "$scope" == all || "$scope" == naive ]] && [[ -f "$NAIVE_CLIENT_CONFIG" ]]; then
    cp -p "$NAIVE_CLIENT_CONFIG" "${BACKUP_PATH}/naive-client.json"
    touch "${BACKUP_PATH}/had-naive-client"
  fi
  local slot file
  for slot in xray naive; do
    [[ "$scope" == all || "$scope" == "$slot" ]] || continue
    for file in "${slot}-state.json" "${slot}-links.txt"; do
      if [[ -f "${SEKAI_DIR}/${file}" ]]; then
        cp -p "${SEKAI_DIR}/${file}" "${BACKUP_PATH}/${file}"
        touch "${BACKUP_PATH}/had-${file}"
      fi
    done
  done
  if [[ "$scope" == all || "$scope" == xray ]] && [[ -f "$XRAY_USERS_FILE" ]]; then
    cp -p "$XRAY_USERS_FILE" "${BACKUP_PATH}/xray-users.json"
    touch "${BACKUP_PATH}/had-xray-users.json"
  fi
  if [[ "$scope" == all ]]; then
    for file in state.json share-links.txt .legacy-migrated; do
      if [[ -f "${SEKAI_DIR}/${file}" ]]; then
        cp -p "${SEKAI_DIR}/${file}" "${BACKUP_PATH}/${file}"
        touch "${BACKUP_PATH}/had-${file}"
      fi
    done
  fi
  if [[ "$scope" == all || "$scope" == xray ]] && systemctl is-active --quiet xray 2>/dev/null; then
    touch "${BACKUP_PATH}/was-xray-active"
  fi
  if [[ "$scope" == all || "$scope" == naive ]] && systemctl is-active --quiet "$NAIVE_SERVICE" 2>/dev/null; then
    touch "${BACKUP_PATH}/was-naive-active"
  fi
  printf '%s\n' "$SCRIPT_VERSION" >"${BACKUP_PATH}/sekai-version"
  chmod -R go-rwx "$BACKUP_PATH"
  info "已创建备份：${BACKUP_PATH}"
  prune_backups
}

prune_backups() {
  local keep=10 entry index
  local -a backups=()
  # 备份目录名以 UTC 时间戳开头，按名称倒序即按时间倒序。
  while IFS= read -r entry; do
    backups+=("$entry")
  done < <(find "$SEKAI_BACKUPS" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -r)
  (( ${#backups[@]} > keep )) || return 0
  for (( index = keep; index < ${#backups[@]}; index++ )); do
    info "超出保留数量（${keep} 份），删除旧备份：${backups[$index]}"
    rm -rf -- "${backups[$index]}"
  done
}

safe_remove_cert_dir() {
  if [[ "$XRAY_CERT_DIR" != "/usr/local/etc/xray/cert" ]]; then
    [[ "${SEKAI_TEST_MODE:-0}" == "1" && "$XRAY_CERT_DIR" == /tmp/sekai.self-test.*/xray/cert ]] \
      || die "拒绝清理异常证书路径。"
  fi
  [[ -d "$XRAY_CERT_DIR" ]] && rm -rf -- "$XRAY_CERT_DIR"
  return 0
}

safe_remove_naive_cert_dir() {
  if [[ "$NAIVE_CERT_DIR" != "/usr/local/etc/caddy-naive/cert" ]]; then
    [[ "${SEKAI_TEST_MODE:-0}" == "1" && "$NAIVE_CERT_DIR" == /tmp/sekai.self-test.*/naive/cert ]] \
      || die "拒绝清理异常 Naive 证书路径。"
  fi
  [[ -d "$NAIVE_CERT_DIR" ]] && rm -rf -- "$NAIVE_CERT_DIR"
  return 0
}

safe_remove_naive_site_root() {
  if [[ "$NAIVE_SITE_ROOT" != "/var/www/sekai-naive" ]]; then
    [[ "${SEKAI_TEST_MODE:-0}" == "1" && "$NAIVE_SITE_ROOT" == /tmp/sekai.self-test.*/naive/site ]] \
      || die "拒绝清理异常 Naive 站点路径。"
  fi
  [[ -d "$NAIVE_SITE_ROOT" ]] && rm -rf -- "$NAIVE_SITE_ROOT"
  return 0
}

restore_backup_files() {
  local backup="$1" scope slot file
  [[ "$backup" == "${SEKAI_BACKUPS}/"* && -d "$backup" ]] || die "备份路径无效：${backup}"
  scope="$(cat "${backup}/scope")"
  case "$scope" in xray|naive|all) ;; *) die '备份服务范围无效。' ;; esac
  if [[ "$scope" == all || "$scope" == xray ]]; then
    if [[ -f "${backup}/had-config" ]]; then install -m 640 "${backup}/config.json" "$XRAY_CONFIG"
    else rm -f -- "$XRAY_CONFIG"; fi
    safe_remove_cert_dir
    [[ ! -f "${backup}/had-cert" ]] || cp -a "${backup}/cert" "$XRAY_CERT_DIR"
    fix_runtime_permissions
  fi
  if [[ "$scope" == all || "$scope" == naive ]]; then
    if [[ -f "${backup}/had-naive-config" ]]; then install -m 640 "${backup}/naive-Caddyfile" "$NAIVE_CONFIG"
    else rm -f -- "$NAIVE_CONFIG"; fi
    if [[ -f "${backup}/had-naive-unit" ]]; then install -m 644 "${backup}/caddy-naive.service" "$NAIVE_UNIT"
    else rm -f -- "$NAIVE_UNIT"; fi
    safe_remove_naive_cert_dir
    [[ ! -f "${backup}/had-naive-cert" ]] || cp -a "${backup}/naive-cert" "$NAIVE_CERT_DIR"
    safe_remove_naive_site_root
    [[ ! -f "${backup}/had-naive-site" ]] || cp -a "${backup}/naive-site" "$NAIVE_SITE_ROOT"
    if [[ -f "${backup}/had-naive-client" ]]; then install -m 600 "${backup}/naive-client.json" "$NAIVE_CLIENT_CONFIG"
    else rm -f -- "$NAIVE_CLIENT_CONFIG"; fi
    fix_naive_runtime_permissions
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  for slot in xray naive; do
    [[ "$scope" == all || "$scope" == "$slot" ]] || continue
    for file in "${slot}-state.json" "${slot}-links.txt"; do
      if [[ -f "${backup}/had-${file}" ]]; then install -m 600 "${backup}/${file}" "${SEKAI_DIR}/${file}"
      else rm -f -- "${SEKAI_DIR}/${file}"; fi
    done
  done
  if [[ "$scope" == all || "$scope" == xray ]]; then
    if [[ -f "${backup}/had-xray-users.json" ]]; then install -m 600 "${backup}/xray-users.json" "$XRAY_USERS_FILE"
    else rm -f -- "$XRAY_USERS_FILE"; fi
  fi
  if [[ "$scope" == all ]]; then
    for file in state.json share-links.txt .legacy-migrated; do
      if [[ -f "${backup}/had-${file}" ]]; then install -m 600 "${backup}/${file}" "${SEKAI_DIR}/${file}"
      else rm -f -- "${SEKAI_DIR}/${file}"; fi
    done
  fi

}

restart_managed_service() {
  local service="$1"
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable "$service" >/dev/null 2>&1 || true
  systemctl restart "$service"
}

restart_xray() {
  restart_managed_service xray
}


managed_service_is_active() {
  local service="$1" test_value=""
  if [[ "${SEKAI_TEST_MODE:-0}" == "1" ]]; then
    case "$service" in
      xray) test_value="${SEKAI_TEST_XRAY_ACTIVE:-}" ;;
      "$NAIVE_SERVICE") test_value="${SEKAI_TEST_NAIVE_ACTIVE:-}" ;;
    esac
  fi
  if [[ -n "$test_value" ]]; then
    [[ "$test_value" == "1" ]]
  else
    systemctl is-active --quiet "$service"
  fi
}

service_main_pid() {
  local service="$1" test_value=""
  if [[ "${SEKAI_TEST_MODE:-0}" == "1" ]]; then
    case "$service" in
      xray) test_value="${SEKAI_TEST_XRAY_PID:-}" ;;
      "$NAIVE_SERVICE") test_value="${SEKAI_TEST_NAIVE_PID:-}" ;;
    esac
  fi
  if [[ -n "$test_value" ]]; then
    printf '%s\n' "$test_value"
  else
    systemctl show -p MainPID --value "${service}.service" 2>/dev/null || true
  fi
}

xray_service_is_active() {
  managed_service_is_active xray
}

naive_service_is_active() {
  managed_service_is_active "$NAIVE_SERVICE"
}

wait_for_managed_service() {
  local service="$1" budget_secs="${2:-10}" retries stable=0
  retries=$(( budget_secs * 4 ))
  while ((retries-- > 0)); do
    if managed_service_is_active "$service"; then
      stable=$((stable + 1))
      (( stable >= 4 )) && return 0
    else
      stable=0
    fi
    sleep 0.25
  done
  return 1
}

wait_for_service() {
  wait_for_managed_service xray
}

raw_tcp_listener_rows() {
  if [[ "${SEKAI_TEST_MODE:-0}" == "1" && -n "${SEKAI_TEST_SS_FILE:-}" ]]; then
    [[ -f "$SEKAI_TEST_SS_FILE" ]] || return 1
    sed -n '1,200p' "$SEKAI_TEST_SS_FILE"
  else
    ss -H -lntp 2>/dev/null
  fi
}

port_query_works() {
  raw_tcp_listener_rows >/dev/null
}

port_listener_rows() {
  local port="$1"
  valid_port "$port" || return 2
  raw_tcp_listener_rows \
    | awk -v wanted=":${port}" '$4 ~ wanted "$"'
}

port_is_listening() {
  local port="$1"
  port_listener_rows "$port" \
    | awk 'NR {found=1} END {exit !found}'
}

port_owner_pids() {
  local port="$1"
  port_listener_rows "$port" \
    | grep -oE 'pid=[0-9]+' \
    | cut -d= -f2 \
    | sort -nu || true
}

xray_main_pid() {
  service_main_pid xray
}

naive_main_pid() {
  service_main_pid "$NAIVE_SERVICE"
}

pid_is_safe_target() {
  local pid="$1"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  (( pid > 1 )) || return 1
  [[ "$pid" != "$$" && "$pid" != "$PPID" ]]
}

pid_owns_port() {
  local pid="$1" port="$2"
  pid_is_safe_target "$pid" || return 1
  port_listener_rows "$port" \
    | awk -v marker="pid=${pid}," 'index($0, marker) {found=1} END {exit !found}'
}

xray_owns_port() {
  service_owns_port xray "$1"
}

naive_owns_port() {
  service_owns_port "$NAIVE_SERVICE" "$1"
}

service_owns_port() {
  local service="$1" port="$2" pid
  pid="$(service_main_pid "$service")"
  pid_is_safe_target "$pid" || return 1
  pid_owns_port "$pid" "$port"
}

port_owned_only_by_xray() {
  port_owned_only_by_service xray "$1"
}

port_owned_only_by_naive() {
  port_owned_only_by_service "$NAIVE_SERVICE" "$1"
}

port_owned_only_by_service() {
  local service="$1" port="$2" service_pid pid found=0
  service_pid="$(service_main_pid "$service")"
  pid_is_safe_target "$service_pid" || return 1
  port_listener_rows "$port" \
    | awk 'index($0, "pid=") == 0 {unknown=1} END {exit unknown}' || return 1
  while IFS= read -r pid; do
    [[ -n "$pid" ]] || continue
    found=1
    [[ "$pid" == "$service_pid" ]] || return 1
  done < <(port_owner_pids "$port")
  (( found == 1 ))
}

port_signal_targets() {
  local port="$1" pid
  while IFS= read -r pid; do
    [[ -n "$pid" ]] || continue
    pid_is_safe_target "$pid" || continue
    pid_owns_port "$pid" "$port" || continue
    printf '%s\n' "$pid"
  done < <(port_owner_pids "$port")
}

show_port_owners() {
  local port="$1" rows pid found=0
  valid_port "$port" || die "端口无效：${port}"
  if ! rows="$(port_listener_rows "$port")"; then
    err "无法读取 TCP 监听信息。"
    return 2
  fi
  if [[ -z "$rows" ]]; then
    info "TCP ${port} 当前空闲。"
    return 0
  fi
  warn "TCP ${port} 当前被占用："
  printf '%s\n' "$rows"
  while IFS= read -r pid; do
    [[ -n "$pid" ]] || continue
    found=1
    ps -p "$pid" -o pid=,user=,comm=,args= 2>/dev/null || printf '  PID %s（进程详情不可用）\n' "$pid"
  done < <(port_owner_pids "$port")
  (( found == 1 )) || warn "系统未返回占用进程 PID，已禁止盲目清理。"
  return 1
}

wait_for_port_release() {
  local port="$1" retries=20
  while ((retries-- > 0)); do
    port_is_listening "$port" || return 0
    sleep 0.25
  done
  return 1
}

signal_port_targets() {
  local port="$1" signal_name="$2" pid signaled=0
  while IFS= read -r pid; do
    [[ -n "$pid" ]] || continue
    pid_is_safe_target "$pid" || continue
    pid_owns_port "$pid" "$port" || continue
    if kill -s "$signal_name" "$pid" 2>/dev/null; then
      info "已向 PID ${pid} 发送 ${signal_name}。"
      signaled=1
    else
      warn "无法向 PID ${pid} 发送 ${signal_name}。"
    fi
  done < <(port_signal_targets "$port")
  (( signaled == 1 ))
}

clear_port_interactive() {
  local port="$1" token
  valid_port "$port" || die "端口无效：${port}"
  if ! port_is_listening "$port"; then
    info "TCP ${port} 已经空闲。"
    return 0
  fi
  show_port_owners "$port" || true
  [[ -n "$(port_owner_pids "$port")" ]] \
    || die "无法识别 TCP ${port} 的占用 PID，已拒绝清理。"
  warn "清理端口可能中断网站、面板或反向代理服务。"
  read -r -p "输入 CLEAR ${port} 发送 TERM: " token || die "输入已中断。"
  [[ "$token" == "CLEAR ${port}" ]] || die "端口清理已取消。"

  stop_managed_services_on_port "$port"
  if port_is_listening "$port"; then
    signal_port_targets "$port" TERM || true
  fi
  if wait_for_port_release "$port"; then
    info "TCP ${port} 已释放。"
    return 0
  fi

  show_port_owners "$port" || true
  read -r -p "端口仍被占用；输入 KILL ${port} 强制结束: " token || die "输入已中断。"
  [[ "$token" == "KILL ${port}" ]] || die "已取消强制清理。"
  signal_port_targets "$port" KILL || true
  if wait_for_port_release "$port"; then
    info "TCP ${port} 已强制释放。"
    return 0
  fi
  show_port_owners "$port" || true
  die "TCP ${port} 再次或持续被占用；可能有 systemd 服务自动拉起，请先停止对应服务。"
}

stop_managed_services_on_port() {
  local port="$1" service
  for service in xray "$NAIVE_SERVICE"; do
    if service_owns_port "$service" "$port"; then
      info "停止占用 TCP ${port} 的受管服务：$(service_label "$service")。"
      systemctl stop "$service" >/dev/null 2>&1 || true
    fi
  done
}

ensure_port_available_for_service() {
  local service="$1" port="$2" announce="${3:-yes}" other slot
  valid_port "$port" || die "监听端口无效：${port}"
  for other in xray "$NAIVE_SERVICE"; do
    [[ "$other" == "$service" ]] && continue
    slot="$other"; [[ "$slot" == "$NAIVE_SERVICE" ]] && slot=naive
    if [[ "$(service_state_field "$slot" port)" == "$port" ]]; then
      die "TCP ${port} 已分配给 $(service_label "$other")，请选择其他端口。"
    fi
  done
  port_query_works || die "无法读取 TCP 监听信息，已拒绝在未知端口状态下部署。"
  port_is_listening "$port" || return 0
  if port_owned_only_by_service "$service" "$port"; then
    [[ "$announce" != yes ]] || info "TCP ${port} 属于当前服务，将通过重启应用配置。"
    return 0
  fi
  for other in xray "$NAIVE_SERVICE"; do
    [[ "$other" == "$service" ]] && continue
    if service_owns_port "$other" "$port" || port_owned_only_by_service "$other" "$port"; then
      die "TCP ${port} 由另一项受管服务占用，已拒绝停止它。"
    fi
  done
  warn "部署端口 TCP ${port} 被非受管进程占用。"
  clear_port_interactive "$port"
}

ensure_port_available_for_xray() {
  ensure_port_available_for_service xray "$1" "${2:-yes}"
}

ensure_port_available_for_naive() {
  ensure_port_available_for_service "$NAIVE_SERVICE" "$1" "${2:-yes}"
}

wait_for_managed_listener() {
  local service="$1" port="$2" budget_secs="${3:-10}" retries stable=0
  retries=$(( budget_secs * 4 ))
  while ((retries-- > 0)); do
    if managed_service_is_active "$service" && service_owns_port "$service" "$port"; then
      stable=$((stable + 1))
      (( stable >= 4 )) && return 0
    else
      stable=0
    fi
    sleep 0.25
  done
  return 1
}

wait_for_xray_listener() {
  wait_for_managed_listener xray "$1"
}

wait_for_naive_listener() {
  # Naive（Go 构建的 Caddy）首次启动含 ACME/证书加载，等待预算放宽到 30s。
  wait_for_managed_listener "$NAIVE_SERVICE" "$1" 30
}

restore_backup_services() {
  local backup="$1" scope slot service config
  scope="$(cat "${backup}/scope")"
  for slot in xray naive; do
    [[ "$scope" == all || "$scope" == "$slot" ]] || continue
    service="$slot"; config="$XRAY_CONFIG"
    [[ "$slot" != naive ]] || { service="$NAIVE_SERVICE"; config="$NAIVE_CONFIG"; }
    if [[ -f "${backup}/was-${slot}-active" && -f "$config" ]]; then
      restart_managed_service "$service" >/dev/null 2>&1 || warn "旧配置已恢复，但 ${service} 自动重启失败。"
    else
      systemctl stop "$service" >/dev/null 2>&1 || true
    fi
  done
}

rollback_deployment() {
  local reason="$1"
  err "$reason"
  warn "正在恢复部署前配置……"
  restore_backup_files "$BACKUP_PATH"
  restore_backup_services "$BACKUP_PATH"
  err "部署失败，已回滚到：${BACKUP_PATH}"
  return 1
}

atomic_install_file() {
  local source="$1" destination="$2" mode="$3" temporary
  temporary="$(mktemp "$(dirname "$destination")/.sekai-file.XXXXXX")" || return 1
  cleanup_paths+=("$temporary")
  if ! install -m "$mode" "$source" "$temporary"; then
    rm -f -- "$temporary"
    return 1
  fi
  mv -f -- "$temporary" "$destination" || return 1
}

save_state() {
  local profile="$1" port="$2" uuid="${3:-}" domain="${4:-}" username="${5:-}" service stage
  service="$(profile_service "$profile")"
  set_service_context "$service"
  stage="$(mktemp "${SEKAI_STAGING}/state.XXXXXX")"
  cleanup_paths+=("$stage")
  jq -n \
    --arg profile "$profile" \
    --arg profileLabel "$(profile_label "$profile")" \
    --arg service "$service" \
    --arg version "$SCRIPT_VERSION" \
    --arg xrayVersion "$XRAY_VERSION" \
    --arg uuid "$uuid" \
    --arg domain "$domain" \
    --arg username "$username" \
    --arg outbound "$OUTBOUND_PRIORITY" \
    --argjson port "$port" \
    --arg updatedAt "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{"profile":$profile,"label":$profileLabel,"service":$service,"scriptVersion":$version,"xrayVersion":$xrayVersion,"uuid":$uuid,"domain":$domain,"username":$username,"outbound":$outbound,"port":$port,"updatedAt":$updatedAt}' >"$stage" || return 1
  atomic_install_file "$stage" "$SEKAI_STATE" 600 || return 1
  case "$profile" in
    "$PROFILE_REALITY_RAW"|"$PROFILE_REALITY_XHTTP") update_state_reality_target ;;
  esac
}

save_links() {
  local stage
  stage="$(mktemp "${SEKAI_STAGING}/links.XXXXXX")"
  cleanup_paths+=("$stage")
  printf '%s\n' "$PRIMARY_LINK" >"$stage"
  [[ -n "$SECONDARY_LINK" ]] && printf '%s\n' "$SECONDARY_LINK" >>"$stage"
  atomic_install_file "$stage" "$SEKAI_LINKS" 600
}

install_certificate_pair() {
  local source_cert="$1" source_key="$2"
  install -d -m 750 "$XRAY_CERT_DIR"
  atomic_install_file "$source_cert" "$XRAY_CERT" 640
  atomic_install_file "$source_key" "$XRAY_KEY" 640
  fix_runtime_permissions
}

deploy_profile() {
  local profile="$1" stage_config="$2" port="$3" uuid="$4" stage_cert="${5:-}" stage_key="${6:-}"
  set_service_context xray
  make_backup
  ensure_port_available_for_xray "$port" no
  if [[ -n "$stage_cert" ]]; then
    install_certificate_pair "$stage_cert" "$stage_key" \
      || { rollback_deployment "证书安装失败。"; return 1; }
  fi
  if ! jq empty "$stage_config" >/dev/null 2>&1; then
    rollback_deployment "生成的 JSON 无效。"
    return 1
  fi
  local test_log
  test_log="$(mktemp /tmp/sekai.xray-test.XXXXXX)"
  cleanup_paths+=("$test_log")
  if ! xray run -test -config "$stage_config" >"$test_log" 2>&1; then
    sed -n '1,80p' "$test_log" >&2
    rollback_deployment "Xray 配置校验失败。"
    return 1
  fi
  atomic_install_file "$stage_config" "$XRAY_CONFIG" 640 \
    || { rollback_deployment "正式配置替换失败。"; return 1; }
  fix_runtime_permissions
  if ! restart_xray || ! wait_for_xray_listener "$port"; then
    show_port_owners "$port" >&2 || true
    journalctl -u xray -n 30 --no-pager >&2 2>/dev/null || true
    rollback_deployment "Xray 未能稳定监听 TCP ${port}，或监听者不是 Xray 主进程。"
    return 1
  fi
  if ! save_links || ! save_state "$profile" "$port" "$uuid"; then
    rollback_deployment "运行状态保存失败。"
    return 1
  fi
  ensure_xray_users_file "$uuid" || warn "Xray 用户账本初始化失败，可稍后运行 sekai users 修复。"
  install_quota_timer || warn "配额同步定时器安装失败，可稍后检查 systemd 状态。"
  info "服务协议：$(profile_label "$profile")"
  info "Xray 已监听 TCP ${port}。"
}

install_naive_certificate_pair() {
  local source_cert="$1" source_key="$2"
  install -d -m 750 "$NAIVE_CERT_DIR"
  atomic_install_file "$source_cert" "$NAIVE_CERT" 640
  atomic_install_file "$source_key" "$NAIVE_KEY" 640
  fix_naive_runtime_permissions
}

prepare_naive_site() {
  local stage assets
  # This helper runs in a conditional deployment branch: every required command
  # must propagate errors explicitly instead of relying on Bash errexit.
  install -d -m 750 "$NAIVE_SITE_ROOT" || return 1
  find "$NAIVE_SITE_ROOT" -mindepth 1 -delete || return 1
  stage="$(mktemp /tmp/sekai.naive-index.XXXXXX)" || return 1
  cleanup_paths+=("$stage")
  render_naive_index_html >"$stage" || return 1
  atomic_install_file "$stage" "${NAIVE_SITE_ROOT}/index.html" 644 || return 1
  assets="$(mktemp /tmp/sekai.naive-assets.XXXXXX)" || return 1
  cleanup_paths+=("$assets")
  render_naive_site_assets >"$assets" || return 1
  base64 -d <"$assets" | tar -xzf - --no-same-owner --no-same-permissions -C "$NAIVE_SITE_ROOT" \
    || { err "Naive 伪装站静态资源解包失败。"; return 1; }
  find "$NAIVE_SITE_ROOT" -type d -exec chmod 755 {} + || return 1
  find "$NAIVE_SITE_ROOT" -type f -exec chmod 644 {} + || return 1
  fix_naive_runtime_permissions || return 1
}

deploy_naive() {
  local profile="$1" stage_config="$2" port="$3" domain="$4" username="$5" stage_cert="${6:-}" stage_key="${7:-}"
  local test_log
  set_service_context naive
  assert_naive_change_safe "$port" "$domain"
  make_backup
  ensure_port_available_for_naive "$port" no
  if [[ -n "$stage_cert" ]]; then
    install_naive_certificate_pair "$stage_cert" "$stage_key" \
      || { rollback_deployment "Naive 证书安装失败。"; return 1; }
  fi
  if ! prepare_naive_site || ! write_naive_service_unit; then
    rollback_deployment "Naive 伪装站或服务单元准备失败。"; return 1
  fi
  test_log="$(mktemp /tmp/sekai.caddy-naive-test.XXXXXX)"
  cleanup_paths+=("$test_log")
  if ! "$NAIVE_BIN" validate --config "$stage_config" --adapter caddyfile >"$test_log" 2>&1; then
    sed -n '1,80p' "$test_log" >&2
    rollback_deployment "Naive Caddyfile 校验失败。"
    return 1
  fi
  atomic_install_file "$stage_config" "$NAIVE_CONFIG" 640 \
    || { rollback_deployment "Naive Caddyfile 替换失败。"; return 1; }
  fix_naive_runtime_permissions
  if ! restart_managed_service "$NAIVE_SERVICE" || ! wait_for_naive_listener "$port"; then
    show_port_owners "$port" >&2 || true
    journalctl -u "$NAIVE_SERVICE" -n 30 --no-pager >&2 2>/dev/null || true
    rollback_deployment "Naive Caddy 未能稳定监听 TCP ${port}。"
    return 1
  fi
  if ! save_naive_client_config || ! save_links || ! save_state "$profile" "$port" "" "$domain" "$username"; then
    rollback_deployment "Naive 运行状态保存失败。"
    return 1
  fi
  info "服务协议：$(profile_label "$profile")"
  info "Naive Caddy 已监听 TCP ${port}。"
}

open_firewall() {
  local port="$1"
  if command -v ufw >/dev/null 2>&1; then
    if ! ufw status 2>/dev/null | grep -qi '^Status: active'; then
      warn "ufw 已安装但未激活，未配置放行规则；如之后启用 ufw，请手动执行 ufw allow ${port}/tcp。"
      return 0
    fi
    if ufw allow "${port}/tcp" >/dev/null 2>&1; then
      info "ufw 已放行 ${port}/tcp"
    else
      warn "ufw 放行失败，请手动检查。"
    fi
  fi
}

enable_bbr() {
  local config="/etc/sysctl.d/99-sekai-bbr.conf"
  if [[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)" == "bbr" ]]; then
    info "BBR 已启用。"
    return
  fi
  local stage
  stage="$(mktemp /tmp/sekai.bbr.XXXXXX)"
  cleanup_paths+=("$stage")
  printf '%s\n' 'net.core.default_qdisc = fq' 'net.ipv4.tcp_congestion_control = bbr' >"$stage"
  atomic_install_file "$stage" "$config" 644
  sysctl --system >/dev/null 2>&1 || warn "BBR 配置已写入，但当前内核未能立即启用。"
}

show_context_links() {
  local links
  links="$(service_links_path "$SERVICE_CONTEXT")"
  [[ -s "$links" ]] || { warn "${SERVICE_CONTEXT} 尚未生成分享链接。"; return 0; }
  blue "========================== 分享链接 =========================="
  local link index=0 qr_target="" qr_title="主链接二维码：" sr_link=""
  while IFS= read -r link; do
    [[ -n "$link" ]] || continue
    index=$((index + 1))
    if [[ "$SERVICE_CONTEXT" == naive ]]; then
      case "$link" in
        naive+https://*|naive+quic://*|naive://*)
          green "链接 ${index}（v2rayN / sing-box / NekoBox 剪贴板）："
          ;;
        http2://*)
          green "链接 ${index}（Shadowrocket 小火箭 HTTP2+填充）："
          sr_link="$link"
          ;;
        *)
          green "链接 ${index}:"
          ;;
      esac
    else
      green "链接 ${index}:"
    fi
    yellow "$link"
    [[ -z "$qr_target" ]] && qr_target="$link"
  done <"$links"
  if command -v qrencode >/dev/null 2>&1; then
    echo
    if [[ "$SERVICE_CONTEXT" == naive && -n "$sr_link" ]]; then
      qr_target="$sr_link"
      qr_title="小火箭扫码二维码（HTTP2+填充）："
    fi
    green "$qr_title"
    qrencode -t ANSIUTF8 "$qr_target"
  else
    warn "未安装 qrencode，无法显示二维码（运行 apt-get update && apt-get install -y qrencode 即可启用）。"
  fi
  if [[ "$SERVICE_CONTEXT" == naive ]]; then
    if [[ -f "$NAIVE_CLIENT_CONFIG" ]]; then
      echo
      green "原版 Naive 客户端配置："
      jq . "$NAIVE_CLIENT_CONFIG"
    fi
  elif [[ "$SERVICE_CONTEXT" == xray && -f "$XRAY_USERS_FILE" ]]; then
    local total_users
    total_users="$(jq '.users | length' "$XRAY_USERS_FILE" 2>/dev/null || echo 0)"
    if [[ "$total_users" =~ ^[0-9]+$ ]] && (( total_users > 1 )); then
      echo
      dim "  提示：以上为主账号（owner）链接；当前共 ${total_users} 个 Xray 用户。"
      dim "  查看朋友专属链接请运行：sekai user link <用户名> 或进入主菜单 [2] 用户与流量配额。"
    fi
  fi
  blue "=============================================================="
}


show_links() {
  local requested="${1:-}" slot found=0 original="$SERVICE_CONTEXT"
  if [[ -n "$requested" ]]; then
    set_service_context "$requested"
    service_is_configured "$SERVICE_CONTEXT" || die "尚未配置服务：${SERVICE_CONTEXT}"
    blue "${SERVICE_CONTEXT} 分享链接"
    show_context_links
    set_service_context "$original"
    return 0
  fi
  for slot in xray naive; do
    service_is_configured "$slot" || continue
    found=1; set_service_context "$slot"; blue "${slot} 分享链接"; show_context_links
  done
  set_service_context "$original"
  (( found )) || die "尚未生成分享链接。"
}

configure_cf() {
  local domain port default_cf_port uuid path mode address cert_choice work stage_config stage_cert stage_key
  prompt_with_validator "已托管在 Cloudflare 的域名" "" valid_domain
  domain="$(lowercase "$PROMPT_RESULT")"
  default_cf_port="$(default_listen_port)"
  is_cf_port "$default_cf_port" || default_cf_port="443"
  while true; do
    prompt_with_validator "Cloudflare HTTPS 端口（443/2053/2083/2087/2096/8443）" "$default_cf_port" valid_port
    port="$PROMPT_RESULT"
    is_cf_port "$port" && break
    warn "该端口不在 Cloudflare 默认 HTTPS 代理端口列表中。"
  done
  prompt_uuid
  uuid="$PROMPT_RESULT"
  prompt_with_validator "XHTTP Path" "$(random_path)" valid_path
  path="$PROMPT_RESULT"

  echo "  1) packet-up：兼容性优先（推荐）"
  echo "  2) auto：H2 下使用 stream-up，需在 Cloudflare 开启 gRPC"
  select_number "XHTTP mode" 1 2 1
  [[ "$PROMPT_RESULT" == "1" ]] && mode="packet-up" || mode="auto"
  if [[ "$mode" == "auto" ]]; then
    warn "请在 Cloudflare 网络设置中开启 gRPC。"
  fi

  address="$domain"
  if yes_no "分享链接是否使用 Cloudflare 优选地址（IPv4/IPv6/CNAME 域名）作为 address" no; then
    prompt_with_validator "Cloudflare 优选地址（IPv4 / IPv6 / 域名）" "" valid_host
    address="$(lowercase "$PROMPT_RESULT")"
    if valid_ipv4 "$address" && ! ipv4_in_cloudflare_ranges "$address"; then
      warn "该 IPv4 不在 Cloudflare 官方公布的 IPv4 段内，客户端可能无法经 Cloudflare CDN 回源。"
    fi
  fi

  work="$(mktemp -d /tmp/sekai.cf.XXXXXX)"
  cleanup_paths+=("$work")
  stage_config="${work}/config.json"
  stage_cert="${work}/cert.pem"
  stage_key="${work}/key.pem"

  echo "  1) Cloudflare Origin CA / 已有有效证书（推荐，使用 Full strict）"
  echo "  2) 自动生成带 SAN 自签证书（兼容模式，使用 Full）"
  select_number "源站证书" 1 2 1
  cert_choice="$PROMPT_RESULT"
  if [[ "$cert_choice" == "1" ]]; then
    prepare_existing_certificate "$domain" "$stage_cert" "$stage_key"
    info "部署后请将 Cloudflare SSL/TLS 模式设为 Full (strict)。"
  else
    prepare_self_signed_certificate "$domain" "$stage_cert" "$stage_key"
    warn "自签证书只能配合 Cloudflare Full；Full 不验证源站证书。"
  fi

  render_cf_config "$stage_config" "$uuid" "$port" "$domain" "$path" "$mode"
  PRIMARY_LINK="$(build_cf_link "$uuid" "$address" "$port" "$domain" "$path" "$mode" 'h2,http/1.1' 'Sekai-CF-XHTTP')"
  SECONDARY_LINK=""
  if [[ "$port" == "443" ]] && yes_no "同时生成 HTTP/3 客户端链接" no; then
    SECONDARY_LINK="$(build_cf_link "$uuid" "$address" "$port" "$domain" "$path" "$mode" h3 'Sekai-CF-XHTTP-H3')"
    info "请在 Cloudflare Speed → Protocol Optimization 中开启 HTTP/3。"
  fi
  deploy_profile "$PROFILE_CF" "$stage_config" "$port" "$uuid" "$stage_cert" "$stage_key"
  open_firewall "$port"
}

prompt_server_address() {
  prompt_with_validator "客户端连接的服务器公网 IP（IPv4/IPv6）或域名" "$(detect_public_ip)" valid_host
}

configure_reality_raw() {
  local listen_port uuid address work stage_config target
  prompt_with_validator "监听端口" "$(default_listen_port)" valid_port
  listen_port="$PROMPT_RESULT"
  prompt_uuid
  uuid="$PROMPT_RESULT"
  prompt_server_address
  address="$(lowercase "$PROMPT_RESULT")"
  select_reality_target
  valid_port "$listen_port" || die "监听端口在候选目标选择后失效。"
  valid_port "$REALITY_TARGET_PORT" || die "REALITY 目标端口无效。"
  validate_reality_target_for_listener "$listen_port"
  generate_reality_keys
  work="$(mktemp -d /tmp/sekai.reality-raw.XXXXXX)"
  cleanup_paths+=("$work")
  stage_config="${work}/config.json"
  target="$(host_port "$REALITY_TARGET_HOST" "$REALITY_TARGET_PORT")"
  render_reality_raw_config "$stage_config" "$uuid" "$listen_port" "$target" "$REALITY_SERVER_NAME" "$REALITY_PRIVATE_KEY" "$REALITY_SHORT_ID"
  PRIMARY_LINK="$(build_reality_raw_link "$uuid" "$address" "$listen_port" "$REALITY_SERVER_NAME" "$REALITY_PUBLIC_KEY" "$REALITY_SHORT_ID")"
  SECONDARY_LINK=""
  deploy_profile "$PROFILE_REALITY_RAW" "$stage_config" "$listen_port" "$uuid"
  open_firewall "$listen_port"
}

configure_reality_xhttp() {
  local listen_port uuid address path mode work stage_config target
  prompt_with_validator "监听端口" "$(default_listen_port)" valid_port
  listen_port="$PROMPT_RESULT"
  prompt_uuid
  uuid="$PROMPT_RESULT"
  prompt_server_address
  address="$(lowercase "$PROMPT_RESULT")"
  prompt_with_validator "XHTTP Path" "$(random_path)" valid_path
  path="$PROMPT_RESULT"
  echo "  1) auto：REALITY 下默认 stream-one"
  echo "  2) packet-up：分包上行，兼容性优先"
  select_number "XHTTP mode" 1 2 1
  [[ "$PROMPT_RESULT" == "1" ]] && mode="auto" || mode="packet-up"
  select_reality_target
  valid_port "$listen_port" || die "监听端口在候选目标选择后失效。"
  valid_port "$REALITY_TARGET_PORT" || die "REALITY 目标端口无效。"
  validate_reality_target_for_listener "$listen_port"
  generate_reality_keys
  work="$(mktemp -d /tmp/sekai.reality-xhttp.XXXXXX)"
  cleanup_paths+=("$work")
  stage_config="${work}/config.json"
  target="$(host_port "$REALITY_TARGET_HOST" "$REALITY_TARGET_PORT")"
  render_reality_xhttp_config "$stage_config" "$uuid" "$listen_port" "$target" "$REALITY_SERVER_NAME" "$REALITY_PRIVATE_KEY" "$REALITY_SHORT_ID" "$path" "$mode"
  PRIMARY_LINK="$(build_reality_xhttp_link "$uuid" "$address" "$listen_port" "$REALITY_SERVER_NAME" "$REALITY_PUBLIC_KEY" "$REALITY_SHORT_ID" "$path" "$mode")"
  SECONDARY_LINK=""
  deploy_profile "$PROFILE_REALITY_XHTTP" "$stage_config" "$listen_port" "$uuid"
  open_firewall "$listen_port"
}

configure_naive() {
  local domain port username password tls_choice tls_mode tls_email
  local work stage_config stage_cert="" stage_key="" address
  prompt_with_validator "Naive 服务域名" "" valid_domain
  domain="$(lowercase "$PROMPT_RESULT")"
  prompt_with_validator "监听端口" "$(default_listen_port)" valid_port
  port="$PROMPT_RESULT"
  prompt_with_validator "Naive 用户名" "sekai" valid_naive_credential
  username="$PROMPT_RESULT"
  prompt_naive_password
  password="$PROMPT_RESULT"

  [[ "$port" != "80" ]] || die "Naive HTTPS 服务不能监听 TCP 80，请改用 443 或其他 HTTPS 端口。"

  echo "  1) Caddy 自动申请公开 TLS 证书（推荐）"
  echo "  2) 使用已有公开 TLS 证书"
  select_number "TLS 证书" 1 2 1
  tls_choice="$PROMPT_RESULT"
  if [[ "$tls_choice" == "1" ]]; then
    prompt_with_validator "ACME 联系邮箱" "" valid_email
    tls_mode="acme"
    tls_email="$PROMPT_RESULT"
    if [[ "$port" != "443" ]]; then
      warn "站点仅监听 HTTPS ${port}，不会在 443 上提供 TLS-ALPN-01 验证端点。"
      warn "Caddy 默认 ACME 验证（TLS-ALPN-01 / HTTP-01）要求公网 TCP 443（或 80）可达本机；非 443 监听下自动签发大概率失败。"
      yes_no "仍然继续使用 ACME 自动证书" no || die "已取消 Naive 部署。"
    fi
    if port_is_listening 80; then
      warn "TCP 80 已被占用；Caddy 自动 HTTPS 可能无法完成 HTTP-01 验证或 HTTP 跳转。"
      yes_no "仍然继续部署" no || die "已取消 Naive 部署。"
    fi
  else
    tls_mode="certificate"
    tls_email=""
  fi

  work="$(mktemp -d /tmp/sekai.naive.XXXXXX)"
  cleanup_paths+=("$work")
  stage_config="${work}/Caddyfile"
  if [[ "$tls_mode" == "certificate" ]]; then
    stage_cert="${work}/cert.pem"
    stage_key="${work}/key.pem"
    prepare_existing_certificate "$domain" "$stage_cert" "$stage_key"
  fi
  NAIVE_DOMAIN="$domain"
  NAIVE_USERNAME="$username"
  NAIVE_PASSWORD="$password"
  NAIVE_TLS_MODE="$tls_mode"
  NAIVE_TLS_EMAIL="$tls_email"
  render_naive_caddyfile "$stage_config" "$domain" "$port" "$username" "$password" "$tls_mode" "$tls_email"
  address="$domain"
  PRIMARY_LINK="$(build_naive_link "$username" "$password" "$address" "$port")"
  SECONDARY_LINK="$(build_naive_shadowrocket_link "$username" "$password" "$address" "$port")"
  deploy_naive "$PROFILE_NAIVE" "$stage_config" "$port" "$domain" "$username" "$stage_cert" "$stage_key"
  open_firewall "$port"
  [[ "$tls_mode" == "acme" ]] && open_firewall 80
}

do_install() {
  check_os
  install_dependencies
  ensure_directories
  choose_profile
  set_service_context "$(profile_service "$SELECTED_PROFILE")"
  load_outbound_priority
  local priority_default
  if [[ "$SELECTED_PROFILE" != "$PROFILE_NAIVE" ]]; then
    echo "  1) 自动（系统解析，可能优先 IPv6）"
    echo "  2) 仅 IPv4（推荐：ChatGPT 解锁 / IPv4 优化线路）"
    echo "  3) 仅 IPv6"
    case "$OUTBOUND_PRIORITY" in
      ipv4) priority_default=2 ;;
      ipv6) priority_default=3 ;;
      *) priority_default=1 ;;
    esac
    select_number "出站 IP 优先级" 1 3 "$priority_default"
    case "$PROMPT_RESULT" in
      1) OUTBOUND_PRIORITY="auto" ;;
      2) OUTBOUND_PRIORITY="ipv4" ;;
      3) OUTBOUND_PRIORITY="ipv6" ;;
    esac
  fi
  case "$SELECTED_PROFILE" in
    "$PROFILE_CF") install_xray; configure_cf ;;
    "$PROFILE_REALITY_RAW") install_xray; configure_reality_raw ;;
    "$PROFILE_REALITY_XHTTP") install_xray; configure_reality_xhttp ;;
    "$PROFILE_NAIVE") install_caddy_naive; configure_naive ;;
  esac
  enable_bbr
  show_links
  echo
  green "部署完成。以后在终端运行 sekai 即可唤出管理菜单。"
}

active_profile_name() { saved_state_field profile; }

active_service_name() {
  [[ "$SERVICE_CONTEXT" == naive ]] && printf '%s\n' "$NAIVE_SERVICE" || printf 'xray\n'
}

check_cert_expiry_days() {
  local cert="$1" label="$2" end_date end_epoch now_epoch days
  [[ -f "$cert" ]] || return 0
  end_date="$(openssl x509 -in "$cert" -noout -enddate 2>/dev/null | cut -d= -f2- || true)"
  [[ -n "$end_date" ]] || return 0
  end_epoch="$(date -d "$end_date" +%s 2>/dev/null || date -j -f '%b %e %T %Y %Z' "$end_date" +%s 2>/dev/null || true)"
  now_epoch="$(date +%s)"
  if [[ "$end_epoch" =~ ^[0-9]+$ ]]; then
    days=$(( (end_epoch - now_epoch) / 86400 ))
    if (( days < 0 )); then
      red "${label} 证书已过期（${days} 天）"
    elif (( days <= 14 )); then
      yellow "${label} 证书即将过期：剩余 ${days} 天"
    else
      green "${label} 证书有效期：剩余 ${days} 天"
    fi
  fi
}

show_status() {
  local slot path service found=0 user_summary=""
  for slot in xray naive; do
    service_is_configured "$slot" || continue
    found=1; path="$(service_state_path "$slot")"; service="$slot"
    [[ "$slot" != naive ]] || service="$NAIVE_SERVICE"
    blue "${slot} 配置"
    if [[ -f "$path" ]]; then
      jq -r '
        "  协议：\(.label // .profile)\n  端口：\(.port)"
        + (if (.domain // "") != "" then "\n  域名：\(.domain)" else "" end)
        + (if (.outbound // "") != "" and .service != "caddy-naive" then "\n  出站策略：\(.outbound)" else "" end)
        + (if (.realityServerName // "") != "" then "\n  REALITY SNI：\(.realityServerName)" else "" end)
        + (if .realityTargetSource == "naive" then "\n  REALITY 依赖：本机 Naive \(.realityTargetHost):\(.realityTargetPort)（\(.realityServerName)）" else "" end)
        + "\n  更新时间：\(.updatedAt // "未知")"
      ' "$path"
    fi
    if [[ "$slot" == xray && -f "$XRAY_USERS_FILE" ]] && jq -e '.users | type == "array"' "$XRAY_USERS_FILE" >/dev/null 2>&1; then
      user_summary="$(jq -r '
        (.users | length) as $total |
        ([.users[] | select(.enabled == true and ((.quotaExceeded // false) | not))] | length) as $active |
        ([.users[] | select(.quotaExceeded == true)] | length) as $exceeded |
        "\($active)/\($total) 启用（超额 \($exceeded)），每月 \(.resetDay // 1) 号重置"
      ' "$XRAY_USERS_FILE" 2>/dev/null || true)"
      [[ -n "$user_summary" ]] && printf '  用户与配额：%s\n' "$user_summary"
    fi
    printf '  服务状态：%s\n' "$(systemctl is-active "$service" 2>/dev/null || true)"
  done
  (( found )) || warn "尚未配置受管服务。"
}

doctor() {
  blue "Sekai 只读诊断 v${SCRIPT_VERSION}"
  show_status
  if [[ -f "$XRAY_CONFIG" ]]; then
    if xray run -test -config "$XRAY_CONFIG" >/dev/null 2>&1; then green 'Xray 配置校验：通过'
    else red 'Xray 配置校验：失败'; fi
    check_cert_expiry_days "$XRAY_CERT" "Xray"
  fi
  if [[ -f "$NAIVE_CONFIG" ]]; then
    if "$NAIVE_BIN" validate --config "$NAIVE_CONFIG" --adapter caddyfile >/dev/null 2>&1; then green 'Naive 配置校验：通过'
    else red 'Naive 配置校验：失败'; fi
    check_cert_expiry_days "$NAIVE_CERT" "Naive"
  fi
  if naive_has_reality_dependency; then
    local rtt
    rtt="$(probe_reality_target 127.0.0.1 "$(service_state_field naive domain)" "$(service_state_field naive port)" || true)"
    if [[ -n "$rtt" ]] && naive_service_is_active; then green '本机 Naive REALITY 目标：通过'
    else red '本机 Naive REALITY 目标：失败'; fi
  fi
  local cc
  cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
  if [[ "$cc" == "bbr" ]]; then green "TCP 拥塞控制：bbr"
  elif [[ -n "$cc" ]]; then yellow "TCP 拥塞控制：${cc}（未启用 bbr）"; fi
  if [[ -f "$XRAY_USERS_FILE" ]]; then
    if systemctl is-active --quiet sekai-quota.timer 2>/dev/null; then
      green "配额同步定时器（sekai-quota.timer）：运行中"
    else
      yellow "配额同步定时器（sekai-quota.timer）：未运行（超额自动踢出与月度自动重置将不会触发）"
    fi
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
    local slot port ufw_out
    ufw_out="$(ufw status 2>/dev/null || true)"
    for slot in xray naive; do
      port="$(service_state_field "$slot" port)"
      valid_port "$port" || continue
      if grep -Eq "(^|[[:space:]])${port}(/tcp)?[[:space:]]+ALLOW" <<<"$ufw_out"; then
        green "UFW 放行（${slot} TCP ${port}）：已放行"
      else
        yellow "UFW 放行（${slot} TCP ${port}）：未检测到 ALLOW 规则，请检查 ufw allow ${port}/tcp"
      fi
    done
  fi
  ss -H -lntp 2>/dev/null | awk '$0 ~ /xray|caddy-naive/' || true
}

show_versions() {
  echo "Sekai v${SCRIPT_VERSION}"
  installed_xray_version || echo "Xray 未安装"
  installed_naive_caddy_version || echo "Naive Caddy 未安装"
}

show_log() {
  select_managed_service "${1:-}"
  journalctl -u "$(active_service_name)" -n 100 -e --no-pager
}

active_profile_exists() {
  [[ -f "$SEKAI_STATE" || -f "$SEKAI_LINKS" ]]
}

remove_active_profile_files() {
  case "$SERVICE_CONTEXT" in
    naive)
      assert_naive_change_safe
      rm -f -- "$NAIVE_CONFIG" "$NAIVE_CLIENT_CONFIG"
      safe_remove_naive_cert_dir
      safe_remove_naive_site_root
      ;;
    *)
      rm -f -- "$XRAY_CONFIG" "$XRAY_USERS_FILE" "$XRAY_USERS_LOCK"
      safe_remove_cert_dir
      remove_quota_timer
      ;;
  esac
  rm -f -- "$SEKAI_STATE" "$SEKAI_LINKS"
}

do_remove_profile() {
  select_managed_service "${1:-}"
  [[ "$SERVICE_CONTEXT" != naive ]] || assert_naive_change_safe
  active_profile_exists || die "没有可删除的服务配置。"
  local label="未知或未记录的配置" token
  if [[ -f "$SEKAI_STATE" ]] && jq empty "$SEKAI_STATE" >/dev/null 2>&1; then
    label="$(jq -r '.["label"] // .profile // "未知协议"' "$SEKAI_STATE")"
  fi
  warn "即将删除指定服务配置：${label}"
  warn "Xray、Naive Caddy、sekai 命令和历史备份将保留。"
  read -r -p "输入 DELETE 继续: " token || die "输入已中断。"
  [[ "$token" == "DELETE" ]] || die "已取消删除协议。"
  local service
  service="$(active_service_name)"
  make_backup
  if managed_service_is_active "$service" && ! systemctl stop "$service" >/dev/null 2>&1; then
    die "无法停止 $(service_label "$service")，未删除服务配置。"
  fi
  if ! remove_active_profile_files; then
    restore_backup_files "$BACKUP_PATH"
    restore_backup_services "$BACKUP_PATH"
    die "删除服务配置失败，已尝试恢复备份。"
  fi
  systemctl disable "$service" >/dev/null 2>&1 || true
  systemctl reset-failed "$service" >/dev/null 2>&1 || true
  info "指定服务配置已删除。"
  info "Xray、Naive Caddy 与 sekai 已保留，备份位于：${BACKUP_PATH}"
  warn "原端口的 UFW 规则未自动删除，以免影响其他服务。"
}

manage_port() {
  local requested_port="${1:-}" port
  command -v ss >/dev/null 2>&1 || die "缺少端口查询命令 ss。"
  if [[ -n "$requested_port" ]]; then
    valid_port "$requested_port" || die "端口无效：${requested_port}"
    port="$requested_port"
  else
    prompt_with_validator "要查看或清理的 TCP 端口" "443" valid_port
    port="$PROMPT_RESULT"
  fi
  port_query_works || die "无法读取 TCP 监听信息。"
  if show_port_owners "$port"; then
    return 0
  fi
  clear_port_interactive "$port"
}

do_restart() {
  select_managed_service "${1:-}"
  local port="" service budget=10
  if [[ -f "$SEKAI_STATE" ]]; then
    port="$(jq -r '.port // empty' "$SEKAI_STATE" 2>/dev/null || true)"
  fi
  service="$(active_service_name)"
  [[ "$service" == "$NAIVE_SERVICE" ]] && budget=30
  restart_managed_service "$service"
  if valid_port "$port"; then
    wait_for_managed_listener "$service" "$port" "$budget" \
      || die "$(service_label "$service") 重启后未能稳定监听 TCP ${port}。"
  else
    wait_for_managed_service "$service" "$budget" || die "$(service_label "$service") 重启失败。"
  fi
  info "$(service_label "$service") 已重启。"
}

do_set_outbound() {
  set_service_context xray
  load_outbound_priority
  local arg="${1:-}" current new_priority work stage test_log port priority_default
  current="${OUTBOUND_PRIORITY:-auto}"
  if [[ -n "$arg" ]]; then
    valid_outbound_priority "$arg" || die "无效出站优先级：${arg}（可选 auto / ipv4 / ipv6）"
    new_priority="$arg"
  else
    blue "----------------------- 出站 IP 优先级 -----------------------"
    echo "  1) 自动（系统默认解析，可能优先使用 IPv6）"
    echo "  2) 仅 IPv4（推荐：ChatGPT 解锁 / IPv4 优化线路）"
    echo "  3) 仅 IPv6"
    echo "  当前：$(outbound_priority_label "$current")"
    case "$current" in
      ipv4) priority_default=2 ;;
      ipv6) priority_default=3 ;;
      *) priority_default=1 ;;
    esac
    select_number "出站 IP 优先级" 1 3 "$priority_default"
    case "$PROMPT_RESULT" in
      1) new_priority="auto" ;;
      2) new_priority="ipv4" ;;
      3) new_priority="ipv6" ;;
    esac
  fi


  if [[ ! -f "$XRAY_CONFIG" ]]; then
    OUTBOUND_PRIORITY="$new_priority"
    update_state_outbound "$new_priority"
    info "当前没有可修改的 Xray 配置，已保存出站优先级：$(outbound_priority_label "$new_priority")"
    return 0
  fi

  make_backup
  work="$(mktemp -d /tmp/sekai.outbound.XXXXXX)"
  cleanup_paths+=("$work")
  stage="${work}/config.json"
  if ! apply_outbound_priority_patch "$XRAY_CONFIG" "$stage" "$new_priority"; then
    rollback_deployment "出站优先级改造失败。"
    return 1
  fi
  if ! jq empty "$stage" >/dev/null 2>&1; then
    rollback_deployment "生成的 JSON 无效。"
    return 1
  fi
  test_log="$(mktemp /tmp/sekai.xray-test.XXXXXX)"
  cleanup_paths+=("$test_log")
  if ! xray run -test -config "$stage" >"$test_log" 2>&1; then
    sed -n '1,80p' "$test_log" >&2
    rollback_deployment "Xray 配置校验失败。"
    return 1
  fi
  atomic_install_file "$stage" "$XRAY_CONFIG" 640
  fix_runtime_permissions
  OUTBOUND_PRIORITY="$new_priority"
  port="$(jq -r '.port // empty' "$SEKAI_STATE" 2>/dev/null || true)"
  if ! restart_xray || { valid_port "$port" && ! wait_for_xray_listener "$port"; }; then
    show_port_owners "${port:-443}" >&2 || true
    journalctl -u xray -n 30 --no-pager >&2 2>/dev/null || true
    rollback_deployment "切换出站优先级后 Xray 未能稳定监听。"
    return 1
  fi
  if ! update_state_outbound "$new_priority"; then
    rollback_deployment "出站状态保存失败。"; return 1
  fi
  info "出站优先级已切换：$(outbound_priority_label "$new_priority")"
}

modify_profile_port() {
  local profile="$1" service current_port default_port new_port work stage_config stage_links test_log
  service="$(profile_service "$profile")"
  set_service_context "$service"
  current_port="$(saved_state_field port)"
  default_port="${current_port:-443}"
  if [[ "$service" == "$NAIVE_SERVICE" ]]; then
    [[ -f "$NAIVE_CONFIG" ]] || die "未找到 Naive 配置文件：${NAIVE_CONFIG}"
  else
    [[ -f "$XRAY_CONFIG" ]] || die "未找到 Xray 配置文件：${XRAY_CONFIG}"
  fi

  if [[ "$profile" == "$PROFILE_CF" ]]; then
    is_cf_port "$default_port" || default_port="443"
    while true; do
      prompt_with_validator "新的 Cloudflare HTTPS 端口（443/2053/2083/2087/2096/8443）" "$default_port" valid_port
      new_port="$PROMPT_RESULT"
      is_cf_port "$new_port" && break
      warn "该端口不在 Cloudflare 默认 HTTPS 代理端口列表中。"
    done
  else
    prompt_with_validator "新的监听端口" "$default_port" valid_port
    new_port="$PROMPT_RESULT"
  fi

  if [[ "$profile" == "$PROFILE_NAIVE" ]]; then
    [[ "$new_port" != "80" ]] || die "Naive HTTPS 服务不能监听 TCP 80，请改用 443 或其他 HTTPS 端口。"
    if [[ "$new_port" != "443" ]] && grep -qE '^[[:space:]]*tls[[:space:]]+[^/[:space:]]+@' "$NAIVE_CONFIG"; then
      warn "站点仅监听 HTTPS ${new_port}；非 443 监听下 Caddy 自动 ACME 签发/续期大概率失败。"
      yes_no "仍然继续修改为 TCP ${new_port}" no || die "已取消端口修改。"
    fi
  fi

  if [[ -n "$current_port" && "$new_port" == "$current_port" ]]; then
    info "监听端口未变化（${new_port}），无需修改。"
    return 0
  fi

  if [[ "$service" == "$NAIVE_SERVICE" ]]; then
    assert_naive_change_safe "$new_port" "$(saved_state_field domain)"
  elif [[ "$profile" == "$PROFILE_REALITY_RAW" || "$profile" == "$PROFILE_REALITY_XHTTP" ]]; then
    load_effective_reality_target
    validate_reality_target_for_listener "$new_port"
  fi
  make_backup
  ensure_port_available_for_service "$service" "$new_port" no
  work="$(mktemp -d /tmp/sekai.modify.XXXXXX)"
  cleanup_paths+=("$work")
  test_log="$(mktemp /tmp/sekai.modify-test.XXXXXX)"
  cleanup_paths+=("$test_log")

  if [[ "$service" == "$NAIVE_SERVICE" ]]; then
    stage_config="${work}/Caddyfile"
    if ! apply_naive_port_patch "$NAIVE_CONFIG" "$stage_config" "$new_port"; then
      rollback_deployment "Naive Caddyfile 端口修改失败。"
      return 1
    fi
    if ! "$NAIVE_BIN" validate --config "$stage_config" --adapter caddyfile >"$test_log" 2>&1; then
      sed -n '1,80p' "$test_log" >&2
      rollback_deployment "Naive Caddyfile 校验失败。"
      return 1
    fi
    atomic_install_file "$stage_config" "$NAIVE_CONFIG" 640 \
      || { rollback_deployment "Naive Caddyfile 替换失败。"; return 1; }
    fix_naive_runtime_permissions
    if ! restart_managed_service "$NAIVE_SERVICE" || ! wait_for_naive_listener "$new_port"; then
      show_port_owners "$new_port" >&2 || true
      journalctl -u "$NAIVE_SERVICE" -n 30 --no-pager >&2 2>/dev/null || true
      rollback_deployment "修改端口后 Naive Caddy 未能稳定监听 TCP ${new_port}。"
      return 1
    fi
  else
    stage_config="${work}/config.json"
    if ! apply_xray_port_patch "$XRAY_CONFIG" "$stage_config" "$new_port"; then
      rollback_deployment "Xray 端口修改失败。"
      return 1
    fi
    if ! jq empty "$stage_config" >/dev/null 2>&1; then
      rollback_deployment "生成的 JSON 无效。"
      return 1
    fi
    if ! xray run -test -config "$stage_config" >"$test_log" 2>&1; then
      sed -n '1,80p' "$test_log" >&2
      rollback_deployment "Xray 配置校验失败。"
      return 1
    fi
    atomic_install_file "$stage_config" "$XRAY_CONFIG" 640 \
      || { rollback_deployment "正式配置替换失败。"; return 1; }
    fix_runtime_permissions
    if ! restart_xray || ! wait_for_xray_listener "$new_port"; then
      show_port_owners "$new_port" >&2 || true
      journalctl -u xray -n 30 --no-pager >&2 2>/dev/null || true
      rollback_deployment "修改端口后 Xray 未能稳定监听 TCP ${new_port}。"
      return 1
    fi
  fi

  if [[ -f "$SEKAI_LINKS" ]]; then
    stage_links="${work}/share-links.txt"
    if ! rewrite_links_port "$SEKAI_LINKS" "$stage_links" "$new_port"; then
      rollback_deployment "分享链接端口更新失败。"; return 1
    fi
    if [[ "$profile" == "$PROFILE_CF" && "$new_port" != "443" ]] && grep -q 'alpn=h3' "$stage_links"; then
      warn "Cloudflare HTTP/3 仅支持 443 端口，已自动移除非 443 的 H3 副链接。"
      grep -v 'alpn=h3' "$stage_links" >"${stage_links}.filtered" || true
      [[ -s "${stage_links}.filtered" ]] && mv -f "${stage_links}.filtered" "$stage_links"
    fi
    if ! atomic_install_file "$stage_links" "$SEKAI_LINKS" 600; then
      rollback_deployment "分享链接端口更新失败。"; return 1
    fi
    if [[ "$profile" == "$PROFILE_NAIVE" ]]; then
      PRIMARY_LINK="$(head -n 1 "$SEKAI_LINKS")"
      if ! save_naive_client_config; then
        rollback_deployment "Naive 客户端配置更新失败。"; return 1
      fi
    fi
  fi
  if ! update_state_port "$new_port"; then
    rollback_deployment "监听端口状态保存失败。"; return 1
  fi
  open_firewall "$new_port"
  info "监听端口已修改为 TCP ${new_port}。"
  [[ -s "$SEKAI_LINKS" ]] && show_links || true
}

modify_reality_target() {
  local current_port target work stage_config stage_links test_log
  [[ -f "$XRAY_CONFIG" ]] || die "未找到 Xray 配置文件：${XRAY_CONFIG}"
  current_port="$(saved_state_field port)"
  select_reality_target
  valid_port "$REALITY_TARGET_PORT" || die "REALITY 目标端口无效。"
  target="$(host_port "$REALITY_TARGET_HOST" "$REALITY_TARGET_PORT")"
  validate_reality_target_for_listener "$current_port"

  make_backup
  work="$(mktemp -d /tmp/sekai.modify.XXXXXX)"
  cleanup_paths+=("$work")
  stage_config="${work}/config.json"
  test_log="$(mktemp /tmp/sekai.xray-test.XXXXXX)"
  cleanup_paths+=("$test_log")

  if ! apply_reality_target_patch "$XRAY_CONFIG" "$stage_config" "$target" "$REALITY_SERVER_NAME"; then
    rollback_deployment "REALITY 目标参数修改失败。"
    return 1
  fi
  if ! jq empty "$stage_config" >/dev/null 2>&1; then
    rollback_deployment "生成的 JSON 无效。"
    return 1
  fi
  if ! xray run -test -config "$stage_config" >"$test_log" 2>&1; then
    sed -n '1,80p' "$test_log" >&2
    rollback_deployment "Xray 配置校验失败。"
    return 1
  fi
  atomic_install_file "$stage_config" "$XRAY_CONFIG" 640 \
    || { rollback_deployment "正式配置替换失败。"; return 1; }
  fix_runtime_permissions
  if ! restart_xray || { valid_port "$current_port" && ! wait_for_xray_listener "$current_port"; } \
      || { ! valid_port "$current_port" && ! wait_for_service; }; then
    show_port_owners "${current_port:-443}" >&2 || true
    journalctl -u xray -n 30 --no-pager >&2 2>/dev/null || true
    rollback_deployment "更换 REALITY 目标后 Xray 未能稳定运行。"
    return 1
  fi

  if [[ -f "$SEKAI_LINKS" ]]; then
    stage_links="${work}/share-links.txt"
    if ! rewrite_links_sni "$SEKAI_LINKS" "$stage_links" "$REALITY_SERVER_NAME" \
        || ! atomic_install_file "$stage_links" "$SEKAI_LINKS" 600; then
      rollback_deployment "分享链接 SNI 更新失败。"; return 1
    fi
  fi
  if ! update_state_reality_target || ! update_state_timestamp; then
    rollback_deployment "REALITY 目标状态保存失败。"; return 1
  fi
  info "REALITY 目标已更新为 ${target}（SNI：${REALITY_SERVER_NAME}）。"
  [[ -s "$SEKAI_LINKS" ]] && show_links || true
}

do_modify_profile() {
  select_managed_service "${1:-}"
  local profile current_port
  profile="$(active_profile_name)"
  [[ -n "$profile" ]] || die "没有可修改的服务配置，请先执行安装。"
  current_port="$(saved_state_field port)"
  blue "----------------------- 快速修改指定服务 -----------------------"
  echo "  当前协议：$(profile_label "$profile")"
  echo "  当前端口：${current_port:-未知}"
  case "$profile" in
    "$PROFILE_REALITY_RAW"|"$PROFILE_REALITY_XHTTP")
      echo "  1) 修改监听端口（保留 UUID、密钥与目标）"
      echo "  2) 更换 REALITY 目标与 SNI（保留端口、UUID 与密钥）"
      echo "  3) 设定出站 IP 优先级（自动 / 仅 IPv4 / 仅 IPv6）"
      echo "------------------------------------------------------------"
      select_number "请选择修改项" 1 3 1
      case "$PROMPT_RESULT" in
        1) modify_profile_port "$profile" ;;
        2) modify_reality_target ;;
        3) do_set_outbound ;;
      esac
      ;;
    "$PROFILE_CF")
      echo "  1) 修改监听端口"
      echo "  2) 设定出站 IP 优先级（自动 / 仅 IPv4 / 仅 IPv6）"
      echo "------------------------------------------------------------"
      select_number "请选择修改项" 1 2 1
      case "$PROMPT_RESULT" in
        1) modify_profile_port "$profile" ;;
        2) do_set_outbound ;;
      esac
      ;;
    "$PROFILE_NAIVE")
      echo "  1) 修改监听端口"
      echo "------------------------------------------------------------"
      modify_profile_port "$profile"
      ;;
    *)
      die "不支持快速修改未知协议：${profile}"
      ;;
  esac
}

check_or_upgrade_xray() {
  set_service_context xray
  check_os
  local current active_service
  current="$(installed_xray_version || true)"
  reject_xray_downgrade "$current"
  echo "当前版本：${current:-未安装}"
  echo "固定目标：${XRAY_VERSION}"
  if [[ "$current" == *"${XRAY_VERSION#v}"* ]]; then
    info "Xray 已是固定目标版本，无需处理。"
    return
  fi
  yes_no "确认安装或修复到 ${XRAY_VERSION}" yes || die "已取消。"
  install_dependencies
  install_xray
  active_service="$(active_service_name)"
  if [[ -f "$XRAY_CONFIG" && "$active_service" == "xray" ]]; then
    local port=""
    [[ -f "$SEKAI_STATE" ]] && port="$(jq -r '.port // empty' "$SEKAI_STATE" 2>/dev/null || true)"
    xray run -test -config "$XRAY_CONFIG" >/dev/null 2>&1 \
      || die "升级后现有配置未通过校验，未重启服务。"
    restart_xray
    if valid_port "$port"; then
      wait_for_xray_listener "$port" || die "Xray 版本已更新，但未能稳定监听 TCP ${port}。"
    else
      wait_for_service || die "Xray 版本已更新，但服务重启失败。"
    fi
  fi
  info "Xray 固定版本检查完成。"
}

rebuild_or_upgrade_naive_caddy() {
  set_service_context naive
  check_os
  [[ -x "$NAIVE_BIN" ]] || die "尚未安装 Naive Caddy，请先通过安装菜单部署 Naive 协议。"
  local current=""
  current="$(installed_naive_caddy_version || true)"
  echo "当前版本：${current:-未知}"
  echo "固定目标：Caddy ${CADDY_VERSION} + forwardproxy@${FORWARDPROXY_COMMIT}（xcaddy ${XCADDY_VERSION}）"
  yes_no "确认按固定版本重建 Naive Caddy" yes || die "已取消。"
  install_dependencies
  install_naive_dependencies
  local previous was_active=0 port=""
  previous="$(mktemp "${SEKAI_STAGING}/caddy-naive-prev.XXXXXX")" || die "无法创建 Caddy 回滚文件。"
  cleanup_paths+=("$previous")
  cp -p "$NAIVE_BIN" "$previous" || die "无法保存旧版 Caddy。"
  if managed_service_is_active "$NAIVE_SERVICE"; then
    was_active=1
    [[ -f "$SEKAI_STATE" ]] && port="$(jq -r '.port // empty' "$SEKAI_STATE" 2>/dev/null || true)"
    make_backup
  fi
  build_naive_caddy_binary
  if (( was_active )); then
    if ! restart_managed_service "$NAIVE_SERVICE" \
        || { valid_port "$port" && ! wait_for_naive_listener "$port"; }; then
      warn "新版 Naive Caddy 未能稳定监听，正在回滚旧二进制……"
      install -m 755 "$previous" "$NAIVE_BIN"
      restart_managed_service "$NAIVE_SERVICE" >/dev/null 2>&1 || true
      die "Naive Caddy 重建后启动失败，已回滚到旧版本。"
    fi
  fi
  info "Naive Caddy 重建完成：$(installed_naive_caddy_version || echo 版本未知)"
}

remove_naive_installation() {
  systemctl disable --now "$NAIVE_SERVICE" >/dev/null 2>&1 || true
  rm -f -- "$NAIVE_UNIT" "$NAIVE_BIN" "$NAIVE_XCADDY_BIN"
  if [[ "$NAIVE_GO_DIR" == "/usr/local/lib/sekai-go" ]]; then
    rm -rf -- "$NAIVE_GO_DIR"
  fi
  safe_remove_naive_cert_dir
  safe_remove_naive_site_root
  if [[ "$NAIVE_CONFIG_DIR" == "/usr/local/etc/caddy-naive" ]]; then
    rm -rf -- "$NAIVE_CONFIG_DIR"
  fi
  if [[ "$NAIVE_DATA_DIR" == "/var/lib/caddy-naive" ]]; then
    rm -rf -- "$NAIVE_DATA_DIR"
  fi
  systemctl daemon-reload >/dev/null 2>&1 || true
  if id -u "$NAIVE_SERVICE_USER" >/dev/null 2>&1; then
    userdel "$NAIVE_SERVICE_USER" >/dev/null 2>&1 || true
  fi
  if getent group "$NAIVE_SERVICE_USER" >/dev/null 2>&1; then
    groupdel "$NAIVE_SERVICE_USER" >/dev/null 2>&1 || true
  fi
}

do_uninstall() {
  warn "该操作将卸载 Xray、Naive Caddy、删除活动配置并移除 ${SEKAI_BIN}。"
  warn "Sekai 备份目录 ${SEKAI_BACKUPS} 将保留。"
  local token installer
  read -r -p "输入 UNINSTALL 继续: " token || die "输入已中断。"
  [[ "$token" == "UNINSTALL" ]] || die "已取消卸载。"
  ensure_directories
  make_backup all
  systemctl stop xray >/dev/null 2>&1 || true
  remove_quota_timer
  remove_naive_installation
  if command -v xray >/dev/null 2>&1 || systemctl list-unit-files xray.service >/dev/null 2>&1; then
    installer="$(mktemp /tmp/sekai.uninstall.XXXXXX)"
    cleanup_paths+=("$installer")
    fetch_installer "$installer" || die "无法取得经过校验的卸载脚本。"
    bash "$installer" remove --purge || die "Xray 卸载失败，备份位于 ${BACKUP_PATH}。"
  else
    info "未发现 Xray，跳过 Xray 卸载。"
  fi
  if id -u "$XRAY_SERVICE_USER" >/dev/null 2>&1; then
    userdel "$XRAY_SERVICE_USER" >/dev/null 2>&1 || true
  fi
  if getent group "$XRAY_SERVICE_USER" >/dev/null 2>&1; then
    groupdel "$XRAY_SERVICE_USER" >/dev/null 2>&1 || true
  fi
  rm -f -- "${SEKAI_DIR}/xray-state.json" "${SEKAI_DIR}/xray-links.txt" "${SEKAI_DIR}/naive-state.json" "${SEKAI_DIR}/naive-links.txt" "${SEKAI_DIR}/state.json" "${SEKAI_DIR}/share-links.txt" "$NAIVE_CLIENT_CONFIG" "$XRAY_USERS_FILE" "$XRAY_USERS_LOCK"
  rm -f -- "$SEKAI_BIN"
  if [[ -f /etc/sysctl.d/99-sekai-bbr.conf ]]; then
    rm -f -- /etc/sysctl.d/99-sekai-bbr.conf
    info "已移除 /etc/sysctl.d/99-sekai-bbr.conf（BBR 配置）。"
    sysctl --system >/dev/null 2>&1 || true
    warn "内核当前生效的 fq/bbr 参数需重启或手动恢复默认值后才会还原。"
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'ALLOW'; then
    warn "ufw 中由本脚本添加的放行规则未自动删除，请按需执行 ufw status numbered 查看并用 ufw delete 清理。"
  fi
  green "卸载完成；备份保留在 ${BACKUP_PATH}。"
}

valid_username() {
  local value="$1"
  [[ "$value" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$ && "$(lowercase "$value")" != "all" ]]
}

valid_quota_gb() {
  local value="$1"
  [[ "$value" =~ ^[0-9]+(\.[0-9]{1,2})?$ ]]
}

valid_reset_day() {
  local value="$1"
  [[ "$value" =~ ^[0-9]+$ ]] && (( 10#$value >= 1 && 10#$value <= 28 ))
}

gb_to_bytes() {
  awk -v gb="$1" 'BEGIN { printf "%.0f\n", gb * 1073741824 }'
}

format_bytes() {
  awk -v b="${1:-0}" 'BEGIN {
    if (b < 1024) { printf "%d B\n", b }
    else if (b < 1048576) { printf "%.2f KB\n", b / 1024 }
    else if (b < 1073741824) { printf "%.2f MB\n", b / 1048576 }
    else if (b < 1099511627776) { printf "%.2f GB\n", b / 1073741824 }
    else { printf "%.2f TB\n", b / 1099511627776 }
  }'
}

compute_billing_cycle_key() {
  local reset_day="$1" today="${2:-$(date +%Y-%m-%d)}" year month day
  valid_reset_day "$reset_day" || return 1
  IFS=- read -r year month day <<<"$today"
  [[ "$year" =~ ^[0-9]{4}$ && "$month" =~ ^[0-9]{2}$ && "$day" =~ ^[0-9]{2}$ ]] || return 1
  if (( 10#$day >= 10#$reset_day )); then
    printf '%04d-%02d\n' "$((10#$year))" "$((10#$month))"
  elif (( 10#$month == 1 )); then
    printf '%04d-12\n' "$((10#$year - 1))"
  else
    printf '%04d-%02d\n' "$((10#$year))" "$((10#$month - 1))"
  fi
}

with_users_lock() {
  if command -v flock >/dev/null 2>&1; then
    install -d -m 700 "$(dirname "$XRAY_USERS_LOCK")"
    (
      cleanup_paths=()
      trap cleanup EXIT
      flock -w 15 9 || die "无法获取用户账本锁，请稍后重试。"
      "$@"
    ) 9>"$XRAY_USERS_LOCK"
  else
    "$@"
  fi
}

xray_inbound_tag() {
  [[ -f "$XRAY_CONFIG" ]] || return 1
  jq -r '.inbounds[0].tag // empty' "$XRAY_CONFIG" 2>/dev/null
}

xray_profile_uses_vision_flow() {
  local profile tag
  profile="$(service_state_field xray profile)"
  [[ "$profile" == "$PROFILE_REALITY_RAW" ]] && return 0
  tag="$(xray_inbound_tag || true)"
  [[ "$tag" == "vless-reality-raw" ]]
}

ensure_xray_users_file() {
  local owner_uuid="${1:-}" now cycle stage
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  if [[ -f "$XRAY_USERS_FILE" ]] && jq -e '.users | type == "array"' "$XRAY_USERS_FILE" >/dev/null 2>&1; then
    if valid_uuid "$owner_uuid"; then
      stage="$(mktemp "${SEKAI_STAGING}/users.XXXXXX")"
      cleanup_paths+=("$stage")
      jq --arg uuid "$owner_uuid" --arg now "$now" '
        if any(.users[]; .name == "owner") then
          .users |= map(if .name == "owner" then . + {uuid: $uuid, updatedAt: $now} else . end)
        else
          .
        end
      ' "$XRAY_USERS_FILE" >"$stage" || return 1
      atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || return 1
    fi
    return 0
  fi
  if ! valid_uuid "$owner_uuid"; then
    owner_uuid="$(service_state_field xray uuid)"
  fi
  if ! valid_uuid "$owner_uuid" && [[ -f "$XRAY_CONFIG" ]]; then
    owner_uuid="$(jq -r '.inbounds[0].settings.clients[0].id // empty' "$XRAY_CONFIG" 2>/dev/null || true)"
  fi
  cycle="$(compute_billing_cycle_key 1)"
  stage="$(mktemp "${SEKAI_STAGING}/users.XXXXXX")"
  cleanup_paths+=("$stage")
  if valid_uuid "$owner_uuid"; then
    jq -n --arg cycle "$cycle" --arg uuid "$owner_uuid" --arg now "$now" '{
      version: 1,
      resetDay: 1,
      cycleKey: $cycle,
      users: [{
        name: "owner",
        uuid: $uuid,
        quotaBytes: 0,
        usedBytes: 0,
        uplinkBytes: 0,
        downlinkBytes: 0,
        enabled: true,
        quotaExceeded: false,
        createdAt: $now,
        updatedAt: $now
      }]
    }' >"$stage" || return 1
  else
    jq -n --arg cycle "$cycle" '{
      version: 1,
      resetDay: 1,
      cycleKey: $cycle,
      users: []
    }' >"$stage" || return 1
  fi
  atomic_install_file "$stage" "$XRAY_USERS_FILE" 600
}

install_quota_timer() {
  [[ "${SEKAI_TEST_MODE:-0}" == "1" ]] && return 0
  command -v systemctl >/dev/null 2>&1 || return 0
  [[ -d /run/systemd/system ]] || return 0
  local svc_stage tmr_stage
  svc_stage="$(mktemp /tmp/sekai.quota-svc.XXXXXX)" || return 1
  tmr_stage="$(mktemp /tmp/sekai.quota-tmr.XXXXXX)" || return 1
  cleanup_paths+=("$svc_stage" "$tmr_stage")
  cat >"$svc_stage" <<EOF || return 1
[Unit]
Description=Sekai Xray Per-User Traffic Quota Sync
After=xray.service

[Service]
Type=oneshot
ExecStart=${SEKAI_BIN} quota-sync
EOF
  cat >"$tmr_stage" <<EOF || return 1
[Unit]
Description=Run Sekai Xray Traffic Quota Sync Every 2 Minutes

[Timer]
OnBootSec=1min
OnUnitActiveSec=2min
Persistent=true
Unit=sekai-quota.service

[Install]
WantedBy=timers.target
EOF
  atomic_install_file "$svc_stage" "$SEKAI_QUOTA_SERVICE" 644 || return 1
  atomic_install_file "$tmr_stage" "$SEKAI_QUOTA_TIMER" 644 || return 1
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable --now sekai-quota.timer >/dev/null 2>&1 || return 1
}

remove_quota_timer() {
  if [[ "${SEKAI_TEST_MODE:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now sekai-quota.timer >/dev/null 2>&1 || true
    systemctl stop sekai-quota.service >/dev/null 2>&1 || true
  fi
  rm -f -- "$SEKAI_QUOTA_TIMER" "$SEKAI_QUOTA_SERVICE"
  if [[ "${SEKAI_TEST_MODE:-0}" != "1" ]] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

xray_api_statsquery_reset() {
  if [[ "${SEKAI_TEST_MODE:-0}" == "1" && -n "${SEKAI_TEST_STATS_JSON:-}" ]]; then
    printf '%s\n' "$SEKAI_TEST_STATS_JSON"
    return 0
  fi
  xray api statsquery --server="$XRAY_API_SERVER" -pattern "user>>>" -reset 2>/dev/null
}

xray_api_add_user() {
  local name="$1" uuid="$2" tag port use_flow="false" work payload output
  tag="$(xray_inbound_tag)" || return 1
  [[ -n "$tag" ]] || return 1
  port="$(jq -r '.inbounds[0].port // 8443' "$XRAY_CONFIG" 2>/dev/null || echo 8443)"
  valid_port "$port" || port=8443
  xray_profile_uses_vision_flow && use_flow="true"
  work="$(mktemp -d /tmp/sekai.adu.XXXXXX)"
  cleanup_paths+=("$work")
  payload="${work}/user.json"
  jq -n --arg tag "$tag" --argjson port "$port" --arg id "$uuid" --arg email "$name" --argjson useFlow "$use_flow" '{
    inbounds: [{
      tag: $tag,
      port: $port,
      protocol: "vless",
      settings: {
        decryption: "none",
        clients: [
          if $useFlow then
            {id: $id, email: $email, level: 0, flow: "xtls-rprx-vision"}
          else
            {id: $id, email: $email, level: 0}
          end
        ]
      }
    }]
  }' >"$payload" || return 1
  output="$(xray api adu --server="$XRAY_API_SERVER" "$payload" 2>&1)" || return 1
  grep -Eq 'Added [1-9][0-9]* user\(s\) in total\.' <<<"$output"
}

xray_api_remove_user() {
  local name="$1" tag output
  tag="$(xray_inbound_tag)" || return 1
  [[ -n "$tag" ]] || return 1
  output="$(xray api rmu --server="$XRAY_API_SERVER" -tag "$tag" "$name" 2>&1)" || return 1
  grep -Eq 'Removed [1-9][0-9]* user\(s\) in total\.' <<<"$output"
}

sync_xray_config_clients_from_users() {
  local users_source="${1:-$XRAY_USERS_FILE}" use_flow="false" work clients_file stats_file stage test_log
  [[ -f "$XRAY_CONFIG" && -f "$users_source" ]] || return 1
  xray_profile_uses_vision_flow && use_flow="true"
  work="$(mktemp -d "${SEKAI_STAGING}/sync.XXXXXX")"
  cleanup_paths+=("$work")
  clients_file="${work}/clients.json"
  stats_file="${work}/statsapi.json"
  stage="${work}/config.json"
  test_log="${work}/xray-test.log"
  jq --argjson useFlow "$use_flow" '
    [.users[] | select(.enabled == true and ((.quotaExceeded // false) | not)) |
      if $useFlow then
        {id: .uuid, email: .name, level: 0, flow: "xtls-rprx-vision"}
      else
        {id: .uuid, email: .name, level: 0}
      end
    ]
  ' "$users_source" >"$clients_file" || return 1
  xray_stats_api_policy_json >"$stats_file" || return 1
  jq --slurpfile clients "$clients_file" --slurpfile statsApi "$stats_file" '
    . + $statsApi[0] | .inbounds[0].settings.clients = $clients[0]
  ' "$XRAY_CONFIG" >"$stage" || return 1
  jq empty "$stage" >/dev/null 2>&1 || return 1
  if command -v xray >/dev/null 2>&1; then
    if ! xray run -test -config "$stage" >"$test_log" 2>&1; then
      sed -n '1,40p' "$test_log" >&2
      return 1
    fi
  fi
  atomic_install_file "$stage" "$XRAY_CONFIG" 640 || return 1
  fix_runtime_permissions
}

ensure_xray_quota_ready() {
  set_service_context xray
  [[ -f "$XRAY_CONFIG" ]] || die "尚未配置 Xray 服务，请先运行 sekai install 安装 Xray。"
  ensure_xray_users_file || die "初始化 Xray 用户账本失败。"
  if ! jq -e '
    has("stats") and (.api.listen // "" | length > 0) and
    (.policy.levels["0"].statsUserUplink == true) and
    (.policy.levels["0"].statsUserDownlink == true) and
    ((.inbounds[0].settings.clients // []) | all((.email // "" | length > 0) and (.level == 0)))
  ' "$XRAY_CONFIG" >/dev/null 2>&1; then
    info "检测到旧版 Xray 配置缺少流量统计与本机 API，正在平滑升级配置……"
    make_backup xray
    if ! sync_xray_config_clients_from_users; then
      rollback_deployment "Xray 多用户配置升级失败。"
      return 1
    fi
    if xray_service_is_active; then
      local port=""
      port="$(service_state_field xray port)"
      if ! restart_xray || { valid_port "$port" && ! wait_for_xray_listener "$port"; }; then
        rollback_deployment "升级多用户配置后 Xray 启动失败。"
        return 1
      fi
    fi
    info "Xray 配置已平滑升级，原有连接参数保持不变。"
  fi
  install_quota_timer || warn "配额同步定时器未就绪，请检查 systemd。"
}

_sync_xray_user_quota_unlocked() {
  local override_date="${1:-}" raw_stats="" deltas_file stage
  local reset_day stored_cycle current_cycle now config_dirty=0 need_restart=0
  local -a kicked_users=() restored_users=()
  [[ -f "$XRAY_CONFIG" && -f "$XRAY_USERS_FILE" ]] || return 0
  jq -e '.users | type == "array"' "$XRAY_USERS_FILE" >/dev/null 2>&1 || return 0
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  deltas_file="$(mktemp /tmp/sekai.deltas.XXXXXX)"
  stage="$(mktemp "${SEKAI_STAGING}/users-sync.XXXXXX")"
  cleanup_paths+=("$deltas_file" "$stage")

  if xray_service_is_active; then
    raw_stats="$(xray_api_statsquery_reset || true)"
  fi
  if [[ -n "$raw_stats" ]] && jq empty <<<"$raw_stats" >/dev/null 2>&1; then
    jq '
      reduce (.stat // [])[] as $s ({};
        ($s.name // "") as $n |
        ($s.value // 0 | tonumber) as $v |
        if ($n | startswith("user>>>")) then
          ($n | split(">>>")) as $p |
          if ($p | length) >= 4 and $p[2] == "traffic" then
            if $p[3] == "uplink" then .[$p[1]].up = ((.[$p[1]].up // 0) + $v)
            elif $p[3] == "downlink" then .[$p[1]].down = ((.[$p[1]].down // 0) + $v)
            else . end
          else . end
        else . end
      )
    ' <<<"$raw_stats" >"$deltas_file"
  else
    printf '{}\n' >"$deltas_file"
  fi

  reset_day="$(jq -r '.resetDay // 1' "$XRAY_USERS_FILE")"
  valid_reset_day "$reset_day" || reset_day=1
  stored_cycle="$(jq -r '.cycleKey // ""' "$XRAY_USERS_FILE")"
  current_cycle="$(compute_billing_cycle_key "$reset_day" "$override_date")"

  if [[ "$stored_cycle" != "$current_cycle" ]]; then
    while IFS= read -r u; do
      [[ -n "$u" ]] && restored_users+=("$u")
    done < <(jq -r '.users[] | select(.enabled == true and .quotaExceeded == true) | "\(.name)\t\(.uuid)"' "$XRAY_USERS_FILE")
    jq --arg cycle "$current_cycle" --arg now "$now" '
      .cycleKey = $cycle |
      .users |= map(. + {
        usedBytes: 0,
        uplinkBytes: 0,
        downlinkBytes: 0,
        quotaExceeded: false,
        updatedAt: $now
      })
    ' "$XRAY_USERS_FILE" >"$stage" || return 1
    (( ${#restored_users[@]} > 0 )) && config_dirty=1
  else
    jq --slurpfile deltas "$deltas_file" --arg now "$now" '
      ($deltas[0]) as $d |
      .users |= map(
        ($d[.name].up // 0) as $du |
        ($d[.name].down // 0) as $dd |
        ((.uplinkBytes // 0) + $du) as $newUp |
        ((.downlinkBytes // 0) + $dd) as $newDown |
        ($newUp + $newDown) as $newUsed |
        if ($du > 0 or $dd > 0) then
          . + {uplinkBytes: $newUp, downlinkBytes: $newDown, usedBytes: $newUsed, updatedAt: $now}
        else
          .
        end
      )
    ' "$XRAY_USERS_FILE" >"$stage" || return 1
  fi

  while IFS= read -r u; do
    [[ -n "$u" ]] && kicked_users+=("$u")
  done < <(jq -r '.users[] | select(.enabled == true and ((.quotaExceeded // false) | not) and (.quotaBytes // 0) > 0 and (.usedBytes // 0) >= (.quotaBytes // 0)) | .name' "$stage")

  if (( ${#kicked_users[@]} > 0 )); then
    local stage2
    stage2="$(mktemp "${SEKAI_STAGING}/users-kick.XXXXXX")"
    cleanup_paths+=("$stage2")
    jq --arg now "$now" '
      .users |= map(
        if .enabled == true and ((.quotaExceeded // false) | not) and (.quotaBytes // 0) > 0 and (.usedBytes // 0) >= (.quotaBytes // 0) then
          . + {quotaExceeded: true, updatedAt: $now}
        else
          .
        end
      )
    ' "$stage" >"$stage2" || return 1
    mv -f -- "$stage2" "$stage"
    config_dirty=1
  fi

  atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || return 1

  if (( config_dirty == 1 )); then
    sync_xray_config_clients_from_users || return 1
    if xray_service_is_active; then
      local entry uname uuuid
      for uname in "${kicked_users[@]-}"; do
        [[ -n "$uname" ]] || continue
        xray_api_remove_user "$uname" || need_restart=1
      done
      for entry in "${restored_users[@]-}"; do
        [[ -n "$entry" ]] || continue
        IFS=$'\t' read -r uname uuuid <<<"$entry"
        xray_api_add_user "$uname" "$uuuid" || need_restart=1
      done
      if (( need_restart == 1 )); then
        restart_xray >/dev/null 2>&1 || true
      fi
    fi
  fi
}

sync_xray_user_quota() {
  with_users_lock _sync_xray_user_quota_unlocked "${1:-}"
}

render_user_links() {
  local name="$1" uuid="$2" links_file line updated encoded_name first_link=""
  links_file="$(service_links_path xray)"
  [[ -s "$links_file" ]] || die "未找到 Xray 分享链接模板：${links_file}"
  encoded_name="$(urlencode "$name")"
  blue "====================== 用户 ${name} 分享链接 ======================"
  local index=0
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    index=$((index + 1))
    updated="$(sed -E "s#^vless://[^@]+@#vless://${uuid}@#" <<<"$line")"
    if [[ "$updated" == *#* ]]; then
      updated="${updated}-${encoded_name}"
    else
      updated="${updated}#Sekai-${encoded_name}"
    fi
    [[ -z "$first_link" ]] && first_link="$updated"
    green "链接 ${index}:"
    yellow "$updated"
  done <"$links_file"
  if [[ -n "$first_link" ]]; then
    if command -v qrencode >/dev/null 2>&1; then
      echo
      green "主链接二维码（${name}）："
      qrencode -t ANSIUTF8 "$first_link"
    else
      warn "未安装 qrencode，无法显示二维码（运行 apt-get update && apt-get install -y qrencode 即可启用）。"
    fi
  fi
  blue "=================================================================="
}

pad_display() {
  local text="$1" width="$2" cols pad
  cols="$(printf '%s' "$text" | LC_ALL=C od -An -tu1 | awk '{
    for (i = 1; i <= NF; i++) {
      b = $i + 0
      if (b < 128) cols += 1
      else if (b >= 128 && b < 192) continue
      else if (b == 226) cols += 1
      else cols += 2
    }
  } END { print cols + 0 }')"
  pad=$(( width - cols ))
  (( pad < 0 )) && pad=0
  printf '%s%*s' "$text" "$pad" ""
}

render_quota_bar() {
  local used="$1" quota="$2" filled empty pct color bar
  if (( quota <= 0 )); then
    printf '%b%s%b' "$COLOR_DIM" "无限流量" "$COLOR_RESET"
    return
  fi
  pct="$(awk -v u="$used" -v q="$quota" 'BEGIN { printf "%.1f", (u / q) * 100 }')"
  filled="$(awk -v u="$used" -v q="$quota" 'BEGIN { f = int((u / q) * 10 + 0.5); if (f < 0) f = 0; if (f > 10) f = 10; print f }')"
  empty=$((10 - filled))
  bar=""
  local i
  for (( i = 0; i < filled; i++ )); do bar+="█"; done
  for (( i = 0; i < empty; i++ )); do bar+="░"; done
  if awk -v u="$used" -v q="$quota" 'BEGIN { exit !(u >= q) }'; then
    color="$COLOR_RED"
  elif awk -v u="$used" -v q="$quota" 'BEGIN { exit !(u * 10 >= q * 7) }'; then
    color="$COLOR_YELLOW"
  else
    color="$COLOR_GREEN"
  fi
  printf '%b[%s] %5s%%%b' "$color" "$bar" "$pct" "$COLOR_RESET"
}

select_xray_user() {
  local title="$1" allow_all="${2:-no}" exclude_owner="${3:-no}"
  local -a names=()
  local name enabled exceeded used quota idx=0 status_tag
  while IFS=$'\t' read -r name enabled exceeded used quota; do
    [[ -n "$name" ]] || continue
    [[ "$exclude_owner" == "yes" && "$name" == "owner" ]] && continue
    names+=("$name")
    idx=$((idx + 1))
    if [[ "$enabled" != "true" ]]; then
      status_tag="${COLOR_YELLOW}已停用${COLOR_RESET}"
    elif [[ "$exceeded" == "true" ]]; then
      status_tag="${COLOR_RED}超额暂停${COLOR_RESET}"
    else
      status_tag="${COLOR_GREEN}正常${COLOR_RESET}"
    fi
    printf '  %2d) %-16s [%b]  %s / %s\n' "$idx" "$name" "$status_tag" \
      "$(format_bytes "$used")" "$( (( quota == 0 )) && printf '不限' || format_bytes "$quota" )"
  done < <(jq -r '.users[] | [.name, (.enabled|tostring), ((.quotaExceeded // false)|tostring), (.usedBytes // 0 | tostring), (.quotaBytes // 0 | tostring)] | @tsv' "$XRAY_USERS_FILE")
  if [[ "$allow_all" == "yes" ]]; then
    idx=$((idx + 1))
    printf '  %2d) %-16s %b\n' "$idx" "all" "${COLOR_DIM}(全部用户)${COLOR_RESET}"
    names+=("all")
  fi
  (( ${#names[@]} > 0 )) || die "没有可供操作的用户。"
  printf '   0) 取消\n'
  select_number "$title" 0 "$idx" 0
  [[ "$PROMPT_RESULT" != "0" ]] || die "已取消操作。"
  PROMPT_RESULT="${names[$((PROMPT_RESULT - 1))]}"
}

show_xray_users() {
  ensure_xray_quota_ready
  sync_xray_user_quota || true
  local reset_day cycle total_used
  reset_day="$(jq -r '.resetDay // 1' "$XRAY_USERS_FILE")"
  cycle="$(jq -r '.cycleKey // "未知"' "$XRAY_USERS_FILE")"
  total_used="$(jq '[.users[].usedBytes // 0] | add // 0' "$XRAY_USERS_FILE")"
  blue "╭──────────────────────────────────────────────────────────────────╮"
  printf '%b│%b  %bXray 多用户与月度流量配额%b  %b(双向计费 · 周期 %s · 每月 %s 号重置)%b\n' \
    "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_BOLD" "$COLOR_RESET" "$COLOR_DIM" "$cycle" "$reset_day" "$COLOR_RESET"
  printf '%b│%b  本月全员累计：%b%s%b\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_BOLD" "$(format_bytes "$total_used")" "$COLOR_RESET"
  blue "╰──────────────────────────────────────────────────────────────────╯"
  printf '  %s %s %s %s %s\n' \
    "$(pad_display "用户名" 14)" \
    "$(pad_display "状态" 12)" \
    "$(pad_display "本月已用" 12)" \
    "$(pad_display "月配额" 12)" \
    "使用进度"
  dim "  ──────────────────────────────────────────────────────────────────"
  local name enabled exceeded used quota status_plain status_color used_str quota_str
  while IFS=$'\t' read -r name enabled exceeded used quota; do
    [[ -n "$name" ]] || continue
    if [[ "$enabled" != "true" ]]; then
      status_plain="○ 已停用"
      status_color="$COLOR_YELLOW"
    elif [[ "$exceeded" == "true" ]]; then
      status_plain="● 超额暂停"
      status_color="$COLOR_RED"
    else
      status_plain="● 正常"
      status_color="$COLOR_GREEN"
    fi
    used_str="$(format_bytes "$used")"
    if (( quota == 0 )); then
      quota_str="不限"
    else
      quota_str="$(format_bytes "$quota")"
    fi
    printf '  %s %b%s%b %s %s ' \
      "$(pad_display "$name" 14)" \
      "$status_color" "$(pad_display "$status_plain" 12)" "$COLOR_RESET" \
      "$(pad_display "$used_str" 12)" \
      "$(pad_display "$quota_str" 12)"
    render_quota_bar "$used" "$quota"
    printf '\n'
  done < <(jq -r '.users[] | [.name, (.enabled|tostring), ((.quotaExceeded // false)|tostring), (.usedBytes // 0 | tostring), (.quotaBytes // 0 | tostring)] | @tsv' "$XRAY_USERS_FILE")
  dim "  ──────────────────────────────────────────────────────────────────"
}

xray_user_add() {
  ensure_xray_quota_ready
  local name="${1:-}" quota_gb="${2:-}" uuid quota_bytes now stage
  if [[ -z "$name" ]]; then
    prompt_with_validator "新用户名（字母/数字/._-，最长 32 位）" "" valid_username
    name="$PROMPT_RESULT"
  else
    valid_username "$name" || die "用户名无效：${name}（仅允许字母/数字/._-，不能为 all）"
  fi
  if [[ -z "$quota_gb" ]]; then
    prompt_with_validator "每月流量配额（GB，填 0 表示不限）" "50" valid_quota_gb
    quota_gb="$PROMPT_RESULT"
  else
    valid_quota_gb "$quota_gb" || die "配额无效：${quota_gb}（请填非负数字，如 50 或 0）"
  fi
  quota_bytes="$(gb_to_bytes "$quota_gb")"
  uuid="$(new_uuid)"
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  _do_user_add() {
    if jq -e --arg name "$name" 'any(.users[]; .name == $name)' "$XRAY_USERS_FILE" >/dev/null 2>&1; then
      die "用户已存在：${name}"
    fi
    stage="$(mktemp "${SEKAI_STAGING}/users-add.XXXXXX")"
    cleanup_paths+=("$stage")
    jq --arg name "$name" --arg uuid "$uuid" --argjson quota "$quota_bytes" --arg now "$now" '
      .users += [{
        name: $name,
        uuid: $uuid,
        quotaBytes: $quota,
        usedBytes: 0,
        uplinkBytes: 0,
        downlinkBytes: 0,
        enabled: true,
        quotaExceeded: false,
        createdAt: $now,
        updatedAt: $now
      }]
    ' "$XRAY_USERS_FILE" >"$stage" || die "写入用户账本失败。"
    sync_xray_config_clients_from_users "$stage" || die "同步 Xray 配置失败。"
    atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || die "保存用户账本失败。"
    if xray_service_is_active; then
      if ! xray_api_add_user "$name" "$uuid"; then
        restart_xray || die "Xray 重启失败。"
      fi
    fi
  }
  with_users_lock _do_user_add || return 1
  info "已添加用户：${name}（月配额：$( (( quota_bytes == 0 )) && printf '不限' || format_bytes "$quota_bytes" )）"
  render_user_links "$name" "$uuid"
}

xray_user_del() {
  ensure_xray_quota_ready
  local name="${1:-}" stage interactive=0
  if [[ -z "$name" ]]; then
    interactive=1
    select_xray_user "选择要删除的用户" no yes
    name="$PROMPT_RESULT"
  else
    valid_username "$name" || die "用户名无效：${name}"
  fi
  [[ "$name" != "owner" ]] || die "主账号 owner 不可删除；如需更换主账号 UUID 请使用安装/重配。"
  if (( interactive )) && ! yes_no "确认删除用户 ${name}（该用户的分享链接将立即失效）" no; then
    die "已取消删除。"
  fi
  _do_user_del() {
    jq -e --arg name "$name" 'any(.users[]; .name == $name)' "$XRAY_USERS_FILE" >/dev/null 2>&1 \
      || die "用户不存在：${name}"
    local count
    count="$(jq '.users | length' "$XRAY_USERS_FILE")"
    (( count > 1 )) || die "至少保留 1 个用户，不能删除最后一个用户。"
    stage="$(mktemp "${SEKAI_STAGING}/users-del.XXXXXX")"
    cleanup_paths+=("$stage")
    jq --arg name "$name" '.users |= map(select(.name != $name))' "$XRAY_USERS_FILE" >"$stage" || die "更新用户账本失败。"
    sync_xray_config_clients_from_users "$stage" || die "同步 Xray 配置失败。"
    atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || die "保存用户账本失败。"
    if xray_service_is_active; then
      xray_api_remove_user "$name" || restart_xray || true
    fi
  }
  with_users_lock _do_user_del || return 1
  info "已删除用户：${name}（已立即生效，不影响其他用户）。"
}

xray_user_set_quota() {
  ensure_xray_quota_ready
  sync_xray_user_quota || true
  local name="${1:-}" quota_gb="${2:-}" quota_bytes now stage
  if [[ -z "$name" ]]; then
    select_xray_user "选择要修改配额的用户" no no
    name="$PROMPT_RESULT"
  else
    valid_username "$name" || die "用户名无效：${name}"
  fi
  if [[ -z "$quota_gb" ]]; then
    prompt_with_validator "新的每月流量配额（GB，0 表示不限）" "50" valid_quota_gb
    quota_gb="$PROMPT_RESULT"
  else
    valid_quota_gb "$quota_gb" || die "配额无效：${quota_gb}"
  fi
  quota_bytes="$(gb_to_bytes "$quota_gb")"
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  _do_user_quota() {
    local was_active now_active uuid
    jq -e --arg name "$name" 'any(.users[]; .name == $name)' "$XRAY_USERS_FILE" >/dev/null 2>&1 \
      || die "用户不存在：${name}"
    was_active="$(jq -r --arg name "$name" '.users[] | select(.name == $name) | (.enabled == true and ((.quotaExceeded // false) | not))' "$XRAY_USERS_FILE")"
    uuid="$(jq -r --arg name "$name" '.users[] | select(.name == $name) | .uuid' "$XRAY_USERS_FILE")"
    stage="$(mktemp "${SEKAI_STAGING}/users-quota.XXXXXX")"
    cleanup_paths+=("$stage")
    jq --arg name "$name" --argjson quota "$quota_bytes" --arg now "$now" '
      .users |= map(
        if .name == $name then
          ((.usedBytes // 0) >= $quota and $quota > 0) as $exceeded |
          . + {quotaBytes: $quota, quotaExceeded: $exceeded, updatedAt: $now}
        else . end
      )
    ' "$XRAY_USERS_FILE" >"$stage" || die "更新配额失败。"
    now_active="$(jq -r --arg name "$name" '.users[] | select(.name == $name) | (.enabled == true and ((.quotaExceeded // false) | not))' "$stage")"
    if [[ "$was_active" != "$now_active" ]]; then
      sync_xray_config_clients_from_users "$stage" || die "同步 Xray 配置失败。"
    fi
    atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || die "保存用户账本失败。"
    if [[ "$was_active" != "$now_active" ]] && xray_service_is_active; then
      if [[ "$now_active" == "true" ]]; then
        xray_api_add_user "$name" "$uuid" || restart_xray || true
      else
        xray_api_remove_user "$name" || restart_xray || true
      fi
    fi
  }
  with_users_lock _do_user_quota || return 1
  info "用户 ${name} 月配额已更新为：$( (( quota_bytes == 0 )) && printf '不限' || format_bytes "$quota_bytes" )"
}

xray_user_toggle() {
  ensure_xray_quota_ready
  local mode="$1" name="${2:-}" enable_bool="true" now stage still_exceeded=0
  [[ "$mode" == "disable" ]] && enable_bool="false"
  if [[ -z "$name" ]]; then
    if [[ "$enable_bool" == "false" ]]; then
      select_xray_user "选择要停用的用户" no no
    else
      select_xray_user "选择要启用的用户" no no
    fi
    name="$PROMPT_RESULT"
  else
    valid_username "$name" || die "用户名无效：${name}"
  fi
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  _do_user_toggle() {
    local uuid exceeded
    jq -e --arg name "$name" 'any(.users[]; .name == $name)' "$XRAY_USERS_FILE" >/dev/null 2>&1 \
      || die "用户不存在：${name}"
    uuid="$(jq -r --arg name "$name" '.users[] | select(.name == $name) | .uuid' "$XRAY_USERS_FILE")"
    exceeded="$(jq -r --arg name "$name" '.users[] | select(.name == $name) | (.quotaExceeded // false)' "$XRAY_USERS_FILE")"
    stage="$(mktemp "${SEKAI_STAGING}/users-toggle.XXXXXX")"
    cleanup_paths+=("$stage")
    jq --arg name "$name" --argjson enabled "$enable_bool" --arg now "$now" '
      .users |= map(if .name == $name then . + {enabled: $enabled, updatedAt: $now} else . end)
    ' "$XRAY_USERS_FILE" >"$stage" || die "更新用户状态失败。"
    sync_xray_config_clients_from_users "$stage" || die "同步 Xray 配置失败。"
    atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || die "保存用户账本失败。"
    if xray_service_is_active; then
      if [[ "$enable_bool" == "true" && "$exceeded" != "true" ]]; then
        xray_api_add_user "$name" "$uuid" || restart_xray || true
      elif [[ "$enable_bool" == "false" ]]; then
        xray_api_remove_user "$name" || restart_xray || true
      fi
    fi
  }
  with_users_lock _do_user_toggle || return 1
  if [[ "$enable_bool" == "true" ]]; then
    if [[ "$(jq -r --arg name "$name" '.users[] | select(.name == $name) | (.quotaExceeded // false)' "$XRAY_USERS_FILE")" == "true" ]]; then
      warn "用户 ${name} 已设为启用，但本月流量仍超额（超额暂停中）；请调高配额或清零本月流量后方可立即恢复连接。"
    else
      info "已启用用户：${name}（已立即生效）。"
    fi
  else
    info "已停用用户：${name}（已立即生效，不影响其他用户）。"
  fi
}

xray_user_reset() {
  ensure_xray_quota_ready
  sync_xray_user_quota || true
  local target="${1:-}" now stage interactive=0
  if [[ -z "$target" ]]; then
    interactive=1
    select_xray_user "选择要清零本月流量的用户" yes no
    target="$PROMPT_RESULT"
  fi
  [[ "$target" == "all" ]] || valid_username "$target" || die "用户名无效：${target}"
  if (( interactive )) && [[ "$target" == "all" ]]; then
    yes_no "确认清零全部用户本月流量并恢复所有超额用户" no || die "已取消清零。"
  fi
  now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  _do_user_reset() {
    local -a restored=()
    local entry uname uuuid need_restart=0
    if [[ "$target" != "all" ]]; then
      jq -e --arg name "$target" 'any(.users[]; .name == $name)' "$XRAY_USERS_FILE" >/dev/null 2>&1 \
        || die "用户不存在：${target}"
    fi
    while IFS= read -r entry; do
      [[ -n "$entry" ]] && restored+=("$entry")
    done < <(jq -r --arg target "$target" '
      .users[] | select(($target == "all" or .name == $target) and .enabled == true and .quotaExceeded == true) | "\(.name)\t\(.uuid)"
    ' "$XRAY_USERS_FILE")
    stage="$(mktemp "${SEKAI_STAGING}/users-reset.XXXXXX")"
    cleanup_paths+=("$stage")
    jq --arg target "$target" --arg now "$now" '
      .users |= map(
        if ($target == "all" or .name == $target) then
          . + {usedBytes: 0, uplinkBytes: 0, downlinkBytes: 0, quotaExceeded: false, updatedAt: $now}
        else . end
      )
    ' "$XRAY_USERS_FILE" >"$stage" || die "清零流量失败。"
    if (( ${#restored[@]} > 0 )); then
      sync_xray_config_clients_from_users "$stage" || die "同步 Xray 配置失败。"
    fi
    atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || die "保存用户账本失败。"
    if (( ${#restored[@]} > 0 )) && xray_service_is_active; then
      for entry in "${restored[@]}"; do
        IFS=$'\t' read -r uname uuuid <<<"$entry"
        xray_api_add_user "$uname" "$uuuid" || need_restart=1
      done
      (( need_restart == 1 )) && { restart_xray || true; }
    fi
  }
  with_users_lock _do_user_reset || return 1
  info "已清零 ${target} 的本月流量并恢复超额暂停状态。"
}

xray_user_link() {
  ensure_xray_quota_ready
  local name="${1:-}" uuid
  if [[ -z "$name" ]]; then
    select_xray_user "选择要查看分享链接的用户" no no
    name="$PROMPT_RESULT"
  else
    valid_username "$name" || die "用户名无效：${name}"
  fi
  uuid="$(jq -r --arg name "$name" '.users[] | select(.name == $name) | .uuid // empty' "$XRAY_USERS_FILE")"
  valid_uuid "$uuid" || die "用户不存在：${name}"
  render_user_links "$name" "$uuid"
}

do_quota_day() {
  ensure_xray_quota_ready
  local day="${1:-}" current_day new_cycle stage
  current_day="$(jq -r '.resetDay // 1' "$XRAY_USERS_FILE")"
  if [[ -z "$day" ]]; then
    info "当前每月流量重置日：每月 ${current_day} 号（可选 1-28，对齐 VPS 账单日）。"
    if [[ -t 0 ]] && yes_no "是否修改重置日" no; then
      prompt_with_validator "新的每月重置日（1-28）" "$current_day" valid_reset_day
      day="$PROMPT_RESULT"
    else
      return 0
    fi
  else
    valid_reset_day "$day" || die "重置日无效：${day}（请输入 1-28）"
  fi
  new_cycle="$(compute_billing_cycle_key "$day")"
  _do_set_day() {
    stage="$(mktemp "${SEKAI_STAGING}/users-day.XXXXXX")"
    cleanup_paths+=("$stage")
    jq --argjson day "$((10#$day))" --arg cycle "$new_cycle" '
      .resetDay = $day | .cycleKey = $cycle
    ' "$XRAY_USERS_FILE" >"$stage" || die "更新重置日失败。"
    atomic_install_file "$stage" "$XRAY_USERS_FILE" 600 || die "保存重置日失败。"
  }
  with_users_lock _do_set_day
  info "已设置每月 ${day} 号自动重置流量（当前周期：${new_cycle}）。"
}

do_user_command() {
  local action="${1:-}"
  shift || true
  case "$action" in
    ""|list|ls) show_xray_users ;;
    add) xray_user_add "${1:-}" "${2:-}" ;;
    del|rm|delete|remove) xray_user_del "${1:-}" ;;
    quota) xray_user_set_quota "${1:-}" "${2:-}" ;;
    reset) xray_user_reset "${1:-}" ;;
    disable) xray_user_toggle disable "${1:-}" ;;
    enable) xray_user_toggle enable "${1:-}" ;;
    link) xray_user_link "${1:-}" ;;
    *)
      die "未知用户动作：${action}（可选：list | add | del | quota | reset | disable | enable | link）"
      ;;
  esac
}

MENU_ACTION_RC=0
run_menu_action() {
  set +e
  (
    set -Eeuo pipefail
    cleanup_paths=()
    trap cleanup EXIT
    "$@"
  )
  MENU_ACTION_RC=$?
  set -e
  return 0
}

menu_xray_users() {
  local pause
  while true; do
    [[ -t 1 ]] && clear || true
    show_xray_users
    echo
    printf '  %b操作菜单%b\n' "$COLOR_BOLD" "$COLOR_RESET"
    echo "   1) 新增朋友用户（独立链接 + 月度流量配额）"
    echo "   2) 查看指定用户分享链接 / 二维码"
    echo "   3) 修改用户月度流量配额"
    echo "   4) 清零本月流量并恢复超额用户"
    echo "   5) 停用用户（即时踢出）"
    echo "   6) 启用用户"
    echo "   7) 删除用户"
    echo "   8) 设置每月流量重置日（1-28，对齐 VPS 账单日）"
    echo "   0) 返回主菜单"
    dim "  ──────────────────────────────────────────────────────────────────"
    select_number "请选择" 0 8 0
    case "$PROMPT_RESULT" in
      1) run_menu_action xray_user_add ;;
      2) run_menu_action xray_user_link ;;
      3) run_menu_action xray_user_set_quota ;;
      4) run_menu_action xray_user_reset ;;
      5) run_menu_action xray_user_toggle disable ;;
      6) run_menu_action xray_user_toggle enable ;;
      7) run_menu_action xray_user_del ;;
      8) run_menu_action do_quota_day ;;
      0) return 0 ;;
    esac
    echo
    read -r -p "按回车继续……" pause || return 0
  done
}

do_restore() {
  ensure_directories
  local -a backups=()
  local entry index=0 scope ver base selected token
  while IFS= read -r entry; do
    [[ -n "$entry" ]] && backups+=("$entry")
  done < <(find "$SEKAI_BACKUPS" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sort -r)
  (( ${#backups[@]} > 0 )) || die "备份目录 ${SEKAI_BACKUPS} 中没有可恢复的快照。"
  blue "╭────────────────────────────────────────────────────────╮"
  printf '%b│%b  %b可恢复的历史备份%b\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_BOLD" "$COLOR_RESET"
  blue "╰────────────────────────────────────────────────────────╯"
  for entry in "${backups[@]}"; do
    index=$((index + 1))
    base="$(basename "$entry")"
    scope="$(cat "${entry}/scope" 2>/dev/null || echo '未知')"
    ver="$(cat "${entry}/sekai-version" 2>/dev/null || echo '未知')"
    printf '  %2d) %-28s 范围=%-6s 脚本=v%s\n' "$index" "$base" "$scope" "$ver"
  done
  dim "  ────────────────────────────────────────────────────────"
  select_number "选择要恢复的备份序号（0 取消）" 0 "$index" 0
  [[ "$PROMPT_RESULT" != "0" ]] || { info "已取消恢复。"; return 0; }
  selected="${backups[$((PROMPT_RESULT - 1))]}"
  warn "即将恢复备份：${selected}"
  read -r -p "输入 RESTORE 继续: " token || die "输入已中断。"
  [[ "$token" == "RESTORE" ]] || die "已取消恢复。"
  restore_backup_files "$selected"
  restore_backup_services "$selected"
  info "备份已恢复并重启对应服务。"
}

menu_maintenance() {
  local pause
  while true; do
    [[ -t 1 ]] && clear || true
    blue "╭────────────────────────────────────────────────────────╮"
    printf '%b│%b  %b系统维护与升级%b\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_BOLD" "$COLOR_RESET"
    blue "╰────────────────────────────────────────────────────────╯"
    echo "   1) 查看 / 清理端口（默认 443）"
    echo "   2) 从历史备份恢复配置（restore）"
    echo "   3) 检查 / 修复 Xray 固定版本（${XRAY_VERSION}）"
    echo "   4) 重建 / 升级 Naive Caddy（${CADDY_VERSION}）"
    echo "   5) 显示组件版本"
    echo "   6) 删除指定服务配置（保留内核与 sekai）"
    printf '   7) %b整套卸载%b\n' "$COLOR_RED" "$COLOR_RESET"
    echo "   0) 返回主菜单"
    dim "  ────────────────────────────────────────────────────────"
    select_number "请选择" 0 7 0
    case "$PROMPT_RESULT" in
      1) run_menu_action manage_port ;;
      2) run_menu_action do_restore ;;
      3) run_menu_action check_or_upgrade_xray ;;
      4) run_menu_action rebuild_or_upgrade_naive_caddy ;;
      5) run_menu_action show_versions ;;
      6) run_menu_action do_remove_profile ;;
      7) run_menu_action do_uninstall; (( MENU_ACTION_RC == 0 )) && exit 0 ;;
      0) return 0 ;;
    esac
    echo
    read -r -p "按回车继续……" pause || return 0
  done
}

print_menu_status_bar() {
  local x_port n_port x_prof x_out n_dom u_cnt u_over reset_day timer_tag
  if service_is_configured xray; then
    x_port="$(service_state_field xray port)"
    x_prof="$(service_state_field xray profile)"
    x_out="$(service_state_field xray outbound)"
    local x_meta="${x_prof:-xray} :${x_port:-?} · 出站 ${x_out:-auto}"
    if [[ -f "$XRAY_USERS_FILE" ]] && jq -e '.users | type == "array"' "$XRAY_USERS_FILE" >/dev/null 2>&1; then
      u_cnt="$(jq '.users | length' "$XRAY_USERS_FILE" 2>/dev/null || echo 0)"
      u_over="$(jq '[.users[] | select(.quotaExceeded == true)] | length' "$XRAY_USERS_FILE" 2>/dev/null || echo 0)"
      x_meta="${x_meta} · ${u_cnt}用户"
      (( u_over > 0 )) && x_meta="${x_meta}(${u_over}超额)"
    fi
    if xray_service_is_active 2>/dev/null; then
      printf '%b│%b  Xray  %b● 运行中%b  %s\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_GREEN" "$COLOR_RESET" "$x_meta"
    else
      printf '%b│%b  Xray  %b○ 已停止%b  %s\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_RED" "$COLOR_RESET" "$x_meta"
    fi
  else
    printf '%b│%b  Xray  %b· 未配置%b\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_DIM" "$COLOR_RESET"
  fi

  if service_is_configured naive; then
    n_port="$(service_state_field naive port)"
    n_dom="$(service_state_field naive domain)"
    if naive_service_is_active 2>/dev/null; then
      printf '%b│%b  Naive %b● 运行中%b  %s:%s（自用）\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_GREEN" "$COLOR_RESET" "${n_dom:-?}" "${n_port:-?}"
    else
      printf '%b│%b  Naive %b○ 已停止%b  %s:%s\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_RED" "$COLOR_RESET" "${n_dom:-?}" "${n_port:-?}"
    fi
  else
    printf '%b│%b  Naive %b· 未配置%b\n' "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_DIM" "$COLOR_RESET"
  fi

  if [[ -f "$XRAY_USERS_FILE" ]] && jq -e '.users | type == "array"' "$XRAY_USERS_FILE" >/dev/null 2>&1; then
    reset_day="$(jq -r '.resetDay // 1' "$XRAY_USERS_FILE" 2>/dev/null || echo 1)"
    if systemctl is-active --quiet sekai-quota.timer 2>/dev/null; then
      timer_tag="${COLOR_GREEN}● 定时同步中${COLOR_RESET}"
    else
      timer_tag="${COLOR_YELLOW}○ 定时器未运行${COLOR_RESET}"
    fi
    printf '%b│%b  配额  %b  每月 %s 号重置（双向流量）\n' "$COLOR_BLUE" "$COLOR_RESET" "$timer_tag" "$reset_day"
  fi
}

menu() {
  local choice_pause
  while true; do
    [[ -t 1 ]] && clear || true
    blue "╭────────────────────────────────────────────────────────╮"
    printf '%b│%b  %bSekai Xray / Naive 管理面板%b  %bv%s%b\n' \
      "$COLOR_BLUE" "$COLOR_RESET" "$COLOR_BOLD" "$COLOR_RESET" "$COLOR_DIM" "$SCRIPT_VERSION" "$COLOR_RESET"
    blue "├────────────────────────────────────────────────────────┤"
    print_menu_status_bar
    blue "╰────────────────────────────────────────────────────────╯"
    echo
    printf '  %b常用操作%b\n' "$COLOR_BOLD" "$COLOR_RESET"
    echo "   1) 安装 / 重配服务（Xray / Naive 共存）"
    echo "   2) Xray 用户与月度流量配额（分用户 / 限额 / 链接）"
    echo "   3) 查看分享链接与二维码"
    echo "   4) 快速修改服务（端口 / REALITY 目标 / 出站优先级）"
    echo
    printf '  %b运维诊断%b\n' "$COLOR_BOLD" "$COLOR_RESET"
    echo "   5) 查看详细状态"
    echo "   6) 重启服务"
    echo "   7) 查看日志"
    echo "   8) 只读诊断（doctor）"
    echo
    printf '  %b系统维护%b\n' "$COLOR_BOLD" "$COLOR_RESET"
    echo "   9) 端口清理 / 备份恢复 / 升级内核 / 卸载  ▸"
    echo "   0) 退出"
    dim "  ────────────────────────────────────────────────────────"
    select_number "请选择" 0 9
    case "$PROMPT_RESULT" in
      1) run_menu_action do_install ;;
      2) run_menu_action menu_xray_users; if (( MENU_ACTION_RC != 0 )); then echo; read -r -p "按回车返回主菜单……" choice_pause || exit 0; fi ;;
      3) run_menu_action show_links ;;
      4) run_menu_action do_modify_profile ;;
      5) run_menu_action show_status ;;
      6) run_menu_action do_restart ;;
      7) run_menu_action show_log ;;
      8) run_menu_action doctor ;;
      9) menu_maintenance ;;
      0) exit 0 ;;
    esac
    if [[ "$PROMPT_RESULT" != "2" && "$PROMPT_RESULT" != "9" ]]; then
      echo
      read -r -p "按回车返回主菜单……" choice_pause || exit 0
    fi
  done
}

assert_test() {
  local description="$1"
  shift
  "$@" >/dev/null || { err "自检失败：${description}"; return 1; }
}

self_test() {
  # Never contact the host service manager, even when self-testing as root.
  systemctl() { return 1; }
  command -v jq >/dev/null 2>&1 || die "自检需要 jq。"
  local work cf raw xhttp naive uuid target fixture cert key original_hash result_dir port
  local nul_filtered ss_fixture signal_targets delete_backup dummy_pid
  work="$(mktemp -d /tmp/sekai.self-test.XXXXXX)"
  cleanup_paths+=("$work")
  SEKAI_BIN="${work}/bin/sekai"
  SEKAI_DIR="${work}/runtime"
  set_service_context xray
  SEKAI_BACKUPS="${SEKAI_DIR}/backups"
  SEKAI_STAGING="${SEKAI_DIR}/staging"
  XRAY_USERS_FILE="${SEKAI_DIR}/xray-users.json"
  XRAY_USERS_LOCK="${SEKAI_DIR}/.xray-users.lock"
  SEKAI_QUOTA_SERVICE="${work}/sekai-quota.service"
  SEKAI_QUOTA_TIMER="${work}/sekai-quota.timer"
  XRAY_CONFIG_DIR="${work}/xray"
  XRAY_CONFIG="${XRAY_CONFIG_DIR}/config.json"
  XRAY_CERT_DIR="${XRAY_CONFIG_DIR}/cert"
  XRAY_CERT="${XRAY_CERT_DIR}/cert.pem"
  XRAY_KEY="${XRAY_CERT_DIR}/key.pem"
  NAIVE_CLIENT_CONFIG="${SEKAI_DIR}/naive-client.json"
  cf="${work}/cf.json"
  raw="${work}/raw.json"
  xhttp="${work}/xhttp.json"
  naive="${work}/naive/Caddyfile"
  NAIVE_CONFIG_DIR="${work}/naive"
  NAIVE_CONFIG="$naive"
  NAIVE_CERT_DIR="${work}/naive/cert"
  NAIVE_CERT="${NAIVE_CERT_DIR}/cert.pem"
  NAIVE_KEY="${NAIVE_CERT_DIR}/key.pem"
  NAIVE_UNIT="${work}/naive/caddy-naive.service"
  NAIVE_DATA_DIR="${work}/naive/data"
  NAIVE_SITE_ROOT="${work}/naive/site"
  install -d -m 750 "$NAIVE_CONFIG_DIR" "$NAIVE_CERT_DIR" "$NAIVE_DATA_DIR" "$NAIVE_SITE_ROOT"
  uuid="11111111-1111-4111-8111-111111111111"
  target="203.0.113.20:443"
  OUTBOUND_PRIORITY="auto"
  render_cf_config "$cf" "$uuid" 443 example.com /0123456789abcdef packet-up
  render_reality_raw_config "$raw" "$uuid" 443 "$target" www.example.com private-key 0123456789abcdef
  render_reality_xhttp_config "$xhttp" "$uuid" 443 "$target" www.example.com private-key 0123456789abcdef /0123456789abcdef auto
  render_naive_caddyfile "$naive" example.com 443 sekai password acme admin@example.com
  assert_test "Cloudflare JSON" jq empty "$cf"
  assert_test "RAW REALITY JSON" jq empty "$raw"
  assert_test "XHTTP REALITY JSON" jq empty "$xhttp"
  assert_test "Naive Caddyfile 内容" grep -q 'forward_proxy' "$naive"
  assert_test "Naive Caddyfile 伪装" grep -q 'probe_resistance' "$naive"
  assert_test "Naive Caddyfile ACL 私有网段拦截" grep -q '169.254.0.0/16' "$naive"
  assert_test "Naive CONNECT 通配入口与证书域名共用端口" grep -q '^https://:443, example.com:443 {' "$naive"
  assert_test "CF TLS 最低版本 1.3" jq -e '.inbounds[0].streamSettings.tlsSettings.minVersion == "1.3"' "$cf"
  assert_test "CF 双栈监听" jq -e '.inbounds[0].listen == "::"' "$cf"
  assert_test "RAW 双栈监听" jq -e '.inbounds[0].listen == "::"' "$raw"
  assert_test "XHTTP 双栈监听" jq -e '.inbounds[0].listen == "::"' "$xhttp"
  assert_test "CF 私有地址回连拦截" jq -e '.routing.rules[0].ip == ["geoip:private"] and .routing.rules[0].outboundTag == "block"' "$cf"
  assert_test "RAW 私有地址回连拦截" jq -e '.routing.rules[0].ip == ["geoip:private"] and .routing.rules[0].outboundTag == "block"' "$raw"
  assert_test "XHTTP 私有地址回连拦截" jq -e '.routing.rules[0].ip == ["geoip:private"] and .routing.rules[0].outboundTag == "block"' "$xhttp"
  assert_test "CF XHTTP 传输参数" jq -e '.inbounds[0].streamSettings.xhttpSettings.scMaxEachPostBytes == "1000000" and .inbounds[0].streamSettings.xhttpSettings.scStreamUpServerSecs == "20-80" and .inbounds[0].streamSettings.xhttpSettings.xPaddingBytes == "100-1000"' "$cf"
  assert_test "REALITY XHTTP 传输参数" jq -e '.inbounds[0].streamSettings.xhttpSettings.scMaxEachPostBytes == "1000000"' "$xhttp"
  prepare_naive_site
  assert_test "Naive 伪装首页生成" grep -qi '<!doctype html' "${NAIVE_SITE_ROOT}/index.html"
  assert_test "Naive 伪装站样式表" test -f "${NAIVE_SITE_ROOT}/css/style.css"
  assert_test "Naive 伪装站图片资源" test -f "${NAIVE_SITE_ROOT}/img/logo.png"
  if [[ -n "$(find "$NAIVE_SITE_ROOT" -name '._*' -print -quit 2>/dev/null)" ]]; then
    die "Naive 伪装站静态资源不应包含 AppleDouble（._*）文件。"
  fi
  if render_naive_site_assets | base64 -d | gzip -dc | grep -aq 'LIBARCHIVE\.xattr\|SCHILY\.xattr'; then
    die "Naive 伪装站资源包不应包含 macOS PAX 扩展属性。"
  fi
  if grep -Eq "(src|href)=[\"']?https?://|(src|href)=[\"']?//|@import" "${NAIVE_SITE_ROOT}/index.html" \
    || grep -Eq 'url\([^)]*https?://' "${NAIVE_SITE_ROOT}/css/style.css"; then
    die "Naive 伪装首页不应引用外部资源。"
  fi
  if grep -qi 'sekai' "${NAIVE_SITE_ROOT}/index.html" || grep -qi 'sekai' "${NAIVE_SITE_ROOT}/css/style.css"; then
    die "Naive 伪装首页泄漏 Sekai 品牌。"
  fi
  assert_test "RAW Vision flow" jq -e '.inbounds[0].settings.clients[0].flow == "xtls-rprx-vision"' "$raw"
  assert_test "XHTTP REALITY 无 flow" jq -e '.inbounds[0].settings.clients[0] | has("flow") | not' "$xhttp"
  assert_test "Xray 统计与本机回环 API" jq -e '.stats == {} and .api.listen == "127.0.0.1:10085" and .policy.levels["0"].statsUserUplink == true and .policy.levels["0"].statsUserDownlink == true' "$raw"
  assert_test "Xray 默认用户带 email 与 level 0" jq -e '.inbounds[0].settings.clients[0].email == "owner" and .inbounds[0].settings.clients[0].level == 0' "$raw"
  assert_test "单一 inbound" jq -e '.inbounds | length == 1' "$cf"
  assert_test "自动出站无 dns 段" jq -e 'has("dns") | not' "$xhttp"
  assert_test "自动出站无策略" jq -e '.outbounds[0] | has("settings") | not' "$xhttp"
  assert_test "自动出站 direct 保留" jq -e '.outbounds[0].protocol == "freedom"' "$xhttp"
  OUTBOUND_PRIORITY="ipv4"
  render_cf_config "${work}/cf-ipv4.json" "$uuid" 443 example.com /0123456789abcdef packet-up
  render_reality_raw_config "${work}/raw-ipv4.json" "$uuid" 443 "$target" www.example.com private-key 0123456789abcdef
  render_reality_xhttp_config "${work}/xhttp-ipv4.json" "$uuid" 443 "$target" www.example.com private-key 0123456789abcdef /0123456789abcdef auto
  assert_test "IPv4 出站 JSON" jq empty "${work}/cf-ipv4.json"
  assert_test "IPv4 出站 DNS 段" jq -e '.dns.queryStrategy == "UseIPv4" and .dns.servers == ["localhost"]' "${work}/raw-ipv4.json"
  assert_test "IPv4 出站 freedom" jq -e '.outbounds[0].settings.domainStrategy == "UseIPv4"' "${work}/xhttp-ipv4.json"
  assert_test "IPv4 出站 block 保留" jq -e '.outbounds[1].protocol == "blackhole"' "${work}/cf-ipv4.json"
  OUTBOUND_PRIORITY="ipv6"
  render_reality_xhttp_config "${work}/xhttp-ipv6.json" "$uuid" 443 "$target" www.example.com private-key 0123456789abcdef /0123456789abcdef auto
  assert_test "IPv6 出站 freedom" jq -e '.outbounds[0].settings.domainStrategy == "UseIPv6" and .dns.queryStrategy == "UseIPv6"' "${work}/xhttp-ipv6.json"
  OUTBOUND_PRIORITY="auto"
  apply_outbound_priority_patch "${work}/xhttp-ipv4.json" "${work}/patched-auto.json" auto
  assert_test "补丁回退 auto 移除 dns" jq -e 'has("dns") | not' "${work}/patched-auto.json"
  assert_test "补丁回退 auto 移除策略" jq -e '.outbounds[0] | has("settings") | not' "${work}/patched-auto.json"
  apply_outbound_priority_patch "$xhttp" "${work}/patched-ipv4.json" ipv4
  assert_test "补丁升级 ipv4" jq -e '.outbounds[0].settings.domainStrategy == "UseIPv4" and .dns.queryStrategy == "UseIPv4"' "${work}/patched-ipv4.json"
  if apply_outbound_priority_patch "$xhttp" "${work}/patched-bogus.json" bogus 2>/dev/null; then
    die "无效出站优先级未被补丁函数拒绝。"
  fi
  apply_xray_port_patch "$raw" "${work}/raw-port.json" 8443
  assert_test "Xray 端口热补丁" jq -e '.inbounds[0].port == 8443' "${work}/raw-port.json"
  apply_naive_port_patch "$naive" "${work}/naive-port.Caddyfile" 8443
  assert_test "Naive 端口热补丁同步更新通配入口和域名" grep -q '^https://:8443, example.com:8443 {' "${work}/naive-port.Caddyfile"
  apply_reality_target_patch "$raw" "${work}/raw-target.json" "www.apple.com:443" "www.apple.com"
  assert_test "REALITY 目标热补丁" jq -e '.inbounds[0].streamSettings.realitySettings.target == "www.apple.com:443" and .inbounds[0].streamSettings.realitySettings.serverNames == ["www.apple.com"]' "${work}/raw-target.json"
  assert_test "IPv4 校验" valid_ipv4 203.0.113.10
  assert_test "IPv6 校验（缩写）" valid_ipv6 2001:db8::1
  assert_test "IPv6 校验（回环）" valid_ipv6 ::1
  assert_test "IPv6 校验（尾部压缩）" valid_ipv6 2001:db8::
  assert_test "Host 接受 IPv6" valid_host 2001:db8::1
  assert_test "域名校验" valid_domain sub.example.com
  assert_test "Path 校验" valid_path /0123456789abcdef
  assert_test "邮箱校验" valid_email admin@example.com
  assert_test "Naive 凭据校验" valid_naive_credential sekai
  if valid_ipv4 203.0.113.999 || valid_ipv6 2001:db8::1::2 || valid_ipv6 2001:db8:::1 || valid_ipv6 2001:db8::gggg \
      || valid_domain '-bad.example.com' || valid_path '/cdn-cgi/test' \
      || valid_naive_credential 'bad password' || valid_email 'not-an-email'; then
    die "输入校验错误地接受了无效值。"
  fi
  fixture=$'CONNECTED\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nALPN protocol: h2\nServer Temp Key: X25519, 253 bits'
  assert_test "TLS 特征识别" tls_output_has_required_features "$fixture"
  nul_filtered="$(printf 'TLSv1.3\000ALPN protocol: h2\000X25519\n' | strip_null_bytes)"
  [[ "$nul_filtered" == $'TLSv1.3ALPN protocol: h2X25519' ]] \
    || die "OpenSSL NUL 字节过滤失败。"
  parse_reality_keys $'PrivateKey: private-value\nPassword (PublicKey): public-value\n' \
    || die "REALITY 密钥输出解析失败。"
  [[ "$REALITY_PRIVATE_KEY" == "private-value" && "$REALITY_PUBLIC_KEY" == "public-value" ]] \
    || die "REALITY 密钥解析结果错误。"

  result_dir="${work}/candidate-results"
  install -d -m 700 "$result_dir"
  printf '%s\n' '101|www.apple.com|www.apple.com|443' >"${result_dir}/result.1"
  printf '%s\n' '202|nodejs.org|nodejs.org|443' >"${result_dir}/result.2"
  printf '%s\n' '303|www.kernel.org|www.kernel.org|443' >"${result_dir}/result.3"
  printf '%s\n' '404|www.mozilla.org|www.mozilla.org|443' >"${result_dir}/result.4"
  port=24443
  choose_from_result_directory "$result_dir" "候选选择作用域自检" <<<"4" >/dev/null
  [[ "$port" == "24443" ]] || die "候选选择污染了调用者的监听端口。"
  [[ "$REALITY_TARGET_HOST" == "www.mozilla.org" ]] || die "候选目标地址解析错误。"
  [[ "$REALITY_SERVER_NAME" == "www.mozilla.org" ]] || die "候选目标 SNI 解析错误。"
  [[ "$REALITY_TARGET_PORT" == "443" ]] || die "候选目标端口解析错误。"

  ss_fixture="${work}/ss-listeners.txt"
  printf '%s\n' \
    'LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("xray",pid=4242,fd=7))' \
    'LISTEN 0 4096 0.0.0.0:8444 0.0.0.0:* users:(("caddy-naive",pid=4343,fd=7))' \
    'LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=555,fd=8))' \
    'LISTEN 0 4096 0.0.0.0:9443 0.0.0.0:* users:(("init",pid=1,fd=4))' \
    "LISTEN 0 4096 127.0.0.1:9443 0.0.0.0:* users:((\"bash\",pid=$$,fd=9))" \
    'LISTEN 0 4096 [::]:9443 [::]:* users:(("demo",pid=5555,fd=10))' >"$ss_fixture"
  SEKAI_TEST_SS_FILE="$ss_fixture"
  SEKAI_TEST_XRAY_PID=4242
  SEKAI_TEST_XRAY_ACTIVE=1
  SEKAI_TEST_NAIVE_PID=4343
  SEKAI_TEST_NAIVE_ACTIVE=1
  assert_test "443 监听识别" port_is_listening 443
  assert_test "Xray 端口所有权" xray_owns_port 443
  assert_test "仅由 Xray 占用" port_owned_only_by_xray 443
  assert_test "Naive Caddy 端口所有权" naive_owns_port 8444
  assert_test "仅由 Naive Caddy 占用" port_owned_only_by_naive 8444
  if xray_owns_port 8443 || port_owned_only_by_xray 8443; then
    die "非 Xray 端口被误判为 Xray 所有。"
  fi
  [[ "$(port_owner_pids 443)" == "4242" ]] || die "端口 PID 解析错误。"
  signal_targets="$(port_signal_targets 9443)"
  [[ "$signal_targets" == "5555" ]] || die "受保护 PID 未被端口清理目标过滤。"
  assert_test "稳定监听等待" wait_for_xray_listener 443
  sleep 30 &
  dummy_pid=$!
  printf '%s\n' \
    "LISTEN 0 4096 127.0.0.1:10443 0.0.0.0:* users:((\"sleep\",pid=${dummy_pid},fd=3))" >"$ss_fixture"
  if ! signal_port_targets 10443 TERM >/dev/null; then
    kill -KILL "$dummy_pid" 2>/dev/null || true
    wait "$dummy_pid" 2>/dev/null || true
    die "端口 TERM 清理未找到安全目标。"
  fi
  wait "$dummy_pid" 2>/dev/null || true
  if kill -0 "$dummy_pid" 2>/dev/null; then
    kill -KILL "$dummy_pid" 2>/dev/null || true
    wait "$dummy_pid" 2>/dev/null || true
    die "端口 TERM 清理未终止测试进程。"
  fi
  unset SEKAI_TEST_SS_FILE SEKAI_TEST_XRAY_PID SEKAI_TEST_XRAY_ACTIVE SEKAI_TEST_NAIVE_PID SEKAI_TEST_NAIVE_ACTIVE

  cert="${work}/self-signed.pem"
  key="${work}/self-signed.key"
  prepare_self_signed_certificate example.com "$cert" "$key"
  assert_test "自签证书 SAN" bash -c "openssl x509 -in '$cert' -noout -checkhost example.com | grep -q 'does match'"
  assert_test "自签证书私钥匹配" certificate_key_match "$cert" "$key"

  SEKAI_SKIP_SELF_INSTALL=0
  install_self >/dev/null
  assert_test "sekai 自安装标记" is_managed_script "$SEKAI_BIN"
  original_hash="$(sha256sum "${BASH_SOURCE[0]}" | awk '{print $1}')"
  [[ "$(sha256sum "$SEKAI_BIN" | awk '{print $1}')" == "$original_hash" ]] \
    || die "sekai 自安装副本与源文件不一致。"

  ensure_directories
  install -d -m 750 "$XRAY_CERT_DIR"
  printf '%s\n' old-config >"$XRAY_CONFIG"
  printf '%s\n' old-cert >"$XRAY_CERT"
  printf '%s\n' old-key >"$XRAY_KEY"
  printf '%s\n' old-state >"$SEKAI_STATE"
  printf '%s\n' old-link >"$SEKAI_LINKS"
  install -d -m 750 "$NAIVE_CERT_DIR" "$NAIVE_SITE_ROOT" "$NAIVE_DATA_DIR"
  printf '%s\n' old-naive-config >"$NAIVE_CONFIG"
  printf '%s\n' old-naive-cert >"$NAIVE_CERT"
  printf '%s\n' old-naive-key >"$NAIVE_KEY"
  printf '%s\n' old-naive-unit >"$NAIVE_UNIT"
  printf '%s\n' old-naive-client >"$NAIVE_CLIENT_CONFIG"
  printf '%s\n' old-naive-site >"${NAIVE_SITE_ROOT}/index.html"
  make_backup all >/dev/null
  printf '%s\n' new-config >"$XRAY_CONFIG"
  printf '%s\n' new-cert >"$XRAY_CERT"
  printf '%s\n' new-state >"$SEKAI_STATE"
  restore_backup_files "$BACKUP_PATH"
  grep -qx old-config "$XRAY_CONFIG" || die "配置备份恢复失败。"
  grep -qx old-cert "$XRAY_CERT" || die "证书备份恢复失败。"
  grep -qx old-state "$SEKAI_STATE" || die "状态备份恢复失败。"
  grep -qx old-link "$SEKAI_LINKS" || die "分享链接备份恢复失败。"
  grep -qx old-naive-config "$NAIVE_CONFIG" || die "Naive Caddyfile 备份恢复失败。"
  grep -qx old-naive-cert "$NAIVE_CERT" || die "Naive 证书备份恢复失败。"
  grep -qx old-naive-unit "$NAIVE_UNIT" || die "Naive 服务单元备份恢复失败。"
  grep -qx old-naive-client "$NAIVE_CLIENT_CONFIG" || die "Naive 客户端配置备份恢复失败。"
  delete_backup="$BACKUP_PATH"
  local retain_index
  for (( retain_index = 1; retain_index <= 12; retain_index++ )); do
    install -d -m 700 "${SEKAI_BACKUPS}/20200101T0000$(printf '%02d' "$retain_index")Z.test"
  done
  prune_backups
  [[ "$(find "$SEKAI_BACKUPS" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')" == "10" ]] \
    || die "备份保留策略未将备份数量裁剪到 10 份。"
  [[ -d "$delete_backup" ]] || die "备份保留策略误删了最新备份。"
  assert_test "CIDR 归属判断" ipv4_in_cidr 104.16.1.1 104.16.0.0/13
  if ipv4_in_cidr 104.32.1.1 104.16.0.0/13; then
    die "CIDR 归属判断错误地接受了网段外地址。"
  fi
  remove_active_profile_files
  [[ ! -e "$XRAY_CONFIG" && ! -d "$XRAY_CERT_DIR" && ! -e "$SEKAI_STATE" && ! -e "$SEKAI_LINKS" ]] \
    || die "删除活动协议文件失败。"
  [[ -f "$NAIVE_CONFIG" && -f "$NAIVE_CLIENT_CONFIG" ]] \
    || die "删除 Xray 活动协议时误删 Naive 配置。"
  rm -f -- "$NAIVE_CONFIG" "$NAIVE_UNIT" "$NAIVE_CLIENT_CONFIG"
  safe_remove_naive_cert_dir
  safe_remove_naive_site_root
  [[ -d "$delete_backup" ]] || die "删除活动协议时不应移除历史备份。"
  [[ -x "$SEKAI_BIN" ]] || die "删除活动协议时不应移除 sekai 命令。"

  PRIMARY_LINK="$(build_reality_raw_link "$uuid" 203.0.113.10 443 www.example.com public-key 0123456789abcdef)"
  grep -q 'flow=xtls-rprx-vision' <<<"$PRIMARY_LINK" || die "RAW 分享链接缺少 Vision flow。"
  PRIMARY_LINK="$(build_reality_raw_link "$uuid" 2001:db8::1 443 www.example.com public-key 0123456789abcdef)"
  grep -q '@\[2001:db8::1\]:443?' <<<"$PRIMARY_LINK" || die "IPv6 分享链接未正确包裹方括号。"
  PRIMARY_LINK="$(build_reality_xhttp_link "$uuid" 203.0.113.10 443 www.example.com public-key 0123456789abcdef /0123456789abcdef auto)"
  [[ "$PRIMARY_LINK" != *'flow='* ]] || die "XHTTP REALITY 分享链接不应包含 flow。"
  PRIMARY_LINK="$(build_naive_link sekai password example.com 443)"
  [[ "$PRIMARY_LINK" == "naive+https://sekai:password@example.com:443?security=tls&sni=example.com&padding=true#Sekai-Naive" ]] \
    || die "Naive v2rayN 分享链接格式不正确。"
  SECONDARY_LINK="$(build_naive_shadowrocket_link sekai password example.com 443)"
  [[ "$SECONDARY_LINK" == http2://*"?peer=example.com&padding=1#Sekai-Naive" ]] \
    || die "Naive 小火箭分享链接格式不正确。"
  save_naive_client_config
  assert_test "Naive 客户端配置 JSON" jq -e '.proxy == "https://sekai:password@example.com:443"' "$NAIVE_CLIENT_CONFIG"
  save_state "$PROFILE_NAIVE" 443 "" example.com sekai
  assert_test "运行状态 JSON（含 label 字段）" jq -e '.["label"] != "" and .port == 443 and .domain == "example.com"' "$SEKAI_STATE"
  if declare -f select_curated_target | grep -q 'www\.apple\.com'; then
    die "内置 REALITY 候选列表不应包含 www.apple.com。"
  fi
  : >"$SEKAI_STATE"
  SEKAI_TEST_NAIVE_ACTIVE=1
  SEKAI_TEST_XRAY_ACTIVE=0
  [[ "$(active_service_name)" == "$NAIVE_SERVICE" ]] || die "Naive 服务上下文判断失败。"
  unset SEKAI_TEST_NAIVE_ACTIVE SEKAI_TEST_XRAY_ACTIVE

  printf '%s\n' \
    "$(build_reality_raw_link "$uuid" 2001:db8::1 443 www.example.com public-key 0123456789abcdef)" \
    "$(build_naive_link sekai password example.com 443)" \
    "$(build_naive_shadowrocket_link sekai password example.com 443)" >"${work}/links.in"
  rewrite_links_port "${work}/links.in" "${work}/links.port" 8443
  grep -q '@\[2001:db8::1\]:8443?' "${work}/links.port" || die "IPv6 链接端口重写失败。"
  grep -q '^naive+https://sekai:password@example.com:8443?' "${work}/links.port" || die "Naive 链接端口重写失败。"
  [[ "$(grep '^http2://' "${work}/links.port")" == "$(build_naive_shadowrocket_link sekai password example.com 8443)" ]] \
    || die "Naive 小火箭链接端口重写失败。"
  rewrite_links_sni "${work}/links.port" "${work}/links.sni" "www.apple.com"
  grep -q 'sni=www.apple.com' "${work}/links.sni" || die "链接 SNI 重写失败。"
  assert_test "用户名校验" valid_username friend_01
  assert_test "配额校验" valid_quota_gb 50.5
  assert_test "重置日校验" valid_reset_day 15
  if valid_username all || valid_username 'bad name' || valid_quota_gb -1 || valid_reset_day 29 || valid_reset_day 0; then
    die "用户/配额校验错误地接受了无效值。"
  fi
  [[ "$(compute_billing_cycle_key 15 2026-11-14)" == "2026-10" ]] || die "账单周期（重置日前）计算错误。"
  [[ "$(compute_billing_cycle_key 15 2026-11-15)" == "2026-11" ]] || die "账单周期（重置日当天）计算错误。"
  [[ "$(compute_billing_cycle_key 15 2026-01-10)" == "2025-12" ]] || die "账单周期（跨年）计算错误。"
  [[ "$(gb_to_bytes 1)" == "1073741824" ]] || die "GB 转字节计算错误。"

  if [[ -n "${SEKAI_TEST_OUTPUT_DIR:-}" ]]; then
    install -d -m 700 "$SEKAI_TEST_OUTPUT_DIR"
    install -m 600 "$cf" "${SEKAI_TEST_OUTPUT_DIR}/cf.json"
    install -m 600 "$raw" "${SEKAI_TEST_OUTPUT_DIR}/reality-raw.json"
    install -m 600 "$xhttp" "${SEKAI_TEST_OUTPUT_DIR}/reality-xhttp.json"
    install -m 600 "$cert" "${SEKAI_TEST_OUTPUT_DIR}/cert.pem"
    install -m 600 "$key" "${SEKAI_TEST_OUTPUT_DIR}/key.pem"
  fi
  green "Sekai 内部自检通过。"
}

# 输出一份真实老站净化版的中文伪装官网（2012 年破碎机企业站快照，表格/DIV 布局、
# 身份信息与联系方式已虚构化；图片和 CSS 以 tar.gz+base64 内置于本脚本，零外部请求）。
# 要求：不得出现任何与代理相关的字样；不得引用任何站外资源。
render_naive_index_html() {
  cat <<'SEKAI_NAIVE_INDEX_EOF'

<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head><title>
	破碎机价格|鄂式破碎机|颚破|反击式破碎机--宏达重型机械制造有限公司
</title><meta name="keywords" content="破碎机价格,鄂式破碎机,颚式破碎机,反击式破碎机,冲击式破碎机" http-equiv="keywords" /><meta name="description" content="河南宏达专业制造优质破碎设备，磨粉设备:颚式破石机,鄂式破碎机,冲击式破碎机,反击式碎石机,雷蒙磨，磨粉机,颚破,输送机等成套破碎砂石设备,中国破碎机名牌生产厂家,破碎机价格咨询热线:0371-67886688，67886699" http-equiv="description" /><link href="css/style.css" rel="Stylesheet" type="text/css" /></head>
<body id="big_bg_images">
    

    <!--      头部代码开始     -->
    <div class="wap">
        <div class="logo" title="logo">
            <a href="#" title="宏达重型机械制造有限公司logo">
                <img src="img/logo.png" alt="宏达重型机械制造有限公司logo" border="0" /></a>
        </div>
        <div class="head_bg" title=" ">
        </div>
        <br class="clr" />
    </div>
    <!--     中部大图和导航  -->
    <div class="wap">
        <div class="index_big_images">
            <img src="img/index_big_images.jpg" alt="颚式破碎机形象图" />
            <div class="nav clearfix">
                <ul class="nav_ul">
                    <li class="first"></li>
                    <li><a href="#" title="网站首页">网站首页</a></li>
                    <li><a href="#" title="关于宏达">关于宏达</a></li>
                    <li><a href="#" title="产品展示">产品展示</a></li>
                    <li><a href="#" title="生产能力">生产能力</a></li>
                    <li><a href="#" title="产品知识">产品知识</a></li>
                    <li><a href="#" title="客户留言">客户留言</a></li>
                    <li><a href="#" title="售后服务">售后服务</a></li>
                    <li><a href="#" title="联系我们">联系我们</a></li>
                    <li class="last"></li>
                </ul>
                <br class="clr" />
            </div>
        </div>
    </div>
    <!--     中部大图和导航结束  -->
    <div class="wap clearfix">
        <!--    左侧导航部分   -->
        <div class="content_left_sonnav clearfix">
            <img src="img/title_products.jpg" alt="产品列表">        
      <h3><a href="#" title="石料破碎设备">石料破碎设备</a></h3> 
       <ul>
           
                    <li><a href="#" title="圆锥破碎机-圆锥破-圆锥式破碎机-液压圆锥破碎机-弹簧圆锥破碎机">圆锥破碎机</a></li>
                
                    <li><a href="#" title="移动式破碎站-移动式破碎机">移动式破碎站</a></li>
                
                    <li><a href="#" title="碎石机-破石机-碎石机价格-颚式破石机">碎石机</a></li>
                
                    <li><a href="#" title="煤炭粉碎机-煤矸石粉碎机-磨煤机">煤炭粉碎机</a></li>
                
                    <li><a href="#" title="碎煤机-磨煤机-冲击式破碎机-锤式粉碎机-对辊破碎机-煤破碎机-锤式破碎机">碎煤机</a></li>
                
                    <li><a href="#" title="反击破|反击破碎机|反击式破碎机">反击式破碎机</a></li>
                
                    <li><a href="#" title="简/复摆式破碎机-粗破-细破-最大/好的1200×1500/1500×2100破碎机">复摆式破碎机</a></li>
                
                    <li><a href="#" title="对辊破碎机-对辊破-辊式破碎机-对辊式破碎机-对辊机-双辊破碎机">对辊破碎机</a></li>
                
                    <li><a href="#" title="复合式破碎机-立式复合破碎机-复合破">复合式破碎机</a></li>
                
                    <li><a href="#" title="颚式粉碎机-颚破-超细粉碎机">颚式粉碎机</a></li>
                
        </ul>
        <br class="clr" />
            
      <h3><a href="#" title="选矿设备">选矿设备</a></h3> 
       <ul>
           
                    <li><a href="#" title="振动筛-直线振动筛-直线筛-振动筛分机">直线振动筛</a></li>
                
                    <li><a href="#" title="喂料机-振动给料机-给料机">振动给料机</a></li>
                
                    <li><a href="#" title="圆振动筛-振动筛-震动筛">圆振动筛</a></li>
                
                    <li><a href="#" title="皮带输送机-输送机-胶带输送机-皮带机">皮带输送机</a></li>
                
                    <li><a href="#" title="螺旋分级机-分级机">螺旋分级机</a></li>
                
                    <li><a href="#" title="铝灰选矿机-选铝灰球磨机-选铝设备-铝灰设备-氧化铝窑">铝灰选矿机</a></li>
                
                    <li><a href="#" title="振动给料机-振动喂料机-给料机-喂料机">振动给料机</a></li>
                
                    <li><a href="#" title="磁选机-磁选设备-磁选机生产厂家">磁选机</a></li>
                
                    <li><a href="#" title="赤铁矿选矿设备-赤铁矿选矿工艺">赤铁矿选矿设</a></li>
                
                    <li><a href="#" title="浮选机-浮选机厂家-机械搅拌式浮选机工艺">浮选机</a></li>
                
        </ul>
        <br class="clr" />
            
      <h3><a href="#" title="磨粉设备">磨粉设备</a></h3> 
       <ul>
           
                    <li><a href="#" title="陶瓷球磨机-球磨机-水泥球磨机-节能球磨机">陶瓷球磨机</a></li>
                
                    <li><a href="#" title="磨煤机-碎煤机">碎煤机</a></li>
                
                    <li><a href="#" title="陶瓷球磨机-球磨机-节能球磨机-水泥磨-球磨机生产厂家-球磨机价格">球磨机</a></li>
                
                    <li><a href="#" title="磨粉设备-雷蒙机-雷蒙磨机">磨粉设备</a></li>
                
                    <li><a href="#" title="雷蒙磨粉机-雷蒙磨-雷蒙磨机-雷蒙磨粉机价格-雷蒙磨价格">雷蒙磨粉机</a></li>
                
                    <li><a href="#" title="格子型球磨机-溢流型磨机-湿式/干式磨机-管磨机-煤磨机">格子型球磨机</a></li>
                
                    <li><a href="#" title="高压微粉磨">高压微粉磨</a></li>
                
                    <li><a href="#" title="高压磨-高压磨粉机-高压微粉磨-高强磨-高强磨粉机-磨粉设备">高压磨粉机</a></li>
                
                    <li><a href="#" title="雷蒙磨-高强磨粉机-高强磨">高强磨粉机</a></li>
                
                    <li><a href="#" title="棒磨机-棒磨机厂家-棒磨机价格">棒磨机</a></li>
                
        </ul>
        <br class="clr" />
            
      <h3><a href="#" title="制砂设备">制砂设备</a></h3> 
       <ul>
           
                    <li><a href="#" title="制沙设备-制砂设备-制沙机">制沙机</a></li>
                
                    <li><a href="#" title="制砂生产线-制砂设备-制沙设备">制砂生产线</a></li>
                
                    <li><a href="#" title="圆盘造粒机">圆盘造粒机</a></li>
                
                    <li><a href="#" title="洗砂机-洗沙机-洗沙设备-洗砂设备">洗砂机</a></li>
                
                    <li><a href="#" title="烘干机-工业烘干机-烘干设备-烘干机设备-煤泥烘干机">工业烘干机</a></li>
                
                    <li><a href="#" title="制砂机-河南制砂机价格-制砂机生产厂家-制砂机生产线价格">制砂机</a></li>
                
                    <li><a href="#" title="螺旋洗砂机-螺旋洗砂机价格-螺旋洗砂机卖家">螺旋洗砂机</a></li>
                
                    <li><a href="#" title="河卵石制沙机-洗沙机-锤式打砂机-锤式粉碎机">河卵石制沙机</a></li>
                
                    <li><a href="#" title="回转窑-水泥回转窑生产厂家">回转窑</a></li>
                
                    <li><a href="#" title="热风烘干机-气流式烘干机-热风搅拌烘干机-蒸汽式烘干机">热风烘干机</a></li>
                
        </ul>
        <br class="clr" />
            
      <h3><a href="#" title="其他设备">其他设备</a></h3> 
       <ul>
           
                    <li><a href="#" title="提升机-斗式提升机-垂直提升机">斗式提升机</a></li>
                
                    <li><a href="#" title="碎石生产线-砂石生产线公司-石料生产线厂家-砂石生产线设备">碎石生产线</a></li>
                
                    <li><a href="#" title="免烧砖机-免烧压砖机-全自动砌块成型机">免烧砖机</a></li>
                
                    <li><a href="#" title="浓缩机-高效浓缩机-复合肥设备">浓缩机</a></li>
                
                    <li><a href="#" title="白灰回转窑,活性石灰回转窑">白灰回转窑</a></li>
                
                    <li><a href="#" title="化工回转窑-陶粒回转窑-冶金回转窑">陶粒回转窑</a></li>
                
                    <li><a href="#" title="复合肥生产线-复合肥设备">复合肥生产线</a></li>
                
                    <li><a href="#" title="浓密机-搅拌桶-单筒冷却机价格-搅拌槽生产厂家">搅拌桶</a></li>
                
                    <li><a href="#" title="矿渣烘干机-铁精矿球团烘干机-脱硫石膏烘干机-粘土烘干机-兰炭烘干机">矿渣烘干机</a></li>
                
                    <li><a href="#" title="金属粉末烘干机-粉煤灰烘干机-微粉烘干机-褐煤烘干机">微粉烘干机</a></li>
                
        </ul>
        <br class="clr" />
    
            &nbsp;<div class="service">
                <a href="#" title=" ">
                    <img src="img/service.png" alt="客户留言" /></a></div>
        </div>
        <!--    左侧导航部分结束   -->
        <!--    右侧内容部分开始   -->
        <div class="content_right clearfix">
            <a class="content_right_title" href="#" title=" ">
                <img src="img/index_com.png" alt="公司简介" />
            </a><a class="fr more" href="#" title=" ">
                <img src="img/more.gif" alt="公司详细介绍" /></a><br class="clr" />
            <div class="index_com clearfix">
                <div class="left_font">
                    &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; 宏达重型机械制造有限公司<strong>（原郑州市宏达矿山机械厂）</strong>是一家以生产大、中型系列破碎机、颚式破碎机、鄂式破碎机、筛分设备，集科研、生产、销售为
                    一体的大型股份制企业。公司的主要产品包括：<strong><a href="#" title="鄂式破碎机">鄂式破碎机</a></strong>系列、<strong><a
                        href="#" title="移动式破碎站">移动式破碎站</a></strong>系列、<strong><a
                            href="#" title="反击式碎石机">反击式碎石机</a></strong>系列、<strong><a
                                href="#" title="冲击式破碎机">冲击式破碎机</a></strong>、单段破系列、
                    <strong><a href="#" title="颚式破碎机">颚式破碎机</a></strong>、<strong><a
                        href="#" title="复合式碎石机">复合式碎石机</a></strong>系列、辊式破碎机等
                    破碎设备系列、<a href="#" title="振动筛">振动筛</a>系列、球磨机系列、雷蒙磨粉机系列、制
                    砂机系列、<a href="#" title="洗砂机">洗砂机</a>系列、高压悬辊磨系列、磁选机系列、SF型
                    浮选机系列、输送机系列、分级机系列等，全部产品已通过ISO9001：2000国际质量体系认证，由于精益求精的制造工艺，公司产销量及各项 综合经济指标居国内同行业之前列，数万家用户遍布全国，并远销国外三十多个国家。&nbsp;&nbsp;
                    <br />
                    &nbsp;&nbsp;&nbsp;&nbsp; &nbsp;&nbsp; 公司位于河南省郑州市·国家高新技术产业开发区，占地十万平方米，拥有60000平方米的标准化重型工业厂
                    房，各种大、中型金加工、铆焊、装配设 备200余台，在线员工960余人，其中具本科以上学历员工156人......</div>
                <div class="right_image">
                    <img src="img/image_com.jpg" alt="公司办公大楼" /></div>
            </div>
            <br class="clr" />
            <!--              公司简介结束  产品推荐        -->
            <div class="recommend_pro clearfix">
                <div style="padding-top: 10px;">
                </div>
                <a class="content_right_title" href="#" title=" ">
                    <img src="img/index_pro.png" alt="推荐产品" />
                </a><a class="fr more" href="#" title=" ">
                    <img src="img/more_pro.png" alt="更多产品" /></a><br class="clr" />
                <ul class="recommend_pro_ul">
                    <!--     循环开始           -->
                    
                            <li><a href="#" title="制砂机">
                                <img src="img/prod_2011082908376585.jpg" border="0" alt="制砂机" /></a>
                                <div class="title">
                                    <a href="#" title="制砂机">
                                        制砂机</a></div>
                                <div class="details">
                                    <a href="#" title="制砂机">
                                        宏达新一代制砂机秉承前代制砂机制砂理念，之后又加入我厂对制砂...</a></div>
                            </li>
                        
                            <li><a href="#" title="反击式破碎机">
                                <img src="img/prod_2011062517479281.jpg" border="0" alt="反击式破碎机" /></a>
                                <div class="title">
                                    <a href="#" title="反击式破碎机">
                                        反击式破碎机</a></div>
                                <div class="details">
                                    <a href="#" title="反击式破碎机">
                                        宏达机械为您专业制造，反击式破碎机（反击破），锤式反击破碎机...</a></div>
                            </li>
                        
                            <li><a href="#" title="冲击式破碎机">
                                <img src="img/prod_2011062516181032.jpg" border="0" alt="冲击式破碎机" /></a>
                                <div class="title">
                                    <a href="#" title="冲击式破碎机">
                                        冲击式破碎机</a></div>
                                <div class="details">
                                    <a href="#" title="冲击式破碎机">
                                        宏达机械生产的立式冲击式破碎机、鄂式破碎机等破碎机系列产品质...</a></div>
                            </li>
                        
                            <li><a href="#" title="鄂式破碎机">
                                <img src="img/prod_2011062514486107.jpg" border="0" alt="鄂式破碎机" /></a>
                                <div class="title">
                                    <a href="#" title="鄂式破碎机">
                                        鄂式破碎机</a></div>
                                <div class="details">
                                    <a href="#" title="鄂式破碎机">
                                        宏达机械为您专业制造鄂式破碎机,颚式破碎机,鄂破,颚破，大中...</a></div>
                            </li>
                        
                            <li><a href="#" title="复合式破碎机">
                                <img src="img/prod_2011062514178978.jpg" border="0" alt="复合式破碎机" /></a>
                                <div class="title">
                                    <a href="#" title="复合式破碎机">
                                        复合式破碎机</a></div>
                                <div class="details">
                                    <a href="#" title="复合式破碎机">
                                        宏达机械为您专业生产各种型号，复合破，复合式破碎机/立式复合...</a></div>
                            </li>
                        
                    <!--     循环开始 结束          -->
                </ul>
                <br class="clr" />
            </div>
            <!--       推荐产品循环开始      产品知识开始    -->
            <ul class="Product_knowledge fl">
                <li class="first"><a href="#">
                    <img src="img/index_know.png" alt="产品知识" /></a></li>
                
                        <li>·<a href="#" title="批量生产混凝土不要怕，水泥设备搞定它">批量生产混凝土不要怕，水泥设备搞定它</a></li>
                    
                        <li>·<a href="#" title="盘点铜精矿烘干机十大烘干技巧">盘点铜精矿烘干机十大烘干技巧</a></li>
                    
                        <li>·<a href="#" title="螺旋分级机用于赤铁矿提纯">螺旋分级机用于赤铁矿提纯</a></li>
                    
                        <li>·<a href="#" title="移动破碎站一站式开采萤石矿">移动破碎站一站式开采萤石矿</a></li>
                    
                        <li>·<a href="#" title="宏达水泥设备提高硅酸盐水泥生产效率">宏达水泥设备提高硅酸盐水泥生产效率</a></li>
                    
                        <li>·<a href="#" title="我公司移动式破碎站大量出口带动本地物流指数大幅上升">我公司移动式破碎站大量出口带动本地物流指数大幅上升</a></li>
                    
            </ul>
            <ul class="Product_knowledge fl">
                <li class="first"><a href="#" title="技术文献">
                    <img src="img/tec.png" alt="技术文献" /></a></li>
                
                        <li>·<a href="#" title="世界经济衰退大环境下，如何保证节能球磨机稳定出口额">世界经济衰退大环境下，如何保证节能球磨机稳定出口额</a></li>
                    
                        <li>·<a href="#" title="我公司1月份销售状态良好，超额完成销售预算">我公司1月份销售状态良好，超额完成销售预算</a></li>
                    
                        <li>·<a href="#" title="回转烘干机用于重晶石提炼">回转烘干机用于重晶石提炼</a></li>
                    
                        <li>·<a href="#" title="圆盘造粒机用于生物塑料制粒">圆盘造粒机用于生物塑料制粒</a></li>
                    
                        <li>·<a href="#" title="玉兔抱月辞旧岁，宏达春节送实惠!">玉兔抱月辞旧岁，宏达春节送实惠!</a></li>
                    
                        <li>·<a href="#" title="石子破碎生产线采用数控系统保证生产安全生产">石子破碎生产线采用数控系统保证生产安全生产</a></li>
                    
            </ul>
            <br class="clr" />
            <!--            产品知识结束  产品推荐开始  -->
            <div class="recommend_pro clearfix">
                <div style="padding-top: 10px;">
                </div>
                <a class="content_right_title" href="#">
                    <img src="img/best.gif" alt="热销产品" />
                </a><a class="fr more" href="#" title="更多产品">
                    <img src="img/more_pro.png" alt="更多产品" /></a><br class="clr" />
                <ul class="recommend_pro_ul">
                    <!--     循环开始           -->
                        
                            <li><a href="#" title="复摆式破碎机">
                                <img src="img/prod_2011120709339207.jpg" border="0" alt="复摆式破碎机" /></a>
                                <div class="title">
                                    <a href="#" title="复摆式破碎机">
                                        复摆式破碎机</a></div>
                                <div class="details">
                                    <a href="#" title="复摆式破碎机">
                                        简摆式破碎机-复摆式破碎机这两种破碎机是我公司最新推出的大型破碎机。简摆式破碎机又叫做粗破，复摆式破碎机因其工作性质，又...</a></div>
                            </li>
                        
                            <li><a href="#" title="铝灰选矿机">
                                <img src="img/prod_2011120516563503.jpg" border="0" alt="铝灰选矿机" /></a>
                                <div class="title">
                                    <a href="#" title="铝灰选矿机">
                                        铝灰选矿机</a></div>
                                <div class="details">
                                    <a href="#" title="铝灰选矿机">
                                        铝灰设备是针对回收铝灰再加工而研制的新型生产线，其主要部件包括铝灰选矿机和选铝灰球磨机。铝灰选矿机包括浮选，分级选和磁选...</a></div>
                            </li>
                        
                </ul>
                <br class="clr" />
            </div>
        </div>
    </div>
    <br class="clr" />
    <!--    底部内容开始   -->
    <div class="footer clearfix">
        <a href="#" title="烘干机">烘干机</a> | <a
            href="#" title="磁选机">磁选机</a> | <a href="#" title="浮选机">浮选机</a> | <a href="#" title="反击式破碎机">反击式破碎机</a> | <a href="#" title="冲击式破碎机">冲击式破碎机</a> | <a href="#" title="雷蒙磨">雷蒙磨</a> | <a href="#" title="制砂机">制砂机</a> | <a href="#" title="输送机">输送机</a>|<a href="#" title="选矿设备">选矿设备</a>|<a href="#" title="圆振动筛">圆振动筛</a>|<a href="#" title="直线振动筛">直线振动筛</a>
        | <a href="#" title="颚式破碎机">颚式破碎机</a></div>

           
           
        </div>

    <div class="Copyright">

        	
            <div class="youlinks">
            	友情链接:<a href="#">破碎机</a>|<a href="#">干燥设备</a>|<a href="#">编码器</a>|<a href="#">包装机</a>|<a href="#">磨粉机</a>|<a href="#">食品包装机</a>|<a href="#">水泵</a>|<a href="#">河南机械</a>|<a href="#">水利机械
</a>|<a href="#">煤气发生炉
</a>
            </div>
        
        <br />
       <a href="#" title="网站地图">网站地图</a> <a href="#" title="宏达重型机械制造有限公司">宏达重型机械制造有限公司</a>
        版权所有</div>
        
</body>
</html>
SEKAI_NAIVE_INDEX_EOF
}

# 输出伪装站静态资源（css/ 与 img/）的 tar.gz base64 编码。
render_naive_site_assets() {
  cat <<'SEKAI_NAIVE_ASSETS_EOF'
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
NLH3BAD+aPMfYNH/Zf/xp476T0/+i/ZrbP/wvqv+ZcwgcEb/duwfXeeQDwDwXr/0TcLfjplmAABN
oQAA3vLfjlHlAQCoL+PWOPGn9uD8mi9/emIANgex/OrQv9p/ecG/YH/6PpZfH/fX7iGT/ANiRfar
30Avuz83ZzKXl3vCnIz5P07i/3HBf1wPJjVzC3Nn85e4nUzrZZaB7S1fhtveDPyXRyBg+382iP/D
Yv/B/pjXv55hFT4BsIxYAGgTWADg6SgAChMRADTI/TXqfx03RXgtwK87T5t0/495/8/wjpDxv15c
wH8gpSXUNMhAbs7ugL8hMaEBCABUABYAH0ACoATQ/QVuyQMQAIgCpADyAGWABkAX8AYAAlgB7ADO
AA+ADyAQEAaIBiQAUgCZgPeAQkApoApQC2gCtAO+APoBI4BJwBxgBbAB2AUcAy4AN4B7CAgIWAhk
CEwIfAhSCGoIRggOCF4IYQgpCEUINQhdCGMISwh7CDcIH4hgiGiIJIhMiA8QpRA1EC0QXyCGIKYg
liA2IQ4hLiHuIIGQSJBYkMSQNJCskLyQYpAKkBqQhpCWkE6QXpAhkHGQ6ZD5kBWQjZBfIEcg5yA3
II8hr4EAICIQB0gOZAbyAiWAykA9oAXQGegHjAKmAvOBVcBW4ABwBrgBPAH+hIKBwoQig2KGEoCS
hdKEAkE5QflBxUBlQpVANUL1Qs1AbUJdQD1BI0MTQTNC80PLQetAW0J7QIdBp0J/hG6A7oOeg96F
voGBgcGBoYXhgZGF0YWxhvGGiYHJgamG+QwzBbMNcw0LC4sPywgrBKsMawLrChsGmwFbAdsFOw27
C/sDDhGOFI4DThpOD84eLgguFa4MrhNuGm4f7h4eDZ4anh9eGd4M3hM+Hr4QvhV+An4X/h4BHYEW
QQhBA8EaIRAhHaEKoQ9hFeE7IiIiBSIfoioiGDEAMR3xE+Ig4ibiTyQMJAYkCSQDJDekOKRipM9I
S0jfkZGRaZBFkfWQXZHjkEuRe5C/Iv9AwURhQZFDMUPxR8lCaUSZRjlDhUelRhVDfYPqhZqKWoc6
gXqCBo9GgyaBZoLmh5aF1oK2gHaNjonOjq6Mboceg16GPoR+gAGLQYMhhWGGEYJRgNGDsY0JxKTE
lMAEYQZjFmL2Ye5iwWDRYslhWWNFY1VijWNdYGNgc2JrYb/FzsLuwN7AAeLQ4Mjh2OLE49TizOPc
4RLjiuGa40biVuFO497iEeKJ4pnjReFV483h3eGT4Uvh2+An4jfhrxFAETAQqBJ4EOQS9BGcEGIR
ChCCCKMIawmXiSCJGIjUiLyJCohGia6JSYhliB2JM4h7iE9IcEhESaxJkkk6SQ5JMUmFScGkyaRd
pEdk2GRiZLZk6WS9ZBfkROSy5G7kH8jHye8paCk0KYIoqinWKBEoeSktKJMpuykvqEiplKh8qMqp
lqnhqXmprajTqAeob2loabRpwmmaaA5o8WjlaL1oy2lX6ZDpROic6PLpZulh6Hnpbehz6CcZIBm4
GKwYshgmGCEZuRnBjDmMU0zQTHxM9kz5TAvMSMxizO7M5cybLDgsiixBLE0sZ6xUrHqsiawDrE9s
XGy2bIVsK+wY7PLsQeyt7JccDBwgjiyO2VfIr6Rf+b9qfvWNk5HTnDOXc5ELk0uJK5yrm+uRm4fb
mbuK+5CHiseYJ5tngReLV4U3hneQD5pPnM+fr53vJz83vyt/Lf+5ALOAjUCZwIEgraC5YKHgthCF
kInQB6ENYTJhY+E84Q0RchETkXyRLVFKUTPRj6L7YvRi1mIVYmfibOLO4g3itxL8Er4SnyWBkjKS
UZLjUhhSmlKZUl+lKaQtpculL2S4ZLxlPstCyyrIJsouyBHLgeRK5S7keeR95XsVkBTUFTIVthQZ
FJ0VW5UgleSV3imtvqZ+bf+6SRmgLKf8TnlNhVbFSaVNFUZVRTVLdU+NXc1HbUAdU91IvUz9RkNc
I15jRZNO002zWwtVy0CrVOtWW1I7SXtDh1XHV2dEl0AXrNusB6unpfdR71pfSj9Ff9eAyyDMYN6Q
1vCt4dAbgje2bzqMUI1MjOqMoY21jcuMH0yUTfJNrk3lTLNNL0ASoDTQsZmoWbLZobmQeZL5voWQ
RZLFgaWQ5TvLQysRq1SrE7AEOBP8zVrW+r31rY2yTbHNs622bbUdnJ2xXYs9hr2Nfa8DicNbhylH
Rscwxw0nfqcUpwtnBeePLhAuhi7NrlgvwdSoG51bqNumu7B7lvsPDy2Purfob+3fjnoyeEZ67ntJ
exV5Q3mDvLt9yH0CfTZ9xXw/+EH4mfp1+1P6h/jvBsgElAQiBNoEjgWxBSUFXQVrB7eGEIcEhGyH
yoSWh6GEOYcthAuEv4+AigBHjEe+isyIfIoyixqOZotOjX6IAcUMx7LHpsc+x1nEjcdzx+cmwCTY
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
4z/LfwOfCmQAACgFAA==
SEKAI_NAIVE_ASSETS_EOF
}

main() {
  local command_name="${1:-}"
  if [[ "$command_name" == "__self-test" && "${SEKAI_TEST_MODE:-0}" == "1" ]]; then
    self_test
    return
  fi
  case "$command_name" in
    version|--version|-v)
      show_versions
      return
      ;;
    help|--help|-h)
      usage
      return
      ;;
  esac
  require_root_or_sudo "$@"
  case "$command_name" in
    ""|install|modify|remove|port|restart|upgrade|naive-upgrade|outbound|users|user|quota-day|restore)
      install_self
      ensure_directories
      migrate_legacy_state
      ;;
    quota-sync)
      ensure_directories
      migrate_legacy_state
      ;;
  esac
  set_service_context xray
  load_outbound_priority
  case "$command_name" in
    "") menu ;;
    install) do_install ;;
    modify) do_modify_profile "${2:-}" ;;
    remove) do_remove_profile "${2:-}" ;;
    port) manage_port "${2:-}" ;;
    link) show_links "${2:-}" ;;
    status) show_status ;;
    restart) do_restart "${2:-}" ;;
    log) show_log "${2:-}" ;;
    doctor) doctor ;;
    restore) do_restore ;;
    users) show_xray_users ;;
    user) shift; do_user_command "$@" ;;
    quota-day) do_quota_day "${2:-}" ;;
    quota-sync) sync_xray_user_quota ;;
    upgrade) check_or_upgrade_xray ;;
    naive-upgrade) rebuild_or_upgrade_naive_caddy ;;
    outbound) do_set_outbound "${2:-}" ;;
    uninstall) do_uninstall ;;
    *) usage; die "未知命令：${command_name}" ;;
  esac
}

main "$@"
