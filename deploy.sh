#!/usr/bin/env bash
#
# Veer - Linux 部署脚本
#
# 用法: 将 veer-linux-<arch> 与本脚本放在同一目录，然后:
#   chmod +x deploy.sh && sudo ./deploy.sh
#   chmod +x deploy.sh && sudo ./deploy.sh --no-inherit-stats
# 如需安装 bundled stable 插件，再放入 veer-plugins.tar.gz 并设置:
#   sudo env VEER_INSTALL_PLUGINS=1 ./deploy.sh
#
# 脚本会自动匹配当前系统架构查找二进制文件:
#   x86_64  => veer-linux-amd64
#   aarch64 => veer-linux-arm64
#
# 可选环境变量:
#   INSTALL_DIR   安装目录       (默认 /opt/veer)
#   READY_TIMEOUT_SECONDS /readyz 等待秒数 (默认 120)
#   WEB_BIND      Web 监听地址   (默认 127.0.0.1)
#   WEB_UI_ENABLED 是否启用 Web UI (默认 true)
#   WEB_PORT      Web 管理端口   (默认 8080)
#   WEB_TLS       管理面使用 HTTPS（自签证书），对应 config.json 的 web_tls
#                 (新安装默认 true；已有安装不指定时保持原状，未设置过的写为 false)
#   WEB_AUTH_REALMS 网页登录方式，逗号分隔的 system（系统账户）/token（访问令牌），对应 web_auth_realms
#                 (新安装默认 system,token；已有安装不指定时保持原状，未设置过的写为 token)
#   API_KEY       API Key：网页按密钥登录、Bearer 请求和插件管理都用它，对应 config.json 的 api_key
#                 (默认随机生成；新远程配置至少 24 个字符；旧名 WEB_TOKEN 仍然有效)
#                 新安装的 config.json 只保存它的 SHA-256 (api_key_sha256)，密钥只在首次安装时于终端显示一次；
#                 已有安装保持原有形式 (旧名 web_token 改写为 api_key)，可用 veer token hash 转换，
#                 忘记时用 veer token reset 重新生成。旧版的 plugin_admin_token 不再使用，部署时会删除
#   VEER_SERVICE_MANAGER 服务管理器，auto/systemd/openrc，默认 auto
#   VEER_LINK_CLI 设为 0 时不把 veer 命令链接进 PATH (默认 1，链接到 /usr/local/bin/veer)
#
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()  { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()    { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
fail()  { echo -e "${RED}[FAIL]${NC}  $*"; exit 1; }

usage() {
    cat <<'EOF'
用法:
  sudo ./deploy.sh [--no-inherit-stats]

可选参数:
  --no-inherit-stats   热更新时不继承内核 stats_v4 统计表，流量统计从 0 重新累计，
                       但 flow / nat 等其它热更新状态仍尽量继承
  -h, --help           显示帮助

环境变量:
  READY_TIMEOUT_SECONDS  /readyz 就绪检查等待秒数，默认 120
  VEER_BPF_STATE_DIR      bpffs 状态目录，默认 /sys/fs/bpf/forward
  VEER_RUNTIME_STATE_DIR 热重启状态目录，默认 <INSTALL_DIR>/.kernel-state
  VEER_INSTALL_PLUGINS   设为 1 时安装插件包里的全部 stable 插件，默认 0。无论是否设置，
                         已安装且插件包里有的插件都会更新为插件包中的版本（已安装版本更新时保留）
  VEER_PLUGIN_BUNDLE_PATH bundled plugin 包路径，默认与 deploy.sh 同目录的 veer-plugins.tar.gz
  VEER_ALLOW_INCOMPATIBLE_PLUGINS 设为 1 时，即使已安装插件无法在新版本运行也继续部署
                         （这些插件会停止工作），默认 0：部署前停止且不做改动
  VEER_SERVICE_MANAGER   服务管理器，auto/systemd/openrc，默认 auto
  VEER_INSTALL_KERNEL_MODULE 设为 1 时安装同目录 kernel/<内核版本>/veer_kfuncs.ko，默认 0
  VEER_LINK_CLI          设为 1 时把 <INSTALL_DIR>/veer 链接为 PATH 中的 veer 命令，
                         设为 0 时不链接并移除本安装之前创建的链接，默认 1
  VEER_CLI_LINK_DIR      命令链接所在目录，需为绝对路径，默认 /usr/local/bin

兼容性:
  FORWARD_BPF_STATE_DIR 和 FORWARD_RUNTIME_STATE_DIR 仍可使用；同时设置时 VEER_* 优先。
EOF
}

SKIP_HOT_RESTART_STATS=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-inherit-stats)
            SKIP_HOT_RESTART_STATS=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            fail "未知参数: $1（可用: --no-inherit-stats）"
            ;;
    esac
    shift
done

if [[ $EUID -ne 0 ]]; then
    fail "请使用 root 权限运行: sudo $0"
fi

WEB_BIND_EXPLICIT=0
[[ ${WEB_BIND+x} ]] && WEB_BIND_EXPLICIT=1
WEB_UI_ENABLED_EXPLICIT=0
[[ ${WEB_UI_ENABLED+x} ]] && WEB_UI_ENABLED_EXPLICIT=1
WEB_TLS_EXPLICIT=0
[[ ${WEB_TLS+x} ]] && WEB_TLS_EXPLICIT=1
WEB_AUTH_REALMS_EXPLICIT=0
[[ ${WEB_AUTH_REALMS+x} ]] && WEB_AUTH_REALMS_EXPLICIT=1
WEB_PORT_EXPLICIT=0
[[ ${WEB_PORT+x} ]] && WEB_PORT_EXPLICIT=1
API_KEY_EXPLICIT=0
if [[ ${API_KEY+x} ]]; then
    API_KEY_EXPLICIT=1
elif [[ ${WEB_TOKEN+x} ]]; then
    # The former name of API_KEY.
    API_KEY="${WEB_TOKEN}"
    API_KEY_EXPLICIT=1
fi
PLUGIN_ADMIN_TOKEN_GIVEN=0
[[ ${PLUGIN_ADMIN_TOKEN+x} ]] && PLUGIN_ADMIN_TOKEN_GIVEN=1
unset WEB_TOKEN PLUGIN_ADMIN_TOKEN
INSTALL_DIR_EXPLICIT=0
[[ ${INSTALL_DIR+x} ]] && INSTALL_DIR_EXPLICIT=1

# ---------- 变量 ----------
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_INSTALL_DIR="/opt/veer"
LEGACY_INSTALL_DIR="/opt/forward"
INSTALL_DIR="${INSTALL_DIR:-${DEFAULT_INSTALL_DIR}}"
SERVICE_NAME="veer"
LEGACY_SERVICE_NAME="forward"
SERVICE_MANAGER="${VEER_SERVICE_MANAGER:-auto}"
SERVICE_FILE=""
LEGACY_SERVICE_FILE=""
CONFIG_TEMPLATE_PATH="${SCRIPT_DIR}/config.example.json"
READY_TIMEOUT_SECONDS="${READY_TIMEOUT_SECONDS:-120}"
WEB_PORT="${WEB_PORT:-8080}"
WEB_BIND="${WEB_BIND:-127.0.0.1}"
WEB_UI_ENABLED="${WEB_UI_ENABLED:-true}"
WEB_TLS="${WEB_TLS:-true}"
WEB_AUTH_REALMS="${WEB_AUTH_REALMS:-system,token}"
API_KEY="${API_KEY:-$(head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | head -c 32)}"
REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS=24
BPF_STATE_DIR="${VEER_BPF_STATE_DIR:-${FORWARD_BPF_STATE_DIR:-/sys/fs/bpf/forward}}"
RUNTIME_STATE_DIR="${VEER_RUNTIME_STATE_DIR:-${FORWARD_RUNTIME_STATE_DIR:-${INSTALL_DIR}/.kernel-state}}"
HOT_RESTART_MARKER="${INSTALL_DIR}/.hot-restart-kernel"
HOT_RESTART_SKIP_STATS_MARKER="${HOT_RESTART_MARKER}.skip-stats"
CONFIG_BACKUP_PATH="${INSTALL_DIR}/config.json.rollback"
BINARY_BACKUP_PATH="${INSTALL_DIR}/veer.rollback"
SERVICE_BACKUP_PATH=""
LEGACY_SERVICE_BACKUP_PATH=""
PLUGIN_BUNDLE_PATH="${VEER_PLUGIN_BUNDLE_PATH:-${SCRIPT_DIR}/veer-plugins.tar.gz}"
INSTALL_BUNDLED_PLUGINS="${VEER_INSTALL_PLUGINS:-0}"
ALLOW_INCOMPATIBLE_PLUGINS="${VEER_ALLOW_INCOMPATIBLE_PLUGINS:-0}"
case "$ALLOW_INCOMPATIBLE_PLUGINS" in 0|1) ;; *) fail "VEER_ALLOW_INCOMPATIBLE_PLUGINS 仅支持 0 或 1" ;; esac
# Installed plugin directories the plugin bundle replaces with its version,
# even without VEER_INSTALL_PLUGINS=1, and those it leaves because the
# installed version is newer (check_installed_plugins).
PLUGIN_UPGRADE_IDS=""
PLUGIN_KEEP_IDS=""
INSTALL_KERNEL_MODULE="${VEER_INSTALL_KERNEL_MODULE:-0}"
case "$INSTALL_KERNEL_MODULE" in 0|1) ;; *) fail "VEER_INSTALL_KERNEL_MODULE 仅支持 0 或 1" ;; esac
LINK_CLI="${VEER_LINK_CLI:-1}"
case "$LINK_CLI" in 0|1) ;; *) fail "VEER_LINK_CLI 仅支持 0 或 1" ;; esac
CLI_LINK_DIR="${VEER_CLI_LINK_DIR:-/usr/local/bin}"
[[ "$CLI_LINK_DIR" == /* ]] || fail "VEER_CLI_LINK_DIR 必须是绝对路径"
CLI_LINK_PATH="${CLI_LINK_DIR%/}/veer"
CLI_LINKED=false
# Kernel releases whose modules this run installs; rollback restores each
# destination from its .rollback copy or removes it if it was new.
KERNEL_MODULE_RELEASES=()
KERNEL_MODULE_DESTS=()
KERNEL_MODULE_BACKUPS=()
BINARY_STAGED_PATH="${INSTALL_DIR}/veer.next.$$"
FIREWALL_PENDING_PATH="${INSTALL_DIR}/.firewall-pending"
PLUGIN_STAGING_DIR="${INSTALL_DIR}/.plugins.next.$$"
PLUGIN_BACKUP_DIR="${INSTALL_DIR}/.plugins.rollback"
PLUGIN_INSTALL_DIR=""
API_READY_URL=""
PRESERVE_HOT_RESTART_MARKERS_ON_EXIT=0
HAS_EXISTING_INSTALL=false
HAS_EXISTING_PROGRAM=false
PREVIOUS_WEB_BIND=""
PREVIOUS_WEB_PORT=""
PREVIOUS_SERVICE_NAME=""
PREVIOUS_SERVICE_RUNNING=false
ORIGINAL_BINARY_NAME=""
CONFIG_BACKED_UP=false
CONFIG_CREATED=false
API_KEY_HASHED=false
BINARY_BACKED_UP=false
SERVICE_BACKED_UP=false
PLUGIN_BUNDLE_APPLIED=false
PLUGIN_INSTALL_EXISTED=false

case "${INSTALL_BUNDLED_PLUGINS}" in
    0|1)
        ;;
    *)
        fail "VEER_INSTALL_PLUGINS 仅支持 0 或 1，当前值: ${INSTALL_BUNDLED_PLUGINS}"
        ;;
esac

cleanup_on_exit() {
    rm -f -- "${BINARY_STAGED_PATH}"
    # Of no use while config.json (still or again) has the address it holds.
    local pending="" address=""
    if [[ -s "${FIREWALL_PENDING_PATH}" ]] && read -r pending < "${FIREWALL_PENDING_PATH}" &&
        address="$(panel_address 2>/dev/null)" && [[ "${address}" == "${pending}" ]]; then
        rm -f -- "${FIREWALL_PENDING_PATH}"
    fi
    if [[ "${PRESERVE_HOT_RESTART_MARKERS_ON_EXIT}" == "1" ]]; then
        return
    fi
    if [[ -n "${HOT_RESTART_MARKER:-}" ]]; then
        rm -f "${HOT_RESTART_MARKER}"
    fi
    if [[ -n "${HOT_RESTART_SKIP_STATS_MARKER:-}" ]]; then
        rm -f "${HOT_RESTART_SKIP_STATS_MARKER}"
    fi
}

trap cleanup_on_exit EXIT

# "<port> <bind>" of the panel by config.json.
panel_address() {
    local values
    values="$(load_config_runtime_values "${INSTALL_DIR}/config.json")" || return 1
    (eval "${values}"; printf '%s %s' "$WEB_PORT" "$WEB_BIND")
}

normalize_bind_value() {
    local value="${1:-}"
    value="$(printf '%s' "$value" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    if [[ "$value" == \[*\] && ${#value} -gt 2 ]]; then
        value="${value:1:${#value}-2}"
    fi
    if [[ -z "$value" ]]; then
        value="127.0.0.1"
    fi
    printf '%s' "$value"
}

normalize_bool_json() {
    local value="${1:-}"
    value="$(printf '%s' "$value" | tr '[:upper:]' '[:lower:]' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    case "$value" in
        1|true|yes|on)
            printf 'true'
            ;;
        0|false|no|off)
            printf 'false'
            ;;
        *)
            return 1
            ;;
    esac
}

require_python3() {
    command -v python3 >/dev/null 2>&1 || fail "deploy.sh 需要 python3 来读写 config.json"
}

require_runtime_command() {
    command -v "$1" >/dev/null 2>&1 || fail "部署环境缺少命令: $1"
}

detect_service_manager() {
    local requested="${SERVICE_MANAGER}"
    requested="$(printf '%s' "${requested}" | tr '[:upper:]' '[:lower:]')"
    case "${requested}" in
        auto)
            if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
                SERVICE_MANAGER="systemd"
            elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1 && [[ -d /run/openrc ]]; then
                SERVICE_MANAGER="openrc"
            else
                fail "无法检测可用服务管理器；需要正在运行的 systemd 或 OpenRC，可用 VEER_SERVICE_MANAGER 显式指定"
            fi
            ;;
        systemd)
            command -v systemctl >/dev/null 2>&1 || fail "VEER_SERVICE_MANAGER=systemd 但未找到 systemctl"
            [[ -d /run/systemd/system ]] || fail "VEER_SERVICE_MANAGER=systemd 但 systemd 不是当前运行中的服务管理器"
            SERVICE_MANAGER="systemd"
            ;;
        openrc)
            command -v rc-service >/dev/null 2>&1 || fail "VEER_SERVICE_MANAGER=openrc 但未找到 rc-service"
            command -v rc-update >/dev/null 2>&1 || fail "VEER_SERVICE_MANAGER=openrc 但未找到 rc-update"
            [[ -d /run/openrc ]] || fail "VEER_SERVICE_MANAGER=openrc 但 OpenRC 运行时目录不可用"
            SERVICE_MANAGER="openrc"
            ;;
        *)
            fail "VEER_SERVICE_MANAGER 仅支持 auto/systemd/openrc，当前值: ${SERVICE_MANAGER}"
            ;;
    esac

    case "${SERVICE_MANAGER}" in
        systemd)
            SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
            LEGACY_SERVICE_FILE="/etc/systemd/system/${LEGACY_SERVICE_NAME}.service"
            ;;
        openrc)
            SERVICE_FILE="/etc/init.d/${SERVICE_NAME}"
            LEGACY_SERVICE_FILE="/etc/init.d/${LEGACY_SERVICE_NAME}"
            ;;
    esac
    SERVICE_BACKUP_PATH="${SERVICE_FILE}.rollback"
    LEGACY_SERVICE_BACKUP_PATH="${LEGACY_SERVICE_FILE}.rollback"
    ok "服务管理器: ${SERVICE_MANAGER}"
}

service_label() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        printf '%s.service' "$1"
    else
        printf '%s' "$1"
    fi
}

service_is_active() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl is-active --quiet "$1"
    else
        rc-service "$1" status >/dev/null 2>&1
    fi
}

service_is_failed() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl is-failed --quiet "$1"
        return $?
    fi
    return 1
}

service_start() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl start "$1"
    else
        rc-service "$1" start
    fi
}

service_stop() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl stop "$1"
    else
        rc-service "$1" stop
    fi
}

service_restart() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl restart "$1"
    else
        rc-service "$1" restart
    fi
}

service_enable() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl enable "$1"
    else
        rc-update add "$1" default
    fi
}

service_disable() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl disable "$1"
    else
        rc-update del "$1" default
    fi
}

service_reload_manager() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        systemctl daemon-reload
    fi
}

service_log_hint() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        printf 'journalctl -u %s -n 50 --no-pager' "$1"
    else
        printf 'tail -n 50 /var/log/%s.log' "$1"
    fi
}

# Link ${INSTALL_DIR}/veer into PATH. Only symlinks are replaced or removed;
# a regular file named veer belongs to someone else and is left alone.
configure_cli_link() {
    local target="${INSTALL_DIR}/veer"
    local current=""
    if [[ -L "${CLI_LINK_PATH}" ]]; then
        current="$(readlink "${CLI_LINK_PATH}")"
    fi
    if [[ "${LINK_CLI}" == "0" ]]; then
        if [[ "${current}" == "${target}" ]]; then
            rm -f -- "${CLI_LINK_PATH}"
            info "已移除命令行入口 ${CLI_LINK_PATH}"
        fi
        return 0
    fi
    if [[ -e "${CLI_LINK_PATH}" && ! -L "${CLI_LINK_PATH}" ]]; then
        warn "${CLI_LINK_PATH} 已存在且不是符号链接，未加入 PATH；请使用 ${target}"
        return 0
    fi
    if [[ ! -d "${CLI_LINK_DIR}" ]]; then
        warn "${CLI_LINK_DIR} 不存在，未加入 PATH；请使用 ${target}"
        return 0
    fi
    if [[ "${current}" != "${target}" ]]; then
        if [[ -n "${current}" ]]; then
            warn "${CLI_LINK_PATH} 原指向 ${current}，改为 ${target}"
        fi
        if ! ln -sfn "${target}" "${CLI_LINK_PATH}"; then
            warn "创建 ${CLI_LINK_PATH} 失败，未加入 PATH；请使用 ${target}"
            return 0
        fi
    fi
    CLI_LINKED=true
    ok "命令行入口: ${CLI_LINK_PATH} -> ${target}"
}

# Any installed release counts: after a kernel upgrade the old release's module
# keeps the opt-in, so `veer kfuncs build` for the new kernel loads after a
# restart without redeploying. So does a DKMS registration (kernel/dkms.json),
# with which Veer builds the module itself after booting a new kernel.
kernel_helper_module_installed() {
    local module
    [[ -f "${INSTALL_DIR}/kernel/dkms.json" && ! -L "${INSTALL_DIR}/kernel/dkms.json" ]] && return 0
    for module in "${INSTALL_DIR}"/kernel/*/veer_kfuncs.ko; do
        if [[ -f "$module" && ! -L "$module" ]]; then
            return 0
        fi
    done
    return 1
}

# Adds every kernel/<release>/veer_kfuncs.ko under $1 to KERNEL_MODULE_RELEASES,
# so a module built for a pending kernel upgrade can be staged before the reboot.
# kernel/veer_kfuncs is the module source, where builds leave their output.
collect_kernel_helper_modules() {
    local module_source module_release module_vermagic
    for module_source in "$1"/kernel/*/veer_kfuncs.ko; do
        [[ -e "$module_source" || -L "$module_source" ]] || continue
        module_release="$(basename "$(dirname "$module_source")")"
        [[ "$module_release" != veer_kfuncs ]] || continue
        [[ "$module_release" =~ ^[0-9][A-Za-z0-9._+-]*$ ]] || fail "可选模块目录名不是内核版本: $module_source"
        [[ -f "$module_source" && ! -L "$module_source" ]] || fail "可选模块必须是普通文件: $module_source"
        module_vermagic="$(modinfo -F vermagic "$module_source")"
        [[ "${module_vermagic%% *}" == "$module_release" ]] || fail "可选模块 vermagic 与目录 ${module_release} 不匹配: $module_source"
        KERNEL_MODULE_RELEASES+=("$module_release")
    done
}

write_service_definition() {
    local kernel_module_capability=""
    if kernel_helper_module_installed; then
        kernel_module_capability="CAP_SYS_MODULE"
    fi
    # System account login reads /etc/shadow. Root reads it as its owner where
    # the owner may read it (Debian, Alpine, Arch); where it is mode 0000
    # (RHEL family) only CAP_DAC_READ_SEARCH lets the service read it.
    local shadow_capability="" shadow_owner="" shadow_mode=""
    if shadow_owner="$(stat -c '%u' /etc/shadow 2>/dev/null)" && shadow_mode="$(stat -c '%a' /etc/shadow 2>/dev/null)"; then
        shadow_mode="$(printf '%03d' "$((10#${shadow_mode}))")"
        if [[ "${shadow_owner}" != "0" ]] || (( (${shadow_mode: -3:1} & 4) == 0 )); then
            shadow_capability="CAP_DAC_READ_SEARCH"
        fi
    fi

    cat > "${INSTALL_DIR}/veer-runtime-prepare" <<EOF
#!/bin/sh
set -eu
# ExecStopPost: a daemon that died, or an older one, leaves the controllers of
# the unit's cgroup enabled. Processes that stay in it (KillMode=process) would
# then keep systemd from placing the next main process (219/CGROUP).
if [ "\${1:-}" = --release-cgroup ]; then
    group="\$(sed -n 's/^0:://p' /proc/self/cgroup)"
    case "\$group" in */.control) ;; *) exit 0 ;; esac
    group="/sys/fs/cgroup\${group%/.control}"
    for control in "\$group"/veer-plugins-*/cgroup.subtree_control "\$group/cgroup.subtree_control"; do
        [ -f "\$control" ] || continue
        disable="\$(sed 's/[^ ][^ ]*/-&/g' "\$control")" || continue
        [ -z "\$disable" ] || printf '%s' "\$disable" > "\$control" || true
    done
    exit 0
fi
# /run and bpffs are ephemeral and must exist before systemd builds its mount namespace.
if [ -L /run/netns ] || { [ -e /run/netns ] && [ ! -d /run/netns ]; }; then
    echo '/run/netns must be a directory, not a symbolic link' >&2
    exit 1
fi
mkdir -p /run/netns /sys/fs/bpf
for module in "${INSTALL_DIR}"/kernel/dkms.json "${INSTALL_DIR}"/kernel/*/veer_kfuncs.ko; do
    if [ -f "\$module" ] && [ ! -L "\$module" ]; then
        mkdir -p /run/veer-kfuncs
        chmod 700 /run/veer-kfuncs
        break
    fi
done
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
[ "\${1:-}" != --mounts-only ] || exit 0
mkdir -p "\${VEER_BPF_STATE_DIR:-/sys/fs/bpf/forward}" "\${VEER_RUNTIME_STATE_DIR:-${INSTALL_DIR}/.kernel-state}"
EOF
    chmod 755 "${INSTALL_DIR}/veer-runtime-prepare"
    case "${SERVICE_MANAGER}" in
        systemd)
            cat > "${SERVICE_FILE%/*}/${SERVICE_NAME}-prepare.service" <<EOF
[Unit]
Description=Prepare Veer Runtime Mounts
Before=${SERVICE_NAME}.service

[Service]
Type=oneshot
ExecStart=${INSTALL_DIR}/veer-runtime-prepare --mounts-only
TimeoutStartSec=30
UMask=0077
EOF
            cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Veer Network Service
After=network-online.target ${SERVICE_NAME}-prepare.service
Requires=${SERVICE_NAME}-prepare.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
Environment=VEER_HOT_RESTART_MARKER=${HOT_RESTART_MARKER}
Environment=VEER_BPF_STATE_DIR=${BPF_STATE_DIR}
Environment=VEER_RUNTIME_STATE_DIR=${RUNTIME_STATE_DIR}
Environment=VEER_HOST_MOUNT_NAMESPACE=/proc/1/ns/mnt
Environment=FORWARD_HOT_RESTART_MARKER=${HOT_RESTART_MARKER}
Environment=FORWARD_BPF_STATE_DIR=${BPF_STATE_DIR}
Environment=FORWARD_RUNTIME_STATE_DIR=${RUNTIME_STATE_DIR}
ExecStartPre=+${INSTALL_DIR}/veer-runtime-prepare
ExecStart=${INSTALL_DIR}/veer --config ${INSTALL_DIR}/config.json
ExecStopPost=-+${INSTALL_DIR}/veer-runtime-prepare --release-cgroup
Restart=always
RestartSec=3
# 75: Veer built the optional kernel module after a boot and asks to be
# started again to load it (docs/KERNEL.md); not a failure.
SuccessExitStatus=75
KillMode=process
UMask=0077
Delegate=yes

NoNewPrivileges=false
ProtectSystem=strict
ReadWritePaths=${INSTALL_DIR}
ReadWritePaths=-${RUNTIME_STATE_DIR}
ReadWritePaths=-/etc/network
ReadWritePaths=/run/netns
ReadWritePaths=-/run/veer-kfuncs
ReadWritePaths=/tmp
ReadWritePaths=/sys/fs/bpf
ReadWritePaths=-${BPF_STATE_DIR}
ReadWritePaths=/sys/fs/cgroup
PrivateTmp=true

AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON CAP_SETUID CAP_SETGID CAP_KILL CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_SYS_PTRACE ${kernel_module_capability} ${shadow_capability}
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_NET_ADMIN CAP_BPF CAP_PERFMON CAP_SETUID CAP_SETGID CAP_KILL CAP_SYS_CHROOT CAP_SYS_ADMIN CAP_SYS_PTRACE ${kernel_module_capability} ${shadow_capability}

StandardOutput=journal
StandardError=journal
SyslogIdentifier=${SERVICE_NAME}

LimitNOFILE=65535
LimitNPROC=4096
LimitMEMLOCK=infinity
TasksMax=4096

[Install]
WantedBy=multi-user.target
EOF
            ;;
        openrc)
            cat > "${INSTALL_DIR}/veer-openrc-launch" <<EOF
#!/bin/sh
# Each supervised invocation owns a delegated subtree; the supervisor stays outside it.
if [ -n "\${VEER_OPENRC_CGROUP:-}" ]; then
    group="\${VEER_OPENRC_CGROUP}/veer-app-\$\$"
    mkdir -p "\$group" || exit 1
    printf '%s\\n' "\$\$" > "\$group/cgroup.procs" || exit 1
fi
exec "${INSTALL_DIR}/veer" "\$@"
EOF
            chmod 755 "${INSTALL_DIR}/veer-openrc-launch"
            cat > "${SERVICE_FILE}" <<EOF
#!/sbin/openrc-run

description="Veer Network Service"
command="${INSTALL_DIR}/veer-openrc-launch"
command_args="--config ${INSTALL_DIR}/config.json"
directory="${INSTALL_DIR}"
supervisor="supervise-daemon"
respawn_delay=3
respawn_max=0
output_log="/var/log/${SERVICE_NAME}.log"
error_log="/var/log/${SERVICE_NAME}.log"
umask=0077
rc_ulimit="-n 65535"

export VEER_HOT_RESTART_MARKER="${HOT_RESTART_MARKER}"
export VEER_BPF_STATE_DIR="${BPF_STATE_DIR}"
export VEER_RUNTIME_STATE_DIR="${RUNTIME_STATE_DIR}"
export FORWARD_HOT_RESTART_MARKER="${HOT_RESTART_MARKER}"
export FORWARD_BPF_STATE_DIR="${BPF_STATE_DIR}"
export FORWARD_RUNTIME_STATE_DIR="${RUNTIME_STATE_DIR}"

veer_cgroup_path() {
    local group
    # Alpine prefixes service names; upstream OpenRC uses the plain name.
    # On restart OpenRC may fail to enter an already delegated domain, so do not
    # infer its path from the runscript's current cgroup or use the shared root.
    for group in "/sys/fs/cgroup/openrc.\${RC_SVCNAME}" "/sys/fs/cgroup/\${RC_SVCNAME}"; do
        if [ -r "\$group/cgroup.controllers" ]; then
            printf '%s\\n' "\$group"
            return 0
        fi
    done
    return 0
}

start_pre() {
    local group="\$(veer_cgroup_path)"
    "${INSTALL_DIR}/veer-runtime-prepare" || return 1
    unset VEER_OPENRC_CGROUP
    [ -n "\$group" ] || return 0
    mkdir -p "\$group/veer-supervisor" || return 1
    printf '%s\\n' "\$\$" > "\$group/veer-supervisor/cgroup.procs" || return 1
    if printf '%s' '+cpu +memory +pids' > "\$group/cgroup.subtree_control"; then
        export VEER_OPENRC_CGROUP="\$group"
    else
        ewarn 'Cannot delegate plugin cgroup controllers; check existing service processes and cgroup configuration'
    fi
}

stop_post() {
    local group="\$(veer_cgroup_path)" attempts=0
    [ -n "\$group" ] || return 0
    # Only remove empty groups. Hot-update workers may still be using this subtree.
    while [ -d "\$group" ]; do
        find "\$group" -depth -mindepth 1 -type d -exec rmdir {} \\; 2>/dev/null
        [ -n "\$(find "\$group" -mindepth 1 -type d -print -quit)" ] || break
        # Leave retained workers alone; retry only after their processes have exited.
        grep -qx 'populated 0' "\$group/cgroup.events" || break
        attempts=\$((attempts + 1))
        [ "\$attempts" -lt 20 ] || break
        sleep 0.1
    done
    return 0
}

depend() {
    need net
    use cgroups
    after firewall
}
EOF
            chmod 755 "${SERVICE_FILE}"
            ;;
    esac
}

validate_service_definition() {
    if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
        if command -v systemd-analyze >/dev/null 2>&1; then
            systemd-analyze verify "${SERVICE_FILE}" >/dev/null || fail "systemd unit 校验失败: ${SERVICE_FILE}"
        fi
        return
    fi
    /bin/sh -n "${SERVICE_FILE}" || fail "OpenRC runscript 语法校验失败: ${SERVICE_FILE}"
}

check_cgroup_v2() {
    local controllers=""
    local missing=()
    local controller=""
    if [[ "${SERVICE_MANAGER}" == "openrc" && ! -r /sys/fs/cgroup/cgroup.controllers && -f /etc/init.d/cgroups ]] && \
        ! mountpoint -q /sys/fs/cgroup; then
        info "启动 OpenRC cgroups 服务，准备插件资源隔离..."
        if rc-service cgroups start; then
            rc-update add cgroups sysinit || warn "无法设置 cgroups 开机启动，请手动添加到 sysinit runlevel"
        else
            warn "OpenRC cgroups 服务启动失败，请检查内核与 /etc/rc.conf 中的 cgroup 配置"
        fi
    fi
    if [[ ! -r /sys/fs/cgroup/cgroup.controllers ]]; then
        warn "未检测到 cgroup v2；Veer 核心可运行，但默认 full 插件沙箱会拒绝启动"
        return
    fi
    controllers="$(< /sys/fs/cgroup/cgroup.controllers)"
    for controller in cpu memory pids; do
        if [[ " ${controllers} " != *" ${controller} "* ]]; then
            missing+=("${controller}")
        fi
    done
    if (( ${#missing[@]} > 0 )); then
        warn "cgroup v2 缺少插件沙箱 controller: ${missing[*]}"
    else
        ok "cgroup v2 插件 controller 已就绪: cpu memory pids"
    fi
}

check_host_network_persistence() {
    if [[ -f /etc/network/interfaces ]]; then
        ok "检测到 ifupdown 网络配置: /etc/network/interfaces"
        return
    fi
    if command -v nmcli >/dev/null 2>&1; then
        warn "宿主网络由 NetworkManager 管理；Veer 核心与运行时桥可用，但'持久化桥'操作仅支持 /etc/network/interfaces，请使用 nmcli 持久化宿主桥"
        return
    fi
    if command -v networkctl >/dev/null 2>&1; then
        warn "宿主网络可能由 systemd-networkd 管理；Veer 核心与运行时桥可用，但'持久化桥'操作仅支持 /etc/network/interfaces，请使用 networkd 配置持久化宿主桥"
        return
    fi
    warn "未检测到 /etc/network/interfaces；Veer 核心与运行时桥可用，但'持久化桥'操作需要由宿主网络管理器完成"
}

prepare_selinux_labels() {
    local mode=""
    if ! command -v getenforce >/dev/null 2>&1; then
        return
    fi
    mode="$(getenforce 2>/dev/null || true)"
    case "${mode}" in
        Enforcing|Permissive)
            if command -v restorecon >/dev/null 2>&1; then
                restorecon -F "${INSTALL_DIR}/veer" "${INSTALL_DIR}/veer-runtime-prepare" "${SERVICE_FILE}" >/dev/null 2>&1 || \
                    warn "SELinux 标签恢复失败；若服务无法启动请检查 AVC 日志"
                if [[ "${SERVICE_MANAGER}" == systemd ]]; then
                    restorecon -F "${SERVICE_FILE%/*}/${SERVICE_NAME}-prepare.service" >/dev/null 2>&1 || \
                        warn "SELinux 准备服务标签恢复失败；若服务无法启动请检查 AVC 日志"
                fi
            else
                warn "检测到 SELinux ${mode}，但未找到 restorecon"
            fi
            if [[ "${mode}" == "Enforcing" ]]; then
                info "SELinux enforcing 已启用；部署将以 readyz 验证实际策略，失败时不会自动关闭 SELinux"
            fi
            ;;
    esac
}

secure_private_file() {
    local path="$1"
    if [[ -L "${path}" ]]; then
        fail "敏感文件不能是符号链接: ${path}"
    fi
    if [[ ! -e "${path}" ]]; then
        return
    fi
    if [[ ! -f "${path}" ]]; then
        fail "敏感路径不是普通文件: ${path}"
    fi
    chown root:root "${path}"
    chmod 600 "${path}"
}

secure_runtime_secret_files() {
    secure_private_file "${INSTALL_DIR}/config.json"
    secure_private_file "${CONFIG_BACKUP_PATH}"
    secure_private_file "${INSTALL_DIR}/forward.db"
    secure_private_file "${INSTALL_DIR}/forward.db-wal"
    secure_private_file "${INSTALL_DIR}/forward.db-shm"
}

validate_deploy_paths() {
    python3 - "${INSTALL_DIR}" "${BPF_STATE_DIR}" "${RUNTIME_STATE_DIR}" <<'PY'
import os
import re
import sys

safe_path = re.compile(r"^/[A-Za-z0-9._/+:-]+$")
critical = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib32", "/lib64",
    "/media", "/mnt", "/opt", "/proc", "/root", "/run", "/sbin", "/srv", "/sys",
    "/tmp", "/usr", "/var", "/var/tmp",
}

for label, value in zip(("INSTALL_DIR", "VEER_BPF_STATE_DIR", "VEER_RUNTIME_STATE_DIR"), sys.argv[1:]):
    if not safe_path.fullmatch(value) or value.startswith("//") or os.path.normpath(value) != value:
        raise SystemExit(f"{label} must be a normalized absolute path without whitespace or control characters: {value!r}")
    if value in critical:
        raise SystemExit(f"refusing system directory for {label}: {value}")
    if os.path.islink(value):
        raise SystemExit(f"{label} cannot be a symbolic link: {value}")
    if os.path.exists(value) and not os.path.isdir(value):
        raise SystemExit(f"{label} is not a directory: {value}")
    resolved = os.path.realpath(value)
    if resolved in critical:
        raise SystemExit(f"refusing {label} resolving to system directory: {value} -> {resolved}")
PY
}

safe_remove_install_path() {
    local path="${1:-}"
    [[ -n "${path}" ]] || return 0
    case "${path}" in
        "${INSTALL_DIR}"/*)
            rm -rf -- "${path}"
            ;;
        *)
            fail "拒绝清理安装目录之外的路径: ${path}"
            ;;
    esac
}

validate_plugin_install_dir() {
    python3 - "${INSTALL_DIR}" "$1" <<'PY'
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).absolute()
target = pathlib.Path(sys.argv[2]).absolute()
real_root = pathlib.Path(os.path.realpath(root))
real_target = pathlib.Path(os.path.realpath(target))
try:
    relative = target.relative_to(root)
    real_target.relative_to(real_root)
except ValueError:
    raise SystemExit(f"plugin install directory escapes INSTALL_DIR: {target}")
if not relative.parts:
    raise SystemExit("plugin install directory cannot equal INSTALL_DIR")

current = root
for part in relative.parts:
    current /= part
    if current.is_symlink():
        raise SystemExit(f"plugin install path cannot contain symlinks: {current}")
PY
}

validate_port() {
    local value="${1:-}"
    if ! [[ "$value" =~ ^[0-9]+$ ]]; then
        fail "WEB_PORT 必须是 1-65535 的整数，当前值: ${value:-<empty>}"
    fi
    if (( value < 1 || value > 65535 )); then
        fail "WEB_PORT 必须是 1-65535 的整数，当前值: ${value}"
    fi
}

validate_positive_integer() {
    local name="$1"
    local value="${2:-}"
    if ! [[ "$value" =~ ^[0-9]+$ ]]; then
        fail "${name} 必须是大于 0 的整数，当前值: ${value:-<empty>}"
    fi
    if (( value < 1 )); then
        fail "${name} 必须是大于 0 的整数，当前值: ${value}"
    fi
}

is_loopback_bind() {
    local value="${1:-}"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    if [[ "${value}" == \[*\] && "${#value}" -gt 2 ]]; then
        value="${value:1:${#value}-2}"
    fi
    case "${value,,}" in
        ""|::1|localhost|localhost.)
            return 0
            ;;
    esac
    if [[ "${value}" =~ ^127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] &&
        (( 10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255 )); then
        return 0
    fi
    return 1
}

probe_host_for_bind() {
    case "${1:-}" in
        ""|0.0.0.0)
            printf '127.0.0.1'
            ;;
        ::)
            printf '::1'
            ;;
        *)
            printf '%s' "$1"
            ;;
    esac
}

format_url_host() {
    local host="${1:-}"
    if [[ "$host" == *:* && "$host" != \[*\] ]]; then
        printf '[%s]' "$host"
        return
    fi
    printf '%s' "$host"
}

compute_ready_url() {
    local probe_host
    probe_host="$(probe_host_for_bind "$1")"
    printf 'http://%s:%s/readyz' "$(format_url_host "$probe_host")" "$2"
}

http_probe_available() {
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1
}

http_probe() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsS --max-time 2 "$url" >/dev/null 2>&1
        return $?
    fi
    if command -v wget >/dev/null 2>&1; then
        wget -q -T 2 -O /dev/null "$url"
        return $?
    fi
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$url" <<'PY'
import sys
import urllib.request

with urllib.request.urlopen(sys.argv[1], timeout=2) as resp:
    if resp.status < 200 or resp.status >= 300:
        raise SystemExit(1)
PY
        return $?
    fi
    return 127
}

wait_for_service_ready() {
    local ready_url="$1"
    local timeout_seconds="${2:-${READY_TIMEOUT_SECONDS}}"
    local service_name="${3:-${SERVICE_NAME}}"
    local deadline=$((SECONDS + timeout_seconds))

    if ! http_probe_available; then
        warn "未检测到 curl/wget/python3，跳过 /readyz HTTP 检查，仅验证服务状态"
        sleep 2
        service_is_active "$service_name"
        return $?
    fi

    while (( SECONDS < deadline )); do
        if service_is_failed "$service_name"; then
            return 1
        fi
        if http_probe "$ready_url"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

validate_positive_integer "READY_TIMEOUT_SECONDS" "${READY_TIMEOUT_SECONDS}"

prepare_legacy_installation() {
    if [[ "${INSTALL_DIR_EXPLICIT}" == "1" || "${INSTALL_DIR}" != "${DEFAULT_INSTALL_DIR}" ]]; then
        return
    fi

    if [[ -e "${DEFAULT_INSTALL_DIR}" || -L "${DEFAULT_INSTALL_DIR}" ]]; then
        if [[ -d "${LEGACY_INSTALL_DIR}" && ! -L "${LEGACY_INSTALL_DIR}" ]]; then
            fail "同时检测到 ${DEFAULT_INSTALL_DIR} 和旧目录 ${LEGACY_INSTALL_DIR}，拒绝自动合并；请先确认有效安装"
        fi
        return
    fi

    if [[ ! -d "${LEGACY_INSTALL_DIR}" || -L "${LEGACY_INSTALL_DIR}" ]]; then
        return
    fi

    info "检测到旧版安装目录 ${LEGACY_INSTALL_DIR}，迁移到 ${DEFAULT_INSTALL_DIR}..."
    mv "${LEGACY_INSTALL_DIR}" "${DEFAULT_INSTALL_DIR}"
    ln -s "${DEFAULT_INSTALL_DIR}" "${LEGACY_INSTALL_DIR}"
    ok "旧版安装目录已迁移，并保留 ${LEGACY_INSTALL_DIR} 兼容入口"
}

backup_existing_installation() {
    if [[ -f "${INSTALL_DIR}/config.json" ]]; then
        rm -f "${CONFIG_BACKUP_PATH}"
        install -m 600 "${INSTALL_DIR}/config.json" "${CONFIG_BACKUP_PATH}"
        CONFIG_BACKED_UP=true
    fi
    if [[ -f "${INSTALL_DIR}/veer" && ! -L "${INSTALL_DIR}/veer" ]]; then
        cp -f "${INSTALL_DIR}/veer" "${BINARY_BACKUP_PATH}"
        ORIGINAL_BINARY_NAME="veer"
        BINARY_BACKED_UP=true
        ok "已备份当前版本到 ${BINARY_BACKUP_PATH}"
    elif [[ -f "${INSTALL_DIR}/forward" && ! -L "${INSTALL_DIR}/forward" ]]; then
        cp -f "${INSTALL_DIR}/forward" "${BINARY_BACKUP_PATH}"
        ORIGINAL_BINARY_NAME="forward"
        BINARY_BACKED_UP=true
        ok "已备份当前版本到 ${BINARY_BACKUP_PATH}"
    fi
    if [[ -f "${SERVICE_FILE}" ]]; then
        cp -f "${SERVICE_FILE}" "${SERVICE_BACKUP_PATH}"
        SERVICE_BACKED_UP=true
    fi
    if [[ -f "${LEGACY_SERVICE_FILE}" && ! -L "${LEGACY_SERVICE_FILE}" ]]; then
        cp -f "${LEGACY_SERVICE_FILE}" "${LEGACY_SERVICE_BACKUP_PATH}"
    fi
}

configure_plugin_install_dir() {
    local configured="${PLUGINS_DIR:-plugins}"
    case "${configured}" in
        ""|.|/*|..|../*|*/..|*/../*)
            PLUGIN_INSTALL_DIR=""
            warn "plugins_dir=${configured:-<empty>} 不在安装目录内，无法安装 bundled plugins"
            return
            ;;
    esac
    if [[ ! "${configured}" =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ ]]; then
        PLUGIN_INSTALL_DIR=""
        warn "plugins_dir=${configured} 含有不安全字符，无法安装 bundled plugins"
        return
    fi
    PLUGIN_INSTALL_DIR="${INSTALL_DIR}/${configured%/}"
    if ! validate_plugin_install_dir "${PLUGIN_INSTALL_DIR}"; then
        PLUGIN_INSTALL_DIR=""
        warn "plugins_dir=${configured} 未通过安装路径边界检查"
    fi
}

restore_bundled_plugins() {
    if [[ "${PLUGIN_BUNDLE_APPLIED}" != "true" || -z "${PLUGIN_INSTALL_DIR}" ]]; then
        return
    fi
    safe_remove_install_path "${PLUGIN_INSTALL_DIR}"
    if [[ "${PLUGIN_INSTALL_EXISTED}" == "true" && -d "${PLUGIN_BACKUP_DIR}" ]]; then
        mv "${PLUGIN_BACKUP_DIR}" "${PLUGIN_INSTALL_DIR}"
    fi
    PLUGIN_BUNDLE_APPLIED=false
}

install_bundled_plugins() {
    local source=""
    local name=""
    local replacement=""

    if [[ "${INSTALL_BUNDLED_PLUGINS}" != "1" && -z "${PLUGIN_UPGRADE_IDS}" ]]; then
        info "没有需要安装或更新的插件，现有插件目录保持不变"
        return
    fi
    if [[ ! -f "${PLUGIN_BUNDLE_PATH}" ]]; then
        warn "需要安装 bundled plugins，但未找到插件包: ${PLUGIN_BUNDLE_PATH}"
        return 1
    fi
    if [[ -z "${PLUGIN_INSTALL_DIR}" ]]; then
        return 1
    fi

    safe_remove_install_path "${PLUGIN_STAGING_DIR}"
    mkdir -p "${PLUGIN_STAGING_DIR}"
    if ! python3 - "${PLUGIN_BUNDLE_PATH}" "${PLUGIN_STAGING_DIR}" <<'PY'
import json
from pathlib import Path, PurePosixPath
import sys
import tarfile

archive_path = Path(sys.argv[1])
target = Path(sys.argv[2])

with tarfile.open(archive_path, "r:gz") as archive:
    members = []
    seen = set()
    total_size = 0
    for member in archive:
        members.append(member)
        if len(members) > 4096:
            raise SystemExit("plugin bundle contains too many entries")
        path = PurePosixPath(member.name)
        if path.is_absolute() or not path.parts or path.parts[0] != "plugins" or ".." in path.parts:
            raise SystemExit(f"unsafe plugin bundle path: {member.name}")
        normalized = path.as_posix()
        if normalized in seen:
            raise SystemExit(f"duplicate plugin bundle path: {member.name}")
        seen.add(normalized)
        if member.issym() or member.islnk() or member.isdev():
            raise SystemExit(f"unsupported plugin bundle entry: {member.name}")
        if not member.isdir() and not member.isfile():
            raise SystemExit(f"unsupported plugin bundle entry type: {member.name}")
        if member.isfile():
            if member.size < 0 or member.size > 64 * 1024 * 1024:
                raise SystemExit(f"plugin bundle entry is too large: {member.name}")
            total_size += member.size
            if total_size > 256 * 1024 * 1024:
                raise SystemExit("plugin bundle expands beyond 256 MiB")
        member.mode = 0o755 if member.isdir() else 0o644
        member.uid = member.gid = 0
        member.uname = member.gname = "root"
    # The entries are checked above; the "data" filter is the same policy,
    # and naming it keeps Python 3.12+ from warning about the default.
    if hasattr(tarfile, "data_filter"):
        archive.extractall(target, members=members, filter="data")
    else:
        archive.extractall(target, members=members)

plugin_root = target / "plugins"
if not plugin_root.is_dir():
    raise SystemExit("plugin bundle does not contain plugins/")

count = 0
for child in plugin_root.iterdir():
    if child.name == "include":
        if not child.is_dir():
            raise SystemExit("plugins/include must be a directory")
        continue
    if not child.is_dir() or not (child / "plugin.json").is_file():
        raise SystemExit(f"invalid bundled plugin entry: {child.name}")
    with (child / "plugin.json").open("r", encoding="utf-8") as stream:
        manifest = json.load(stream)
    if manifest.get("id") != child.name:
        raise SystemExit(f"plugin directory/id mismatch: {child.name}")
    count += 1
if count == 0:
    raise SystemExit("plugin bundle contains no plugins")
PY
    then
        safe_remove_install_path "${PLUGIN_STAGING_DIR}"
        return 1
    fi

    safe_remove_install_path "${PLUGIN_BACKUP_DIR}"
    if [[ -d "${PLUGIN_INSTALL_DIR}" ]]; then
        cp -a "${PLUGIN_INSTALL_DIR}" "${PLUGIN_BACKUP_DIR}" || {
            safe_remove_install_path "${PLUGIN_STAGING_DIR}"
            safe_remove_install_path "${PLUGIN_BACKUP_DIR}"
            return 1
        }
        PLUGIN_INSTALL_EXISTED=true
    else
        PLUGIN_INSTALL_EXISTED=false
    fi

    mkdir -p "${PLUGIN_INSTALL_DIR}"
    PLUGIN_BUNDLE_APPLIED=true
    for source in "${PLUGIN_STAGING_DIR}/plugins"/*; do
        [[ -e "${source}" ]] || continue
        name="$(basename "${source}")"
        # Without VEER_INSTALL_PLUGINS=1 only installed plugins are updated;
        # an installed plugin newer than the bundle's is never replaced.
        if [[ " ${PLUGIN_KEEP_IDS} " == *" ${name} "* ]]; then
            continue
        fi
        if [[ "${INSTALL_BUNDLED_PLUGINS}" != "1" && " ${PLUGIN_UPGRADE_IDS} " != *" ${name} "* ]]; then
            continue
        fi
        replacement="${PLUGIN_INSTALL_DIR}/.${name}.next.$$"
        safe_remove_install_path "${replacement}"
        cp -a "${source}" "${replacement}" || {
            safe_remove_install_path "${PLUGIN_STAGING_DIR}"
            safe_remove_install_path "${replacement}"
            restore_bundled_plugins
            return 1
        }
        safe_remove_install_path "${PLUGIN_INSTALL_DIR:?}/${name}"
        mv "${replacement}" "${PLUGIN_INSTALL_DIR}/${name}" || {
            safe_remove_install_path "${PLUGIN_STAGING_DIR}"
            safe_remove_install_path "${replacement}"
            restore_bundled_plugins
            return 1
        }
    done
    safe_remove_install_path "${PLUGIN_STAGING_DIR}"
    if [[ "${INSTALL_BUNDLED_PLUGINS}" == "1" ]]; then
        ok "bundled plugins 已更新到 ${PLUGIN_INSTALL_DIR}"
    else
        ok "已更新为插件包中的版本: ${PLUGIN_UPGRADE_IDS}"
    fi
}

# Runs the new binary's read-only plugin check (veer plugin preflight) and
# keeps the installed plugins in step with the release. phase "before" runs
# before anything changes: every installed plugin the plugin bundle provides
# goes into PLUGIN_UPGRADE_IDS and is replaced by the bundle's version, unless
# the installed one is newer or has the bundle's files already
# (PLUGIN_KEEP_IDS); any other plugin the new version cannot run stops the
# deploy. phase "after" runs once the bundle is applied and returns 1 if a
# plugin still cannot run.
# VEER_ALLOW_INCOMPATIBLE_PLUGINS=1 turns both stops into warnings.
check_installed_plugins() {
    local phase="$1"
    local report=""
    local assignments=""
    local status=0
    local PLUGIN_CHECK_UPGRADE=""
    local PLUGIN_CHECK_KEEP=""
    local PLUGIN_CHECK_BLOCKED=0

    [[ -f "${INSTALL_DIR}/config.json" ]] || return 0
    # The new binary runs from the install directory, which the service
    # executes from anyway; its upload directory may be a noexec /tmp.
    report="$("${BINARY_STAGED_PATH}" plugin preflight --json --install-dir "${INSTALL_DIR}" --config "${INSTALL_DIR}/config.json" 2>&1)" || status=$?
    if (( status != 0 )); then
        if [[ "${ALLOW_INCOMPATIBLE_PLUGINS}" == "1" ]]; then
            warn "插件兼容性检查未完成，按 VEER_ALLOW_INCOMPATIBLE_PLUGINS=1 继续: ${report##*$'\n'}"
            return 0
        elif [[ "${phase}" == "after" ]]; then
            warn "插件兼容性检查未完成: ${report##*$'\n'}"
            return 1
        fi
        fail "插件兼容性检查未完成，未替换二进制、配置与插件: ${report##*$'\n'}\n       确认已安装插件能在新版本运行后，可设置 VEER_ALLOW_INCOMPATIBLE_PLUGINS=1 跳过检查"
    fi
    assignments="$(python3 - "${report}" "${PLUGIN_BUNDLE_PATH}" "${phase}" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import sys
import tarfile

report = json.loads(sys.argv[1])
bundle_path, phase = sys.argv[2], sys.argv[3]


def read_version(data):
    try:
        return str(json.loads(data).get("version") or "")
    except (ValueError, AttributeError):
        return ""


def version_key(value):
    numbers = [int(part) for part in re.findall(r"\d+", value.split("-", 1)[0].split("+", 1)[0])][:3]
    return tuple(numbers + [0] * (3 - len(numbers)))


def stream_digest(stream, head=b""):
    digest = hashlib.sha256(head)
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest.update(chunk)
    return digest.hexdigest()


def directory_digests(root):
    """Digest of every file under root by relative path; links count as different."""
    digests = {}
    for current, directories, files in os.walk(root):
        for name in directories + files:
            path = Path(current) / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink():
                digests[relative] = "link"
            elif name in files:
                with path.open("rb") as stream:
                    digests[relative] = stream_digest(stream)
    return digests


# The installed plugins and the bundle's, by directory, with versions, and
# the digests of the bundle's files for the plugins that are installed.
bundled, installed, bundled_files = {}, {}, {}
plugins_dir = report.get("plugins_dir") or ""
if phase == "before" and plugins_dir and os.path.isdir(plugins_dir):
    for entry in sorted(Path(plugins_dir).iterdir()):
        manifest = entry / "plugin.json"
        if entry.is_dir() and manifest.is_file():
            try:
                installed[entry.name] = read_version(manifest.read_bytes())
            except OSError:
                installed[entry.name] = ""
if phase == "before" and os.path.isfile(bundle_path):
    try:
        with tarfile.open(bundle_path, "r:gz") as archive:
            for member in archive:
                parts = member.name.split("/")
                if len(parts) < 3 or parts[0] != "plugins" or not member.isfile():
                    continue
                directory, relative = parts[1], "/".join(parts[2:])
                if relative != "plugin.json" and directory not in installed:
                    continue
                stream = archive.extractfile(member)
                head = stream.read(1 << 20) if relative == "plugin.json" else b""
                if relative == "plugin.json":
                    bundled[directory] = read_version(head)
                if directory in installed:
                    bundled_files.setdefault(directory, {})[relative] = stream_digest(stream, head)
    except (OSError, tarfile.TarError) as err:
        print(f"        无法读取插件包 {bundle_path}: {err}", file=sys.stderr)


def same_as_bundle(directory):
    expected = bundled_files.get(directory)
    if not expected:
        return False
    try:
        return directory_digests(Path(plugins_dir) / directory) == expected
    except OSError:
        return False


if phase == "before" and installed and not os.path.isfile(bundle_path):
    print(f"        未找到插件包 {bundle_path}，已安装插件保持现有版本", file=sys.stderr)

hints = {
    "control_script": "旧版 JavaScript 插件，新版本只运行原生插件库：安装该插件的新版插件包，或删除它的插件目录",
    "no_library": "插件里没有本机平台的库：需要支持本机平台的插件版本",
    "no_worker": "这个 veer 二进制没有插件 worker（源码构建需要 Rust 与 cargo-zigbuild）：请改用 release 包",
}
problems = {}
for plugin in report.get("plugins", []):
    name = f"{plugin.get('id', '')} {plugin.get('version', '')}".strip()
    if plugin.get("status") == "warning":
        print(f"        [注意] {name}: {plugin.get('reason', '')}", file=sys.stderr)
    elif plugin.get("status") == "blocked":
        problems[plugin.get("dir") or plugin.get("id", "")] = plugin

upgrade, keep = [], []
for directory, version in installed.items():
    if directory not in bundled:
        continue
    new = bundled[directory]
    problem = problems.get(directory)
    if problem and problem.get("problem") == "no_worker":
        # A plugin directory cannot bring the missing worker.
        continue
    if problem:
        print(f"        [替换] {directory} {version}: {problem.get('reason', '')}；改用插件包中的 {new}", file=sys.stderr)
    elif version and new and version_key(version) > version_key(new):
        keep.append(directory)
        print(f"        [保留] {directory} {version}: 比插件包中的 {new} 新", file=sys.stderr)
        continue
    elif version and version == new:
        if same_as_bundle(directory):
            keep.append(directory)
            print(f"        [相同] {directory} {version}: 与插件包中的一致，保持不变", file=sys.stderr)
            continue
        # A build of the same version, e.g. a development package.
        print(f"        [重装] {directory} {version}: 插件包中的同版本文件不同，改用插件包中的文件", file=sys.stderr)
    else:
        print(f"        [更新] {directory} {version or '?'} -> {new or '?'}", file=sys.stderr)
    upgrade.append(directory)

blocked = 0
for directory, plugin in problems.items():
    if directory in upgrade:
        continue
    blocked += 1
    print(f"        [不兼容] {plugin.get('id', '')} {plugin.get('version', '')}: {plugin.get('reason', '')}", file=sys.stderr)
    hint = hints.get(plugin.get("problem", ""))
    if hint:
        print(f"                 {hint}", file=sys.stderr)
print("PLUGIN_CHECK_UPGRADE=" + shlex.quote(" ".join(upgrade)))
print("PLUGIN_CHECK_KEEP=" + shlex.quote(" ".join(keep)))
print(f"PLUGIN_CHECK_BLOCKED={blocked}")
PY
)" || {
        if [[ "${phase}" == "after" ]]; then
            warn "插件兼容性检查的结果无法解析"
            return 1
        fi
        fail "无法解析插件兼容性检查结果，未替换二进制、配置与插件"
    }
    eval "${assignments}"

    if (( PLUGIN_CHECK_BLOCKED > 0 )); then
        if [[ "${ALLOW_INCOMPATIBLE_PLUGINS}" == "1" ]]; then
            warn "${PLUGIN_CHECK_BLOCKED} 个已安装插件无法在新版本运行，按 VEER_ALLOW_INCOMPATIBLE_PLUGINS=1 继续部署，这些插件将停止工作"
        elif [[ "${phase}" == before ]]; then
            fail "${PLUGIN_CHECK_BLOCKED} 个已安装插件无法在新版本运行，部署已停止，未替换二进制、配置与插件\n       处理上述插件后重试，或设置 VEER_ALLOW_INCOMPATIBLE_PLUGINS=1 继续部署（这些插件会停止工作）"
        else
            return 1
        fi
    fi
    if [[ "${phase}" == before ]]; then
        PLUGIN_UPGRADE_IDS="${PLUGIN_CHECK_UPGRADE}"
        PLUGIN_KEEP_IDS="${PLUGIN_CHECK_KEEP}"
        if [[ -n "${PLUGIN_UPGRADE_IDS}" ]]; then
            info "以下已安装插件将更新为插件包中的版本: ${PLUGIN_UPGRADE_IDS}"
        fi
    fi
    return 0
}

sync_config_file() {
    local config_path="$1"
    local missing_bind_default="$2"

    FORWARD_DEPLOY_CONFIG_TEMPLATE_PATH="${CONFIG_TEMPLATE_PATH}" \
    FORWARD_DEPLOY_DEFAULT_WEB_BIND="${missing_bind_default}" \
    FORWARD_DEPLOY_DEFAULT_WEB_UI_ENABLED="true" \
    FORWARD_DEPLOY_DEFAULT_WEB_PORT="${WEB_PORT}" \
    FORWARD_DEPLOY_DEFAULT_API_KEY="${API_KEY}" \
    FORWARD_DEPLOY_EXPLICIT_WEB_BIND="${WEB_BIND_EXPLICIT}" \
    FORWARD_DEPLOY_EXPLICIT_WEB_UI_ENABLED="${WEB_UI_ENABLED_EXPLICIT}" \
    FORWARD_DEPLOY_EXPLICIT_WEB_TLS="${WEB_TLS_EXPLICIT}" \
    FORWARD_DEPLOY_EXPLICIT_WEB_AUTH_REALMS="${WEB_AUTH_REALMS_EXPLICIT}" \
    FORWARD_DEPLOY_EXPLICIT_WEB_PORT="${WEB_PORT_EXPLICIT}" \
    FORWARD_DEPLOY_EXPLICIT_API_KEY="${API_KEY_EXPLICIT}" \
    FORWARD_DEPLOY_WEB_BIND="${WEB_BIND}" \
    FORWARD_DEPLOY_WEB_UI_ENABLED="${WEB_UI_ENABLED}" \
    FORWARD_DEPLOY_WEB_TLS="${WEB_TLS}" \
    FORWARD_DEPLOY_WEB_AUTH_REALMS="${WEB_AUTH_REALMS}" \
    FORWARD_DEPLOY_WEB_PORT="${WEB_PORT}" \
    FORWARD_DEPLOY_API_KEY="${API_KEY}" \
    python3 - "$config_path" <<'PY'
from collections import OrderedDict
import hashlib
import ipaddress
import json
import os
import sys
import unicodedata

# The placeholder of config.example.json, and the one it had while the key
# was called web_token.
PLACEHOLDERS = ("change-me-to-a-secure-api-key", "change-me-to-a-secure-token")
REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS = 24
# The API key's members, and the former names configs from before it have.
API_KEY_FIELDS = ("api_key", "api_key_sha256")
LEGACY_KEY_NAMES = (("web_token", "api_key"), ("web_token_sha256", "api_key_sha256"))
# The plugin administrator token: the API key does what it did.
RETIRED_TOKEN_FIELDS = ("plugin_admin_token", "plugin_admin_token_sha256")

config_path = sys.argv[1]
config_exists = os.path.exists(config_path)


def load_json_object(path: str, label: str):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f, object_pairs_hook=OrderedDict)
    except FileNotFoundError:
        return OrderedDict()
    except json.JSONDecodeError as exc:
        raise SystemExit(f"{label} 不是合法 JSON: {exc}")
    if not isinstance(data, dict):
        raise SystemExit(f"{label} 顶层必须是 JSON object")
    return OrderedDict(data)


current = load_json_object(config_path, "config.json") if config_exists else OrderedDict()
template_path = os.environ.get("FORWARD_DEPLOY_CONFIG_TEMPLATE_PATH", "")
template_defaults = OrderedDict()
if template_path and os.path.exists(template_path):
    template_defaults = load_json_object(template_path, template_path)
for retired in RETIRED_TOKEN_FIELDS + tuple(old for old, _ in LEGACY_KEY_NAMES):
    template_defaults.pop(retired, None)


def key_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def present(value) -> bool:
    return isinstance(value, str) and value.strip() != ""


# An existing config may name the key web_token / web_token_sha256: it
# continues as api_key / api_key_sha256. Both names may say the same key.
for old, new in LEGACY_KEY_NAMES:
    if old not in current:
        continue
    old_value = current.pop(old)
    if present(current.get(new)) and present(old_value) and current[new].strip().lower() != old_value.strip().lower():
        raise SystemExit(f"config.json 中的 {new} 和它的旧名 {old} 是两个不同的密钥，请只保留 {new}")
    if not present(current.get(new)):
        current[new] = old_value
if present(current.get("api_key")) and present(current.get("api_key_sha256")):
    if key_hash(current["api_key"].strip()) != current["api_key_sha256"].strip().lower():
        raise SystemExit("config.json 同时设置了 api_key 和 api_key_sha256（或它们的旧名 web_token、web_token_sha256），请删掉其中一个")
    del current["api_key_sha256"]


def env_bool(name: str) -> bool:
    value = os.environ[name]
    if value == "true":
        return True
    if value == "false":
        return False
    raise SystemExit(f"{name} 必须是 true 或 false")


def env_int(name: str) -> int:
    return int(os.environ[name])


def get_current_string(key: str):
    if key not in current or current[key] is None:
        return None
    value = current[key]
    if not isinstance(value, str):
        raise SystemExit(f"config.json 中的 {key} 必须是字符串")
    return value


def get_current_bool(key: str):
    if key not in current or current[key] is None:
        return None
    value = current[key]
    if not isinstance(value, bool):
        raise SystemExit(f"config.json 中的 {key} 必须是布尔值")
    return value


def get_current_port(key: str):
    if key not in current or current[key] is None:
        return None
    value = current[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemExit(f"config.json 中的 {key} 必须是整数")
    if value < 1 or value > 65535:
        raise SystemExit(f"config.json 中的 {key} 必须在 1-65535 之间")
    return value


WEB_AUTH_REALM_NAMES = ("system", "token")


def parse_web_auth_realms(value, label: str, from_env: bool = False):
    # WEB_AUTH_REALMS is comma-separated; config.json holds a JSON list.
    if from_env and isinstance(value, str):
        value = [item for item in value.split(",") if item.strip()]
    if not isinstance(value, list) or not value:
        raise SystemExit(f"{label} 必须列出至少一种登录方式：system、token")
    realms = []
    for item in value:
        if not isinstance(item, str) or item.strip().lower() not in WEB_AUTH_REALM_NAMES:
            raise SystemExit(f"{label} 只支持 system、token，收到 {item!r}")
        realm = item.strip().lower()
        if realm not in realms:
            realms.append(realm)
    return realms


def choose_value(key: str, default_value):
    if explicit_keys.get(key, False):
        return explicit_values[key]
    if key == "web_bind":
        value = get_current_string(key)
    elif key in ("web_ui_enabled", "web_tls"):
        value = get_current_bool(key)
    elif key == "web_port":
        value = get_current_port(key)
    elif key == "api_key":
        value = get_current_string(key)
        if value is not None and value == "" and not present(current.get("api_key_sha256")):
            raise SystemExit("config.json 中的 api_key 不能为空")
    else:
        value = current.get(key)
        if value is None:
            return default_value
    if value is None:
        return default_value
    return value


explicit_keys = {
    "web_bind": os.environ["FORWARD_DEPLOY_EXPLICIT_WEB_BIND"] == "1",
    "web_ui_enabled": os.environ["FORWARD_DEPLOY_EXPLICIT_WEB_UI_ENABLED"] == "1",
    "web_tls": os.environ.get("FORWARD_DEPLOY_EXPLICIT_WEB_TLS", "0") == "1",
    "web_auth_realms": os.environ.get("FORWARD_DEPLOY_EXPLICIT_WEB_AUTH_REALMS", "0") == "1",
    "web_port": os.environ["FORWARD_DEPLOY_EXPLICIT_WEB_PORT"] == "1",
    "api_key": os.environ["FORWARD_DEPLOY_EXPLICIT_API_KEY"] == "1",
}

explicit_values = {
    "web_bind": os.environ["FORWARD_DEPLOY_WEB_BIND"],
    "web_ui_enabled": env_bool("FORWARD_DEPLOY_WEB_UI_ENABLED"),
    "web_tls": os.environ.get("FORWARD_DEPLOY_WEB_TLS", "true") == "true",
    "web_auth_realms": parse_web_auth_realms(os.environ.get("FORWARD_DEPLOY_WEB_AUTH_REALMS", "system,token"), "WEB_AUTH_REALMS", from_env=True),
    "web_port": env_int("FORWARD_DEPLOY_WEB_PORT"),
    "api_key": os.environ["FORWARD_DEPLOY_API_KEY"],
}

hardcoded_defaults = OrderedDict([
    ("web_bind", os.environ["FORWARD_DEPLOY_DEFAULT_WEB_BIND"]),
    ("web_ui_enabled", env_bool("FORWARD_DEPLOY_DEFAULT_WEB_UI_ENABLED")),
    ("web_tls", True),
    ("web_tls_cert_file", ""),
    ("web_tls_key_file", ""),
    ("web_port", env_int("FORWARD_DEPLOY_DEFAULT_WEB_PORT")),
    ("api_key", os.environ["FORWARD_DEPLOY_DEFAULT_API_KEY"]),
    ("web_auth_realms", ["system", "token"]),
    ("web_session_idle_minutes", 30),
    ("web_session_max_hours", 12),
    ("web_admin_groups", ["sudo", "wheel"]),
    ("web_root_login", True),
    ("web_trusted_proxies", []),
    ("max_workers", 0),
    ("drain_timeout_hours", 24),
    ("managed_network_auto_repair", True),
    ("plugins_enabled", False),
    ("plugins_dataplane_enabled", False),
    ("plugins_min_sandbox_level", "full"),
    ("plugins_require_signed_packages", True),
    ("plugins_dir", "plugins"),
    ("plugins_max_installed", 128),
    ("plugins_max_staged", 32),
    ("plugins_storage_limit_mb", 2048),
    ("plugins_repository_refresh_minutes", 360),
    ("plugins_resource_limits", OrderedDict([
        ("objects_per_plugin", 16),
        ("capabilities_per_plugin", 128),
        ("programs_per_plugin", 128),
        ("maps_per_plugin", 128),
        ("hooks_per_plugin", 128),
        ("resources_per_plugin", 64),
        ("actions_per_plugin", 64),
        ("services_per_plugin", 64),
        ("virtual_interfaces_per_plugin", 64),
        ("instructions_per_program", 262144),
        ("instructions_per_plugin", 1048576),
        ("map_memory_mb", 64),
        ("plugin_map_memory_mb", 256),
        ("global_map_memory_mb", 1024),
        ("plugin_database_mb", 256),
        ("global_database_mb", 2048),
        ("blob_objects_per_plugin", 1024),
        ("blob_object_mb", 64),
        ("plugin_blob_mb", 256),
        ("global_blob_mb", 2048),
        ("control_memory_mb", 512),
        ("global_control_memory_mb", 2048),
        ("control_process_memory_mb", 224),
        ("control_pids", 64),
        ("global_control_pids", 512),
        ("control_cpu_percent", 200),
    ])),
    ("default_engine", "auto"),
    ("kernel_engine_order", ["tc"]),
    ("kernel_rules_map_limit", 0),
    ("kernel_flows_map_limit", 0),
    ("kernel_tcp_established_idle_timeout_seconds", 0),
    ("kernel_nat_ports_map_limit", 0),
    ("kernel_nat_port_min", 20000),
    ("kernel_nat_port_max", 65535),
    ("kernel_tc_flow_cache", True),
    ("xdp_generic", True),
    ("device_table", False),
    ("tcp_latency", False),
    ("kernel_ipv6_maps", False),
    ("kernel_maps_preallocate", False),
    ("kernel_receive_steering", False),
    ("experimental_features", OrderedDict([
        ("bridge_xdp", False),
        ("kernel_traffic_stats", False),
        ("kernel_tc_diag", False),
        ("kernel_tc_diag_verbose", False),
        ("kernel_tc_redirect_neigh_fast", False),
        ("kernel_tc_prepared_l2", False),
        ("kernel_tc_reply_l2_cache", False),
        ("kernel_tc_legacy_attach", False),
    ])),
    ("tags", []),
])

defaults = OrderedDict(hardcoded_defaults)
for key, value in template_defaults.items():
    defaults[key] = value
defaults["web_bind"] = os.environ["FORWARD_DEPLOY_DEFAULT_WEB_BIND"]
defaults["web_ui_enabled"] = env_bool("FORWARD_DEPLOY_DEFAULT_WEB_UI_ENABLED")
# New installs serve the panel over HTTPS. A config written before web_tls
# existed ran plain HTTP, so it gets false and keeps doing so.
defaults["web_tls"] = not config_exists
# New installs log in with a host account (over HTTPS, see web_tls) or the
# token. A config written before web_auth_realms logged in with the token
# only and keeps exactly that.
defaults["web_auth_realms"] = ["system", "token"] if not config_exists else ["token"]
defaults["web_port"] = env_int("FORWARD_DEPLOY_DEFAULT_WEB_PORT")
defaults["api_key"] = os.environ["FORWARD_DEPLOY_DEFAULT_API_KEY"]

result = OrderedDict()
for key, default_value in defaults.items():
    result[key] = choose_value(key, default_value)

# kernel_tc_flow_cache moved out of experimental_features; keep the choice of
# a config written before the move.
experimental_features = result.get("experimental_features")
if isinstance(experimental_features, dict) and "kernel_tc_flow_cache" in experimental_features:
    legacy_flow_cache = experimental_features.pop("kernel_tc_flow_cache")
    if "kernel_tc_flow_cache" not in current and isinstance(legacy_flow_cache, bool):
        result["kernel_tc_flow_cache"] = legacy_flow_cache

# xdp_generic left experimental_features too and is now on by default. The old
# entry is dropped without carrying it over: deploy wrote it as false into
# every config while generic attachment was off by default, so it records no
# choice. A top-level value already present is kept.
if isinstance(experimental_features, dict):
    experimental_features.pop("xdp_generic", None)

result["web_auth_realms"] = parse_web_auth_realms(result["web_auth_realms"], "config.json 中的 web_auth_realms")


def current_token_sha256(key: str):
    value = get_current_string(key)
    if value is None or value.strip() == "":
        return None
    value = value.strip().lower()
    if len(value) != 64 or any(character not in "0123456789abcdef" for character in value):
        raise SystemExit(f"config.json 中的 {key} 必须是 64 位十六进制的 SHA-256")
    return value


# A new install keeps only the SHA-256 of the API key (api_key_sha256). An
# existing config keeps the form it has: plaintext until `veer token hash`
# converts it. A hash already stored stays unless API_KEY= replaces the key.
key_hashed = not config_exists
kept_key_hash = None
stored_hash = current_token_sha256("api_key_sha256") if config_exists else None
if stored_hash is not None:
    key_hashed = True
    if not explicit_keys["api_key"]:
        kept_key_hash = stored_hash
        result["api_key"] = ""

if kept_key_hash is None:
    if result["api_key"] == "":
        raise SystemExit("api_key 不能为空")
    if result["api_key"] in PLACEHOLDERS:
        if config_exists and not explicit_keys["api_key"]:
            raise SystemExit(
                "现有 config.json 仍使用示例占位的 API Key，请先修改 config.json，"
                "或在部署时通过 API_KEY=... 覆盖"
            )
        raise SystemExit(f"api_key 不能使用示例占位值 {result['api_key']}")
elif kept_key_hash in (key_hash(placeholder) for placeholder in PLACEHOLDERS):
    raise SystemExit("config.json 中的 api_key_sha256 是示例占位值的哈希，请通过 API_KEY=... 覆盖")


def validate_management_token(name: str, value: str):
    if any(character.isspace() or unicodedata.category(character) == "Cc" for character in value):
        raise SystemExit(f"{name} 不能包含空白或控制字符")


def bind_exposes_remote_clients(value: str) -> bool:
    value = value.strip()
    if not value:
        return False
    if value.startswith("[") and value.endswith("]") and len(value) > 2:
        value = value[1:-1]
    if value.lower() in ("localhost", "localhost."):
        return False
    try:
        return not ipaddress.ip_address(value).is_loopback
    except ValueError:
        return True


if kept_key_hash is None:
    validate_management_token("api_key", result["api_key"])
# A stored hash cannot be measured; it was checked when it was made.
if bind_exposes_remote_clients(result["web_bind"]):
    previous_bind = get_current_string("web_bind") if config_exists else None
    previous_bind_exposed_remote_clients = bind_exposes_remote_clients(previous_bind or "127.0.0.1")
    previous_key = get_current_string("api_key") if config_exists else None
    key_changed = explicit_keys["api_key"] and result["api_key"] != previous_key
    enforce_new_remote_policy = not config_exists or not previous_bind_exposed_remote_clients
    if (
        kept_key_hash is None
        and len(result["api_key"]) < REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS
        and (enforce_new_remote_policy or key_changed)
    ):
        raise SystemExit(
            f"web_bind 暴露远程管理面时，API Key 至少需要 {REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS} 个字符"
        )

# A hashed key takes the place of the plaintext member. The plugin
# administrator token and the former names of the key go: the API key does
# what they did. plugins_isolation (plugins always run in their own
# processes) and plugins_remote_install_enabled (plugins are installed on the
# host only) do nothing any more, but earlier versions of this script wrote
# them into every config.
dropped_keys = {"plugins_isolation", "plugins_remote_install_enabled", *RETIRED_TOKEN_FIELDS, *(old for old, _ in LEGACY_KEY_NAMES), *API_KEY_FIELDS}
if key_hashed:
    digest = kept_key_hash or key_hash(result["api_key"])
    result = OrderedDict(("api_key_sha256", digest) if key == "api_key" else (key, value) for key, value in result.items())

for key, value in current.items():
    if key not in result and key not in dropped_keys:
        result[key] = value

# Beside the old file first: a full disk must not leave half a config.
target_path = os.path.realpath(config_path)
next_path = f"{target_path}.next.{os.getpid()}"
try:
    with open(os.open(next_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8", newline="\n") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(next_path, target_path)
except OSError as exc:
    if os.path.exists(next_path):
        os.remove(next_path)
    raise SystemExit(f"写入 config.json 失败，原文件未改动: {exc}")
PY
}

load_config_runtime_values() {
    local config_path="$1"
    python3 - "$config_path" <<'PY'
import json
import shlex
import sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)

values = {
    "WEB_BIND": str(data.get("web_bind", "127.0.0.1")),
    "WEB_UI_ENABLED": "true" if data.get("web_ui_enabled", True) else "false",
    "WEB_TLS": "true" if data.get("web_tls", False) is True else "false",
    "WEB_AUTH_REALMS": ",".join(data.get("web_auth_realms") or ["token"]),
    "WEB_PORT": str(data.get("web_port", 8080)),
    "PLUGINS_DIR": str(data.get("plugins_dir", "plugins")),
}
# A key kept as SHA-256 is not in the config: the shell keeps the value it
# has (forget_unknown_hashed_key drops it unless it is the real key). A
# config restored by a rollback may still name the key web_token.
hashed = str(data.get("api_key_sha256") or data.get("web_token_sha256") or "").strip() != ""
values["API_KEY_HASHED"] = "true" if hashed else "false"
if not hashed:
    values["API_KEY"] = str(data.get("api_key") or data.get("web_token") or "")

for key, value in values.items():
    print(f"{key}={shlex.quote(value)}")
PY
}

log_explicit_config_overrides() {
    local overrides=""
    if [[ "${WEB_BIND_EXPLICIT}" == "1" ]]; then
        overrides="${overrides} web_bind"
    fi
    if [[ "${WEB_UI_ENABLED_EXPLICIT}" == "1" ]]; then
        overrides="${overrides} web_ui_enabled"
    fi
    if [[ "${WEB_TLS_EXPLICIT}" == "1" ]]; then
        overrides="${overrides} web_tls"
    fi
    if [[ "${WEB_AUTH_REALMS_EXPLICIT}" == "1" ]]; then
        overrides="${overrides} web_auth_realms"
    fi
    if [[ "${WEB_PORT_EXPLICIT}" == "1" ]]; then
        overrides="${overrides} web_port"
    fi
    if [[ "${API_KEY_EXPLICIT}" == "1" ]]; then
        overrides="${overrides} api_key"
    fi
    overrides="$(printf '%s' "$overrides" | sed 's/^[[:space:]]*//')"
    if [[ -n "$overrides" ]]; then
        info "本次部署通过环境变量覆盖配置项: ${overrides}"
    fi
}

# A key the config keeps as SHA-256 is known here only on a new install or
# when API_KEY= set it; otherwise the shell holds a random default that is
# not the key, so forget it.
forget_unknown_hashed_key() {
    if [[ "${API_KEY_HASHED}" == "true" && "${CONFIG_CREATED}" != "true" && "${API_KEY_EXPLICIT}" != "1" ]]; then
        API_KEY=""
    fi
}

# The key line of the summary when the key itself is not printed.
hidden_key_note() {
    if [[ "${API_KEY_HASHED}" != "true" ]]; then
        printf '[hidden; stored in config.json]'
    elif [[ "${API_KEY_EXPLICIT}" == "1" ]]; then
        printf '[the value passed to deploy.sh; config.json keeps only its SHA-256]'
    else
        printf '[not shown; config.json keeps only its SHA-256. A new one: %s token reset]' "${INSTALL_DIR}/veer"
    fi
}

warn_short_remote_management_key() {
    if [[ "${PLUGIN_ADMIN_TOKEN_GIVEN}" == "1" ]]; then
        warn "PLUGIN_ADMIN_TOKEN 已不再使用：API Key 就能管理插件，config.json 里的 plugin_admin_token 已删除"
    fi
    if is_loopback_bind "$WEB_BIND"; then
        return
    fi
    if [[ "${API_KEY_HASHED}" != "true" ]] && (( ${#API_KEY} < REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS )); then
        warn "现有 API Key 少于 ${REMOTE_MANAGEMENT_MINIMUM_TOKEN_CHARACTERS} 个字符；为兼容升级已保留，建议后续用 veer token reset 换成随机密钥"
    fi
}

rollback_update() {
    local reason="$1"
    local rollback_ready_url="${API_READY_URL}"

    warn "${reason}"
    if [[ "${BINARY_BACKED_UP}" != "true" || ! -f "${BINARY_BACKUP_PATH}" ]]; then
        fail "部署失败，且未找到本次部署生成的旧版本备份；查看日志: $(service_log_hint "${SERVICE_NAME}")"
    fi

    warn "开始回滚到上一版本..."
    service_stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
    if [[ "${PREVIOUS_SERVICE_NAME}" != "${SERVICE_NAME}" ]]; then
        service_disable "${SERVICE_NAME}" >/dev/null 2>&1 || true
    fi

    if [[ "${CONFIG_BACKED_UP}" == "true" && -f "${CONFIG_BACKUP_PATH}" ]]; then
        rm -f "${INSTALL_DIR}/config.json"
        install -m 600 "${CONFIG_BACKUP_PATH}" "${INSTALL_DIR}/config.json"
    fi
    restore_bundled_plugins
    local module_index module_dest
    for (( module_index = 0; module_index < ${#KERNEL_MODULE_DESTS[@]}; module_index++ )); do
        module_dest="${KERNEL_MODULE_DESTS[$module_index]}"
        if [[ "${KERNEL_MODULE_BACKUPS[$module_index]}" == "true" ]]; then
            install -o root -g root -m 644 "${module_dest}.rollback" "${module_dest}.next.$$"
            mv -f "${module_dest}.next.$$" "${module_dest}"
        else
            rm -f -- "${module_dest}"
        fi
    done

    rm -f "${INSTALL_DIR}/veer"
    if [[ "${ORIGINAL_BINARY_NAME}" == "veer" ]]; then
        cp -f "${BINARY_BACKUP_PATH}" "${INSTALL_DIR}/veer"
        chmod 755 "${INSTALL_DIR}/veer"
    elif [[ "${ORIGINAL_BINARY_NAME}" == "forward" && ! -f "${INSTALL_DIR}/forward" ]]; then
        cp -f "${BINARY_BACKUP_PATH}" "${INSTALL_DIR}/forward"
        chmod 755 "${INSTALL_DIR}/forward"
    fi

    if [[ "${SERVICE_BACKED_UP}" == "true" && -f "${SERVICE_BACKUP_PATH}" ]]; then
        cp -f "${SERVICE_BACKUP_PATH}" "${SERVICE_FILE}"
    else
        rm -f "${SERVICE_FILE}"
    fi
    service_reload_manager

    if [[ "${PREVIOUS_SERVICE_RUNNING}" != "true" || -z "${PREVIOUS_SERVICE_NAME}" ]]; then
        fail "新版本部署失败，文件已回滚；部署前服务未运行，因此未自动启动旧版本"
    fi

    if ! service_restart "${PREVIOUS_SERVICE_NAME}"; then
        PRESERVE_HOT_RESTART_MARKERS_ON_EXIT=1
        fail "回滚后的服务重启失败；查看日志: $(service_log_hint "${PREVIOUS_SERVICE_NAME}")"
    fi
    if [[ -f "${INSTALL_DIR}/config.json" ]]; then
        if rollback_env="$(load_config_runtime_values "${INSTALL_DIR}/config.json")"; then
            eval "${rollback_env}"
            rollback_ready_url="$(compute_ready_url "$WEB_BIND" "$WEB_PORT")"
        else
            warn "回滚配置解析失败，继续使用当前 readyz 探针"
        fi
    fi
    info "等待回滚后的服务通过 readyz 检查（超时 ${READY_TIMEOUT_SECONDS}s）..."
    if wait_for_service_ready "${rollback_ready_url}" "${READY_TIMEOUT_SECONDS}" "${PREVIOUS_SERVICE_NAME}"; then
        fail "新版本部署失败，已自动回滚到上一版本"
    fi
    PRESERVE_HOT_RESTART_MARKERS_ON_EXIT=1
    fail "新版本部署失败，且回滚后的服务未能通过 readyz；查看日志: $(service_log_hint "${PREVIOUS_SERVICE_NAME}")"
}

# ---------- 按架构查找二进制 ----------
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64)  GOARCH="amd64" ;;
    aarch64) GOARCH="arm64" ;;
    *)       fail "不支持的架构: $ARCH" ;;
esac

BINARY_PATH=""
for candidate in \
    "${SCRIPT_DIR}/veer-linux-${GOARCH}" \
    "${SCRIPT_DIR}/veer" \
    "${SCRIPT_DIR}/forward-linux-${GOARCH}" \
    "${SCRIPT_DIR}/forward" \
; do
    if [[ -f "$candidate" ]]; then
        BINARY_PATH="$candidate"
        break
    fi
done

if [[ -z "$BINARY_PATH" ]]; then
    fail "未找到二进制文件，需要以下任一文件与本脚本同目录:\n       veer-linux-${GOARCH}\n       veer\n       forward-linux-${GOARCH}（旧名兼容）\n       forward（旧名兼容）"
fi

FILE_SIZE=$(du -h "$BINARY_PATH" | cut -f1)
ok "找到二进制: $(basename "$BINARY_PATH") (${FILE_SIZE}) [${ARCH}]"

# Validate optional artifacts before changing installed configuration/plugins.
if [[ "$INSTALL_KERNEL_MODULE" == "1" ]]; then
    command -v modinfo >/dev/null 2>&1 || fail "安装可选模块需要 kmod/modinfo"
    collect_kernel_helper_modules "${SCRIPT_DIR}"
    (( ${#KERNEL_MODULE_RELEASES[@]} > 0 )) || fail "缺少可选模块: ${SCRIPT_DIR}/kernel/<内核版本>/veer_kfuncs.ko"
    if [[ ! -f "${SCRIPT_DIR}/kernel/$(uname -r)/veer_kfuncs.ko" ]]; then
        warn "未提供当前内核 $(uname -r) 的模块；其他版本在对应内核启动后生效，当前内核使用基础数据面"
    fi
fi

require_python3
for command_name in install mount mountpoint sysctl ip readlink; do
    require_runtime_command "${command_name}"
done
detect_service_manager
if [[ "${SERVICE_MANAGER}" == "openrc" ]]; then
    require_runtime_command supervise-daemon
fi
validate_deploy_paths
check_cgroup_v2
check_host_network_persistence
WEB_BIND="$(normalize_bind_value "$WEB_BIND")"
WEB_UI_ENABLED="$(normalize_bool_json "$WEB_UI_ENABLED")" || fail "WEB_UI_ENABLED 仅支持 true/false/on/off/yes/no/1/0"
WEB_TLS="$(normalize_bool_json "$WEB_TLS")" || fail "WEB_TLS 仅支持 true/false/on/off/yes/no/1/0"
validate_port "$WEB_PORT"

# ---------- 识别现有安装 ----------
prepare_legacy_installation

if [[ -f "${INSTALL_DIR}/veer" || -f "${INSTALL_DIR}/forward" || -f "${SERVICE_FILE}" || -f "${LEGACY_SERVICE_FILE}" ]]; then
    HAS_EXISTING_INSTALL=true
    HAS_EXISTING_PROGRAM=true
elif [[ -f "${INSTALL_DIR}/config.json" ]]; then
    # A config.json put there before the first installation.
    HAS_EXISTING_INSTALL=true
fi

SERVICE_RUNNING=false
if service_is_active "$SERVICE_NAME" 2>/dev/null; then
    PREVIOUS_SERVICE_NAME="$SERVICE_NAME"
    PREVIOUS_SERVICE_RUNNING=true
    SERVICE_RUNNING=true
elif service_is_active "$LEGACY_SERVICE_NAME" 2>/dev/null; then
    PREVIOUS_SERVICE_NAME="$LEGACY_SERVICE_NAME"
    PREVIOUS_SERVICE_RUNNING=true
    SERVICE_RUNNING=true
fi

if $SERVICE_RUNNING; then
    info "检测到运行中的 $(service_label "${PREVIOUS_SERVICE_NAME}")，将迁移或热更新到 $(service_label "${SERVICE_NAME}")（worker 与 kernel session 尽量不中断）"
elif $HAS_EXISTING_INSTALL; then
    info "检测到已有安装但服务当前未运行，将执行冷启动更新"
fi

# ---------- 写入新程序 ----------
# The new binary goes beside the old one while nothing has been changed yet:
# a full disk then stops the deployment here, and later it only takes its place.
mkdir -p "$INSTALL_DIR"
if ! install -m 755 "$BINARY_PATH" "$BINARY_STAGED_PATH"; then
    fail "写入新的 veer 失败（请检查 ${INSTALL_DIR} 的可用空间）；现有安装未改动"
fi

# ---------- 已安装插件兼容性 ----------
if $HAS_EXISTING_INSTALL; then
    info "检查已安装插件能否在新版本运行..."
    check_installed_plugins before
fi

# ---------- 部署文件 ----------
info "部署到 ${INSTALL_DIR}..."
secure_runtime_secret_files

if $HAS_EXISTING_INSTALL; then
    backup_existing_installation
fi

# The panel's address before this run, for the UFW step: nothing on a new
# installation. A run that fails before that step leaves the file, since the
# config.json it wrote no longer tells what UFW was opened for.
if [[ ! -f "$FIREWALL_PENDING_PATH" ]]; then
    previous_panel=""
    if $HAS_EXISTING_PROGRAM && [[ -f "${INSTALL_DIR}/config.json" ]]; then
        previous_panel="$(panel_address)" || fail "无法读取 ${INSTALL_DIR}/config.json；现有安装未改动"
    fi
    if ! printf '%s\n' "$previous_panel" > "$FIREWALL_PENDING_PATH"; then
        rm -f "$FIREWALL_PENDING_PATH"
        fail "写入 ${FIREWALL_PENDING_PATH} 失败（请检查可用空间）；现有安装未改动"
    fi
fi
read -r PREVIOUS_WEB_PORT PREVIOUS_WEB_BIND < "$FIREWALL_PENDING_PATH" || true

if [[ ! -f "${INSTALL_DIR}/config.json" ]]; then
    CONFIG_CREATED=true
    sync_config_file "${INSTALL_DIR}/config.json" "127.0.0.1"
    eval "$(load_config_runtime_values "${INSTALL_DIR}/config.json")"
    log_explicit_config_overrides
    ok "配置文件已生成，并写入完整默认项（令牌只保存 SHA-256）"
else
    sync_config_file "${INSTALL_DIR}/config.json" "127.0.0.1"
    eval "$(load_config_runtime_values "${INSTALL_DIR}/config.json")"
    log_explicit_config_overrides
    ok "配置文件已保留现有值，并补齐缺失默认项"
fi
forget_unknown_hashed_key
warn_short_remote_management_key
secure_runtime_secret_files

if [[ "${INSTALL_BUNDLED_PLUGINS}" == "1" || -n "${PLUGIN_UPGRADE_IDS}" ]]; then
    configure_plugin_install_dir
fi
plugin_install_failure=""
if ! install_bundled_plugins; then
    plugin_install_failure="bundled plugin 安装失败，现有插件与配置已恢复"
elif [[ "${PLUGIN_BUNDLE_APPLIED}" == "true" ]] && ! check_installed_plugins after; then
    restore_bundled_plugins
    plugin_install_failure="插件包中的插件仍无法在新版本运行，现有插件与配置已恢复"
fi
if [[ -n "${plugin_install_failure}" ]]; then
    if [[ "${CONFIG_BACKED_UP}" == "true" && -f "${CONFIG_BACKUP_PATH}" ]]; then
        rm -f "${INSTALL_DIR}/config.json"
        install -m 600 "${CONFIG_BACKUP_PATH}" "${INSTALL_DIR}/config.json"
    fi
    fail "${plugin_install_failure}"
fi

if [[ "$INSTALL_KERNEL_MODULE" == "1" ]]; then
    for module_release in "${KERNEL_MODULE_RELEASES[@]}"; do
        module_dest="${INSTALL_DIR}/kernel/${module_release}/veer_kfuncs.ko"
        mkdir -p "${module_dest%/*}"
        module_backed_up=false
        if [[ -f "$module_dest" ]]; then
            cp -f "$module_dest" "${module_dest}.rollback"
            module_backed_up=true
        fi
        KERNEL_MODULE_DESTS+=("$module_dest")
        KERNEL_MODULE_BACKUPS+=("$module_backed_up")
        install -o root -g root -m 644 "${SCRIPT_DIR}/kernel/${module_release}/veer_kfuncs.ko" "${module_dest}.next.$$"
        mv -f "${module_dest}.next.$$" "$module_dest"
    done
    ok "可选内核模块已部署（${KERNEL_MODULE_RELEASES[*]}），Veer 启动时验证能力并管理生命周期"
fi

mv -f "$BINARY_STAGED_PATH" "${INSTALL_DIR}/veer"

# DKMS builds a new kernel's module through this binary, and /usr/src keeps
# the source it falls back to: register the new binary's source.
if [[ -f "${INSTALL_DIR}/kernel/dkms.json" ]]; then
    if "${INSTALL_DIR}/veer" kfuncs dkms install --refresh --install-dir "${INSTALL_DIR}"; then
        ok "DKMS 登记与新二进制的模块源码一致"
    else
        warn "刷新 DKMS 登记失败；稍后执行 ${INSTALL_DIR}/veer kfuncs dkms install"
    fi
fi

API_READY_URL="$(compute_ready_url "$WEB_BIND" "$WEB_PORT")"
ok "文件部署完成"

# ---------- bpffs / 热更新状态目录 ----------
info "准备 bpffs 热更新状态目录..."
mkdir -p /sys/fs/bpf
if ! mountpoint -q /sys/fs/bpf; then
    mount -t bpf bpf /sys/fs/bpf
fi
mkdir -p "$BPF_STATE_DIR"
mkdir -p "$RUNTIME_STATE_DIR"
if [[ -L /run/netns || ( -e /run/netns && ! -d /run/netns ) ]]; then
    fail "/run/netns 必须是目录且不能是符号链接"
fi
mkdir -p /run/netns
ok "bpffs 状态目录已就绪: ${BPF_STATE_DIR}"

# ---------- 服务管理 ----------
info "配置 ${SERVICE_MANAGER} 服务..."
write_service_definition
validate_service_definition
prepare_selinux_labels
service_reload_manager
service_enable "$SERVICE_NAME"

if $SERVICE_RUNNING; then
    : > "$HOT_RESTART_MARKER"
    if [[ "${SKIP_HOT_RESTART_STATS}" == "1" ]]; then
        : > "$HOT_RESTART_SKIP_STATS_MARKER"
        info "本次热更新将跳过继承内核 stats_v4 统计表，流量统计会重新累计"
    else
        rm -f "$HOT_RESTART_SKIP_STATS_MARKER"
    fi
    if [[ "${PREVIOUS_SERVICE_NAME}" == "${SERVICE_NAME}" ]]; then
        if ! service_restart "$SERVICE_NAME"; then
            rollback_update "热重启命令失败，正在回滚"
        fi
    else
        if ! service_stop "${PREVIOUS_SERVICE_NAME}"; then
            rollback_update "停止旧服务失败，正在回滚"
        fi
        if ! service_start "$SERVICE_NAME"; then
            rollback_update "启动 Veer 服务失败，正在回滚"
        fi
    fi
else
    rm -f "$HOT_RESTART_SKIP_STATS_MARKER"
    if ! service_start "$SERVICE_NAME"; then
        if $HAS_EXISTING_INSTALL; then
            rollback_update "新版本启动命令失败，正在回滚"
        fi
        fail "服务启动失败；查看日志: $(service_log_hint "${SERVICE_NAME}")"
    fi
fi

info "等待服务通过 readyz 检查（超时 ${READY_TIMEOUT_SECONDS}s）..."
if wait_for_service_ready "${API_READY_URL}" "${READY_TIMEOUT_SECONDS}" "${SERVICE_NAME}"; then
    rm -f "$HOT_RESTART_MARKER"
    rm -f "$HOT_RESTART_SKIP_STATS_MARKER"
    if $SERVICE_RUNNING; then
        ok "服务已热更新并通过 readyz 检查"
    elif $HAS_EXISTING_INSTALL; then
        ok "已有安装已更新并通过 readyz 检查"
    else
        ok "服务启动成功并通过 readyz 检查"
    fi
else
    if $HAS_EXISTING_INSTALL; then
        rollback_update "新版本在 ${READY_TIMEOUT_SECONDS} 秒内未通过 readyz 检查，正在回滚"
    fi
    fail "服务在 ${READY_TIMEOUT_SECONDS} 秒内未通过 readyz 检查；查看日志: $(service_log_hint "${SERVICE_NAME}")"
fi

# ---------- 旧名称兼容入口 ----------
info "配置旧版路径与服务名兼容入口..."
if [[ -e "${INSTALL_DIR}/forward" || -L "${INSTALL_DIR}/forward" ]]; then
    rm -f "${INSTALL_DIR}/forward"
fi
ln -s "veer" "${INSTALL_DIR}/forward"
# The service is already healthy here, so a link problem only warns.
configure_cli_link

if [[ -f "${LEGACY_SERVICE_FILE}" && ! -L "${LEGACY_SERVICE_FILE}" ]]; then
    service_disable "${LEGACY_SERVICE_NAME}" >/dev/null 2>&1 || true
fi
rm -f "${LEGACY_SERVICE_FILE}"
ln -s "$(basename "${SERVICE_FILE}")" "${LEGACY_SERVICE_FILE}"

if [[ "${INSTALL_DIR}" == "${DEFAULT_INSTALL_DIR}" ]]; then
    if [[ ! -e "${LEGACY_INSTALL_DIR}" && ! -L "${LEGACY_INSTALL_DIR}" ]]; then
        ln -s "${DEFAULT_INSTALL_DIR}" "${LEGACY_INSTALL_DIR}"
    elif [[ -L "${LEGACY_INSTALL_DIR}" && "$(readlink -f "${LEGACY_INSTALL_DIR}")" != "$(readlink -f "${DEFAULT_INSTALL_DIR}")" ]]; then
        warn "${LEGACY_INSTALL_DIR} 已指向其他位置，未覆盖该路径"
    fi
fi
service_reload_manager
ok "兼容入口已就绪: ${INSTALL_DIR}/forward, $(service_label "${LEGACY_SERVICE_NAME}")"

# ---------- 防火墙 ----------
if ! is_loopback_bind "$WEB_BIND" && [[ "${WEB_TLS}" != "true" ]]; then
    warn "管理面 web_bind=${WEB_BIND} 使用明文 HTTP；可用 WEB_TLS=true 重新部署启用 HTTPS，或仅暴露到受信管理网/VPN、由前置代理终止 TLS"
fi
if command -v ufw &>/dev/null; then
    ufw_new=()
    ufw_failed_ports=""
    add_ufw_rule() {
        local port="$1"
        local comment="$2"
        if ufw allow "$port" comment "$comment" > /dev/null 2>&1; then
            return 0
        fi
        if [[ -n "$ufw_failed_ports" ]]; then
            ufw_failed_ports+="、"
        fi
        ufw_failed_ports+="$port"
        return 0
    }
    # An upgrade adds no rule: whoever closed one of these ports, or let only
    # some sources in, did so on purpose. Only a panel port that was not
    # reachable before is new to UFW.
    if is_loopback_bind "$WEB_BIND"; then
        info "检测到 web_bind=${WEB_BIND}，跳过放行管理端口 ${WEB_PORT}"
    elif [[ "$PREVIOUS_WEB_PORT" != "$WEB_PORT" ]] || is_loopback_bind "$PREVIOUS_WEB_BIND"; then
        add_ufw_rule "$WEB_PORT/tcp" "forward-web"
        ufw_new+=("${WEB_PORT}/tcp")
    fi
    if [[ -z "$PREVIOUS_WEB_PORT" ]]; then
        add_ufw_rule "80/tcp" "forward-http"
        add_ufw_rule "443/tcp" "forward-https"
        ufw_new+=("80/tcp" "443/tcp")
    fi
    if [[ -n "$ufw_failed_ports" ]]; then
        warn "部分 UFW 规则添加失败: ${ufw_failed_ports}；请手动检查并放行所需端口"
    elif (( ${#ufw_new[@]} > 0 )); then
        ok "UFW 规则已添加: ${ufw_new[*]}"
    fi
    if [[ -n "$PREVIOUS_WEB_PORT" ]]; then
        info "更新不改动已有的 UFW 规则；站点需要放行 TCP 80、443，可用 ufw status 查看"
    fi
    info "如启用 HTTP/3 (UDP 443)，请另行执行: ufw allow 443/udp"
elif command -v nft &>/dev/null || command -v iptables &>/dev/null; then
    if is_loopback_bind "$WEB_BIND"; then
        info "管理端口仅监听本地地址 ${WEB_BIND}，无需额外放行 ${WEB_PORT}"
        info "检测到 nftables/iptables，请手动放行 TCP 80、443"
    else
        info "检测到 nftables/iptables，请手动放行 TCP ${WEB_PORT}、80、443"
    fi
    info "如启用 HTTP/3 (UDP 443)，还需手动放行 UDP 443"
fi
rm -f "$FIREWALL_PENDING_PATH"

# ---------- 内核转发 ----------
SYSCTL_FILE="/etc/sysctl.d/99-veer.conf"
mkdir -p "$(dirname "${SYSCTL_FILE}")"
printf '%s\n' '# Managed by Veer deploy.sh' 'net.ipv4.ip_forward=1' > "${SYSCTL_FILE}"
chmod 644 "${SYSCTL_FILE}"
if [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]]; then
    sysctl -w net.ipv4.ip_forward=1 > /dev/null
    ok "IPv4 转发已开启 (已持久化)"
else
    ok "IPv4 转发已开启 (已持久化)"
fi

# ---------- 完成 ----------
echo ""
echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
echo -e "${GREEN}       Veer 部署完成${NC}"
echo -e "${GREEN}═══════════════════════════════════════════════${NC}"
echo ""
echo -e "  安装目录:  ${CYAN}${INSTALL_DIR}${NC}"
echo -e "  配置文件:  ${CYAN}${INSTALL_DIR}/config.json${NC}"
echo -e "  数据库:    ${CYAN}${INSTALL_DIR}/forward.db${NC}"
echo ""
PANEL_SCHEME="http"
if [[ "${WEB_TLS}" == "true" ]]; then
    PANEL_SCHEME="https"
fi
if [[ "${WEB_UI_ENABLED}" == "true" ]]; then
    if is_loopback_bind "$WEB_BIND"; then
        echo -e "  管理面板:  ${CYAN}${PANEL_SCHEME}://$(format_url_host "${WEB_BIND}"):${WEB_PORT}${NC}"
    elif [[ "${WEB_BIND}" == "0.0.0.0" || "${WEB_BIND}" == "::" ]]; then
        echo -e "  管理面板:  ${CYAN}${PANEL_SCHEME}://<服务器IP>:${WEB_PORT}${NC}"
    else
        echo -e "  管理面板:  ${CYAN}${PANEL_SCHEME}://$(format_url_host "${WEB_BIND}"):${WEB_PORT}${NC}"
    fi
else
    echo -e "  Web UI:    ${YELLOW}disabled${NC}"
    if [[ "${WEB_BIND}" == "0.0.0.0" || "${WEB_BIND}" == "::" ]]; then
        echo -e "  API Base:  ${CYAN}${PANEL_SCHEME}://<服务器IP>:${WEB_PORT}/api${NC}"
    else
        echo -e "  API Base:  ${CYAN}${PANEL_SCHEME}://$(format_url_host "${WEB_BIND}"):${WEB_PORT}/api${NC}"
    fi
fi
if [[ "${WEB_TLS}" == "true" ]]; then
    if PANEL_TLS_FINGERPRINT="$("${INSTALL_DIR}/veer" tls fingerprint --install-dir "${INSTALL_DIR}" 2>/dev/null)"; then
        echo -e "  证书指纹:  ${CYAN}SHA-256 ${PANEL_TLS_FINGERPRINT}${NC}"
        if [[ -z "$(grep -E '"web_tls_cert_file"[[:space:]]*:[[:space:]]*"[^"]+' "${INSTALL_DIR}/config.json" 2>/dev/null || true)" ]]; then
            echo -e "             ${YELLOW}自签证书：浏览器首次访问会提示不受信任，请核对指纹后继续${NC}"
        fi
    fi
fi
case ",${WEB_AUTH_REALMS}," in
    *,system,*)
        if [[ "${WEB_TLS}" == "true" ]] || is_loopback_bind "$WEB_BIND"; then
            echo -e "  网页登录:  ${CYAN}系统账户（root 或 sudo/wheel 组成员）或访问令牌${NC}"
        else
            echo -e "  网页登录:  ${CYAN}访问令牌；系统账户只能在本机或经 HTTPS 登录（WEB_TLS=true）${NC}"
        fi
        ;;
    *)
        echo -e "  网页登录:  ${CYAN}访问令牌${NC}（启用系统账户登录：WEB_AUTH_REALMS=system,token）"
        ;;
esac
echo -e "  就绪探针:  ${CYAN}${API_READY_URL}${NC}"
echo -e "  就绪超时:  ${CYAN}${READY_TIMEOUT_SECONDS}s${NC}"
if [[ "${CONFIG_BACKED_UP}" != "true" && -t 1 && -n "${API_KEY}" ]]; then
    echo -e "  API Key:   ${YELLOW}${API_KEY}${NC}"
    if [[ "${API_KEY_HASHED}" == "true" ]]; then
        echo -e "             ${YELLOW}config.json 只保存它的 SHA-256，密钥只显示这一次，请现在保存${NC}"
    fi
else
    echo -e "  API Key:   ${YELLOW}$(hidden_key_note)${NC}"
fi
echo ""
echo -e "  服务管理:"
if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
    echo -e "    查看状态:  ${CYAN}systemctl status ${SERVICE_NAME}${NC}"
    echo -e "    查看日志:  ${CYAN}journalctl -u ${SERVICE_NAME} -f${NC}"
    echo -e "    重启服务:  ${CYAN}systemctl restart ${SERVICE_NAME}${NC}"
    echo -e "    停止服务:  ${CYAN}systemctl stop ${SERVICE_NAME}${NC}"
else
    echo -e "    查看状态:  ${CYAN}rc-service ${SERVICE_NAME} status${NC}"
    echo -e "    查看日志:  ${CYAN}tail -f /var/log/${SERVICE_NAME}.log${NC}"
    echo -e "    重启服务:  ${CYAN}rc-service ${SERVICE_NAME} restart${NC}"
    echo -e "    停止服务:  ${CYAN}rc-service ${SERVICE_NAME} stop${NC}"
fi
echo ""
if [[ "${CLI_LINKED}" == "true" ]]; then
    CLI_COMMAND="veer"
else
    CLI_COMMAND="${INSTALL_DIR}/veer"
fi
echo -e "  命令行:"
echo -e "    命令帮助:  ${CYAN}${CLI_COMMAND} help${NC}"
echo -e "    内核模块:  ${CYAN}${CLI_COMMAND} kfuncs status${NC}"
echo ""
echo -e "  卸载:"
if [[ "${SERVICE_MANAGER}" == "systemd" ]]; then
    echo -e "    ${CYAN}systemctl stop ${SERVICE_NAME} && systemctl disable ${SERVICE_NAME}${NC}"
    echo -e "    ${CYAN}rm -f ${SERVICE_FILE} ${SERVICE_FILE%/*}/${SERVICE_NAME}-prepare.service ${LEGACY_SERVICE_FILE} ${SERVICE_BACKUP_PATH} ${LEGACY_SERVICE_BACKUP_PATH} && systemctl daemon-reload${NC}"
else
    echo -e "    ${CYAN}rc-service ${SERVICE_NAME} stop && rc-update del ${SERVICE_NAME} default${NC}"
    echo -e "    ${CYAN}rm -f ${SERVICE_FILE} ${LEGACY_SERVICE_FILE} ${SERVICE_BACKUP_PATH} ${LEGACY_SERVICE_BACKUP_PATH}${NC}"
fi
echo -e "    ${CYAN}rm -f ${SYSCTL_FILE}${NC}"
echo -e "    ${CYAN}rm -rf ${BPF_STATE_DIR} ${RUNTIME_STATE_DIR}${NC}"
echo -e "    ${CYAN}rm -rf ${INSTALL_DIR}${NC}"
if [[ "${CLI_LINKED}" == "true" ]]; then
    echo -e "    ${CYAN}rm -f ${CLI_LINK_PATH}${NC}"
fi
if [[ "${INSTALL_DIR}" == "${DEFAULT_INSTALL_DIR}" ]]; then
    echo -e "    ${CYAN}rm -f ${LEGACY_INSTALL_DIR}${NC}"
fi
echo ""
