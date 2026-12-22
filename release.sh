#!/usr/bin/env bash
#
# Veer - 交叉编译构建脚本
#
# 用法:
#   ./release.sh              # 编译所有架构 (amd64 + arm64)
#   ./release.sh amd64        # 仅编译 amd64
#   ./release.sh arm64        # 仅编译 arm64
#
# 产物直接输出到项目根目录:
#   veer-linux-amd64
#   veer-linux-arm64
#   veer-plugins.tar.gz (VEER_BUILD_PLUGIN_BUNDLE=0 时不生成)
#   veer-plugin-sdk.tar.gz (VEER_BUILD_PLUGIN_SDK=0 时不生成)
#
# 工具链: veer 与原生插件都由 Rust 编译，需要 Rust (cargo、rustc，以及各架构的 rustup
# 目标 <arch>-unknown-linux-musl 与 <arch>-unknown-linux-gnu)、cargo-zigbuild 与 zig；
# eBPF 对象需要 clang。不再需要 Go。
#   veer-linux-<arch>: cargo zigbuild --release --target <arch>-unknown-linux-musl -p veer，
#     静态链接的 musl 二进制，embed 该架构 glibc/musl 两份插件 worker 与 eBPF 对象
#   每个架构编译 glibc (2.17) / musl 两份插件 worker 和 bundled 插件的 lib/<triple>/*.so
# 没有 cargo-zigbuild 时只能编译本机架构，且需 VEER_BUILD_PLUGIN_BUNDLE=0: veer 按本机
# 工具链编译 (链接本机 libc，不是静态二进制)，只带本机 glibc worker。
# 编译输出在 CARGO_TARGET_DIR (默认 ./target)。
#
# 构建标识: 每个二进制编译时生成随机 VEER_BUILD_NONCE (16 字节 hex，即 Go 版本的
# -X main.buildNonce)；版本号由 crates/veer/build.rs 从 git 读取，干净的 tag 检出上
# `veer version` 第一行是 "veer <tag>" (v0.x/v1.x tag)。
#
# 可选内核扩展:
#   VEER_KFUNCS_SUPPORT=1      二进制带 veer_kfuncs 支持，不编译 .ko（发布构建使用）
#   VEER_BUILD_KERNEL_MODULE=1 另外为本机内核编译 kernel/<release>/veer_kfuncs.ko
#
# 部署: 将 veer-linux-<arch>、deploy.sh 和 config.example.json 一起传到服务器执行即可
# 注意: eBPF tc/xdp 对象会先在本地编译并 embed 进 veer 二进制，部署时无需额外携带 .o 文件
#
set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
RED='\033[0;31m'
NC='\033[0m'

info() { echo -e "${CYAN}[INFO]${NC}  $*"; }
ok()   { echo -e "${GREEN}[OK]${NC}    $*"; }
fail() { echo -e "${RED}[FAIL]${NC}  $*"; exit 1; }

run_with_retry() {
    local attempts="$1"
    local delay_seconds="$2"
    local description="$3"
    shift 3

    local try=1
    local exit_code=0
    while true; do
        if "$@"; then
            return 0
        else
            exit_code=$?
        fi

        if (( try >= attempts )); then
            fail "${description} 失败，已重试 ${attempts} 次 (exit=${exit_code})"
        fi

        info "${description} 失败 (exit=${exit_code})，${delay_seconds}s 后重试 (${try}/${attempts})"
        sleep "${delay_seconds}"
        try=$((try + 1))
    done
}

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
EBPF_DIR="${PROJECT_DIR}/internal/app/ebpf"
EBPF_INC="${EBPF_DIR}/include"
EBPF_TC_SRC="${EBPF_DIR}/forward-tc-bpf.c"
EBPF_TC_OBJ="${EBPF_DIR}/forward-tc-bpf.o"
EBPF_XDP_SRC="${EBPF_DIR}/forward-xdp-bpf.c"
EBPF_XDP_OBJ="${EBPF_DIR}/forward-xdp-bpf.o"
EBPF_PLUGIN_XDP_SRC="${EBPF_DIR}/plugin-xdp-dispatcher-bpf.c"
EBPF_PLUGIN_XDP_OBJ="${EBPF_DIR}/plugin-xdp-dispatcher-bpf.o"
EBPF_DROP_WATCH_SRC="${EBPF_DIR}/drop-watch-bpf.c"
EBPF_DROP_WATCH_OBJ="${EBPF_DIR}/drop-watch-bpf.o"
BPF_CLANG="${BPF_CLANG:-clang}"
BPF_EXTRA_CFLAGS="${BPF_EXTRA_CFLAGS:-}"
# BPF v1, as the objects are verified; see scripts/build-ebpf.sh.
BPF_CPU="${BPF_CPU:-v1}"
BUILD_PLUGIN_BUNDLE="${VEER_BUILD_PLUGIN_BUNDLE:-1}"
BUILD_PLUGIN_SDK="${VEER_BUILD_PLUGIN_SDK:-1}"
BUILD_KERNEL_MODULE="${VEER_BUILD_KERNEL_MODULE:-0}"
# A module only loads into a binary that embeds its probes, so building one
# implies support. Published releases enable support alone: the .ko must match
# each host's kernel and is built there with `veer kfuncs build`.
KFUNCS_SUPPORT="${VEER_KFUNCS_SUPPORT:-${BUILD_KERNEL_MODULE}}"
CARGO_FEATURES=()
case "$BUILD_KERNEL_MODULE" in
    0|1) ;;
    *) fail "VEER_BUILD_KERNEL_MODULE 仅支持 0 或 1" ;;
esac
case "$KFUNCS_SUPPORT" in
    0|1) ;;
    *) fail "VEER_KFUNCS_SUPPORT 仅支持 0 或 1" ;;
esac
if [[ "$BUILD_KERNEL_MODULE" == "1" && "$KFUNCS_SUPPORT" != "1" ]]; then
    fail "VEER_BUILD_KERNEL_MODULE=1 需要 VEER_KFUNCS_SUPPORT=1"
fi
if [[ "$BUILD_KERNEL_MODULE" == "1" ]]; then
    sh "${PROJECT_DIR}/scripts/build-kernel-module.sh"
elif [[ "$KFUNCS_SUPPORT" == "1" ]]; then
    sh "${PROJECT_DIR}/scripts/build-kfuncs-probes.sh"
fi
if [[ "$KFUNCS_SUPPORT" == "1" ]]; then
    # Go's -tags veer_kfuncs.
    CARGO_FEATURES=(--features veer_kfuncs)
fi
# Debian 5.10 rejects the TC object emitted at -O1 with a 9-frame verifier stack.
# -O2 produces verifier-safe subprog layout without changing the source inputs.
BPF_OLEVEL="${BPF_OLEVEL:-2}"

case "${BUILD_PLUGIN_BUNDLE}" in
    0|1)
        ;;
    *)
        fail "VEER_BUILD_PLUGIN_BUNDLE 仅支持 0 或 1，当前值: ${BUILD_PLUGIN_BUNDLE}"
        ;;
esac

case "${BUILD_PLUGIN_SDK}" in
    0|1)
        ;;
    *)
        fail "VEER_BUILD_PLUGIN_SDK 仅支持 0 或 1，当前值: ${BUILD_PLUGIN_SDK}"
        ;;
esac

if ! command -v "${BPF_CLANG}" &>/dev/null; then
    fail "未找到 clang，无法编译 Veer TC/XDP 与插件 XDP Dispatcher eBPF object"
fi
ok "Clang: $("${BPF_CLANG}" --version | head -n 1)"

# shellcheck source=scripts/rust-env.sh
. "${PROJECT_DIR}/scripts/rust-env.sh"
if ! command -v cargo &>/dev/null; then
    fail "未找到 cargo，请先安装 Rust：veer、插件 worker 与 bundled 原生插件都由 Rust 编译 (另需 cargo-zigbuild 与 zig)"
fi
ok "Cargo: $(cargo --version)"
ok "Rustc: $(rustc --version)"
HAVE_ZIGBUILD=0
if command -v cargo-zigbuild &>/dev/null; then
    HAVE_ZIGBUILD=1
fi
# Where cargo puts its output (scripts/build-native-plugins.sh agrees).
TARGET_DIR="${CARGO_TARGET_DIR:-${PROJECT_DIR}/target}"
[[ "${TARGET_DIR}" == /* ]] || TARGET_DIR="${PROJECT_DIR}/${TARGET_DIR}"
info "Cargo 输出目录: ${TARGET_DIR}"

# ---------- 目标架构 ----------
TARGETS=()
if [[ $# -gt 0 ]]; then
    for arg in "$@"; do
        case "$arg" in
            amd64|arm64) TARGETS+=("$arg") ;;
            *) fail "不支持的架构: $arg (可选: amd64, arm64)" ;;
        esac
    done
else
    TARGETS=("amd64" "arm64")
fi

cd "$PROJECT_DIR"
[[ -f "Cargo.lock" ]] || fail "Cargo.lock 未找到，请在项目根目录运行"

# The static veer binary of each architecture.
daemon_rust_target() {
    case "$1" in
        amd64) echo x86_64-unknown-linux-musl ;;
        arm64) echo aarch64-unknown-linux-musl ;;
    esac
}
case "$(uname -m)" in
    x86_64|amd64) HOST_ARCH=amd64 ;;
    aarch64|arm64) HOST_ARCH=arm64 ;;
    *) HOST_ARCH= ;;
esac
# The zig cargo-zigbuild runs, in its order: CARGO_ZIGBUILD_ZIG_COMMAND,
# the ziglang Python package, zig on PATH.
zigbuild_zig_version() {
    if [[ -n "${CARGO_ZIGBUILD_ZIG_COMMAND:-}" ]]; then
        # shellcheck disable=SC2086 # cargo-zigbuild splits the arguments too
        "${CARGO_ZIGBUILD_ZIG_COMMAND}" ${CARGO_ZIGBUILD_ZIG_COMMAND_ARGS:-} version 2>/dev/null && return
    fi
    "${CARGO_ZIGBUILD_PYTHON_PATH:-python3}" -m ziglang version 2>/dev/null && return
    "${CARGO_ZIGBUILD_ZIG_PATH:-zig}" version 2>/dev/null
}
if [[ "$HAVE_ZIGBUILD" == "1" ]]; then
    ok "cargo-zigbuild: $(command -v cargo-zigbuild)"
    # The static veer gets its C library, malloc included, from zig. From
    # zig 0.16 that malloc is Zig's SmpAllocator instead of musl's, and the
    # daemon's memory grows under churn with it (docs/riir/phase5.md §11):
    # veer is built with zig 0.15, as bootstrap.sh pins.
    ZIG_VERSION="$(zigbuild_zig_version || true)"
    case "${ZIG_VERSION}" in
        0.15.*) ok "zig: ${ZIG_VERSION}" ;;
        *) fail "zig ${ZIG_VERSION:-未找到}: veer 需要 zig 0.15.x (pip install ziglang==0.15.2)；zig 0.16 起它的 libc 不再用 musl 的 malloc (docs/riir/phase5.md §11)" ;;
    esac
    RUST_SYSROOT="$(rustc --print sysroot 2>/dev/null || true)"
    for ARCH in "${TARGETS[@]}"; do
        target="$(daemon_rust_target "$ARCH")"
        if [[ -n "${RUST_SYSROOT}" && ! -d "${RUST_SYSROOT}/lib/rustlib/${target}" ]]; then
            fail "缺少 Rust 目标 ${target}，无法编译 linux/${ARCH} (rustup target add ${target})"
        fi
    done
else
    for ARCH in "${TARGETS[@]}"; do
        if [[ "$ARCH" != "$HOST_ARCH" ]]; then
            fail "未找到 cargo-zigbuild，无法交叉编译 linux/${ARCH} (pip install ziglang==0.15.2 cargo-zigbuild)"
        fi
    done
    info "未找到 cargo-zigbuild: veer 按本机工具链编译，链接本机 libc，不是静态二进制 (pip install ziglang==0.15.2 cargo-zigbuild)"
fi

info "下载依赖..."
run_with_retry 3 3 "下载 Rust 依赖" cargo fetch --locked

[[ -f "${EBPF_TC_SRC}" ]] || fail "eBPF 源文件未找到: ${EBPF_TC_SRC}"
[[ -f "${EBPF_XDP_SRC}" ]] || fail "eBPF 源文件未找到: ${EBPF_XDP_SRC}"
[[ -f "${EBPF_PLUGIN_XDP_SRC}" ]] || fail "eBPF 源文件未找到: ${EBPF_PLUGIN_XDP_SRC}"
[[ -f "${EBPF_DROP_WATCH_SRC}" ]] || fail "eBPF 源文件未找到: ${EBPF_DROP_WATCH_SRC}"

find_multiarch_include() {
    local candidate=""

    if command -v dpkg-architecture &>/dev/null; then
        candidate="$(dpkg-architecture -qDEB_HOST_MULTIARCH 2>/dev/null || true)"
        if [[ -n "${candidate}" && -d "/usr/include/${candidate}" ]]; then
            echo "/usr/include/${candidate}"
            return 0
        fi
    fi

    if command -v gcc &>/dev/null; then
        candidate="$(gcc -print-multiarch 2>/dev/null || true)"
        if [[ -n "${candidate}" && -d "/usr/include/${candidate}" ]]; then
            echo "/usr/include/${candidate}"
            return 0
        fi
    fi

    if [[ -d "/usr/include/$(uname -m)-linux-gnu" ]]; then
        echo "/usr/include/$(uname -m)-linux-gnu"
        return 0
    fi

    return 1
}

BPF_CFLAGS=(
    "-O${BPF_OLEVEL}"
    -g
    -target bpf
    -mcpu="${BPF_CPU}"
    -I"${EBPF_INC}"
)

if MULTIARCH_INC="$(find_multiarch_include)"; then
    BPF_CFLAGS+=(-I"${MULTIARCH_INC}")
    info "检测到多架构头文件目录: ${MULTIARCH_INC}"
else
    info "未检测到多架构头文件目录，若编译报 asm/*.h 缺失，请安装 linux-libc-dev/kernel-headers 或设置 BPF_EXTRA_CFLAGS"
fi

if [[ -n "${BPF_EXTRA_CFLAGS}" ]]; then
    # shellcheck disable=SC2206
    EXTRA_FLAGS=( ${BPF_EXTRA_CFLAGS} )
    BPF_CFLAGS+=("${EXTRA_FLAGS[@]}")
fi

info "eBPF clang 优化级别: -O${BPF_OLEVEL}"
compile_bpf_object() {
    local src="$1"
    local obj="$2"
    local label="$3"
    shift 3
    info "编译 ${label} eBPF 对象..."
    if ! "${BPF_CLANG}" "${BPF_CFLAGS[@]}" "$@" -c "${src}" -o "${obj}"; then
        fail "eBPF 编译失败；Debian/Ubuntu 通常需要 linux-libc-dev，RHEL/AlmaLinux/CentOS 通常需要 kernel-headers，必要时可通过 BPF_EXTRA_CFLAGS 追加头文件路径"
    fi
    if command -v llvm-strip &>/dev/null; then
        llvm-strip -g "${obj}" || true
    fi
    ok "${label} eBPF => ${obj}"
}

compile_bpf_object "${EBPF_TC_SRC}" "${EBPF_TC_OBJ}" "tc"
compile_bpf_object "${EBPF_XDP_SRC}" "${EBPF_XDP_OBJ}" "xdp"
compile_bpf_object "${EBPF_PLUGIN_XDP_SRC}" "${EBPF_PLUGIN_XDP_OBJ}" "plugin-xdp-dispatcher"
compile_bpf_object "${EBPF_DROP_WATCH_SRC}" "${EBPF_DROP_WATCH_OBJ}" "drop-watch"

# ---------- native plugins ----------
# Each binary embeds the plugin worker of its architecture (glibc and musl);
# the plugin bundle carries every library build.
native_triples_for_arch() {
    case "$1" in
        amd64) echo "x86_64-linux-gnu x86_64-linux-musl" ;;
        arm64) echo "aarch64-linux-gnu aarch64-linux-musl" ;;
    esac
}
NATIVE_TRIPLES=()
if [[ "$HAVE_ZIGBUILD" == "1" ]]; then
    for ARCH in "${TARGETS[@]}"; do
        read -r -a arch_triples <<<"$(native_triples_for_arch "$ARCH")"
        NATIVE_TRIPLES+=("${arch_triples[@]}")
    done
else
    # Without cargo-zigbuild only this host's glibc target builds.
    for ARCH in "${TARGETS[@]}"; do
        if [[ "$ARCH" == "$HOST_ARCH" ]]; then
            read -r -a arch_triples <<<"$(native_triples_for_arch "$ARCH")"
            NATIVE_TRIPLES+=("${arch_triples[0]}")
        fi
    done
    if [[ "${BUILD_PLUGIN_BUNDLE}" == "1" ]]; then
        fail "未找到 cargo-zigbuild，无法为 ${TARGETS[*]} 编译 glibc/musl 原生插件 (pip install ziglang==0.15.2 cargo-zigbuild)；只构建核心可设 VEER_BUILD_PLUGIN_BUNDLE=0"
    fi
fi
rm -rf "${PROJECT_DIR}"/internal/app/pluginworker/*/
if [[ "${#NATIVE_TRIPLES[@]}" -gt 0 ]]; then
    info "编译原生插件与插件 worker: ${NATIVE_TRIPLES[*]}"
    bash "${PROJECT_DIR}/scripts/build-native-plugins.sh" "${NATIVE_TRIPLES[@]}"
    ok "原生插件与插件 worker 已编译"
else
    info "跳过插件 worker: 没有能编译目标平台的 Rust 工具链，这个二进制不能运行任何插件 (需要 cargo、cargo-zigbuild 与 zig)"
fi

# ---------- 发布前检查 ----------
# crates/veer/tests/release_checks.rs (Go's TestEmbeddedKernelMapABIs and
# TestBundledStablePluginCatalogIsValid), built for this host with veer-app
# as a library: the build scripts/verify-plugin-manifests.sh shares. They
# run after the workers are built, which veer-app embeds as well.
# That build is the dev profile; without debug info and incremental state a
# source bootstrap's repository peaks at 1.7 GB instead of about 4.5 (its
# work directory may be a small tmpfs). The release build above uses the
# release profile, which these settings do not touch.
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
run_release_check() {
    local name="$1"
    local passed="$2"
    if [[ "$(uname -s)" != Linux ]]; then
        info "跳过 ${name}: 只能在 Linux 主机上运行"
        return 0
    fi
    VEER_EBPF_OBJECT_DIR="${EBPF_DIR}" cargo test --locked -p veer --test release_checks -- --ignored --exact "linux::${name}"
    ok "${passed}"
}

info "校验 eBPF map ABI..."
run_release_check embedded_kernel_map_abis "eBPF map ABI 与 Rust 编码一致"

# ---------- bundled plugins ----------
PLUGIN_BUNDLE="${PROJECT_DIR}/veer-plugins.tar.gz"
rm -f "${PLUGIN_BUNDLE}"
if [[ "${BUILD_PLUGIN_BUNDLE}" == "1" ]]; then
    info "编译 bundled plugin eBPF 对象..."
    sh "${PROJECT_DIR}/scripts/build-plugin-ebpf.sh"
    VEER_EBPF_OBJECT_DIR="${EBPF_DIR}" sh "${PROJECT_DIR}/scripts/verify-plugin-manifests.sh"
    run_release_check bundled_stable_plugin_catalog_is_valid "stable bundled 插件均可加载"
    VEER_EBPF_OBJECT_DIR="${EBPF_DIR}" VEER_PLUGIN_PACKAGE_SKIP_BUILD=1 sh "${PROJECT_DIR}/scripts/package-plugins.sh"
    tar -C "${PROJECT_DIR}/dist" -czf "${PLUGIN_BUNDLE}" plugins
    ok "bundled plugins => veer-plugins.tar.gz"
else
    info "跳过 bundled plugin 构建"
fi

# ---------- plugin SDK ----------
PLUGIN_SDK_BUNDLE="${PROJECT_DIR}/veer-plugin-sdk.tar.gz"
rm -f "${PLUGIN_SDK_BUNDLE}"
if [[ "${BUILD_PLUGIN_SDK}" == "1" ]]; then
    sh "${PROJECT_DIR}/scripts/package-plugin-sdk.sh"
    ok "plugin SDK => veer-plugin-sdk.tar.gz"
else
    info "跳过 plugin SDK 构建"
fi

# ---------- 编译 ----------
# crates/veer-app/build.rs embeds the eBPF objects compiled above and the
# plugin workers of the target's architecture (gnu and musl) that
# build-native-plugins.sh placed under internal/app/pluginworker/.
# --remap-path-prefix keeps the build paths out of the binary (Go's -trimpath).
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
RELEASE_RUSTFLAGS="--remap-path-prefix=${PROJECT_DIR}=veer --remap-path-prefix=${CARGO_HOME_DIR}=cargo"
for ARCH in "${TARGETS[@]}"; do
    OUT="${PROJECT_DIR}/veer-linux-${ARCH}"
    info "编译 linux/${ARCH}..."

    NONCE=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
    if [[ "$HAVE_ZIGBUILD" == "1" ]]; then
        target="$(daemon_rust_target "$ARCH")"
        VEER_BUILD_NONCE="${NONCE}" VEER_EBPF_OBJECT_DIR="${EBPF_DIR}" RUSTFLAGS="${RELEASE_RUSTFLAGS} ${RUSTFLAGS:-}" \
            cargo zigbuild --locked --release --target "$target" -p veer "${CARGO_FEATURES[@]}"
        BUILT="${TARGET_DIR}/${target}/release/veer"
    else
        VEER_BUILD_NONCE="${NONCE}" VEER_EBPF_OBJECT_DIR="${EBPF_DIR}" RUSTFLAGS="${RELEASE_RUSTFLAGS} ${RUSTFLAGS:-}" \
            cargo build --locked --release -p veer "${CARGO_FEATURES[@]}"
        BUILT="${TARGET_DIR}/release/veer"
    fi
    install -m 0755 "${BUILT}" "$OUT"

    SIZE=$(du -h "$OUT" | cut -f1)
    ok "linux/${ARCH} => veer-linux-${ARCH} (${SIZE})"
done

echo ""
echo -e "${GREEN}构建完成。部署方法:${NC}"
echo ""
for ARCH in "${TARGETS[@]}"; do
    echo "  scp veer-linux-${ARCH} deploy.sh config.example.json root@server:/tmp/"
done
if [[ "$BUILD_KERNEL_MODULE" == "1" ]]; then
    echo "  # 同时上传 kernel/$(uname -r)/veer_kfuncs.ko，使用 VEER_INSTALL_KERNEL_MODULE=1 部署"
elif [[ "$KFUNCS_SUPPORT" == "1" ]]; then
    echo "  # 内核扩展: 在目标机执行 ./veer-linux-<arch> kfuncs build --install-dir . 后，用 VEER_INSTALL_KERNEL_MODULE=1 部署"
fi
echo "  ssh root@server 'cd /tmp && chmod +x deploy.sh && ./deploy.sh'"
if [[ "${BUILD_PLUGIN_BUNDLE}" == "1" ]]; then
    echo "  # 可选插件: 额外上传 veer-plugins.tar.gz，并设置 VEER_INSTALL_PLUGINS=1"
fi
if [[ "${BUILD_PLUGIN_SDK}" == "1" ]]; then
    echo "  # 插件开发 SDK: veer-plugin-sdk.tar.gz"
fi
echo ""
