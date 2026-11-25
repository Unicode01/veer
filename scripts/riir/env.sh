# Source this in Git Bash before building the Rust rewrite on the Windows host:
#   source scripts/riir/env.sh
# It loads the Rust toolchain (cargo, zig, cargo-zigbuild) and uses zig as the
# C compiler for Windows-host builds (rusqlite's bundled SQLite needs one;
# there is no gcc here). Linux targets go through cargo zigbuild as before.
# For local development and tests only: CRATE_CC_NO_DEFAULTS also drops
# cc-rs optimisation flags. Release builds (CI, release.sh) do not source it.
source /d/DevTools/rustenv.sh
_riir_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -W 2>/dev/null || pwd)"
export CC_x86_64_pc_windows_gnu="$_riir_dir/zig-cc.cmd"
export AR_x86_64_pc_windows_gnu="$_riir_dir/zig-ar.cmd"
# cc-rs would add --target=x86_64-pc-windows-gnu, which zig does not parse;
# the wrapper passes zig its own -target instead.
export CRATE_CC_NO_DEFAULTS=1
# windows-sys 0.61 (socket2, tokio) links through raw-dylib, which needs a
# dlltool on windows-gnu; zig ships llvm-dlltool.
export CARGO_TARGET_X86_64_PC_WINDOWS_GNU_RUSTFLAGS="-C dlltool=$_riir_dir/zig-dlltool.cmd"
unset _riir_dir
# Windows-host tests: run them with zig (lld) as the linker. With the
# toolchain's GNU ld, a test binary that links raw-dylib imports (made by zig
# dlltool) next to windows-targets' import libraries for the same DLL -
# tokio net/process/signal, socket2 with parking_lot, cap-std - crashes
# before main (STATUS_ACCESS_VIOLATION). Binaries land under
# $CARGO_TARGET_DIR/x86_64-pc-windows-gnu.
riir_test() { cargo-zigbuild test --target x86_64-pc-windows-gnu "$@"; }
