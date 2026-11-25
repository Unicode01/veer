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
unset _riir_dir
