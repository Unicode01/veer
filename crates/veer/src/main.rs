//! Port of main.go: the veer binary. Go set `main.buildNonce` with
//! `-ldflags -X main.buildNonce=<32 hex>` (release.sh); here it is the
//! `VEER_BUILD_NONCE` environment variable at build time
//! (`VEER_BUILD_NONCE=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n') cargo
//! build ...`). The rest of `veer version` comes from build.rs.

fn main() {
    veer_app::main(veer_app::BuildStamp {
        nonce: option_env!("VEER_BUILD_NONCE").unwrap_or_default().to_string(),
        toolchain: env!("VEER_RUST_VERSION").to_string(),
        module_version: env!("VEER_MODULE_VERSION").to_string(),
        revision: env!("VEER_VCS_REVISION").to_string(),
        modified: env!("VEER_VCS_MODIFIED") == "true",
        commit_time: env!("VEER_VCS_TIME").to_string(),
    });
}
