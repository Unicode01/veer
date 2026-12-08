//! Tail-call targets the Go daemon installs after loading a collection:
//! configureTCKernelProgramChain (with its egress NAT, ICMP error and
//! fragment chains) and configureXDPProgramChain. The app ports these with
//! its own program lookups; the parity driver and tests use this copy.

use crate::collection::Collection;
use crate::error::Result;

/// tc_prog_chain_v4 slots (kernel_runtime_linux.go tcProgramChainIndexV4*).
pub const TC_PROG_CHAIN_V4: &[(u32, &str)] = &[
    (0, "forward_ingress_v4_transparent"),
    (1, "forward_ingress_v4_fullnat"),
    (2, "forward_ingress_v4_egress_nat"),
    (3, "reply_ingress_v4_transparent"),
    (4, "reply_ingress_v4_fullnat"),
    (5, "forward_ingress_v4_fullnat_existing"),
    (6, "forward_ingress_v4_fullnat_new"),
];

/// The plugin pipeline slots, installed when the pipeline is on.
pub const TC_PROG_CHAIN_V4_PIPELINE: &[(u32, &str)] = &[
    (7, "forward_ingress_v4_core"),
    (8, "forward_ingress_v4_plugin_continue"),
    (9, "forward_ingress_v4_plugin_post_lookup_continue"),
    (77, "forward_ingress_v4_plugin_post_apply_continue"),
    (26, "reply_ingress_v4_core"),
    (27, "reply_ingress_v4_plugin_continue"),
    (28, "reply_ingress_v4_plugin_post_reply_continue"),
    (78, "reply_ingress_v4_plugin_post_apply_continue"),
];

/// xdp_prog_chain slots of the XDP core object.
pub const XDP_PROG_CHAIN: &[(u32, &str)] = &[
    (0, "forward_xdp_v4"),
    (1, "forward_xdp_v6"),
    (2, "forward_xdp_v4_transparent"),
    (3, "forward_xdp_v4_fullnat_forward"),
    (4, "forward_xdp_v4_fullnat_reply"),
    (5, "forward_xdp_v6_fullnat_forward"),
    (6, "forward_xdp_v6_fullnat_reply"),
];

/// The dispatcher's continue slot (kernelXDPPluginContinueSlot).
pub const XDP_PLUGIN_CONTINUE_SLOT: u32 = 7;

fn install(coll: &Collection, map: &str, slots: &[(u32, &str)]) -> Result<usize> {
    let chain = coll.require_map(map)?;
    for (slot, program) in slots {
        let prog = coll.require_program(program)?;
        chain.put_fd(*slot, prog.fd()).map_err(|e| e.context(format!("install {program} at {map}[{slot}]")))?;
    }
    Ok(slots.len())
}

/// configureTCKernelProgramChain(pieces, pluginPipeline). Returns the number
/// of tail-call targets installed.
pub fn configure_tc(coll: &Collection, plugin_pipeline: bool) -> Result<usize> {
    let mut installed = install(coll, "tc_prog_chain_v4", TC_PROG_CHAIN_V4)?;
    installed += install(coll, "tc_egress_nat_new_chain_v4", &[(0, "forward_ingress_v4_egress_nat_new")])?;
    if plugin_pipeline {
        installed += install(coll, "tc_prog_chain_v4", TC_PROG_CHAIN_V4_PIPELINE)?;
    }
    if coll.maps.contains_key("tc_icmp_error_chain_v4") {
        installed += install(coll, "tc_icmp_error_chain_v4", &[(0, "icmp_error_forward_v4"), (1, "icmp_error_reply_v4")])?;
    }
    if coll.maps.contains_key("tc_fragment_chain_v4") {
        installed += install(coll, "tc_fragment_chain_v4", &[(0, "fragment_forward_v4"), (1, "fragment_reply_v4")])?;
    }
    Ok(installed)
}

/// configureXDPProgramChain.
pub fn configure_xdp(coll: &Collection) -> Result<usize> {
    install(coll, "xdp_prog_chain", XDP_PROG_CHAIN)
}

/// configureTCFlowMigrationState / configureXDPFlowMigrationState.
pub fn set_flow_migration_state(coll: &Collection, map: &str, flags: u32) -> Result<()> {
    coll.require_map(map)?.put(&0u32, &flags).map_err(|e| e.context(format!("update {map}")))
}
