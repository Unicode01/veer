//! Port of internal/app/kernel_tc_egress_nat_new_linux.go.
//!
//! New egress NAT flows are opened by a program of their own, which the
//! dispatcher tail calls when it finds no flow for a packet. Probing for a
//! free NAT port is most of what the verifier walks on that path, so keeping
//! the probes out of the egress NAT program leaves it far from the
//! 1M-instruction limit. Plugins own the free slots of tc_prog_chain_v4, so
//! the program has a chain of its own, like the ICMP error translators.
//!
//! The install the reconcile runs is veer-ebpf's `chains::configure_tc`
//! (which `configure_tc_kernel_program_chain` calls); this module keeps
//! Go's names and its error texts for callers that install the chain alone.

use anyhow::{anyhow, Result};

use crate::kernel_runtime_linux::KernelCollectionPieces;

pub const KERNEL_TC_EGRESS_NAT_NEW_CHAIN_MAP_NAME: &str = "tc_egress_nat_new_chain_v4";
pub const KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME: &str = "forward_ingress_v4_egress_nat_new";
pub const TC_EGRESS_NAT_NEW_CHAIN_INDEX: u32 = 0;

/// Go `configureKernelTCEgressNATNewChain`: installs the program that opens
/// egress NAT flows. Without it, an egress NAT rule passes no new flow.
pub fn configure_kernel_tc_egress_nat_new_chain(pieces: &KernelCollectionPieces<'_>) -> Result<()> {
    let (Some(chain), Some(prog)) = (pieces.egress_nat_new_chain_v4, pieces.forward_egress_nat_new_prog) else {
        return Err(anyhow!("tc object is missing the egress NAT new-flow program ({KERNEL_FORWARD_EGRESS_NAT_NEW_PROGRAM_NAME})"));
    };
    chain
        .put_fd(TC_EGRESS_NAT_NEW_CHAIN_INDEX, prog.fd())
        .map_err(|err| anyhow::Error::from(err).context("install tc IPv4 egress NAT new-flow tail-call target"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_pieces_are_reported_like_go() {
        let err = configure_kernel_tc_egress_nat_new_chain(&KernelCollectionPieces::default()).unwrap_err();
        assert_eq!(format!("{err:#}"), "tc object is missing the egress NAT new-flow program (forward_ingress_v4_egress_nat_new)");
    }
}
