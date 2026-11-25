//! Port of internal/app/kernel_tc_fragment_linux.go.
//!
//! Only the first fragment of an IPv4 datagram carries the ports the NAT
//! translates by. The core translates it like any packet and records in
//! tc_fragments_v4 where it went; the IPv4 parsers reject the later
//! fragments, and the core hands them to fragment_forward_v4 (on the hooks
//! where LAN hosts send) or fragment_reply_v4 (on the hooks where replies
//! arrive), which give them the same addresses and send them the same way.
//!
//! The install the reconcile runs is veer-ebpf's `chains::configure_tc`;
//! this module keeps Go's names, the map mirrors and the error texts.

use anyhow::Result;

use crate::kernel_runtime_linux::KernelCollectionPieces;

pub const KERNEL_TC_FRAGMENT_CHAIN_MAP_NAME: &str = "tc_fragment_chain_v4";
pub const KERNEL_TC_FRAGMENTS_MAP_NAME: &str = "tc_fragments_v4";
pub const KERNEL_FRAGMENT_FORWARD_PROGRAM_NAME: &str = "fragment_forward_v4";
pub const KERNEL_FRAGMENT_REPLY_PROGRAM_NAME: &str = "fragment_reply_v4";
pub const TC_FRAGMENT_CHAIN_INDEX_FORWARD: u32 = 0;
pub const TC_FRAGMENT_CHAIN_INDEX_REPLY: u32 = 1;

veer_ebpf::pod! {
    /// Go `tcFragmentKeyV4` (struct tc_fragment_key_v4, 16 bytes): the later
    /// fragments of a datagram as they arrive, addresses and IP ID in
    /// network byte order.
    #[derive(Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub struct TcFragmentKeyV4 {
        pub if_index: u32,
        pub src_addr: u32,
        pub dst_addr: u32,
        pub id: u16,
        pub proto: u8,
        pub pad: u8,
    }
}

veer_ebpf::pod! {
    /// Go `tcFragmentValueV4` (struct tc_fragment_value_v4, 24 bytes): where
    /// the first fragment went, addresses in host byte order.
    #[derive(Debug, PartialEq, Eq, Hash)]
    pub struct TcFragmentValueV4 {
        pub expires_ns: u64,
        pub out_if_index: u32,
        pub src_addr: u32,
        pub dst_addr: u32,
        pub action: u32,
    }
}

/// Go `configureKernelTCFragmentChain`: installs the later-fragment
/// programs. An object built before them has no chain, and those fragments
/// keep passing to the stack.
pub fn configure_kernel_tc_fragment_chain(pieces: &KernelCollectionPieces<'_>) -> Result<()> {
    let (Some(chain), Some(forward), Some(reply)) = (pieces.fragment_chain_v4, pieces.fragment_forward_prog, pieces.fragment_reply_prog)
    else {
        return Ok(());
    };
    chain
        .put_fd(TC_FRAGMENT_CHAIN_INDEX_FORWARD, forward.fd())
        .map_err(|err| anyhow::Error::from(err).context("install tc IPv4 later-fragment forward program"))?;
    chain
        .put_fd(TC_FRAGMENT_CHAIN_INDEX_REPLY, reply.fd())
        .map_err(|err| anyhow::Error::from(err).context("install tc IPv4 later-fragment reply program"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_mirrors_match_the_c_layouts() {
        assert_eq!(std::mem::size_of::<TcFragmentKeyV4>(), 16);
        assert_eq!(std::mem::size_of::<TcFragmentValueV4>(), 24);
        configure_kernel_tc_fragment_chain(&KernelCollectionPieces::default()).unwrap();
    }
}
