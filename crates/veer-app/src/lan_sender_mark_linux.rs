//! Upload fairness between LAN hosts behind Veer's NAT (docs/plugins/qos/
//! DESIGN.md section 5, not in Go).
//!
//! On an uplink every packet Veer forwarded has the router's address, so a
//! cake there cannot tell the LAN hosts apart, and its `nat` option asks
//! conntrack, which Veer's NAT is not in. Instead the TC program puts a
//! number for the LAN sender into `skb->mark` before it rewrites the source
//! address (`mark_lan_sender_v4`), and a classifier on the cake hands that
//! number to cake as the packet's host (the major number of a classid; see
//! tc-cake(8), "OVERRIDING CLASSIFICATION WITH TC FILTERS"). A packet
//! without a mark keeps cake's own hashing.
//!
//! The classifier on a cake is all the state there is. It lives in the
//! kernel with the qdisc, so a restart finds it there, and the daemon
//! switches the marks on while some cake of its namespace has one
//! ([`LanSenderMarks`]).

use std::collections::BTreeSet;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use veer_ebpf::netlink::{self as tcnl, BpfFilter};
use veer_ebpf::{Collection, Map};
use veer_gocompat::log;
use veer_sys::kernelcap::bpf::{self, Insn};
use veer_sys::netlink::{self, qdisc as tc};

use crate::gosync::Mutex;
use crate::kernel_runtime_linux::{TcNATConfigValueV4, KERNEL_NAT_CONFIG_FLAG_MARK_LAN_SENDER, KERNEL_NAT_CONFIG_MAP_NAME};
use crate::kernel_tc_flow_cache_linux::{set_kernel_tc_flow_cache_lan_sender_marks, KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME};

/// The name of the classifier's filter; filters of cakes are told apart by
/// it.
pub const LAN_SENDER_CLASSIFIER_NAME: &str = "veer_lan_sender";
/// The upper half of the marks (`FORWARD_LAN_SENDER_MARK`); the lower half
/// is the sender, 1 to 1024.
pub const LAN_SENDER_MARK_PREFIX: i32 = 0x7666;

/// The classifier: `mark >> 16 == 0x7666 ? (mark & 0xffff) << 16 : 0`. A
/// cls_bpf without direct action takes the program's result for the
/// classid, and 0 for "no match". cake takes a major of 1 to 1024 for the
/// host and a minor of 0 for "hash the flow as usual".
fn classifier() -> [Insn; 9] {
    let insn = |code, regs, off, imm| Insn { code, regs, off, imm };
    [
        insn(0x61, 0x10, 8, 0),                       // r0 = ctx->mark
        insn(0xbf, 0x01, 0, 0),                       // r1 = r0
        insn(0x77, 0x01, 0, 16),                      // r1 >>= 16
        insn(0x55, 0x01, 3, LAN_SENDER_MARK_PREFIX),  // if r1 != 0x7666 goto +3
        insn(0x67, 0x00, 0, 48),                      // r0 <<= 48
        insn(0x77, 0x00, 0, 32),                      // r0 >>= 32
        bpf::exit(),
        bpf::mov_r0(0),
        bpf::exit(),
    ]
}

fn classifier_filter(link_index: i32, cake: u32) -> BpfFilter {
    BpfFilter {
        link_index,
        parent: cake,
        handle: 1,
        priority: 1,
        protocol: tcnl::ETH_P_ALL,
        fd: -1,
        name: LAN_SENDER_CLASSIFIER_NAME.into(),
        ..Default::default()
    }
}

/// Whether the cake `cake` (its handle) on `link_index` has the classifier.
/// A qdisc that went meanwhile has none, and so has one on a kernel that
/// cannot list classifiers.
pub fn lan_sender_classifier_attached(link_index: i32, cake: u32) -> bool {
    let filters = tcnl::filter_list(link_index, cake).unwrap_or_default();
    filters.iter().filter_map(|filter| filter.bpf.as_ref()).any(|bpf| bpf.name == LAN_SENDER_CLASSIFIER_NAME && !bpf.direct_action)
}

/// Adds the classifier to the cake `cake` (its handle) on `link_index`, or
/// takes it away. The kernel notifies the netlink monitor, which lets the
/// runtime look again ([`LanSenderMarks::refresh`]).
pub fn set_lan_sender_classifier(link_index: i32, cake: u32, on: bool) -> Result<()> {
    if lan_sender_classifier_attached(link_index, cake) == on {
        return Ok(());
    }
    let mut filter = classifier_filter(link_index, cake);
    if !on {
        return tcnl::filter_del(&filter).map_err(anyhow::Error::from);
    }
    let program = bpf::prog_load(bpf::BPF_PROG_TYPE_SCHED_CLS, 0, &classifier(), "GPL", LAN_SENDER_CLASSIFIER_NAME).context("load the classifier")?;
    filter.fd = program.as_raw_fd();
    tcnl::filter_add(&filter).map_err(anyhow::Error::from).context("attach the classifier")
}

/// The links of this namespace whose root is a cake with the classifier.
fn links_with_classifier() -> Result<BTreeSet<i32>> {
    let qdiscs = netlink::qdisc_list()?;
    let cakes = qdiscs.iter().filter(|q| q.kind == "cake" && q.parent == tc::TC_H_ROOT && !q.is_default());
    Ok(cakes.filter(|q| lan_sender_classifier_attached(q.ifindex, q.handle)).map(|q| q.ifindex).collect())
}

#[derive(Default)]
struct MarkState {
    /// The maps of the collection in use that hold the switch.
    nat_config: Option<Map>,
    flow_cache: Option<Map>,
    /// The links that had the classifier when last looked.
    links: BTreeSet<i32>,
}

/// The switch of the marks in the TC programs' maps. It has its own lock
/// and takes the runtime's never, so the netlink monitor does not wait for
/// a reconcile.
#[derive(Default)]
pub struct LanSenderMarks {
    on: AtomicBool,
    state: Mutex<MarkState>,
}

impl LanSenderMarks {
    /// Whether the programs mark. What a reconcile writes into the maps
    /// carries it.
    pub fn on(&self) -> bool {
        self.on.load(Ordering::Acquire)
    }

    /// Takes the maps of the collection a reconcile left in use (None: no
    /// collection) and sets the switch in them.
    pub fn adopt(&self, coll: Option<&Collection>) {
        let mut st = self.state.lock();
        let clone = |name: &str| coll.and_then(|coll| coll.maps.get(name)).and_then(|map| map.try_clone().ok());
        st.nat_config = clone(KERNEL_NAT_CONFIG_MAP_NAME);
        st.flow_cache = clone(KERNEL_TC_FLOW_CACHE_STATE_MAP_NAME);
        self.look_again(&mut st);
    }

    /// Looks at the kernel's cakes again: one came, went or changed, or a
    /// classifier on one did.
    pub fn refresh(&self) {
        self.look_again(&mut self.state.lock());
    }

    /// A link was deleted: its qdisc went without a message of its own.
    pub fn note_link_deleted(&self, link_index: i32) {
        let mut st = self.state.lock();
        if st.links.contains(&link_index) {
            self.look_again(&mut st);
        }
    }

    fn look_again(&self, st: &mut MarkState) {
        match links_with_classifier() {
            Ok(links) => st.links = links,
            // Keep what was known; the next change or reconcile looks again.
            Err(err) => log::printf!("kernel dataplane: look for shapers that tell LAN hosts apart: {err:#}"),
        }
        let on = !st.links.is_empty();
        if self.on.swap(on, Ordering::AcqRel) != on {
            log::printf!(
                "kernel dataplane: packets to the uplinks {}",
                if on { "carry a mark for their LAN sender, for the shapers there" } else { "no longer carry a mark for their LAN sender" }
            );
        }
        if let Err(err) = write_nat_config_flag(st.nat_config.as_ref(), on) {
            log::printf!("kernel dataplane: switch the LAN sender marks: {err:#}");
        }
        set_kernel_tc_flow_cache_lan_sender_marks(st.flow_cache.as_ref(), on);
    }
}

/// Sets or clears the flag in nat_config_v4.
fn write_nat_config_flag(m: Option<&Map>, on: bool) -> Result<()> {
    let Some(m) = m else { return Ok(()) };
    let mut value: TcNATConfigValueV4 = m.lookup(&0u32)?;
    let flags = if on { value.pad0 | KERNEL_NAT_CONFIG_FLAG_MARK_LAN_SENDER } else { value.pad0 & !KERNEL_NAT_CONFIG_FLAG_MARK_LAN_SENDER };
    if flags != value.pad0 {
        value.pad0 = flags;
        m.put(&0u32, &value)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
