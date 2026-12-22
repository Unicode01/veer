//! The kernel side of crate::drop_watch: loads
//! internal/app/ebpf/drop-watch-bpf.c with what it needs to know about the
//! running kernel, puts it on the kfree_skb tracepoint and reads its
//! counts.

use std::collections::{BTreeSet, HashMap};
use std::io::BufReader;
use std::os::unix::fs::MetadataExt;

use anyhow::{anyhow, bail, Context, Result};
use veer_ebpf::btf_scan::{Blob, Graph};
use veer_ebpf::link::{attach_raw_tracepoint, Link};
use veer_ebpf::{Collection, CollectionOptions, CollectionSpec};
use veer_gocompat::log;

use crate::drop_watch::{example_addresses, kernel_functions, CardCounters, DropCount, DropCounts, DropExample, DropSource};
use crate::embedded_object::{EmbeddedObject, EBPF_OBJECTS_GZIP};
use crate::kernel_runtime_linux::AlignedObject;

/// errno EINVAL.
const EINVAL: i32 = 22;

static EMBEDDED_DROP_WATCH_OBJECT_ALIGNED: &AlignedObject<[u8]> =
    &AlignedObject { _align: [], bytes: *include_bytes!(concat!(env!("OUT_DIR"), "/drop-watch-bpf.o")) };

/// internal/app/ebpf/drop-watch-bpf.c; see build.rs. Empty when the object
/// was missing at build time.
pub static EMBEDDED_DROP_WATCH_OBJECT: EmbeddedObject = EmbeddedObject::new(&EMBEDDED_DROP_WATCH_OBJECT_ALIGNED.bytes, EBPF_OBJECTS_GZIP);

const PROGRAM: &str = "veer_drop_watch";
const COUNTS_MAP: &str = "drop_watch";
const TOTALS_MAP: &str = "drop_watch_totals";
const TRACEPOINT: &str = "kfree_skb";
/// The setting that lets the program read the tracepoint's third argument.
const REASON_SETTING: &str = "drop_watch_reason";
const REASON_PREFIX: &str = "SKB_DROP_REASON_";

/// Indexes of drop_watch_totals.
const TOTAL_OTHER_NETNS: u32 = 0;
const TOTAL_NO_PACKET: u32 = 1;
const TOTAL_MISSED: u32 = 2;

veer_ebpf::pod! {
    /// struct drop_key.
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelDropKey {
        pub location: u64,
        pub reason: u32,
        pub if_index: u32,
        /// Network byte order.
        pub protocol: u16,
        pub transport: u8,
        pub pad: u8,
        pub pad2: u32,
    }
}

veer_ebpf::pod! {
    /// struct drop_value; addresses and ports in network byte order.
    #[derive(Debug, PartialEq, Eq)]
    pub struct KernelDropValue {
        pub packets: u64,
        pub bytes: u64,
        pub source: [u8; 16],
        pub destination: [u8; 16],
        pub source_port: u16,
        pub destination_port: u16,
        pub length: u32,
    }
}

/// What the program has to know about the running kernel, from its BTF.
struct KernelLayout {
    /// The program's variables and the offsets that go into them.
    offsets: Vec<(&'static str, u32)>,
    /// Empty before Linux 5.17.
    reasons: HashMap<u32, String>,
}

/// None without BTF, or when a structure is not what the program expects.
fn kernel_layout(btf: &[u8]) -> Option<KernelLayout> {
    let blob = Blob::parse(btf).ok()?;
    let graph = Graph::standalone(&blob);
    let fields: [(&'static str, &str, &[&str]); 11] = [
        ("drop_watch_skb_dev", "sk_buff", &["dev"]),
        ("drop_watch_skb_sk", "sk_buff", &["sk"]),
        ("drop_watch_skb_iif", "sk_buff", &["skb_iif"]),
        ("drop_watch_skb_len", "sk_buff", &["len"]),
        ("drop_watch_skb_protocol", "sk_buff", &["protocol"]),
        ("drop_watch_skb_head", "sk_buff", &["head"]),
        ("drop_watch_skb_network_header", "sk_buff", &["network_header"]),
        ("drop_watch_dev_ifindex", "net_device", &["ifindex"]),
        ("drop_watch_dev_net", "net_device", &["nd_net", "net"]),
        ("drop_watch_sock_net", "sock_common", &["skc_net", "net"]),
        ("drop_watch_net_inum", "net", &["ns", "inum"]),
    ];
    let offsets = fields.iter().map(|(variable, name, path)| Some((*variable, graph.member_offset(name, path)?))).collect::<Option<Vec<_>>>()?;
    let reasons = graph
        .enumerators("skb_drop_reason")
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(name, value)| Some((value, name.strip_prefix(REASON_PREFIX)?.to_string())))
        .collect();
    Some(KernelLayout { offsets, reasons })
}

/// The number of the daemon's network namespace (net.ns.inum).
fn own_network_namespace() -> Result<u32> {
    Ok(std::fs::metadata("/proc/self/ns/net").context("read the network namespace")?.ino() as u32)
}

struct KernelDropSource {
    // Dropped first: the program leaves the tracepoint before its maps go.
    _link: Link,
    maps: Collection,
    has_reasons: bool,
    layout: Option<KernelLayout>,
}

/// The object with its settings for this kernel in place.
fn drop_watch_spec(layout: Option<&KernelLayout>, netns: u32, with_reason: bool) -> Result<CollectionSpec> {
    let mut spec = CollectionSpec::from_bytes(&EMBEDDED_DROP_WATCH_OBJECT.get()).context("read the drop watch program")?;
    let mut set = |name: &str, value: u32| spec.set_variable(name, &value.to_ne_bytes()).with_context(|| format!("set {name}"));
    set(REASON_SETTING, with_reason.into())?;
    if let Some(layout) = layout {
        set("drop_watch_fields", 1)?;
        set("drop_watch_netns", netns)?;
        for (name, offset) in &layout.offsets {
            set(name, *offset)?;
        }
    }
    // The verifier must not even look at the read of an argument the
    // tracepoint lacks.
    if spec.fold_variable(REASON_SETTING, with_reason.into())? == 0 {
        bail!("the drop watch program does not read {REASON_SETTING}");
    }
    Ok(spec)
}

pub fn open_kernel_drop_source() -> Result<Box<dyn DropSource>> {
    if EMBEDDED_DROP_WATCH_OBJECT.is_empty() {
        bail!("this build has no drop watch program");
    }
    if let Some(err) = crate::kernel_runtime_linux::ensure_memlock() {
        log::printf!("drop watch: remove memlock limit: {err}");
    }
    let layout = std::fs::read("/sys/kernel/btf/vmlinux").ok().and_then(|btf| kernel_layout(&btf));
    let netns = own_network_namespace()?;
    for with_reason in [true, false] {
        let spec = drop_watch_spec(layout.as_ref(), netns, with_reason)?;
        let maps = Collection::new_with_options(&spec, &CollectionOptions::kernel(HashMap::new())).context("load the drop watch program")?;
        match attach_raw_tracepoint(TRACEPOINT, maps.require_program(PROGRAM)?) {
            Ok(link) => return Ok(Box::new(KernelDropSource { _link: link, maps, has_reasons: with_reason, layout })),
            // No third argument: Linux before 5.17.
            Err(err) if with_reason && err.raw_os_error() == Some(EINVAL) => {}
            Err(err) => return Err(err).context("watch the kernel's packet drops"),
        }
    }
    unreachable!("the second attempt returns either way")
}

impl DropSource for KernelDropSource {
    fn read(&self) -> Result<DropCounts> {
        let counts = self.maps.require_map(COUNTS_MAP)?;
        let mut out = DropCounts::default();
        let mut iter = counts.iterate();
        while let Some((key, value)) = iter.next::<KernelDropKey, KernelDropValue>() {
            out.entries.push(drop_count(&key, &value));
        }
        if let Some(err) = iter.err() {
            return Err(anyhow!("read the packet drops: {err}"));
        }
        let totals = self.maps.require_map(TOTALS_MAP)?;
        let total = |index: u32| totals.lookup::<u32, u64>(&index).context("read the packet drop totals");
        out.other_namespaces = total(TOTAL_OTHER_NETNS)?;
        out.not_packets = total(TOTAL_NO_PACKET)?;
        out.not_recorded = total(TOTAL_MISSED)?;
        Ok(out)
    }

    fn has_reasons(&self) -> bool {
        self.has_reasons
    }

    fn has_packets(&self) -> bool {
        self.layout.is_some()
    }

    fn reason_name(&self, reason: u32) -> Option<String> {
        self.layout.as_ref()?.reasons.get(&reason).cloned()
    }

    fn module_loaded(&self) -> bool {
        std::path::Path::new(crate::kernel_module_install::KERNEL_HELPER_SYS_MODULE_DIR).exists()
    }

    fn cards(&self) -> Vec<CardCounters> {
        let links = match veer_sys::nlretry::link_list() {
            Ok(links) => links,
            Err(err) => {
                log::printf!("drop watch: list the interfaces: {err}");
                return Vec::new();
            }
        };
        links
            .iter()
            .map(|link| {
                let statistics = link.attrs.statistics.unwrap_or_default();
                CardCounters {
                    if_index: link.attrs.index as u32,
                    name: link.attrs.name.clone(),
                    rx_missed: statistics.rx_missed_errors,
                    rx_errors: statistics.rx_errors,
                    tx_errors: statistics.tx_errors,
                }
            })
            .collect()
    }

    fn functions(&self, locations: &BTreeSet<u64>) -> HashMap<u64, String> {
        match std::fs::File::open("/proc/kallsyms") {
            Ok(file) => kernel_functions(BufReader::with_capacity(64 * 1024, file), locations),
            Err(_) => HashMap::new(),
        }
    }
}

fn drop_count(key: &KernelDropKey, value: &KernelDropValue) -> DropCount {
    let protocol = u16::from_be(key.protocol);
    DropCount {
        location: key.location,
        reason: key.reason,
        if_index: key.if_index,
        protocol,
        transport: key.transport,
        packets: value.packets,
        bytes: value.bytes,
        example: DropExample {
            addresses: example_addresses(protocol, value.source, value.destination),
            source_port: u16::from_be(value.source_port),
            destination_port: u16::from_be(value.destination_port),
            length: value.length,
        },
    }
}

#[cfg(test)]
mod tests;
