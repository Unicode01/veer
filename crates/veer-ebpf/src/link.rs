//! cilium/ebpf's `link` package as Veer uses it: tcx links (AttachTCX with
//! anchors, Update, Pin/Unpin, LoadPinnedLink, Detach), QueryPrograms, and
//! netfilter links (AttachNetfilter).

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use crate::asm::Instruction;
use crate::err;
use crate::error::{Error, Result};
use crate::map::{pin_object, unpin_object};
use crate::program::Program;
use crate::spec::ProgramSpec;
use crate::sys;
use crate::types::{AttachType, ProgramType};

/// BPF link types reported by bpf_link_info.
pub const LINK_TYPE_NETFILTER: u32 = 10;
pub const LINK_TYPE_TCX: u32 = 11;

/// link.Anchor: where a tcx program goes in the device's list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// link.Head()
    Head,
    /// link.Tail()
    Tail,
    /// link.BeforeLinkByID(id)
    BeforeLinkById(u32),
    /// link.AfterLinkByID(id)
    AfterLinkById(u32),
    /// link.BeforeProgramByID(id)
    BeforeProgramById(u32),
    /// link.AfterProgramByID(id)
    AfterProgramById(u32),
    /// link.ReplaceProgramByID(id)
    ReplaceProgramById(u32),
}

impl Anchor {
    /// anchor(): the relative fd or ID and the flags.
    fn encode(self) -> (u32, u32) {
        match self {
            Anchor::Head => (0, sys::BPF_F_BEFORE),
            Anchor::Tail => (0, sys::BPF_F_AFTER),
            Anchor::BeforeLinkById(id) => (id, sys::BPF_F_BEFORE | sys::BPF_F_LINK | sys::BPF_F_ID),
            Anchor::AfterLinkById(id) => (id, sys::BPF_F_AFTER | sys::BPF_F_LINK | sys::BPF_F_ID),
            Anchor::BeforeProgramById(id) => (id, sys::BPF_F_BEFORE | sys::BPF_F_ID),
            Anchor::AfterProgramById(id) => (id, sys::BPF_F_AFTER | sys::BPF_F_ID),
            Anchor::ReplaceProgramById(id) => (id, sys::BPF_F_REPLACE | sys::BPF_F_ID),
        }
    }
}

/// link.TCXOptions.
#[derive(Clone, Copy, Debug)]
pub struct TcxOptions<'a> {
    pub interface: i32,
    pub program: &'a Program,
    /// AttachTCXIngress or AttachTCXEgress.
    pub attach: AttachType,
    pub anchor: Option<Anchor>,
    pub expected_revision: u64,
}

/// The link's details from bpf_link_info (link.Info).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkInfo {
    pub link_type: u32,
    pub id: u32,
    /// The attached program's ID (Info.Program).
    pub program: u32,
    raw: [u32; 8],
}

/// link.TCXInfo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcxInfo {
    pub ifindex: u32,
    pub attach_type: AttachType,
}

/// link.NetfilterInfo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetfilterInfo {
    pub protocol_family: u32,
    pub hook: u32,
    pub priority: i32,
    pub flags: u32,
}

impl LinkInfo {
    /// Info.TCX().
    pub fn tcx(&self) -> Option<TcxInfo> {
        (self.link_type == LINK_TYPE_TCX).then(|| TcxInfo { ifindex: self.raw[0], attach_type: AttachType(self.raw[1]) })
    }

    /// Info.Netfilter().
    pub fn netfilter(&self) -> Option<NetfilterInfo> {
        (self.link_type == LINK_TYPE_NETFILTER).then(|| NetfilterInfo {
            protocol_family: self.raw[0],
            hook: self.raw[1],
            priority: self.raw[2] as i32,
            flags: self.raw[3],
        })
    }
}

/// A BPF link (link.Link / link.RawLink). Dropping it closes the fd: an
/// unpinned link then detaches, a pinned one stays.
#[derive(Debug)]
pub struct Link {
    fd: OwnedFd,
    pinned_path: Option<String>,
}

impl Link {
    pub fn from_fd(fd: OwnedFd) -> Link {
        Link { fd, pinned_path: None }
    }

    /// link.LoadPinnedLink(path, nil): the link remembers its pin.
    pub fn load_pinned(path: &str) -> Result<Link> {
        let fd = sys::obj_get(path, 0).map_err(|e| e.context(format!("load pinned link {path}")))?;
        Ok(Link { fd, pinned_path: Some(path.to_string()) })
    }

    /// link.NewFromID.
    pub fn from_id(id: u32) -> Result<Link> {
        let fd = sys::fd_by_id(sys::BPF_LINK_GET_FD_BY_ID, id).map_err(|e| e.context(format!("get link fd from ID {id}")))?;
        Ok(Link { fd, pinned_path: None })
    }

    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Link.Info.
    pub fn info(&self) -> Result<LinkInfo> {
        let info = sys::link_info(self.fd()).map_err(|e| Error::Msg(format!("link info: {e}")))?;
        Ok(LinkInfo { link_type: info.link_type, id: info.id, program: info.prog_id, raw: info.extra })
    }

    /// The link's ID (Info.ID).
    pub fn id(&self) -> Result<u32> {
        Ok(self.info()?.id)
    }

    /// Link.Update: swaps the program atomically (BPF_LINK_UPDATE).
    pub fn update(&self, program: &Program) -> Result<()> {
        sys::link_update(self.fd(), program.fd(), None).map_err(|e| e.context("update link"))
    }

    /// Link.Pin.
    pub fn pin(&mut self, path: &str) -> Result<()> {
        pin_object(self.pinned_path.as_deref(), path, self.fd())?;
        self.pinned_path = Some(path.to_string());
        Ok(())
    }

    /// Link.Unpin.
    pub fn unpin(&mut self) -> Result<()> {
        unpin_object(self.pinned_path.as_deref())?;
        self.pinned_path = None;
        Ok(())
    }

    pub fn is_pinned(&self) -> bool {
        self.pinned_path.is_some()
    }

    /// Link.Detach: takes the program off the hook even while a pin still
    /// refers to the link.
    pub fn detach(&self) -> Result<()> {
        match sys::link_detach(self.fd()) {
            Ok(()) => Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::EOPNOTSUPP) => Err(Error::NotSupported(String::new())),
            Err(err) => Err(err.context("detach link")),
        }
    }

    /// Link.Close.
    pub fn close(self) {}
}

impl AsFd for Link {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// haveTCX: a kernel with tcx accepts the attach type and then fails to
/// find the device.
fn have_tcx() -> bool {
    static HAVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *HAVE.get_or_init(|| {
        let spec = ProgramSpec::new("tcx_probe", ProgramType::SCHED_CLS, AttachType::NONE, vec![Instruction::mov64_imm(0, -1), Instruction::exit()], "GPL");
        let Ok(prog) = Program::new(&spec) else { return false };
        match sys::tcx_link_create(prog.fd(), i32::MAX as u32, AttachType::TCX_INGRESS.0, 0, 0, 0) {
            Ok(_) => true,
            Err(err) => err.raw_os_error() == Some(libc::ENODEV),
        }
    })
}

/// link.AttachTCX.
pub fn attach_tcx(opts: &TcxOptions<'_>) -> Result<Link> {
    if opts.interface < 0 {
        return Err(err!("interface {} is out of bounds", opts.interface));
    }
    let (relative, flags) = opts.anchor.map(Anchor::encode).unwrap_or((0, 0));
    match sys::tcx_link_create(opts.program.fd(), opts.interface as u32, opts.attach.0, flags, relative, opts.expected_revision) {
        Ok(fd) => Ok(Link { fd, pinned_path: None }),
        Err(err) => {
            if !have_tcx() {
                return Err(Error::NotSupported("tcx".into()));
            }
            Err(err.context("attach tcx link"))
        }
    }
}

/// link.AttachRawTracepoint: the program runs on the tracepoint `name`
/// until the link is closed. The error keeps the kernel's errno: EINVAL
/// says that the program reads an argument the tracepoint does not have.
pub fn attach_raw_tracepoint(name: &str, program: &Program) -> Result<Link> {
    let tracepoint = std::ffi::CString::new(name).map_err(|_| err!("tracepoint name {name:?} contains a NUL byte"))?;
    let fd = sys::raw_tracepoint_open(&tracepoint, program.fd()).map_err(|e| e.context(format!("attach to tracepoint {name}")))?;
    Ok(Link { fd, pinned_path: None })
}

/// link.AttachedProgram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachedProgram {
    pub id: u32,
    link_id: u32,
}

impl AttachedProgram {
    /// AttachedProgram.LinkID(): false when the program was not attached
    /// through a link (or the kernel does not report link IDs).
    pub fn link_id(&self) -> Option<u32> {
        (self.link_id != 0).then_some(self.link_id)
    }
}

/// link.QueryResult.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryResult {
    pub programs: Vec<AttachedProgram>,
    pub revision: u64,
}

/// link.QueryPrograms(QueryOptions{Target: ifindex, Attach: attach}).
pub fn query_programs(target: i32, attach: AttachType) -> Result<QueryResult> {
    let (programs, revision) = sys::prog_query(target as u32, attach.0).map_err(|e| e.context("query programs"))?;
    let have_link_ids = revision != 0;
    Ok(QueryResult {
        programs: programs
            .into_iter()
            .map(|(id, link_id)| AttachedProgram { id, link_id: if have_link_ids { link_id } else { 0 } })
            .collect(),
        revision,
    })
}

/// NFPROTO_IPV4 / NFPROTO_IPV6 (link.NetfilterProtoIPv4/IPv6).
pub const NETFILTER_PROTO_IPV4: u32 = 2;
pub const NETFILTER_PROTO_IPV6: u32 = 10;
/// NF_INET_* hooks (link.NetfilterInet*).
pub const NETFILTER_INET_PRE_ROUTING: u32 = 0;
pub const NETFILTER_INET_LOCAL_IN: u32 = 1;
pub const NETFILTER_INET_FORWARD: u32 = 2;
pub const NETFILTER_INET_LOCAL_OUT: u32 = 3;
pub const NETFILTER_INET_POST_ROUTING: u32 = 4;

/// link.NetfilterOptions.
#[derive(Clone, Copy, Debug)]
pub struct NetfilterOptions<'a> {
    pub program: &'a Program,
    pub protocol_family: u32,
    pub hook: u32,
    pub priority: i32,
    /// NetfilterFlags (BPF_F_NETFILTER_IP_DEFRAG).
    pub netfilter_flags: u32,
}

/// link.AttachNetfilter.
pub fn attach_netfilter(opts: &NetfilterOptions<'_>) -> Result<Link> {
    if opts.program.program_type() != ProgramType::NETFILTER {
        return Err(err!("invalid program type {}, expected netfilter", opts.program.program_type()));
    }
    let fd = sys::netfilter_link_create(opts.program.fd(), opts.protocol_family, opts.hook, opts.priority, opts.netfilter_flags)
        .map_err(|e| e.context("attach netfilter link"))?;
    Ok(Link { fd, pinned_path: None })
}
