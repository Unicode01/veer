//! `ringbuf.Reader`: reads records of a BPF_MAP_TYPE_RINGBUF map
//! (readPluginRingBuffer in plugin_ebpf_maps_linux.go).
//!
//! The consumer page is mapped read-write and the producer page plus the
//! data area twice over (so a record that wraps reads contiguously)
//! read-only, as the kernel lays them out; an epoll on the map fd waits for
//! data until the deadline, or until a wake fd added with
//! [`Reader::add_wake_fd`] turns readable.

use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use crate::err;
use crate::error::{Error, Result};
use crate::map::Map;
use crate::types::MapType;

const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
const BPF_RINGBUF_HDR_SZ: usize = 8;
/// The epoll token of a wake fd (the map is 0).
const WAKE_TOKEN: u64 = 1;

/// ringbuf.Record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    pub raw_sample: Vec<u8>,
    /// The bytes still in the ring after this record was read.
    pub remaining: usize,
}

/// ringbuf.Reader.
pub struct Reader {
    epoll: OwnedFd,
    consumer: *mut u8,
    consumer_len: usize,
    producer: *mut u8,
    producer_len: usize,
    mask: u64,
    deadline: Option<Instant>,
}

// SAFETY: the mappings belong to this reader alone and are only accessed
// through &mut self or atomics.
unsafe impl Send for Reader {}

fn page_size() -> usize {
    // SAFETY: sysconf has no preconditions.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

fn mmap(fd: i32, len: usize, prot: i32, offset: usize) -> Result<*mut u8> {
    // SAFETY: mapping a ring buffer map fd as the kernel allows.
    let ptr = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, libc::MAP_SHARED, fd, offset as libc::off_t) };
    if ptr == libc::MAP_FAILED {
        return Err(Error::last_os_error());
    }
    Ok(ptr as *mut u8)
}

impl Reader {
    /// ringbuf.NewReader.
    pub fn new(map: &Map) -> Result<Reader> {
        if map.map_type() != MapType::RING_BUF {
            return Err(err!("invalid Map type: {}", map.map_type()));
        }
        let size = map.max_entries() as usize;
        if size == 0 || !size.is_power_of_two() {
            return Err(err!("ringbuffer map size {size} is zero or not a power of two"));
        }
        // SAFETY: plain epoll_create1.
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll < 0 {
            return Err(Error::last_os_error().context("can't create epoll fd"));
        }
        // SAFETY: epoll_create1 returned a new fd.
        let epoll = unsafe { OwnedFd::from_raw_fd(epoll) };
        let mut event = libc::epoll_event { events: libc::EPOLLIN as u32, u64: 0 };
        // SAFETY: registering the map fd with a valid event.
        if unsafe { libc::epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, map.fd(), &mut event) } != 0 {
            return Err(Error::last_os_error().context("can't add fd to epoll"));
        }
        let page = page_size();
        let consumer = mmap(map.fd(), page, libc::PROT_READ | libc::PROT_WRITE, 0).map_err(|e| e.context("can't mmap consumer page"))?;
        let producer_len = page + 2 * size;
        let producer = match mmap(map.fd(), producer_len, libc::PROT_READ, page) {
            Ok(p) => p,
            Err(e) => {
                // SAFETY: unmapping what we mapped above.
                unsafe { libc::munmap(consumer as *mut libc::c_void, page) };
                return Err(e.context("can't mmap data pages"));
            }
        };
        Ok(Reader { epoll, consumer, consumer_len: page, producer, producer_len, mask: size as u64 - 1, deadline: None })
    }

    /// Ends a wait in [`Reader::read`] once `fd` turns readable, as the
    /// deadline does; `fd` must stay open while the reader waits.
    pub fn add_wake_fd(&mut self, fd: BorrowedFd<'_>) -> Result<()> {
        let mut event = libc::epoll_event { events: libc::EPOLLIN as u32, u64: WAKE_TOKEN };
        // SAFETY: registering an open fd with a valid event.
        if unsafe { libc::epoll_ctl(self.epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, fd.as_raw_fd(), &mut event) } != 0 {
            return Err(Error::last_os_error().context("can't add wake fd to epoll"));
        }
        Ok(())
    }

    /// Reader.SetDeadline: Read gives up at `deadline` (None: wait forever).
    pub fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    fn consumer_pos(&self) -> &AtomicU64 {
        // SAFETY: the consumer page starts with the 8-byte aligned position.
        unsafe { &*(self.consumer as *const AtomicU64) }
    }

    fn producer_pos(&self) -> &AtomicU64 {
        // SAFETY: the producer page starts with the 8-byte aligned position.
        unsafe { &*(self.producer as *const AtomicU64) }
    }

    fn data(&self) -> *const u8 {
        // SAFETY: the data area follows the producer page.
        unsafe { self.producer.add(page_size()) }
    }

    /// One available record, or None when the ring is empty.
    fn read_record(&mut self) -> Option<Record> {
        loop {
            let cons = self.consumer_pos().load(Ordering::Acquire);
            let prod = self.producer_pos().load(Ordering::Acquire);
            if cons >= prod {
                return None;
            }
            let offset = (cons & self.mask) as usize;
            // SAFETY: the header lies within the double-mapped data area.
            let header = unsafe { &*(self.data().add(offset) as *const AtomicU32) };
            let len_flags = header.load(Ordering::Acquire);
            if len_flags & BPF_RINGBUF_BUSY_BIT != 0 {
                return None;
            }
            let len = (len_flags & !(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT)) as usize;
            let total = (len + BPF_RINGBUF_HDR_SZ + 7) & !7;
            let next = cons + total as u64;
            if len_flags & BPF_RINGBUF_DISCARD_BIT != 0 {
                self.consumer_pos().store(next, Ordering::Release);
                continue;
            }
            // SAFETY: the sample is contiguous thanks to the double mapping.
            let sample = unsafe { std::slice::from_raw_parts(self.data().add(offset + BPF_RINGBUF_HDR_SZ), len) }.to_vec();
            self.consumer_pos().store(next, Ordering::Release);
            let remaining = prod.saturating_sub(next) as usize;
            return Some(Record { raw_sample: sample, remaining });
        }
    }

    /// Reader.Read: the next record, waiting until the deadline; a passed
    /// deadline, or a readable wake fd, is ErrDeadlineExceeded ("i/o
    /// timeout").
    pub fn read(&mut self) -> Result<Record> {
        let mut woken = false;
        loop {
            if let Some(record) = self.read_record() {
                return Ok(record);
            }
            if woken {
                return Err(Error::DeadlineExceeded);
            }
            let timeout = match self.deadline {
                None => -1,
                Some(deadline) => {
                    let now = Instant::now();
                    if deadline <= now {
                        return Err(Error::DeadlineExceeded);
                    }
                    (deadline - now).as_millis().min(i32::MAX as u128).max(1) as i32
                }
            };
            let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];
            // SAFETY: waiting on our epoll fd with a valid buffer.
            let n = unsafe { libc::epoll_wait(self.epoll.as_raw_fd(), events.as_mut_ptr(), 1, timeout) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(Error::from(err).context("epoll wait"));
            }
            if n > 0 && events[0].u64 == WAKE_TOKEN {
                // Records that came with the wake are still read first.
                woken = true;
                continue;
            }
            if n == 0 && self.read_record_peek_empty() {
                if let Some(deadline) = self.deadline {
                    if Instant::now() >= deadline {
                        return Err(Error::DeadlineExceeded);
                    }
                }
            }
        }
    }

    fn read_record_peek_empty(&self) -> bool {
        self.consumer_pos().load(Ordering::Acquire) >= self.producer_pos().load(Ordering::Acquire)
    }

    /// Reader.Close.
    pub fn close(self) {}
}

impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: unmapping the regions mapped in new().
        unsafe {
            libc::munmap(self.consumer as *mut libc::c_void, self.consumer_len);
            libc::munmap(self.producer as *mut libc::c_void, self.producer_len);
        }
    }
}
