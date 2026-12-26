//! The eBPF objects the daemon embeds (build.rs): as they are, or, when
//! the build had `VEER_EBPF_GZIP=1` (build-edition.sh --gzip-ebpf), as
//! gzip that each use unpacks. The unpacked object lives as long as that
//! use, an engine build or a hot restart's object hash; keeping it would
//! hold its size in anonymous memory for the daemon's life, where the
//! plain build's pages are file pages the kernel can drop.

use std::io::Read as _;
use std::ops::Deref;

/// Whether build.rs stored the objects as gzip.
pub const EBPF_OBJECTS_GZIP: bool = env!("VEER_EBPF_OBJECTS_GZIP").as_bytes()[0] == b'1';

/// One embedded object.
#[derive(Clone, Copy)]
pub struct EmbeddedObject {
    stored: &'static [u8],
    gzip: bool,
}

impl EmbeddedObject {
    /// `stored` as build.rs wrote it; `gzip` is [`EBPF_OBJECTS_GZIP`].
    pub const fn new(stored: &'static [u8], gzip: bool) -> EmbeddedObject {
        EmbeddedObject { stored, gzip }
    }

    /// Whether the object was missing at build time (it is embedded empty,
    /// also with gzip).
    pub const fn is_empty(&self) -> bool {
        self.stored.is_empty()
    }

    /// The object, unpacked when it is stored as gzip.
    pub fn get(&self) -> ObjectBytes {
        if !self.gzip || self.stored.is_empty() {
            return ObjectBytes::Stored(self.stored);
        }
        ObjectBytes::Unpacked(unpack(self.stored).expect("an embedded eBPF object unpacks (build.rs unpacked it once)"))
    }
}

/// The bytes of an object; derefs to the ELF file.
pub enum ObjectBytes {
    Stored(&'static [u8]),
    /// Unpacked into a buffer that starts on an 8-byte boundary, as the
    /// ELF parser wants (veer-ebpf would copy it again otherwise).
    Unpacked(Aligned),
}

impl Deref for ObjectBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            ObjectBytes::Stored(bytes) => bytes,
            ObjectBytes::Unpacked(aligned) => aligned.as_slice(),
        }
    }
}

/// Bytes that start on an 8-byte boundary.
pub struct Aligned {
    buf: Vec<u8>,
    start: usize,
}

impl Aligned {
    fn as_slice(&self) -> &[u8] {
        &self.buf[self.start..]
    }
}

/// Unpacks a gzip member whose trailer gives its size (ISIZE, the size
/// modulo 2^32; the objects are far smaller). The decoder checks the CRC
/// at the end.
fn unpack(gzip: &[u8]) -> std::io::Result<Aligned> {
    let invalid = |what: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string());
    let Some(trailer) = gzip.len().checked_sub(4).map(|at| &gzip[at..]) else {
        return Err(invalid("gzip data too short"));
    };
    let size = u32::from_le_bytes(trailer.try_into().unwrap()) as usize;
    // The capacity covers the padding, so the buffer never moves.
    let mut buf = Vec::with_capacity(size + 7);
    let start = (8 - buf.as_ptr() as usize % 8) % 8;
    buf.resize(start + size, 0);
    let mut decoder = flate2::read::GzDecoder::new(gzip);
    decoder.read_exact(&mut buf[start..])?;
    if decoder.read(&mut [0u8; 1])? != 0 {
        return Err(invalid("gzip data longer than its trailer says"));
    }
    Ok(Aligned { buf, start })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn gzip(data: &[u8]) -> &'static [u8] {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(data).unwrap();
        Vec::leak(encoder.finish().unwrap())
    }

    #[test]
    fn a_stored_object_is_served_as_it_is() {
        static DATA: &[u8] = b"\x7fELF object";
        let object = EmbeddedObject::new(DATA, false);
        assert!(!object.is_empty());
        assert!(matches!(object.get(), ObjectBytes::Stored(bytes) if std::ptr::eq(bytes, DATA)));
    }

    #[test]
    fn a_gzip_object_unpacks_aligned_on_each_use() {
        let data: Vec<u8> = (0..100_000u32).flat_map(|n| (n % 251).to_le_bytes()).collect();
        let object = EmbeddedObject::new(gzip(&data), true);
        for _ in 0..2 {
            let bytes = object.get();
            assert!(matches!(bytes, ObjectBytes::Unpacked(_)));
            assert_eq!(&*bytes, &data[..]);
            assert_eq!(bytes.as_ptr() as usize % 8, 0);
        }
    }

    #[test]
    fn a_missing_object_stays_empty_with_gzip() {
        let object = EmbeddedObject::new(&[], true);
        assert!(object.is_empty());
        assert!(object.get().is_empty());
    }

    // What unpacking the embedded objects costs, on the machine and in the
    // build at hand (VEER_EBPF_GZIP=1 to measure it; a debug build inflates
    // several times slower than the daemon, so add --release):
    // cargo test --release embedded_object::tests::unpack_cost -- --ignored --nocapture
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "a measurement"]
    fn unpack_cost() {
        use crate::drop_watch_linux::EMBEDDED_DROP_WATCH_OBJECT;
        use crate::kernel_plugin_xdp_linux::EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT;
        use crate::kernel_runtime_linux::EMBEDDED_FORWARD_TC_OBJECT;
        use crate::kernel_runtime_xdp_linux::EMBEDDED_FORWARD_XDP_OBJECT;
        for (name, object) in [("tc", EMBEDDED_FORWARD_TC_OBJECT), ("xdp", EMBEDDED_FORWARD_XDP_OBJECT), ("dispatcher", EMBEDDED_PLUGIN_XDP_DISPATCHER_OBJECT), ("drops", EMBEDDED_DROP_WATCH_OBJECT)] {
            let rounds = 20;
            let ms = |since: std::time::Instant| since.elapsed().as_secs_f64() * 1000.0 / f64::from(rounds);
            let started = std::time::Instant::now();
            let mut size = 0;
            for _ in 0..rounds {
                size = object.get().len();
            }
            let get = ms(started);
            let started = std::time::Instant::now();
            for _ in 0..rounds {
                veer_ebpf::CollectionSpec::from_bytes(&object.get()).unwrap();
            }
            println!("\n{name}: gzip {EBPF_OBJECTS_GZIP}, stored {} bytes, object {size} bytes, get {get:.2} ms, get and parse {:.2} ms", object.stored.len(), ms(started));
        }
    }

    #[test]
    fn damaged_gzip_is_an_error() {
        let good = gzip(b"some object bytes, some object bytes");
        let mut longer = good.to_vec();
        let n = longer.len();
        longer[n - 4] = longer[n - 4].wrapping_sub(1); // ISIZE one short
        assert!(unpack(&longer).is_err());
        let mut flipped = good.to_vec();
        flipped[n - 8] ^= 1; // the CRC
        assert!(unpack(&flipped).is_err());
        assert!(unpack(b"xy").is_err());
        assert_eq!(unpack(good).unwrap().as_slice(), b"some object bytes, some object bytes");
    }
}
