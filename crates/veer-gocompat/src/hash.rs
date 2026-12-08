//! Deterministic hashes the Go daemon uses for IDs: Go `hash/fnv` FNV-1a
//! (32 and 64 bit) and the murmur3 fmix64 finalizer.
//!
//! Users in the Go code (for reference):
//! - `fnv.New64a`: kernel_rule_id.go (stable candidate rule IDs),
//!   kernel_runtime_map_layout_copy_linux.go, managed_network_runtime.go
//!   (`managedNetworkHash`: decimal network ID, a 0 byte, the trimmed key),
//!   plugin_dhcpv4_plan.go, plugin_egress_nat_plan.go,
//!   plugin_ipv6_assignment_plan.go;
//! - `fnv.New32a`: netservice/dhcpv4_linux.go (lease offsets);
//! - fmix64: procmgr.go `stableWorkerSlotForID`.

/// Go `fnv.New32a()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fnv32a(u32);

impl Default for Fnv32a {
    fn default() -> Self {
        Fnv32a::new()
    }
}

impl Fnv32a {
    const OFFSET: u32 = 2_166_136_261;
    const PRIME: u32 = 16_777_619;

    pub const fn new() -> Fnv32a {
        Fnv32a(Self::OFFSET)
    }

    /// `h.Write(data)`.
    pub fn write(&mut self, data: &[u8]) {
        let mut h = self.0;
        for &b in data {
            h ^= b as u32;
            h = h.wrapping_mul(Self::PRIME);
        }
        self.0 = h;
    }

    /// `h.Sum32()`.
    pub const fn sum32(&self) -> u32 {
        self.0
    }

    /// `h.Sum(nil)`: big-endian bytes.
    pub fn sum(&self) -> [u8; 4] {
        self.0.to_be_bytes()
    }
}

/// Go `fnv.New64a()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fnv64a(u64);

impl Default for Fnv64a {
    fn default() -> Self {
        Fnv64a::new()
    }
}

impl Fnv64a {
    const OFFSET: u64 = 14_695_981_039_346_656_037;
    const PRIME: u64 = 1_099_511_628_211;

    pub const fn new() -> Fnv64a {
        Fnv64a(Self::OFFSET)
    }

    /// `h.Write(data)`.
    pub fn write(&mut self, data: &[u8]) {
        let mut h = self.0;
        for &b in data {
            h ^= b as u64;
            h = h.wrapping_mul(Self::PRIME);
        }
        self.0 = h;
    }

    /// `h.Sum64()`.
    pub const fn sum64(&self) -> u64 {
        self.0
    }

    /// `h.Sum(nil)`: big-endian bytes.
    pub fn sum(&self) -> [u8; 8] {
        self.0.to_be_bytes()
    }
}

/// FNV-1a 32 of one byte string.
pub fn fnv32a(data: &[u8]) -> u32 {
    let mut h = Fnv32a::new();
    h.write(data);
    h.sum32()
}

/// FNV-1a 64 of one byte string.
pub fn fnv64a(data: &[u8]) -> u64 {
    let mut h = Fnv64a::new();
    h.write(data);
    h.sum64()
}

/// The murmur3 64-bit finalizer (fmix64) as procmgr.go's
/// `stableWorkerSlotForID` applies it to `uint64(id)`.
pub const fn fmix64(mut u: u64) -> u64 {
    u ^= u >> 33;
    u = u.wrapping_mul(0xff51_afd7_ed55_8ccd);
    u ^= u >> 33;
    u = u.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    u ^= u >> 33;
    u
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_values() {
        // Offset bases; other values are compared with Go in tests/fixtures.rs.
        assert_eq!(fnv32a(b""), 0x811c9dc5);
        assert_eq!(fnv64a(b""), 0xcbf29ce484222325);
        let mut h = Fnv64a::new();
        h.write(b"a");
        h.write(b"bc");
        assert_eq!(h.sum64(), fnv64a(b"abc"));
        assert_eq!(fmix64(0), 0);
    }
}
