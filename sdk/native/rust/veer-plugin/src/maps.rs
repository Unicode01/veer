//! Maps another plugin shares (`ebpf.mapShare` there,
//! [`Host::ebpf_map_open_shared`] here): read and written through a
//! descriptor of the plugin's own, from any of its threads, without the
//! host in between. On a host without `ebpf.map_share.v1` opening
//! one fails.

use std::io;

use crate::error::{Error, Result};
use crate::host::Host;
use crate::{json, Value};

/// The kernel error of a write into a full map (`E2BIG`).
pub const MAP_FULL: i32 = 7;

/// A map of another plugin.
#[derive(Debug)]
pub struct SharedMap {
    /// The kernel's ID of the map: another one after the owner's object was
    /// loaded anew without its maps.
    pub id: u64,
    pub key_size: usize,
    pub value_size: usize,
    pub max_entries: usize,
    store: Store,
}

#[derive(Debug)]
enum Store {
    #[cfg(target_os = "linux")]
    Kernel(std::os::fd::OwnedFd),
    #[cfg(any(test, feature = "testing"))]
    Memory(std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<Vec<u8>, Vec<u8>>>>),
}

impl Host {
    /// `ebpf.mapShare(object, map, {plugins})`: lets these plugins open one
    /// of this plugin's maps, to read and write it; the list replaces the
    /// former one. Returns the map's shape with its `id`. The grant ends
    /// with the instance, so share again in onReconcile.
    pub fn ebpf_map_share(&self, object: &str, map: &str, plugins: &[&str]) -> Result<Value> {
        self.call("ebpf.mapShare", json!([object, map, {"plugins": plugins}]))
    }

    /// `ebpf.mapOpen(object, map, {plugin})`: a map `plugin` shares with
    /// this one.
    pub fn ebpf_map_open_shared(&self, plugin: &str, object: &str, map: &str) -> Result<SharedMap> {
        let reply = self.call("ebpf.mapOpen", json!([object, map, {"plugin": plugin}]))?;
        SharedMap::from_reply(&reply)
    }
}

impl SharedMap {
    fn from_reply(reply: &Value) -> Result<SharedMap> {
        let number = |name: &str| reply.get(name).and_then(Value::as_u64);
        let size = |name: &str| number(name).filter(|n| *n > 0).map(|n| n as usize).ok_or_else(|| Error::msg(format!("ebpf.mapOpen: the reply has no {name}")));
        let store = Store::from_reply(reply)?;
        Ok(SharedMap { id: number("id").unwrap_or(0), key_size: size("key_size")?, value_size: size("value_size")?, max_entries: size("max_entries")?, store })
    }

    fn check(&self, key: &[u8]) -> io::Result<()> {
        if key.len() == self.key_size {
            return Ok(());
        }
        Err(io::Error::new(io::ErrorKind::InvalidInput, "key size does not match the map"))
    }

    /// The value of `key`, if it is there.
    pub fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.check(key)?;
        match &self.store {
            #[cfg(target_os = "linux")]
            Store::Kernel(fd) => {
                let mut value = vec![0u8; self.value_size];
                match kernel::call(kernel::LOOKUP, fd, key.as_ptr(), value.as_mut_ptr()) {
                    Ok(()) => Ok(Some(value)),
                    Err(err) if err.raw_os_error() == Some(kernel::ENOENT) => Ok(None),
                    Err(err) => Err(err),
                }
            }
            #[cfg(any(test, feature = "testing"))]
            Store::Memory(map) => Ok(map.lock().unwrap().get(key).cloned()),
            #[cfg(not(any(target_os = "linux", test, feature = "testing")))]
            _ => unreachable!(),
        }
    }

    /// Writes an entry. A full map answers with the OS error [`MAP_FULL`].
    pub fn put(&self, key: &[u8], value: &[u8]) -> io::Result<()> {
        self.check(key)?;
        if value.len() != self.value_size {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "value size does not match the map"));
        }
        match &self.store {
            #[cfg(target_os = "linux")]
            Store::Kernel(fd) => kernel::call(kernel::UPDATE, fd, key.as_ptr(), value.as_ptr() as *mut u8),
            #[cfg(any(test, feature = "testing"))]
            Store::Memory(map) => {
                let mut map = map.lock().unwrap();
                if !map.contains_key(key) && map.len() >= self.max_entries {
                    return Err(io::Error::from_raw_os_error(MAP_FULL));
                }
                map.insert(key.to_vec(), value.to_vec());
                Ok(())
            }
            #[cfg(not(any(target_os = "linux", test, feature = "testing")))]
            _ => unreachable!(),
        }
    }

    /// Deletes an entry; false when it was not there.
    pub fn delete(&self, key: &[u8]) -> io::Result<bool> {
        self.check(key)?;
        match &self.store {
            #[cfg(target_os = "linux")]
            Store::Kernel(fd) => match kernel::call(kernel::DELETE, fd, key.as_ptr(), std::ptr::null_mut()) {
                Ok(()) => Ok(true),
                Err(err) if err.raw_os_error() == Some(kernel::ENOENT) => Ok(false),
                Err(err) => Err(err),
            },
            #[cfg(any(test, feature = "testing"))]
            Store::Memory(map) => Ok(map.lock().unwrap().remove(key).is_some()),
            #[cfg(not(any(target_os = "linux", test, feature = "testing")))]
            _ => unreachable!(),
        }
    }

    /// The map's keys, at most `max_entries` of them. An entry written or
    /// deleted meanwhile may be missing or come twice.
    pub fn keys(&self) -> io::Result<Vec<Vec<u8>>> {
        match &self.store {
            #[cfg(target_os = "linux")]
            Store::Kernel(fd) => {
                let mut keys: Vec<Vec<u8>> = Vec::new();
                while keys.len() < self.max_entries {
                    let mut next = vec![0u8; self.key_size];
                    let from = keys.last().map_or(std::ptr::null(), |key| key.as_ptr());
                    match kernel::call(kernel::NEXT_KEY, fd, from, next.as_mut_ptr()) {
                        Ok(()) => keys.push(next),
                        Err(err) if err.raw_os_error() == Some(kernel::ENOENT) => break,
                        Err(err) => return Err(err),
                    }
                }
                Ok(keys)
            }
            #[cfg(any(test, feature = "testing"))]
            Store::Memory(map) => Ok(map.lock().unwrap().keys().cloned().collect()),
            #[cfg(not(any(target_os = "linux", test, feature = "testing")))]
            _ => unreachable!(),
        }
    }
}

impl Store {
    fn from_reply(reply: &Value) -> Result<Store> {
        #[cfg(any(test, feature = "testing"))]
        if let Some(index) = reply.get("memory").and_then(Value::as_u64) {
            return Ok(Store::Memory(testing::memory(index as usize)));
        }
        #[cfg(target_os = "linux")]
        if let Some(fd) = reply.get("fd").and_then(Value::as_i64).and_then(|fd| i32::try_from(fd).ok()).filter(|fd| *fd >= 0) {
            // SAFETY: the worker names a descriptor it keeps open at least
            // until this plugin's next call; the copy is the plugin's own.
            let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }.try_clone_to_owned();
            return Ok(Store::Kernel(fd.map_err(|err| Error::msg(format!("ebpf.mapOpen: {err}")))?));
        }
        let _ = reply;
        Err(Error::msg("ebpf.mapOpen: the reply has no map descriptor"))
    }
}

#[cfg(target_os = "linux")]
mod kernel {
    use std::io;
    use std::os::fd::{AsRawFd, OwnedFd};

    pub const LOOKUP: i64 = 1;
    pub const UPDATE: i64 = 2;
    pub const DELETE: i64 = 3;
    pub const NEXT_KEY: i64 = 4;
    pub const ENOENT: i32 = 2;

    #[cfg(target_arch = "x86_64")]
    const SYS_BPF: i64 = 321;
    #[cfg(not(target_arch = "x86_64"))]
    const SYS_BPF: i64 = 280;

    /// union bpf_attr of the BPF_MAP_*_ELEM and GET_NEXT_KEY commands.
    #[repr(C)]
    struct ElementAttr {
        map_fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    // libc, which std links anyway; the SDK has no dependency on the crate.
    extern "C" {
        fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
    }

    pub fn call(command: i64, fd: &OwnedFd, key: *const u8, value: *mut u8) -> io::Result<()> {
        let attr = ElementAttr { map_fd: fd.as_raw_fd() as u32, pad: 0, key: key as u64, value: value as u64, flags: 0 };
        // SAFETY: attr points at live buffers of the map's key and value size.
        let rc = unsafe {
            syscall(SYS_BPF as std::ffi::c_long, command as std::ffi::c_long, &attr as *const ElementAttr, std::mem::size_of::<ElementAttr>())
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Shared maps in memory, for tests of plugins.
#[cfg(any(test, feature = "testing"))]
pub(crate) mod testing {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use super::{SharedMap, Store};
    use crate::{json, Value};

    pub type Memory = Arc<Mutex<BTreeMap<Vec<u8>, Vec<u8>>>>;

    static MAPS: Mutex<Vec<Memory>> = Mutex::new(Vec::new());

    pub fn memory(index: usize) -> Memory {
        MAPS.lock().unwrap()[index].clone()
    }

    /// A map that stands in for a kernel one.
    #[derive(Clone, Debug)]
    pub struct MemoryMap {
        pub entries: Memory,
        index: usize,
        shape: (usize, usize, usize),
    }

    impl MemoryMap {
        pub fn new(key_size: usize, value_size: usize, max_entries: usize) -> MemoryMap {
            let entries = Memory::default();
            let mut maps = MAPS.lock().unwrap();
            maps.push(entries.clone());
            MemoryMap { entries, index: maps.len() - 1, shape: (key_size, value_size, max_entries) }
        }

        pub fn id(&self) -> u64 {
            1_000 + self.index as u64
        }

        /// What a fake host answers `ebpf.mapOpen` with.
        pub fn reply(&self) -> Value {
            let (key_size, value_size, max_entries) = self.shape;
            json!({"id": self.id(), "key_size": key_size, "value_size": value_size, "max_entries": max_entries, "memory": self.index})
        }

        pub fn open(&self) -> SharedMap {
            let (key_size, value_size, max_entries) = self.shape;
            SharedMap { id: self.id(), key_size, value_size, max_entries, store: Store::Memory(self.entries.clone()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::MemoryMap;
    use super::*;
    use crate::testing::MockHost;

    #[test]
    fn a_shared_map_is_opened_and_written() {
        let memory = MemoryMap::new(4, 8, 2);
        let mock = MockHost::new();
        let reply = memory.reply();
        mock.on("ebpf.mapOpen", move |args| {
            assert_eq!(*args, json!(["steer", "hosts", {"plugin": "owner"}]));
            Ok(reply.clone())
        });
        let map = mock.host().ebpf_map_open_shared("owner", "steer", "hosts").unwrap();
        assert_eq!((map.id, map.key_size, map.value_size, map.max_entries), (memory.id(), 4, 8, 2));
        map.put(&[1, 2, 3, 4], &[7; 8]).unwrap();
        assert_eq!(map.get(&[1, 2, 3, 4]).unwrap(), Some(vec![7; 8]));
        assert_eq!(map.get(&[9, 9, 9, 9]).unwrap(), None);
        map.put(&[1, 2, 3, 5], &[8; 8]).unwrap();
        assert_eq!(map.put(&[1, 2, 3, 6], &[9; 8]).unwrap_err().raw_os_error(), Some(MAP_FULL));
        map.put(&[1, 2, 3, 5], &[9; 8]).unwrap();
        assert_eq!(map.keys().unwrap().len(), 2);
        assert!(map.delete(&[1, 2, 3, 4]).unwrap() && !map.delete(&[1, 2, 3, 4]).unwrap());
        assert!(map.put(&[1, 2, 3], &[0; 8]).is_err() && map.put(&[1, 2, 3, 4], &[0; 4]).is_err() && map.get(&[1]).is_err());
    }

    #[test]
    fn a_reply_without_a_descriptor_is_an_error() {
        let mock = MockHost::new();
        mock.on("ebpf.mapOpen", |_| Ok(json!({"key_size": 4, "value_size": 8, "max_entries": 1})));
        let err = mock.host().ebpf_map_open_shared("owner", "steer", "hosts").unwrap_err();
        assert!(err.to_string().contains("no map descriptor"), "{err}");
    }
}
