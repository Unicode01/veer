//! `ebpf.Map`: a map file descriptor with cilium/ebpf's semantics.
//!
//! Keys and values are bytes (`*_raw`/`*_bytes` methods) or [`Pod`] types.
//! Per-CPU maps take and return one value per possible CPU, each padded to
//! 8 bytes in the kernel buffer as cilium does. Errors follow cilium's
//! wording ("lookup: key does not exist") and kinds
//! ([`Error::is_key_not_exist`] and friends).

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use crate::elf;
use crate::err;
use crate::error::{Error, Result};
use crate::pod::{self, Pod};
use crate::spec::{MapDescriptor, MapSpec, BPF_F_MMAPABLE};
use crate::sys;
use crate::types::MapType;

/// ebpf.MapUpdateFlags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpdateFlags(pub u64);

impl UpdateFlags {
    /// UpdateAny: create or update.
    pub const ANY: UpdateFlags = UpdateFlags(sys::BPF_ANY);
    /// UpdateNoExist: create only.
    pub const NO_EXIST: UpdateFlags = UpdateFlags(sys::BPF_NOEXIST);
    /// UpdateExist: update only.
    pub const EXIST: UpdateFlags = UpdateFlags(sys::BPF_EXIST);
    /// UpdateLock: update a spin-locked value.
    pub const LOCK: UpdateFlags = UpdateFlags(4);
}

/// wrapMapError: ENOENT is ErrKeyNotExist, EEXIST ErrKeyExist, ENOTSUPP
/// ErrNotSupported, E2BIG "key too big for map".
pub(crate) fn wrap_map_error(err: Error) -> Error {
    match err.raw_os_error() {
        Some(libc::ENOENT) => Error::KeyNotExist,
        Some(libc::EEXIST) => Error::KeyExist,
        Some(crate::error::libc_errno::ENOTSUPP) => Error::NotSupported(String::new()),
        Some(libc::E2BIG) => err.context("key too big for map"),
        _ => err,
    }
}

/// ebpf.MapInfo (what Veer reads of it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MapInfo {
    pub map_type: MapType,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    /// The kernel's name of the map (cut to 15 bytes).
    pub name: String,
    id: u32,
    btf_id: u32,
}

impl MapInfo {
    /// MapInfo.ID(); false on kernels that do not report it.
    pub fn id(&self) -> Option<u32> {
        (self.id != 0).then_some(self.id)
    }

    /// MapInfo.BTFID().
    pub fn btf_id(&self) -> Option<u32> {
        (self.btf_id != 0).then_some(self.btf_id)
    }

    pub fn descriptor(&self) -> MapDescriptor {
        MapDescriptor {
            map_type: self.map_type,
            key_size: self.key_size,
            value_size: self.value_size,
            max_entries: self.max_entries,
            flags: self.flags,
        }
    }

    pub(crate) fn from_raw(info: &sys::BpfMapInfo) -> MapInfo {
        MapInfo {
            map_type: MapType(info.map_type),
            key_size: info.key_size,
            value_size: info.value_size,
            max_entries: info.max_entries,
            flags: info.map_flags,
            name: sys::log_string(&info.name),
            id: info.id,
            btf_id: info.btf_id,
        }
    }
}

/// An open map (ebpf.Map). Dropping it closes the fd (Map.Close).
#[derive(Debug)]
pub struct Map {
    name: String,
    fd: OwnedFd,
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
    pinned_path: Option<String>,
    full_value_size: usize,
}

fn round_up8(n: usize) -> usize {
    (n + 7) & !7
}

/// FSType check of sys.Pin: the directory must be on a bpf filesystem.
fn check_bpffs(path: &str) -> Result<()> {
    const BPF_FS_MAGIC: i64 = 0xcafe4a11;
    let dir = std::path::Path::new(path).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| ".".into());
    let dir = if dir.as_os_str().is_empty() { std::path::PathBuf::from(".") } else { dir };
    let cdir = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).map_err(|_| Error::Errno(libc::EINVAL))?;
    // SAFETY: statfs with a valid C string and output struct.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(cdir.as_ptr(), &mut st) } != 0 {
        return Err(Error::last_os_error());
    }
    if st.f_type as i64 != BPF_FS_MAGIC {
        return Err(err!("{path} is not on a bpf filesystem"));
    }
    Ok(())
}

/// sys.Pin: pins `fd` at `new_path`, moving an existing pin with
/// renameat2(RENAME_NOREPLACE) when the object was pinned elsewhere.
pub(crate) fn pin_object(current: Option<&str>, new_path: &str, fd: RawFd) -> Result<()> {
    if new_path.is_empty() {
        return Err(err!("given pinning path cannot be empty"));
    }
    if current == Some(new_path) {
        return Ok(());
    }
    check_bpffs(new_path)?;
    let Some(current) = current else {
        return sys::obj_pin(fd, new_path);
    };
    let from = std::ffi::CString::new(current).map_err(|_| Error::Errno(libc::EINVAL))?;
    let to = std::ffi::CString::new(new_path).map_err(|_| Error::Errno(libc::EINVAL))?;
    // SAFETY: renameat2 with valid C strings.
    let ret = unsafe {
        libc::syscall(libc::SYS_renameat2, libc::AT_FDCWD, from.as_ptr(), libc::AT_FDCWD, to.as_ptr(), libc::RENAME_NOREPLACE)
    };
    if ret == 0 {
        return Ok(());
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if errno != libc::ENOENT {
        return Err(Error::Errno(errno).context(format!("unable to move pinned object to new path {new_path}")));
    }
    sys::obj_pin(fd, new_path)
}

/// sys.Unpin: removes the pin; a missing file is fine.
pub(crate) fn unpin_object(path: Option<&str>) -> Result<()> {
    let Some(path) = path else { return Ok(()) };
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

impl Map {
    /// NewMapFromFD: takes ownership of `fd` and reads its info.
    pub fn from_fd(fd: OwnedFd) -> Result<Map> {
        let info = sys::map_info(fd.as_raw_fd()).map_err(|e| e.context("get map info"))?;
        Map::with_info(fd, &info, None)
    }

    fn with_info(fd: OwnedFd, info: &sys::BpfMapInfo, name: Option<&str>) -> Result<Map> {
        let map_type = MapType(info.map_type);
        let full_value_size = if map_type.has_per_cpu_value() {
            round_up8(info.value_size as usize) * sys::possible_cpus()?
        } else {
            info.value_size as usize
        };
        Ok(Map {
            name: name.map(str::to_string).unwrap_or_else(|| sys::log_string(&info.name)),
            fd,
            map_type,
            key_size: info.key_size,
            value_size: info.value_size,
            max_entries: info.max_entries,
            flags: info.map_flags,
            pinned_path: None,
            full_value_size,
        })
    }

    /// NewMap: creates a map from a spec (without BTF), writes a data
    /// section's contents and freezes `.rodata*` (Map.finalize).
    pub fn new(spec: &MapSpec) -> Result<Map> {
        Map::create(spec, 0)
    }

    pub(crate) fn create(spec: &MapSpec, extra_flags: u32) -> Result<Map> {
        let flags = spec.flags | extra_flags;
        let fd = sys::map_create(&sys::MapCreate {
            map_type: spec.map_type.0,
            key_size: spec.key_size,
            value_size: spec.value_size,
            max_entries: spec.max_entries,
            map_flags: flags,
            name: elf::kernel_object_name(&spec.name),
            ..Default::default()
        })
        .map_err(|e| map_create_error(e, spec))?;
        let info = sys::map_info(fd.as_raw_fd()).map_err(|e| e.context("get map info"))?;
        let mut map = Map::with_info(fd, &info, Some(&spec.name))?;
        // The kernel reports what it created; keep the spec's view of the
        // flags it set (cilium keeps the spec's values too).
        map.flags = flags;
        if !spec.map_type.can_store_program() {
            map.finalize(spec).map_err(|e| e.context(format!("finalizing map {}", spec.name)))?;
        }
        Ok(map)
    }

    /// Map.finalize: contents, then freeze constant sections.
    fn finalize(&self, spec: &MapSpec) -> Result<()> {
        if let Some(contents) = &spec.contents {
            self.put_raw(&0u32.to_ne_bytes(), contents).map_err(|e| e.context("putting value: key 0"))?;
        }
        if spec.is_constant_data_section() {
            self.freeze().map_err(|e| e.context("freezing map"))?;
        }
        Ok(())
    }

    /// NewMapFromID.
    pub fn from_id(id: u32) -> Result<Map> {
        let fd = sys::fd_by_id(sys::BPF_MAP_GET_FD_BY_ID, id)?;
        Map::from_fd(fd)
    }

    /// LoadPinnedMap(path, nil): the map remembers the path it was loaded
    /// from (IsPinned is true, Pin to the same path is a no-op).
    pub fn load_pinned(path: &str) -> Result<Map> {
        let fd = sys::obj_get(path, 0).map_err(|e| e.context(format!("open pinned map {path}")))?;
        let mut map = Map::from_fd(fd)?;
        map.pinned_path = Some(path.to_string());
        Ok(map)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn map_type(&self) -> MapType {
        self.map_type
    }

    pub fn key_size(&self) -> u32 {
        self.key_size
    }

    pub fn value_size(&self) -> u32 {
        self.value_size
    }

    pub fn max_entries(&self) -> u32 {
        self.max_entries
    }

    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// The size of a value buffer: value_size, or the padded per-CPU
    /// values of every possible CPU.
    pub fn full_value_size(&self) -> usize {
        self.full_value_size
    }

    /// Map.FD.
    pub fn fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub fn descriptor(&self) -> MapDescriptor {
        MapDescriptor {
            map_type: self.map_type,
            key_size: self.key_size,
            value_size: self.value_size,
            max_entries: self.max_entries,
            flags: self.flags,
        }
    }

    /// Map.Info.
    pub fn info(&self) -> Result<MapInfo> {
        Ok(MapInfo::from_raw(&sys::map_info(self.fd())?))
    }

    /// The map's kernel ID (MapInfo.ID()).
    pub fn id(&self) -> Result<u32> {
        self.info()?.id().ok_or_else(|| Error::NotSupported("map ID".into()))
    }

    /// Map.Clone: a second fd for the same map, not pinned.
    pub fn try_clone(&self) -> Result<Map> {
        let fd = self.fd.try_clone().map_err(|e| Error::from(e).context("can't clone map"))?;
        Ok(Map {
            name: self.name.clone(),
            fd,
            map_type: self.map_type,
            key_size: self.key_size,
            value_size: self.value_size,
            max_entries: self.max_entries,
            flags: self.flags,
            pinned_path: None,
            full_value_size: self.full_value_size,
        })
    }

    /// Map.Pin.
    pub fn pin(&mut self, path: &str) -> Result<()> {
        pin_object(self.pinned_path.as_deref(), path, self.fd())?;
        self.pinned_path = Some(path.to_string());
        Ok(())
    }

    /// Map.Unpin.
    pub fn unpin(&mut self) -> Result<()> {
        unpin_object(self.pinned_path.as_deref())?;
        self.pinned_path = None;
        Ok(())
    }

    /// Drops the remembered pin path without touching the file system (the
    /// map stays pinned there if it was).
    pub fn forget_pin(&mut self) {
        self.pinned_path = None;
    }

    /// Map.IsPinned.
    pub fn is_pinned(&self) -> bool {
        self.pinned_path.is_some()
    }

    pub fn pinned_path(&self) -> Option<&str> {
        self.pinned_path.as_deref()
    }

    /// Map.Freeze.
    pub fn freeze(&self) -> Result<()> {
        sys::map_freeze(self.fd()).map_err(|e| e.context("can't freeze map"))
    }

    /// Map.Close.
    pub fn close(self) {}

    fn check_key(&self, key: &[u8]) -> Result<()> {
        if key.len() != self.key_size as usize {
            return Err(err!("can't marshal key: {} doesn't marshal to {} bytes", key.len(), self.key_size));
        }
        Ok(())
    }

    // ---- raw access ----

    /// Map.LookupWithFlags into a buffer of full_value_size bytes.
    pub fn lookup_raw_with_flags(&self, key: &[u8], value: &mut [u8], flags: u64) -> Result<()> {
        self.check_key(key)?;
        if value.len() != self.full_value_size {
            return Err(err!("value buffer has {} bytes, map needs {}", value.len(), self.full_value_size));
        }
        sys::map_lookup(self.fd(), key, value, flags).map_err(|e| wrap_map_error(e).context("lookup"))
    }

    /// Map.Lookup into a buffer of full_value_size bytes.
    pub fn lookup_raw(&self, key: &[u8], value: &mut [u8]) -> Result<()> {
        self.lookup_raw_with_flags(key, value, 0)
    }

    /// Map.LookupBytes: None when the key does not exist.
    pub fn lookup_bytes(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut value = vec![0u8; self.full_value_size];
        match self.lookup_raw(key, &mut value) {
            Ok(()) => Ok(Some(value)),
            Err(err) if err.is_key_not_exist() => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Map.LookupAndDelete.
    pub fn lookup_and_delete_raw(&self, key: &[u8], value: &mut [u8]) -> Result<()> {
        self.check_key(key)?;
        sys::map_lookup_and_delete(self.fd(), key, value, 0).map_err(|e| wrap_map_error(e).context("lookup and delete"))
    }

    /// Map.Update with a value of full_value_size bytes (per-CPU: padded
    /// per CPU).
    pub fn update_raw(&self, key: &[u8], value: &[u8], flags: UpdateFlags) -> Result<()> {
        self.check_key(key)?;
        if value.len() != self.full_value_size && !(self.map_type.can_store_program() || self.is_fd_map()) {
            return Err(err!("marshal value: {} doesn't marshal to {} bytes", value.len(), self.full_value_size));
        }
        sys::map_update(self.fd(), key, value, flags.0).map_err(|e| wrap_map_error(e).context("update"))
    }

    /// Map.Put (UpdateAny).
    pub fn put_raw(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.update_raw(key, value, UpdateFlags::ANY)
    }

    /// Map.Delete.
    pub fn delete_raw(&self, key: &[u8]) -> Result<()> {
        self.check_key(key)?;
        sys::map_delete(self.fd(), key).map_err(|e| wrap_map_error(e).context("delete"))
    }

    /// Map.NextKey: ErrKeyNotExist after the last key.
    pub fn next_key_raw(&self, key: Option<&[u8]>, next: &mut [u8]) -> Result<()> {
        if let Some(key) = key {
            self.check_key(key)?;
        }
        if next.len() != self.key_size as usize {
            return Err(err!("can't unmarshal next key: buffer has {} bytes, key has {}", next.len(), self.key_size));
        }
        sys::map_get_next_key(self.fd(), key, next).map_err(|e| wrap_map_error(e).context("next key"))
    }

    /// Map.NextKeyBytes: None after the last key.
    pub fn next_key_bytes(&self, key: Option<&[u8]>) -> Result<Option<Vec<u8>>> {
        let mut next = vec![0u8; self.key_size as usize];
        match self.next_key_raw(key, &mut next) {
            Ok(()) => Ok(Some(next)),
            Err(err) if err.is_key_not_exist() => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Whether the map holds more than `limit` entries; reads no further.
    /// Not in cilium. In a hash map the kernel starts over when the entry it
    /// goes on from was just deleted, so the answer may then be yes early.
    pub fn holds_more_than(&self, limit: u64) -> Result<bool> {
        let (mut key, mut next) = (vec![0u8; self.key_size as usize], vec![0u8; self.key_size as usize]);
        let mut count = 0;
        loop {
            match self.next_key_raw((count > 0).then_some(key.as_slice()), &mut next) {
                Ok(()) => {}
                Err(err) if err.is_key_not_exist() => return Ok(false),
                Err(err) => return Err(err),
            }
            count += 1;
            if count > limit {
                return Ok(true);
            }
            std::mem::swap(&mut key, &mut next);
        }
    }

    fn is_fd_map(&self) -> bool {
        matches!(
            self.map_type,
            MapType::PROGRAM_ARRAY | MapType::ARRAY_OF_MAPS | MapType::HASH_OF_MAPS | MapType::PERF_EVENT_ARRAY | MapType::CGROUP_ARRAY
        )
    }

    // ---- typed access ----

    fn check_value_type<V>(&self) -> Result<()> {
        if std::mem::size_of::<V>() != self.value_size as usize {
            return Err(err!("value type has {} bytes, map value has {}", std::mem::size_of::<V>(), self.value_size));
        }
        if self.map_type.has_per_cpu_value() {
            return Err(err!("per-cpu value requires a slice or a pointer to slice"));
        }
        Ok(())
    }

    /// Map.Lookup(key, &value).
    pub fn lookup<K: Pod, V: Pod>(&self, key: &K) -> Result<V> {
        self.check_value_type::<V>()?;
        let mut value: V = pod::zeroed();
        self.lookup_raw(pod::bytes_of(key), pod::bytes_of_mut(&mut value))?;
        Ok(value)
    }

    /// Map.Lookup that leaves `value` alone when the key is missing.
    pub fn lookup_into<K: Pod, V: Pod>(&self, key: &K, value: &mut V) -> Result<()> {
        self.check_value_type::<V>()?;
        self.lookup_raw(pod::bytes_of(key), pod::bytes_of_mut(value))
    }

    /// Map.LookupAndDelete(key, &value).
    pub fn lookup_and_delete<K: Pod, V: Pod>(&self, key: &K) -> Result<V> {
        self.check_value_type::<V>()?;
        let mut value: V = pod::zeroed();
        self.lookup_and_delete_raw(pod::bytes_of(key), pod::bytes_of_mut(&mut value))?;
        Ok(value)
    }

    /// Map.Update(key, value, flags).
    pub fn update<K: Pod, V: Pod>(&self, key: &K, value: &V, flags: UpdateFlags) -> Result<()> {
        if !self.is_fd_map() {
            self.check_value_type::<V>()?;
        }
        self.update_raw(pod::bytes_of(key), pod::bytes_of(value), flags)
    }

    /// Map.Put(key, value).
    pub fn put<K: Pod, V: Pod>(&self, key: &K, value: &V) -> Result<()> {
        self.update(key, value, UpdateFlags::ANY)
    }

    /// Map.Delete(key).
    pub fn delete<K: Pod>(&self, key: &K) -> Result<()> {
        self.delete_raw(pod::bytes_of(key))
    }

    /// Map.NextKey(key, &next) with cilium's NextKeyBytes convention: None
    /// after the last key.
    pub fn next_key<K: Pod>(&self, key: Option<&K>) -> Result<Option<K>> {
        let mut next: K = pod::zeroed();
        match self.next_key_raw(key.map(pod::bytes_of), pod::bytes_of_mut(&mut next)) {
            Ok(()) => Ok(Some(next)),
            Err(err) if err.is_key_not_exist() => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// A ProgramArray (or other fd map) slot: Map.Put(index, prog.FD()).
    pub fn put_fd(&self, index: u32, fd: RawFd) -> Result<()> {
        self.update_raw(&index.to_ne_bytes(), &(fd as u32).to_ne_bytes(), UpdateFlags::ANY)
    }

    // ---- per-CPU values ----

    fn check_per_cpu<V>(&self) -> Result<usize> {
        if !self.map_type.has_per_cpu_value() {
            return Err(err!("map type {} is not per-CPU", self.map_type));
        }
        if std::mem::size_of::<V>() != self.value_size as usize {
            return Err(err!("per-cpu value: value type has {} bytes, map value has {}", std::mem::size_of::<V>(), self.value_size));
        }
        Ok(round_up8(self.value_size as usize))
    }

    /// Splits a per-CPU buffer into values (unmarshalPerCPUValue).
    pub fn per_cpu_values<V: Pod>(&self, raw: &[u8]) -> Result<Vec<V>> {
        let stride = self.check_per_cpu::<V>()?;
        Ok(raw
            .chunks(stride)
            .map(|chunk| pod::from_bytes::<V>(&chunk[..self.value_size as usize]).unwrap_or_else(pod::zeroed))
            .collect())
    }

    /// Map.Lookup(key, &[]V) of a per-CPU map: one value per possible CPU.
    pub fn lookup_per_cpu<K: Pod, V: Pod>(&self, key: &K) -> Result<Vec<V>> {
        self.check_per_cpu::<V>()?;
        let mut raw = vec![0u8; self.full_value_size];
        self.lookup_raw(pod::bytes_of(key), &mut raw)?;
        self.per_cpu_values(&raw)
    }

    /// Map.Update(key, []V, flags) of a per-CPU map; `values` has one value
    /// per possible CPU.
    pub fn update_per_cpu<K: Pod, V: Pod>(&self, key: &K, values: &[V], flags: UpdateFlags) -> Result<()> {
        let stride = self.check_per_cpu::<V>()?;
        let cpus = sys::possible_cpus()?;
        if values.len() != cpus {
            return Err(err!("marshal value: per-CPU value has {} elements, want {cpus}", values.len()));
        }
        let mut raw = vec![0u8; self.full_value_size];
        for (cpu, value) in values.iter().enumerate() {
            raw[cpu * stride..cpu * stride + self.value_size as usize].copy_from_slice(pod::bytes_of(value));
        }
        self.update_raw(pod::bytes_of(key), &raw, flags)
    }

    /// Map.Put(key, []V) of a per-CPU map.
    pub fn put_per_cpu<K: Pod, V: Pod>(&self, key: &K, values: &[V]) -> Result<()> {
        self.update_per_cpu(key, values, UpdateFlags::ANY)
    }

    /// Per-CPU raw values (`[][]byte`, each value_size long) as
    /// Map.Put(index, [][]byte) takes them.
    pub fn put_per_cpu_bytes(&self, key: &[u8], values: &[Vec<u8>]) -> Result<()> {
        let stride = round_up8(self.value_size as usize);
        let mut raw = vec![0u8; self.full_value_size];
        for (cpu, value) in values.iter().enumerate() {
            let len = value.len().min(self.value_size as usize);
            if cpu * stride + len > raw.len() {
                return Err(err!("marshal value: too many per-CPU values"));
            }
            raw[cpu * stride..cpu * stride + len].copy_from_slice(&value[..len]);
        }
        self.update_raw(key, &raw, UpdateFlags::ANY)
    }

    // ---- iteration ----

    /// Map.Iterate.
    pub fn iterate(&self) -> MapIterator<'_> {
        MapIterator { map: self, cursor: None, count: 0, done: false, err: None }
    }

    /// Every key, in the kernel's order (an Iterate that keeps keys only).
    pub fn keys(&self) -> Result<Vec<Vec<u8>>> {
        let mut keys = Vec::new();
        let mut iter = self.iterate();
        let mut key = vec![0u8; self.key_size as usize];
        let mut value = vec![0u8; self.full_value_size];
        while iter.next_raw(&mut key, &mut value) {
            keys.push(key.clone());
        }
        match iter.into_err() {
            Some(err) => Err(err),
            None => Ok(keys),
        }
    }

    // ---- batch operations ----

    fn batch_cursor_bytes(&self, cursor: &mut MapBatchCursor) -> Result<()> {
        // generic_map_lookup_batch wants key_size bytes, the hash maps a u32.
        let len = (self.key_size as usize).max(4);
        match cursor.map_fd {
            None => {
                cursor.map_fd = Some(self.fd());
                cursor.opaque = vec![0u8; len];
                cursor.started = false;
            }
            Some(fd) if fd != self.fd() => return Err(err!("a cursor may not be reused across maps")),
            Some(_) => {}
        }
        Ok(())
    }

    fn batch_lookup_cmd(&self, cmd: i32, cursor: &mut MapBatchCursor, keys: &mut [u8], values: &mut [u8], count: usize) -> (usize, Result<()>) {
        if let Err(err) = self.batch_cursor_bytes(cursor) {
            return (0, Err(err));
        }
        if keys.len() < count * self.key_size as usize || values.len() < count * self.full_value_size {
            return (0, Err(err!("batch buffers are too small for {count} elements")));
        }
        let mut out = vec![0u8; cursor.opaque.len()];
        let in_batch = if cursor.started { Some(cursor.opaque.as_slice()) } else { None };
        let (n, result) =
            sys::map_batch(cmd, self.fd(), in_batch, Some(&mut out), keys.as_mut_ptr() as u64, values.as_mut_ptr() as u64, count as u32, 0);
        cursor.opaque = out;
        cursor.started = true;
        match result {
            Ok(()) => (n as usize, Ok(())),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => (n as usize, Err(Error::KeyNotExist)),
            Err(err) if err.raw_os_error() == Some(libc::ENOSPC) => (n as usize, Err(err.context("batch size too small?"))),
            Err(err) => {
                let err = wrap_map_error(err);
                if err.is_not_supported() || err.raw_os_error() == Some(libc::EINVAL) && !batch_api_supported() {
                    return (0, Err(Error::NotSupported("batch api".into())));
                }
                (0, Err(err))
            }
        }
    }

    /// Map.BatchLookup with byte buffers: `keys` holds `count` keys and
    /// `values` `count` full values. Returns the number of elements read
    /// and ErrKeyNotExist when the map has no more (with the last
    /// elements, as cilium).
    pub fn batch_lookup_raw(&self, cursor: &mut MapBatchCursor, keys: &mut [u8], values: &mut [u8], count: usize) -> (usize, Result<()>) {
        let (n, result) = self.batch_lookup_cmd(sys::BPF_MAP_LOOKUP_BATCH, cursor, keys, values, count);
        (n, result.map_err(|e| e.context("map batch lookup")))
    }

    /// Map.BatchLookupAndDelete with byte buffers.
    pub fn batch_lookup_and_delete_raw(&self, cursor: &mut MapBatchCursor, keys: &mut [u8], values: &mut [u8], count: usize) -> (usize, Result<()>) {
        let (n, result) = self.batch_lookup_cmd(sys::BPF_MAP_LOOKUP_AND_DELETE_BATCH, cursor, keys, values, count);
        (n, result.map_err(|e| e.context("map batch lookup and delete")))
    }

    /// Map.BatchLookup(cursor, keys, values, nil) of a map whose values are
    /// not per-CPU.
    pub fn batch_lookup<K: Pod, V: Pod>(&self, cursor: &mut MapBatchCursor, keys: &mut [K], values: &mut [V]) -> (usize, Result<()>) {
        if let Err(err) = self.check_value_type::<V>() {
            return (0, Err(err));
        }
        let count = keys.len().min(values.len());
        self.batch_lookup_raw(cursor, pod::slice_bytes_mut(keys), pod::slice_bytes_mut(values), count)
    }

    /// Map.BatchLookupAndDelete(cursor, keys, values, nil).
    pub fn batch_lookup_and_delete<K: Pod, V: Pod>(&self, cursor: &mut MapBatchCursor, keys: &mut [K], values: &mut [V]) -> (usize, Result<()>) {
        if let Err(err) = self.check_value_type::<V>() {
            return (0, Err(err));
        }
        let count = keys.len().min(values.len());
        self.batch_lookup_and_delete_raw(cursor, pod::slice_bytes_mut(keys), pod::slice_bytes_mut(values), count)
    }

    /// Map.BatchUpdate(keys, values, opts) with raw buffers of `count`
    /// elements (values full_value_size each).
    pub fn batch_update_raw(&self, keys: &[u8], values: &[u8], count: usize, elem_flags: UpdateFlags) -> Result<usize> {
        if keys.len() < count * self.key_size as usize || values.len() < count * self.full_value_size {
            return Err(err!("batch buffers are too small for {count} elements"));
        }
        let (n, result) =
            sys::map_batch(sys::BPF_MAP_UPDATE_BATCH, self.fd(), None, None, keys.as_ptr() as u64, values.as_ptr() as u64, count as u32, elem_flags.0);
        match result {
            Ok(()) => Ok(n as usize),
            Err(err) => {
                let err = wrap_map_error(err);
                if !batch_api_supported() {
                    return Err(Error::NotSupported("batch api".into()).context("batch update"));
                }
                Err(err.context("batch update"))
            }
        }
    }

    /// Map.BatchUpdate(keys, values, nil).
    pub fn batch_update<K: Pod, V: Pod>(&self, keys: &[K], values: &[V], elem_flags: UpdateFlags) -> Result<usize> {
        self.check_value_type::<V>()?;
        if keys.len() != values.len() {
            return Err(err!("keys and values must have the same length"));
        }
        self.batch_update_raw(pod::slice_bytes(keys), pod::slice_bytes(values), keys.len(), elem_flags)
    }

    /// Map.BatchDelete(keys, nil).
    pub fn batch_delete_raw(&self, keys: &[u8], count: usize) -> Result<usize> {
        if keys.len() < count * self.key_size as usize {
            return Err(err!("batch buffers are too small for {count} elements"));
        }
        let (n, result) = sys::map_batch(sys::BPF_MAP_DELETE_BATCH, self.fd(), None, None, keys.as_ptr() as u64, 0, count as u32, 0);
        match result {
            Ok(()) => Ok(n as usize),
            Err(err) => Err(wrap_map_error(err).context("batch delete")),
        }
    }

    /// Map.BatchDelete(keys, nil).
    pub fn batch_delete<K: Pod>(&self, keys: &[K]) -> Result<usize> {
        self.batch_delete_raw(pod::slice_bytes(keys), keys.len())
    }
}

impl AsFd for Map {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

fn map_create_error(err: Error, spec: &MapSpec) -> Error {
    let err = match err.raw_os_error() {
        Some(libc::EPERM) => err.with_hint("map create", " (MEMLOCK may be too low, consider rlimit.RemoveMemlock)"),
        Some(libc::EINVAL) if spec.max_entries == 0 => err.with_hint("map create", " (MaxEntries may be incorrectly set to zero)"),
        Some(libc::EINVAL) if spec.flags & crate::spec::BPF_F_NO_PREALLOC != 0 => err.with_hint(
            "map create",
            &format!(" (BPF_F_NO_PREALLOC flag may be incompatible with map type {})", spec.map_type),
        ),
        _ => err.context("map create"),
    };
    err.context(format!("map {}", spec.name))
}

/// haveBatchAPI, probed once: an array map that accepts BPF_MAP_UPDATE_BATCH.
fn batch_api_supported() -> bool {
    static SUPPORTED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SUPPORTED.get_or_init(|| {
        let Ok(fd) = sys::map_create(&sys::MapCreate {
            map_type: MapType::ARRAY.0,
            key_size: 4,
            value_size: 4,
            max_entries: 10,
            ..Default::default()
        }) else {
            return false;
        };
        let keys = [0u32, 1];
        let values = [0u32, 0];
        sys::map_batch(sys::BPF_MAP_UPDATE_BATCH, fd.as_raw_fd(), None, None, keys.as_ptr() as u64, values.as_ptr() as u64, 2, 0)
            .1
            .is_ok()
    })
}

/// ebpf.MapBatchCursor: where a batch operation continues. The zero value
/// (Default) starts from the beginning.
#[derive(Debug, Default, Clone)]
pub struct MapBatchCursor {
    map_fd: Option<RawFd>,
    opaque: Vec<u8>,
    started: bool,
}

/// ebpf.MapIterator.
pub struct MapIterator<'a> {
    map: &'a Map,
    cursor: Option<Vec<u8>>,
    count: u64,
    done: bool,
    err: Option<Error>,
}

impl MapIterator<'_> {
    /// MapIterator.Next with byte buffers (key_size and full_value_size).
    pub fn next_raw(&mut self, key_out: &mut [u8], value_out: &mut [u8]) -> bool {
        if self.err.is_some() || self.done {
            return false;
        }
        let max_entries = self.map.max_entries as u64;
        while self.count <= max_entries {
            let mut next = vec![0u8; self.map.key_size as usize];
            let result = self.map.next_key_raw(self.cursor.as_deref(), &mut next);
            match result {
                Err(err) if err.is_key_not_exist() => {
                    self.done = true;
                    return false;
                }
                Err(err) => {
                    self.err = Some(err.context("get next key"));
                    return false;
                }
                Ok(()) => {}
            }
            self.cursor = Some(next);
            self.count += 1;
            let cursor = self.cursor.as_deref().unwrap();
            match self.map.lookup_raw(cursor, value_out) {
                Err(err) if err.is_key_not_exist() => continue,
                Err(err) => {
                    self.err = Some(err.context("look up next key"));
                    return false;
                }
                Ok(()) => {}
            }
            if key_out.len() != cursor.len() {
                self.err = Some(err!("key buffer has {} bytes, key has {}", key_out.len(), cursor.len()));
                return false;
            }
            key_out.copy_from_slice(cursor);
            return true;
        }
        self.err = Some(Error::IterationAborted);
        false
    }

    /// MapIterator.Next(&key, &value) for a map whose values are not
    /// per-CPU.
    pub fn next<K: Pod, V: Pod>(&mut self) -> Option<(K, V)> {
        if let Err(err) = self.map.check_value_type::<V>() {
            self.err = Some(err);
            return None;
        }
        let mut key: K = pod::zeroed();
        let mut value: V = pod::zeroed();
        if self.next_raw(pod::bytes_of_mut(&mut key), pod::bytes_of_mut(&mut value)) {
            Some((key, value))
        } else {
            None
        }
    }

    /// MapIterator.Next(&key, &[]V) for a per-CPU map.
    pub fn next_per_cpu<K: Pod, V: Pod>(&mut self) -> Option<(K, Vec<V>)> {
        let mut key: K = pod::zeroed();
        let mut raw = vec![0u8; self.map.full_value_size];
        if !self.next_raw(pod::bytes_of_mut(&mut key), &mut raw) {
            return None;
        }
        match self.map.per_cpu_values::<V>(&raw) {
            Ok(values) => Some((key, values)),
            Err(err) => {
                self.err = Some(err);
                None
            }
        }
    }

    /// MapIterator.Err.
    pub fn err(&self) -> Option<&Error> {
        self.err.as_ref()
    }

    pub fn into_err(self) -> Option<Error> {
        self.err
    }
}

/// Whether data section maps get BPF_F_MMAPABLE on this kernel.
pub(crate) fn mmapable_flag() -> u32 {
    if crate::features::features().mmapable_maps {
        BPF_F_MMAPABLE
    } else {
        0
    }
}
