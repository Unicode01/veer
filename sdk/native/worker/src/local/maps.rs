//! eBPF map handles: descriptors the host passed with `ebpf.mapOpen`
//! (a MAP_FD control frame), read in `onLocalTimer` with
//! BPF_MAP_LOOKUP_ELEM. In host handlers `ebpf.mapGet` and
//! `ebpf.mapGetPerCPU` still go to the host, whose map is always the current
//! one; a handle stays on the map it opened until the plugin opens it again.

use std::collections::HashMap;

use veer_plugin::Value;

use super::{arg, Failure, Local, Outcome};

/// Handles one instance may keep.
pub const MAX_MAP_HANDLES: usize = 16;

/// One opened map. The descriptor closes with the handle.
#[derive(Debug)]
pub struct MapHandle {
    #[cfg(target_os = "linux")]
    pub fd: std::os::fd::OwnedFd,
    pub key_size: usize,
    pub value_size: usize,
    pub per_cpu: bool,
    pub map_type: u64,
}

#[derive(Debug, Default)]
pub struct MapHandles {
    handles: HashMap<(String, String), MapHandle>,
}

impl MapHandles {
    pub fn get(&self, object: &str, map: &str) -> Option<&MapHandle> {
        self.handles.get(&(object.to_string(), map.to_string()))
    }

    /// Keeps `handle` for (object, map), closing a previous one.
    pub fn insert(&mut self, object: &str, map: &str, handle: MapHandle) -> Result<(), String> {
        let key = (object.to_string(), map.to_string());
        if !self.handles.contains_key(&key) && self.handles.len() >= MAX_MAP_HANDLES {
            return Err(format!("ebpf.mapOpen: an instance keeps at most {MAX_MAP_HANDLES} map handles"));
        }
        self.handles.insert(key, handle);
        Ok(())
    }
}

/// The (object, map) a handle is opened or read for: `[object, map, ...]`,
/// or `[map, ...]` with no object, as the host takes them.
pub fn object_and_map(args: &[Value], with_object: bool) -> (String, String) {
    let text = |value: &Value| match value {
        Value::String(text) => text.trim().to_string(),
        Value::Null => String::new(),
        other => other.to_string(),
    };
    if with_object {
        (text(arg(args, 0)), text(arg(args, 1)))
    } else {
        (String::new(), text(arg(args, 0)))
    }
}

/// The metadata of an `ebpf.mapOpen` reply: (key size, value size, per-CPU, type).
pub fn handle_metadata(reply: &Value) -> Result<(usize, usize, bool, u64), String> {
    let size = |key: &str| reply.get(key).and_then(Value::as_u64).filter(|size| *size > 0 && *size <= 1 << 20).map(|size| size as usize);
    let key_size = size("key_size").ok_or("ebpf.mapOpen: the host reply has no key_size")?;
    let value_size = size("value_size").ok_or("ebpf.mapOpen: the host reply has no value_size")?;
    let per_cpu = reply.get("per_cpu").and_then(Value::as_bool).unwrap_or(false);
    let map_type = reply.get("type").and_then(Value::as_u64).unwrap_or(0);
    Ok((key_size, value_size, per_cpu, map_type))
}

fn lookup_args<'a>(args: &'a [Value]) -> (bool, &'a Value) {
    if args.len() == 3 {
        (true, arg(args, 2))
    } else {
        (false, arg(args, 1))
    }
}

/// `ebpf.mapGet` from a handle; None (to the host) outside onLocalTimer.
pub fn map_get(local: &Local, kind: u32, args: &[Value]) -> Option<Outcome> {
    lookup(local, kind, args, false)
}

/// `ebpf.mapGetPerCPU` from a handle; None (to the host) outside onLocalTimer.
pub fn map_get_per_cpu(local: &Local, kind: u32, args: &[Value]) -> Option<Outcome> {
    lookup(local, kind, args, true)
}

fn lookup(local: &Local, kind: u32, args: &[Value], per_cpu: bool) -> Option<Outcome> {
    if !local.in_local_handler() {
        return None;
    }
    let api = if per_cpu { "ebpf.mapGetPerCPU" } else { "ebpf.mapGet" };
    Some((|| {
        local.policy().require(kind, "ebpf.map_read")?;
        let (with_object, key_arg) = lookup_args(args);
        let (object, map) = object_and_map(args, with_object);
        let handles = local.maps.borrow();
        let Some(handle) = handles.get(&object, &map) else {
            return Err(Failure::error(format!("{api}: map {map} is not open in this worker; call ebpf.mapOpen in a host handler first")));
        };
        let key = match key_arg {
            Value::String(text) => super::fields::decode_hex(text).map_err(|err| Failure::error(format!("{api}: key: {err}")))?,
            Value::Null => return Err(Failure::error(format!("{api}: key is required"))),
            _ => return Err(Failure::error(format!("{api}: key must be a hex string"))),
        };
        if key.len() != handle.key_size {
            return Err(Failure::error(format!("{api}: map {map} key size = {}, want {}", key.len(), handle.key_size)));
        }
        if per_cpu != handle.per_cpu {
            return Err(Failure::error(if per_cpu {
                format!("{api}: map {map} type {} is not per-CPU", handle.map_type)
            } else {
                format!("{api}: map {map} type {} requires per-CPU lookup", handle.map_type)
            }));
        }
        read(handle, &key, api, &map)
    })())
}

#[cfg(target_os = "linux")]
fn read(handle: &MapHandle, key: &[u8], api: &str, map: &str) -> Outcome {
    use std::os::fd::AsRawFd;
    let stride = (handle.value_size + 7) & !7;
    let cpus = if handle.per_cpu { possible_cpus().map_err(|err| Failure::error(format!("{api}: get possible CPUs: {err}")))? } else { 1 };
    let mut value = vec![0u8; if handle.per_cpu { stride * cpus } else { handle.value_size }];
    // union bpf_attr for BPF_MAP_LOOKUP_ELEM: map_fd, pad, key, value, flags.
    #[repr(C)]
    struct LookupAttr {
        map_fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let attr = LookupAttr { map_fd: handle.fd.as_raw_fd() as u32, pad: 0, key: key.as_ptr() as u64, value: value.as_mut_ptr() as u64, flags: 0 };
    const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
    // SAFETY: attr points at live buffers of the sizes the map was created with.
    let rc = unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr as *const LookupAttr, std::mem::size_of::<LookupAttr>()) };
    if rc < 0 {
        let err = std::io::Error::last_os_error();
        let what = if handle.per_cpu { format!("get per-CPU map {map}") } else { format!("get map {map}") };
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Err(Failure::error(format!("{api}: {what}: key does not exist")));
        }
        return Err(Failure::error(format!("{api}: {what}: {}", super::rtnl::errno_text(err.raw_os_error().unwrap_or(libc::EIO)))));
    }
    if handle.per_cpu {
        return Ok(Value::Array((0..cpus).map(|cpu| Value::String(hex(&value[cpu * stride..cpu * stride + handle.value_size]))).collect()));
    }
    Ok(Value::String(hex(&value)))
}

#[cfg(not(target_os = "linux"))]
fn read(_handle: &MapHandle, _key: &[u8], api: &str, _map: &str) -> Outcome {
    Err(Failure::error(format!("{api}: map handles need Linux")))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The number of possible CPUs (per-CPU map values hold one slot each),
/// from /sys/devices/system/cpu/possible ("0-3", "0", "0-3,5-7").
#[cfg(target_os = "linux")]
fn possible_cpus() -> Result<usize, String> {
    static CPUS: std::sync::OnceLock<Result<usize, String>> = std::sync::OnceLock::new();
    CPUS.get_or_init(|| {
        let text = std::fs::read_to_string("/sys/devices/system/cpu/possible").map_err(|err| err.to_string())?;
        parse_possible(&text)
    })
    .clone()
}

pub fn parse_possible(text: &str) -> Result<usize, String> {
    let mut highest: Option<usize> = None;
    for part in text.trim().split(',').filter(|part| !part.is_empty()) {
        let last = part.rsplit('-').next().unwrap_or(part);
        let value: usize = last.trim().parse().map_err(|_| format!("unexpected CPU list {text:?}"))?;
        highest = Some(highest.map_or(value, |current| current.max(value)));
    }
    highest.map(|value| value + 1).ok_or_else(|| format!("unexpected CPU list {text:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use veer_plugin::json;

    #[test]
    fn possible_cpu_lists() {
        assert_eq!(parse_possible("0-3\n"), Ok(4));
        assert_eq!(parse_possible("0"), Ok(1));
        assert_eq!(parse_possible("0-3,8-11"), Ok(12));
        assert!(parse_possible("").is_err());
    }

    #[test]
    fn reads_go_to_the_host_outside_local_timers() {
        let local = Local::new(&json!({"permissions": ["ebpf.map_read"]}));
        assert!(local.call(4, "ebpf.mapGet", br#"["obj", "m", "00000000"]"#).is_none());
        local.set_local_handler(true);
        let (status, reply) = local.call(4, "ebpf.mapGet", br#"["obj", "m", "00000000"]"#).unwrap();
        assert_ne!(status, veer_plugin::sys::VEER_OK);
        assert!(String::from_utf8(reply).unwrap().contains("not open in this worker"));
    }

    #[test]
    fn handle_metadata_needs_sizes() {
        assert_eq!(handle_metadata(&json!({"key_size": 4, "value_size": 24, "per_cpu": true, "type": 6})), Ok((4, 24, true, 6)));
        assert!(handle_metadata(&json!({"key_size": 4})).is_err());
    }
}
